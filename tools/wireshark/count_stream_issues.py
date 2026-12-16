"""Count, per capture, the two stream problems of OPEN_ITEMS item 148 (HISTORY.md line 1335) as the sidecar's
extractor sees them: tools/decode_capture.py keys TCP payload by (client, client port, server, server port) and
joins each direction with stream_bytes (sort by relative seq, cut retransmitted overlap, join across holes).

Per capture, counts only (no payload, no addresses):
  payload_packets, keys, tsw_keys (server port 6990-7600)
  keys_multi_stream / tsw_keys_multi_stream: extractor keys that span more than one tcp.stream (port reuse),
    packets_in_multi_stream_keys
  key_gap_directions / key_gaps / key_missing_bytes (+ tsw_ variants): holes found by the stream_bytes logic per
    extractor key and direction (what the extractor joins across)
  tsw_stream_gap_directions / tsw_stream_gaps: the same logic per tcp.stream and direction, TSW ports only
    (real holes, without the effect of port reuse)
  tshark_lost_segment_tsw / tshark_reused_ports_tsw: frames tshark itself flags, on TSW ports
tshark runs with an empty configuration folder (no Lua plugin) and the extractor's sequence options.
Usage: python -I count_stream_issues.py CAPTURE_ROOT OUT.json
"""
import collections
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import tempfile

TSW_PORTS = range(6990, 7601)
SEQ_OPTIONS = ["-o", "tcp.relative_sequence_numbers:TRUE", "-o", "tcp.analyze_sequence_numbers:TRUE"]


def private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def gaps_of(segments):
    """stream_bytes logic of tools/decode_capture.py on (seq, frame, length): returns (holes, missing bytes)."""
    holes, missing, nxt = 0, 0, None
    for seq, _, length in sorted(segments):
        if nxt is not None and seq < nxt:
            cut = nxt - seq
            if cut >= length:
                continue
            length -= cut
            seq = nxt
        if nxt is not None and seq > nxt:
            holes += 1
            missing += seq - nxt
        nxt = seq + length
    return holes, missing


def tshark(path, environment, arguments):
    completed = subprocess.run(["tshark", "-n", "-r", path] + SEQ_OPTIONS + arguments, capture_output=True,
                               env=environment, timeout=3600)
    return completed.returncode, completed.stdout.decode(errors="replace")


def count_lines(text):
    return sum(1 for line in text.split("\n") if line.strip())


def measure(path, environment):
    exit_main, text = tshark(path, environment, ["-Y", "tcp.len>0", "-T", "fields", "-E", "separator=|",
                                                 "-e", "frame.number", "-e", "ip.src", "-e", "tcp.srcport",
                                                 "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tcp.seq",
                                                 "-e", "tcp.len", "-e", "tcp.stream"])
    by_key = collections.defaultdict(list)
    by_stream = collections.defaultdict(list)
    streams_of_key = collections.defaultdict(set)
    packets_of_key = collections.Counter()
    payload_packets = 0
    for line in text.split("\n"):
        fields = line.rstrip("\r").split("|")
        if len(fields) != 8 or not fields[6] or not fields[5]:
            continue
        frame, src, sport, dst, dport, seq, length, stream = fields
        if private(src):
            key, direction = (src, sport, dst, dport), "C->S"
        else:
            key, direction = (dst, dport, src, sport), "S->C"
        segment = (int(seq), int(frame), int(length))
        by_key[(key, direction)].append(segment)
        by_stream[(stream, direction, key)].append(segment)
        streams_of_key[key].add(stream)
        packets_of_key[key] += 1
        payload_packets += 1

    def is_tsw(key):
        return int(key[3]) in TSW_PORTS if key[3].isdigit() else False

    result = {"payload_packets": payload_packets, "keys": len(streams_of_key),
              "tsw_keys": sum(1 for key in streams_of_key if is_tsw(key))}
    multi = [key for key, streams in streams_of_key.items() if len(streams) > 1]
    result["keys_multi_stream"] = len(multi)
    result["tsw_keys_multi_stream"] = sum(1 for key in multi if is_tsw(key))
    result["packets_in_multi_stream_keys"] = sum(packets_of_key[key] for key in multi)
    for prefix, selector in (("", lambda key: True), ("tsw_", is_tsw)):
        directions = holes = missing = 0
        for (key, _), segments in by_key.items():
            if not selector(key):
                continue
            key_holes, key_missing = gaps_of(segments)
            directions += 1 if key_holes else 0
            holes += key_holes
            missing += key_missing
        result[prefix + "key_gap_directions"] = directions
        result[prefix + "key_gaps"] = holes
        result[prefix + "key_missing_bytes"] = missing
    stream_directions = stream_holes = 0
    for (_, _, key), segments in by_stream.items():
        if not is_tsw(key):
            continue
        holes, _ = gaps_of(segments)
        stream_directions += 1 if holes else 0
        stream_holes += holes
    result["tsw_stream_gap_directions"] = stream_directions
    result["tsw_stream_gaps"] = stream_holes
    port_filter = "tcp.port in {6990..7600}"
    exit_lost, lost = tshark(path, environment, ["-Y", f"tcp.analysis.lost_segment && {port_filter}",
                                                 "-T", "fields", "-e", "frame.number"])
    exit_reused, reused = tshark(path, environment, ["-Y", f"tcp.analysis.reused_ports && {port_filter}",
                                                     "-T", "fields", "-e", "frame.number"])
    result["tshark_lost_segment_tsw"] = count_lines(lost)
    result["tshark_reused_ports_tsw"] = count_lines(reused)
    result["exit_codes"] = [exit_main, exit_lost, exit_reused]
    return result


def main():
    root, out_path = sys.argv[1:3]
    rows = []
    with tempfile.TemporaryDirectory(prefix="tsw_empty_config_") as empty_config:
        environment = dict(os.environ, WIRESHARK_CONFIG_DIR=empty_config)
        paths = [os.path.join(folder, name) for folder, _, names in os.walk(root) for name in sorted(names)
                 if name.lower().endswith((".pcap", ".pcapng"))]
        for path in sorted(paths, key=os.path.getsize):
            row = {"file": os.path.relpath(path, root), "size": os.path.getsize(path)}
            row.update(measure(path, environment))
            rows.append(row)
            print(f"  {row['file']}: tsw keys {row['tsw_keys']}, multi-stream {row['tsw_keys_multi_stream']}, "
                  f"tsw key gaps {row['tsw_key_gaps']}, tsw stream gaps {row['tsw_stream_gaps']}, "
                  f"tshark lost {row['tshark_lost_segment_tsw']}, reused {row['tshark_reused_ports_tsw']}, "
                  f"exit {row['exit_codes']}", flush=True)
    total_fields = [key for key in rows[0] if isinstance(rows[0][key], int) and key != "size"] if rows else []
    totals = {key: sum(row[key] for row in rows) for key in total_fields}
    output = {"script": "tools/wireshark/count_stream_issues.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "files": len(rows), "nonzero_exit_files": sum(1 for row in rows if any(row["exit_codes"])),
              "files_with_tsw_multi_stream": sum(1 for row in rows if row["tsw_keys_multi_stream"]),
              "files_with_tsw_key_gaps": sum(1 for row in rows if row["tsw_key_gaps"]),
              "files_with_tsw_stream_gaps": sum(1 for row in rows if row["tsw_stream_gaps"]),
              "totals": totals, "rows": rows}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(f"files {output['files']}, nonzero exit {output['nonzero_exit_files']}, "
          f"with tsw multi-stream keys {output['files_with_tsw_multi_stream']}, "
          f"with tsw key gaps {output['files_with_tsw_key_gaps']}, "
          f"with tsw stream gaps {output['files_with_tsw_stream_gaps']}")
    print("totals", json.dumps(totals))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
