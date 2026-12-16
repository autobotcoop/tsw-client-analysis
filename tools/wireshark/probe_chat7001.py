"""Read-only probe of the chat connection (TCP port 7001; protocol/PROTOCOL.md: IRC text, zlib-compressed both ways
from the first byte) in every capture, before the dissector gets a port-7001 path. COUNTS ONLY: no chat text, no
address and no payload byte is written.

Per tcp.stream and direction with payload on port 7001:
  syn_seen        the capture holds the stream's SYN (else it began mid-session)
  zlib_header     the first two payload bytes form a valid zlib header (CMF/FLG check)
  inflate         "zlib" (zlib.decompressobj() takes the whole direction), "raw" (wbits -15 does), or "fail"
  inflated_bytes, lines, irc_lines (lines whose first word is a known IRC command or a 3-digit numeric,
                  after an optional ":prefix")
  holes           holes left after sorting by sequence number
tshark runs without Lua (empty configuration). Usage: python -I probe_chat7001.py CAPTURE_ROOT OUT.json
"""
import collections
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zlib

IRC_COMMANDS = {"PASS", "NICK", "USER", "JOIN", "PART", "PRIVMSG", "NOTICE", "PING", "PONG", "QUIT", "MODE", "TOPIC",
                "NAMES", "WHO", "WHOIS", "KICK", "INVITE", "AWAY", "ISON", "LIST", "ERROR", "CAP"}
NUMERIC = re.compile(rb"^\d{3}$")


def irc_line(line):
    words = line.split()
    if words and words[0].startswith(b":"):
        words = words[1:]
    if not words:
        return False
    return words[0].decode("latin-1").upper() in IRC_COMMANDS or bool(NUMERIC.match(words[0]))


def inflate(data):
    for mode, wbits in (("zlib", zlib.MAX_WBITS), ("raw", -zlib.MAX_WBITS)):
        try:
            return mode, zlib.decompressobj(wbits).decompress(data)
        except zlib.error:
            continue
    return "fail", b""


def main():
    root, out_path = sys.argv[1:3]
    rows = []
    with tempfile.TemporaryDirectory(prefix="tsw_empty_config_") as empty_config:
        environment = dict(os.environ, WIRESHARK_CONFIG_DIR=empty_config)
        for folder, _, names in os.walk(root):
            for name in sorted(names):
                if not name.lower().endswith((".pcap", ".pcapng")):
                    continue
                path = os.path.join(folder, name)
                completed = subprocess.run(
                    ["tshark", "-n", "-r", path, "-o", "tcp.relative_sequence_numbers:TRUE",
                     "-Y", "tcp.port == 7001", "-T", "fields", "-E", "separator=|", "-e", "tcp.stream",
                     "-e", "tcp.srcport", "-e", "tcp.flags.syn", "-e", "tcp.seq", "-e", "tcp.payload"],
                    capture_output=True, env=environment, timeout=3600)
                segments = collections.defaultdict(list)
                syn_streams = set()
                for line in completed.stdout.decode(errors="replace").split("\n"):
                    fields = line.rstrip("\r").split("|")
                    if len(fields) != 5 or not fields[0]:
                        continue
                    stream, sport, syn, seq, payload = fields
                    if syn in ("1", "True"):
                        syn_streams.add(stream)
                    if payload:
                        direction = "S->C" if sport == "7001" else "C->S"
                        segments[(stream, direction)].append((int(seq), bytes.fromhex(payload.replace(":", ""))))
                for (stream, direction), parts in sorted(segments.items()):
                    parts.sort()
                    data, nxt, holes = bytearray(), None, 0
                    for seq, chunk in parts:
                        if nxt is not None and seq < nxt:
                            cut = nxt - seq
                            if cut >= len(chunk):
                                continue
                            chunk, seq = chunk[cut:], nxt
                        if nxt is not None and seq > nxt:
                            holes += 1
                        data += chunk
                        nxt = seq + len(chunk)
                    header_ok = len(data) >= 2 and (data[0] & 0x0F) == 8 and ((data[0] << 8) | data[1]) % 31 == 0
                    mode, plain = inflate(bytes(data))
                    lines = [line for line in plain.split(b"\n") if line.strip()]
                    rows.append({"file": os.path.relpath(path, root), "stream": int(stream), "direction": direction,
                                 "syn_seen": stream in syn_streams, "segments": len(parts), "bytes": len(data),
                                 "holes": holes, "zlib_header": header_ok, "inflate": mode,
                                 "inflated_bytes": len(plain), "lines": len(lines),
                                 "irc_lines": sum(1 for line in lines if irc_line(line)),
                                 "tshark_exit": completed.returncode})
    summary = {
        "directions": len(rows), "files": len({row["file"] for row in rows}),
        "syn_seen": sum(row["syn_seen"] for row in rows),
        "zlib_header": sum(row["zlib_header"] for row in rows),
        "inflate": dict(collections.Counter(row["inflate"] for row in rows)),
        "inflate_by_syn": {f"syn={syn}": dict(collections.Counter(row["inflate"] for row in rows
                                                                  if row["syn_seen"] == syn))
                           for syn in (True, False)},
        "with_holes": sum(1 for row in rows if row["holes"]),
        "lines": sum(row["lines"] for row in rows), "irc_lines": sum(row["irc_lines"] for row in rows),
        "tshark_nonzero_exit": sum(1 for row in rows if row["tshark_exit"]),
    }
    output = {"script": "tools/wireshark/probe_chat7001.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "summary": summary, "rows": rows}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(json.dumps(summary))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
