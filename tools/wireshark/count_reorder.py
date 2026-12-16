"""OPEN_ITEMS item 149 (HISTORY.md line 1336): are the "lost" TCP segments on TSW ports present later in the capture
(reordered / retransmitted), and how often does the dissector's stateful zlib stream stop at them?

Part A, every capture, tshark without Lua (empty configuration): per tcp.stream and direction on TSW ports
(6990-7600), segments in arrival order; a hole at arrival is [highest end seen so far, seq) when seq lies beyond it.
Each hole is checked against the union of ALL segments of that direction: filled later or never filled.
  tsw_directions, arrival_holes, arrival_holes_s2c, holes_filled_later, holes_never_filled, tshark_lost_segment_tsw
Part B, captures with arrival holes and at most PART_B_MAX_BYTES: tshark with an isolated copy of the installed
plugin folder (count_tshark.build_config, dissector from --dissector), counts only:
  zlib_switch_frames (control opcode 0), zlib_gap_frames, zlib_gap_streams, lua_error_frames, elapsed_s, timed_out
Usage: python -I count_reorder.py CAPTURE_ROOT DISSECTOR CATALOG OUT.json
"""
import collections
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import count_tshark  # noqa: E402

TSW_PORTS = range(6990, 7601)
PART_B_MAX_BYTES = 50 * 1000 * 1000
PART_B_TIMEOUT_S = 900
SEQ_OPTIONS = ["-o", "tcp.relative_sequence_numbers:TRUE", "-o", "tcp.analyze_sequence_numbers:TRUE"]


def covered(intervals_sorted, start, end):
    """True when [start, end) lies inside the union of the sorted (start, end) intervals."""
    position = start
    for low, high in intervals_sorted:
        if low > position:
            break
        if high > position:
            position = high
            if position >= end:
                return True
    return position >= end


def part_a(path, environment):
    completed = subprocess.run(["tshark", "-n", "-r", path] + SEQ_OPTIONS +
                               ["-Y", "tcp.len>0 && tcp.port in {6990..7600}", "-T", "fields", "-E", "separator=|",
                                "-e", "frame.number", "-e", "tcp.stream", "-e", "tcp.srcport", "-e", "tcp.dstport",
                                "-e", "tcp.seq", "-e", "tcp.len"], capture_output=True, env=environment, timeout=3600)
    directions = collections.defaultdict(list)
    for line in completed.stdout.decode(errors="replace").split("\n"):
        fields = line.rstrip("\r").split("|")
        if len(fields) != 6 or not fields[4] or not fields[5]:
            continue
        frame, stream, sport, dport, seq, length = fields
        s2c = int(sport) in TSW_PORTS
        directions[(stream, s2c)].append((int(frame), int(seq), int(length)))
    holes = holes_s2c = filled = never = 0
    for (_, s2c), segments in directions.items():
        segments.sort()
        intervals = sorted((seq, seq + length) for _, seq, length in segments)
        highest = None
        for _, seq, length in segments:
            if highest is not None and seq > highest:
                holes += 1
                holes_s2c += 1 if s2c else 0
                if covered(intervals, highest, seq):
                    filled += 1
                else:
                    never += 1
            highest = seq + length if highest is None else max(highest, seq + length)
    lost = subprocess.run(["tshark", "-n", "-r", path] + SEQ_OPTIONS +
                          ["-Y", "tcp.analysis.lost_segment && tcp.port in {6990..7600}", "-T", "fields",
                           "-e", "frame.number"], capture_output=True, env=environment, timeout=3600)
    return {"tsw_directions": len(directions), "arrival_holes": holes, "arrival_holes_s2c": holes_s2c,
            "holes_filled_later": filled, "holes_never_filled": never,
            "tshark_lost_segment_tsw": sum(1 for line in lost.stdout.decode(errors="replace").split("\n")
                                           if line.strip()),
            "part_a_exit_codes": [completed.returncode, lost.returncode]}


def part_b(path, work_dir, extra_options=()):
    command = ["tshark", "-n", "-r", path] + list(extra_options) + ["-T", "fields", "-E", "separator=|", "-E", "occurrence=a",
               "-E", "aggregator=;", "-e", "frame.number", "-e", "tcp.stream", "-e", "frame.protocols",
               "-e", "tsw.ctrl.opcode", "-e", "_ws.expert.message"]
    started = time.monotonic()
    try:
        completed = subprocess.run(command, capture_output=True, env=dict(os.environ, WIRESHARK_CONFIG_DIR=work_dir),
                                   timeout=PART_B_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"timed_out": True, "elapsed_s": PART_B_TIMEOUT_S}
    switch = gap_frames = lua_errors = 0
    gap_streams = set()
    for line in completed.stdout.decode(errors="replace").split("\n"):
        fields = line.rstrip("\r").split("|")
        if len(fields) != 5:
            continue
        _, stream, protocols, opcodes, messages = fields
        switch += sum(1 for opcode in opcodes.split(";") if opcode and int(opcode, 0) == 0)
        if "_ws.lua" in protocols.split(":"):
            lua_errors += 1
        if "TSW: zlib stream gap" in messages:
            gap_frames += 1
            gap_streams.add(stream)
    return {"timed_out": False, "elapsed_s": round(time.monotonic() - started, 1), "exit_code": completed.returncode,
            "zlib_switch_frames": switch, "zlib_gap_frames": gap_frames, "zlib_gap_streams": len(gap_streams),
            "lua_error_frames": lua_errors}


def main():
    root, dissector, catalog, out_path = sys.argv[1:5]
    paths = sorted((os.path.join(folder, name) for folder, _, names in os.walk(root) for name in names
                    if name.lower().endswith((".pcap", ".pcapng"))), key=os.path.getsize)
    rows = []
    empty_config = tempfile.mkdtemp(prefix="tsw_empty_config_")
    plugin_config = tempfile.mkdtemp(prefix="tsw_tshark_")
    try:
        copied = count_tshark.build_config(plugin_config, count_tshark.DEFAULT_DATA_DIR, dissector, catalog)
        for path in paths:
            row = {"file": os.path.relpath(path, root), "size": os.path.getsize(path)}
            row.update(part_a(path, dict(os.environ, WIRESHARK_CONFIG_DIR=empty_config)))
            if row["arrival_holes"] and row["size"] <= PART_B_MAX_BYTES:
                row["part_b"] = part_b(path, plugin_config)
            elif row["arrival_holes"]:
                row["part_b"] = "skipped: larger than PART_B_MAX_BYTES"
            rows.append(row)
            print(f"  {row['file']}: holes {row['arrival_holes']} (s2c {row['arrival_holes_s2c']}), filled later "
                  f"{row['holes_filled_later']}, never {row['holes_never_filled']}, tshark lost "
                  f"{row['tshark_lost_segment_tsw']}, part B {row.get('part_b', '-')}", flush=True)
    finally:
        shutil.rmtree(empty_config, ignore_errors=True)
        shutil.rmtree(plugin_config, ignore_errors=True)
    part_b_rows = [row["part_b"] for row in rows if isinstance(row.get("part_b"), dict)]
    output = {
        "script": "tools/wireshark/count_reorder.py",
        "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
        "isolated_files": copied, "files": len(rows),
        "files_with_arrival_holes": sum(1 for row in rows if row["arrival_holes"]),
        "part_a_nonzero_exit_files": sum(1 for row in rows if any(row["part_a_exit_codes"])),
        "totals_a": {key: sum(row[key] for row in rows) for key in
                     ("tsw_directions", "arrival_holes", "arrival_holes_s2c", "holes_filled_later",
                      "holes_never_filled", "tshark_lost_segment_tsw")},
        "part_b_files_run": len(part_b_rows),
        "part_b_files_skipped": sum(1 for row in rows if isinstance(row.get("part_b"), str)),
        "part_b_timed_out": sum(1 for row in part_b_rows if row["timed_out"]),
        "totals_b": {key: sum(row.get(key, 0) for row in part_b_rows) for key in
                     ("zlib_switch_frames", "zlib_gap_frames", "zlib_gap_streams", "lua_error_frames")},
        "rows": rows,
    }
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(json.dumps({key: value for key, value in output.items() if key not in ("rows", "isolated_files")}))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
