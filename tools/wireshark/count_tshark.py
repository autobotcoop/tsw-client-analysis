"""Count what the TSW dissector produces in tshark, for before/after comparisons of a dissector change.

Runs tshark with an isolated configuration folder (WIRESHARK_CONFIG_DIR) built from the installed Wireshark data:
the config files and every tsw_* plugin and data file are copied, and the dissector under test replaces
tsw_dissector.lua, so the installed plugin is never touched. Writes COUNTS ONLY (no Info text, no field values,
no capture bytes) to a JSON result file; stderr lines are counted, their text is not kept.

Usage:
  python -I count_tshark.py --label before --dissector PATH --capture c1=PATH [--capture ...]
         [--synthetic s=PATH --expected synthetic_expected.json] --out RESULT.json
"""
import argparse
import collections
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

DEFAULT_DATA_DIR = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data")
CONFIG_FILES = ["preferences", "protobuf_search_paths", "disabled_protos", "enabled_protos", "heuristic_protos"]
PLUGIN_DATA_FILES = ["tsw_catalog.lua", "tsw_decoded.lua", "tsw_local_entities.lua", "tsw_bctgroup_actions.csv",
                     "tsw_passblob_opcodes.csv", "tsw_ldb_strings.tsv", "tsw_spell_names.tsv"]
FIELDS = ["frame.number", "frame.protocols", "tcp.stream", "_ws.col.info", "_ws.expert.message",
          "_ws.expert.severity", "tsw.crc32.status", "tsw.frame_len", "tsw.ctrl.opcode", "tsw.rpc.method_name",
          "tcp.reassembled_in", "tcp.reassembled.length", "tsw.chat.line", "tsw.bcc.spell_name", "tsw.scan.spell_name",
          "tsw.bcc.action_name"]
UNRESOLVED_SPELL = ("Unresolved_LDB_Spell", "(no name in LDB 50210)")
SEPARATOR = "\x1f"
AGGREGATOR = "\x1e"
SEVERITY_NAMES = {1048576: "comment", 2097152: "chat", 4194304: "note", 6291456: "warn", 8388608: "error"}
INFO_LABELS = {
    "ctrl0": "[Opcode 0x00]",
    "ctrl1_old": "Client Control Ack",
    "ctrl2_old": "End of Initial Map-Load Burst",
    "ctrl1_new": "[Opcode 0x01]: Ping",
    "ctrl2_new": "[Opcode 0x02]: Pong",
    "stream_payload": "Stream Payload",
}
INFO_CLASSES = [("ctrl", "Control 0x80000005"), ("raw", "Stream Payload"), ("zlib", "Zlib"),
                ("passblob", "PassBlob"), ("ioz1", "IOz1"), ("heartbeat", "Heartbeat"),
                ("unnamed_frame", "TSW Frame (len=")]
TSW_EXPERT_KINDS = [("crc", "TSW: CRC32 mismatch"), ("framing_lost", "TSW: framing lost"),
                    ("framing_none", "TSW: no TSW frame header"), ("caught_error", "TSW: decoding error caught"),
                    ("zlib_gap", "TSW: zlib stream gap"),
                    ("chat_midstream", "TSW: chat stream began before the capture")]


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def build_config(work_dir, data_dir, dissector, catalog):
    plugins = os.path.join(work_dir, "plugins")
    os.makedirs(plugins)
    copied = {}
    for name in CONFIG_FILES:
        source = os.path.join(data_dir, name)
        if os.path.isfile(source):
            shutil.copyfile(source, os.path.join(work_dir, name))
            copied["config/" + name] = sha256_of(source)[:8]
    for name in PLUGIN_DATA_FILES:
        source = catalog if (name == "tsw_catalog.lua" and catalog) else os.path.join(data_dir, "plugins", name)
        if os.path.isfile(source):
            shutil.copyfile(source, os.path.join(plugins, name))
            copied["plugins/" + name] = sha256_of(source)[:8]
    shutil.copyfile(dissector, os.path.join(plugins, "tsw_dissector.lua"))
    copied["plugins/tsw_dissector.lua"] = sha256_of(dissector)[:8]
    return copied


def empty_counts():
    return {
        "frames": 0, "tsw_frames": 0, "malformed_frames": 0, "lua_error_frames": 0,
        "info_class": collections.Counter(), "labels": collections.Counter(),
        "crc_valid": 0, "crc_mismatch": 0, "l1_frames": 0, "ctrl_opcode": collections.Counter(),
        "method_name_occurrences": 0, "tcp_segment_frames": 0, "tcp_reassembled_frames": 0,
        "expert_by_severity": collections.Counter(), "tsw_expert": collections.Counter(), "tsw_expert_total": 0,
        "lua_error_expert": 0, "chat_lines": 0,
        "bcc_spell_names": 0, "scan_spell_names": 0, "scan_spell_names_unresolved": 0,
        "bcc_action_names": 0, "bcc_action_names_unknown": 0,
    }


def split_values(text):
    return [value for value in text.split(AGGREGATOR) if value != ""] if text else []


def add_row(counts, row):
    protocols = row["frame.protocols"].split(":")
    counts["frames"] += 1
    if "_ws.malformed" in protocols:
        counts["malformed_frames"] += 1
    if "_ws.lua" in protocols:
        counts["lua_error_frames"] += 1
    if "tsw" not in protocols:
        return
    counts["tsw_frames"] += 1
    info = row["_ws.col.info"]
    for label, text in INFO_LABELS.items():
        counts["labels"][label] += info.count(text)
    counts["info_class"][next((name for name, text in INFO_CLASSES if text in info), "other")] += 1
    for status in split_values(row["tsw.crc32.status"]):
        if status == "Valid":
            counts["crc_valid"] += 1
        elif status == "Mismatch":
            counts["crc_mismatch"] += 1
    counts["l1_frames"] += len(split_values(row["tsw.frame_len"]))
    for opcode in split_values(row["tsw.ctrl.opcode"]):
        value = int(opcode, 0)
        counts["ctrl_opcode"][str(value) if value in (0, 1, 2) else "other"] += 1
    counts["method_name_occurrences"] += len(split_values(row["tsw.rpc.method_name"]))
    counts["chat_lines"] += len(split_values(row["tsw.chat.line"]))
    counts["bcc_spell_names"] += len(split_values(row["tsw.bcc.spell_name"]))
    scan_names = split_values(row["tsw.scan.spell_name"])
    counts["scan_spell_names"] += len(scan_names)
    counts["scan_spell_names_unresolved"] += sum(1 for name in scan_names if name in UNRESOLVED_SPELL)
    action_names = split_values(row["tsw.bcc.action_name"])
    counts["bcc_action_names"] += len(action_names)
    counts["bcc_action_names_unknown"] += sum(1 for name in action_names if name == "Unknown_BCT_Action")
    if split_values(row["tcp.reassembled_in"]):
        counts["tcp_segment_frames"] += 1
    if split_values(row["tcp.reassembled.length"]):
        counts["tcp_reassembled_frames"] += 1
    for severity in split_values(row["_ws.expert.severity"]):
        counts["expert_by_severity"][SEVERITY_NAMES.get(int(severity), severity) if severity.isdigit() else severity] += 1
    for message in split_values(row["_ws.expert.message"]):
        if message.startswith("Lua Error"):
            counts["lua_error_expert"] += 1
        if message.startswith("TSW:"):
            counts["tsw_expert_total"] += 1
            counts["tsw_expert"][next((kind for kind, prefix in TSW_EXPERT_KINDS if message.startswith(prefix)),
                                      "other_tsw")] += 1


def plain(counts):
    return {key: (dict(sorted(value.items())) if isinstance(value, collections.Counter) else value)
            for key, value in counts.items()}


def missing_tsw_fields(work_dir):
    """tsw.* fields of FIELDS that the dissector under test does not define (tshark refuses unknown -e fields);
    they are left out of the run and count as empty."""
    listing = subprocess.run(["tshark", "-G", "fields"], capture_output=True,
                             env=dict(os.environ, WIRESHARK_CONFIG_DIR=work_dir)).stdout.decode(errors="replace")
    defined = {line.split("\t")[2] for line in listing.split("\n") if line.startswith("F\t") and line.count("\t") >= 2}
    return [field for field in FIELDS if field.startswith("tsw.") and field not in defined]


def run_capture(label, path, work_dir, per_stream, missing=()):
    command = ["tshark", "-n", "-r", path, "-T", "fields", "-E", "separator=" + SEPARATOR,
               "-E", "occurrence=a", "-E", "aggregator=" + AGGREGATOR, "-E", "quote=n"]
    used_fields = [field for field in FIELDS if field not in missing]
    for field in used_fields:
        command += ["-e", field]
    environment = dict(os.environ, WIRESHARK_CONFIG_DIR=work_dir)
    started = time.monotonic()
    completed = subprocess.run(command, capture_output=True, env=environment, timeout=1800)
    elapsed = round(time.monotonic() - started, 1)
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr_lines = [line for line in completed.stderr.decode("utf-8", errors="replace").splitlines() if line.strip()]
    totals = empty_counts()
    streams = collections.defaultdict(empty_counts)
    bad_rows = 0
    # split on "\n" only: str.splitlines() also breaks at "\x1e", the aggregator
    for line in stdout.split("\n"):
        line = line.rstrip("\r")
        if not line:
            continue
        values = line.split(SEPARATOR)
        if len(values) != len(used_fields):
            bad_rows += 1
            continue
        row = dict.fromkeys(FIELDS, "")
        row.update(zip(used_fields, values))
        add_row(totals, row)
        if per_stream and row["tcp.stream"]:
            add_row(streams[int(row["tcp.stream"])], row)
    result = {
        "label": label, "size": os.path.getsize(path), "sha256_8": sha256_of(path)[:8], "elapsed_s": elapsed,
        "exit_code": completed.returncode, "stderr_lines": len(stderr_lines),
        "stderr_lua_lines": sum(1 for line in stderr_lines if "lua" in line.lower()), "bad_rows": bad_rows,
        "totals": plain(totals),
    }
    if per_stream:
        result["streams"] = {str(index): plain(counts) for index, counts in sorted(streams.items())}
    return result


def lookup(counts, field):
    value = counts
    for part in field.split("."):
        value = value.get(part, 0) if isinstance(value, dict) else 0
    return value


def check_expected(result, expected_path):
    with open(expected_path, encoding="utf-8") as handle:
        expected = json.load(handle)
    checks = []
    for case in expected["cases"]:
        counts = result["totals"] if case["stream"] == -1 else result["streams"].get(str(case["stream"]), {})
        actual = lookup(counts, case["field"])
        checks.append({"case": case["case"], "stream": case["stream"], "field": case["field"],
                       "expected": case["value"], "actual": actual,
                       "outcome": "pass" if actual == case["value"] else "FAIL"})
    return {"expected_file": os.path.basename(expected_path), "expected_sha256_8": sha256_of(expected_path)[:8],
            "basis": expected["basis"], "pass": sum(c["outcome"] == "pass" for c in checks),
            "fail": sum(c["outcome"] == "FAIL" for c in checks), "checks": checks}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--dissector", required=True)
    parser.add_argument("--catalog", default=None, help="tsw_catalog.lua to use (default: the installed one)")
    parser.add_argument("--data-dir", default=DEFAULT_DATA_DIR)
    parser.add_argument("--capture", action="append", default=[], help="LABEL=PATH")
    parser.add_argument("--synthetic", default=None, help="LABEL=PATH, counted per TCP stream")
    parser.add_argument("--expected", default=None)
    parser.add_argument("--out", required=True)
    arguments = parser.parse_args()

    work_dir = tempfile.mkdtemp(prefix="tsw_tshark_")
    try:
        copied = build_config(work_dir, arguments.data_dir, arguments.dissector, arguments.catalog)
        missing = missing_tsw_fields(work_dir)
        results = []
        for item in arguments.capture:
            label, path = item.split("=", 1)
            results.append(run_capture(label, path, work_dir, per_stream=False, missing=missing))
        synthetic = None
        if arguments.synthetic:
            label, path = arguments.synthetic.split("=", 1)
            synthetic = run_capture(label, path, work_dir, per_stream=True, missing=missing)
            if arguments.expected:
                synthetic["expected_check"] = check_expected(synthetic, arguments.expected)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    tshark_version = subprocess.run(["tshark", "--version"], capture_output=True).stdout.decode(errors="replace")
    output = {"script": "tools/wireshark/count_tshark.py", "script_sha256_8": sha256_of(__file__)[:8],
              "label": arguments.label, "tshark": tshark_version.splitlines()[0] if tshark_version else "",
              "isolated_files": copied, "fields_not_defined": missing, "captures": results, "synthetic": synthetic}
    with open(arguments.out, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)

    print(f"{arguments.label}: dissector {copied['plugins/tsw_dissector.lua']}, result {arguments.out}")
    for result in results + ([synthetic] if synthetic else []):
        totals = result["totals"]
        print(f"  {result['label']}: exit {result['exit_code']} {result['elapsed_s']}s frames {totals['frames']} "
              f"tsw {totals['tsw_frames']} l1 {totals['l1_frames']} crc ok/bad {totals['crc_valid']}/"
              f"{totals['crc_mismatch']} malformed {totals['malformed_frames']} lua {totals['lua_error_frames']} "
              f"stderr {result['stderr_lines']} bad_rows {result['bad_rows']} "
              f"tsw_expert {totals['tsw_expert']} raw {totals['info_class'].get('raw', 0)} chat {totals['chat_lines']}")
    if missing:
        print(f"  fields not defined by this dissector (counted as empty): {', '.join(missing)}")
    if synthetic and "expected_check" in synthetic:
        check = synthetic["expected_check"]
        print(f"  expected: {check['pass']} pass, {check['fail']} FAIL "
              f"({check['expected_file']} {check['expected_sha256_8']})")
        for item in check["checks"]:
            if item["outcome"] == "FAIL":
                print(f"    FAIL {item['case']} stream {item['stream']} {item['field']}: "
                      f"expected {item['expected']} actual {item['actual']}")
    print("sha256", sha256_of(arguments.out))


if __name__ == "__main__":
    sys.exit(main())
