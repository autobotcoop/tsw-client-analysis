"""OPEN_ITEMS item 149 option (B): rerun Part B of count_reorder.py with Wireshark's TCP preference
tcp.reassemble_out_of_order:TRUE on exactly the files Part B ran on in an earlier count_reorder.py result.
Same isolated plugin folder, same counts (zlib switches, zlib-gap frames and streams, Lua errors, time).
Usage: python -I count_reorder_pref.py EARLIER_RESULT.json CAPTURE_ROOT DISSECTOR CATALOG OUT.json
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import count_reorder  # noqa: E402
import count_tshark  # noqa: E402

PREFERENCE = ["-o", "tcp.reassemble_out_of_order:TRUE"]
KEYS = ("zlib_switch_frames", "zlib_gap_frames", "zlib_gap_streams", "lua_error_frames")


def main():
    earlier_path, root, dissector, catalog, out_path = sys.argv[1:6]
    with open(earlier_path, encoding="utf-8") as handle:
        earlier = json.load(handle)
    files = [row for row in earlier["rows"] if isinstance(row.get("part_b"), dict)]
    rows = []
    plugin_config = tempfile.mkdtemp(prefix="tsw_tshark_")
    try:
        copied = count_tshark.build_config(plugin_config, count_tshark.DEFAULT_DATA_DIR, dissector, catalog)
        for row in files:
            result = count_reorder.part_b(os.path.join(root, row["file"]), plugin_config, PREFERENCE)
            rows.append({"file": row["file"], "size": row["size"], "without_preference": row["part_b"],
                         "with_preference": result})
            print(f"  {row['file']}: gap streams {row['part_b']['zlib_gap_streams']} -> "
                  f"{result.get('zlib_gap_streams')}, switches {row['part_b']['zlib_switch_frames']} -> "
                  f"{result.get('zlib_switch_frames')}, {result.get('elapsed_s')} s", flush=True)
    finally:
        shutil.rmtree(plugin_config, ignore_errors=True)
    run = [row["with_preference"] for row in rows]
    output = {"script": "tools/wireshark/count_reorder_pref.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "count_reorder_sha256_8": hashlib.sha256(open(count_reorder.__file__, "rb").read()).hexdigest()[:8],
              "earlier_result": os.path.basename(earlier_path),
              "earlier_sha256_8": hashlib.sha256(open(earlier_path, "rb").read()).hexdigest()[:8],
              "preference": PREFERENCE[1], "isolated_files": copied, "files": len(rows),
              "timed_out": sum(1 for result in run if result["timed_out"]),
              "totals_without": {key: sum(row["without_preference"].get(key, 0) for row in rows) for key in KEYS},
              "totals_with": {key: sum(result.get(key, 0) for result in run) for key in KEYS},
              "rows": rows}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(json.dumps({key: output[key] for key in ("files", "timed_out", "totals_without", "totals_with")}))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
