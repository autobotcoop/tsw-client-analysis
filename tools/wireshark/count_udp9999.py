"""Count UDP port 9999 packets (the F9 bookmark markers of the TSW dissector) in every capture under a folder.

Runs tshark with an empty configuration folder, so no Lua plugin is loaded. Writes counts only.
Usage: python -I count_udp9999.py CAPTURE_ROOT OUT.json
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile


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
                completed = subprocess.run(["tshark", "-n", "-r", path, "-Y", "udp.port == 9999",
                                            "-T", "fields", "-e", "frame.number"],
                                           capture_output=True, env=environment, timeout=1800)
                count = sum(1 for line in completed.stdout.decode(errors="replace").split("\n") if line.strip())
                rows.append({"file": os.path.relpath(path, root), "size": os.path.getsize(path),
                             "udp9999_packets": count, "exit_code": completed.returncode})
    output = {"script": "tools/wireshark/count_udp9999.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "files": len(rows), "files_with_markers": sum(1 for row in rows if row["udp9999_packets"]),
              "total_markers": sum(row["udp9999_packets"] for row in rows),
              "nonzero_exit": sum(1 for row in rows if row["exit_code"] != 0), "rows": rows}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(f"files {output['files']}, with markers {output['files_with_markers']}, "
          f"markers {output['total_markers']}, nonzero exit {output['nonzero_exit']}")
    for row in rows:
        if row["udp9999_packets"] or row["exit_code"]:
            print(f"  {row['file']}: {row['udp9999_packets']} (exit {row['exit_code']})")
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
