"""Compare two count_tshark.py result files field by field (counts only) and list every difference.

Usage: python -I compare_counts.py BEFORE.json AFTER.json OUT.json
"""
import hashlib
import json
import sys


def flatten(value, prefix=""):
    if isinstance(value, dict):
        items = {}
        for key, child in value.items():
            items.update(flatten(child, f"{prefix}.{key}" if prefix else str(key)))
        return items
    return {prefix: value}


def counts_of(result):
    entries = {}
    for capture in result["captures"] + ([result["synthetic"]] if result.get("synthetic") else []):
        for key, value in flatten(capture["totals"]).items():
            entries[f"{capture['label']}.totals.{key}"] = value
        for stream, counts in capture.get("streams", {}).items():
            for key, value in flatten(counts).items():
                entries[f"{capture['label']}.stream{stream}.{key}"] = value
        for key in ("exit_code", "stderr_lines", "stderr_lua_lines", "bad_rows", "sha256_8"):
            entries[f"{capture['label']}.{key}"] = capture[key]
    return entries


def main():
    before_path, after_path, out_path = sys.argv[1:4]
    with open(before_path, encoding="utf-8") as handle:
        before = json.load(handle)
    with open(after_path, encoding="utf-8") as handle:
        after = json.load(handle)
    before_counts, after_counts = counts_of(before), counts_of(after)
    keys = sorted(set(before_counts) | set(after_counts))
    differences = [{"key": key, "before": before_counts.get(key, 0), "after": after_counts.get(key, 0)}
                   for key in keys if before_counts.get(key, 0) != after_counts.get(key, 0)]
    output = {"before": before_path, "before_sha256_8": hashlib.sha256(open(before_path, "rb").read()).hexdigest()[:8],
              "after": after_path, "after_sha256_8": hashlib.sha256(open(after_path, "rb").read()).hexdigest()[:8],
              "keys_compared": len(keys), "differences": len(differences), "list": differences}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(f"keys compared {len(keys)}, differences {len(differences)}")
    for item in differences:
        print(f"  {item['key']}: {item['before']} -> {item['after']}")
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
