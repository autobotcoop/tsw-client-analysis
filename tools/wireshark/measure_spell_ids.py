"""READ_ONLY (opus-derived; before the spell-name fix of the user's words "Fix spell names", HISTORY.md line 1349):
which id space are the dissector's spell ids in? tshark (the installed configuration) on the given captures collects
the distinct values of tsw.bcc.spell_id and tsw.scan.spell_id; each id is looked up in our extraction
protocol\\ldb\\ldb_en.tsv (category, id, text) and in the installed tsw_ldb_strings.tsv. COUNTS ONLY.
Usage: python -I measure_spell_ids.py OUT.json CAPTURE [CAPTURE ...]
"""
import collections
import csv
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LDB = os.path.join(ROOT, "protocol", "ldb", "ldb_en.tsv")
TSV = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data\plugins\tsw_ldb_strings.tsv")
FIELDS = ["tsw.bcc.spell_id", "tsw.scan.spell_id"]


def main():
    out_path, captures = sys.argv[1], sys.argv[2:]
    categories_of = collections.defaultdict(set)
    for row in csv.reader(open(LDB, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3 and row[0].isdigit() and row[1].isdigit() and row[2].strip():
            categories_of[int(row[1])].add(int(row[0]))
    tsv_ids = set()
    for line in open(TSV, encoding="utf-8", errors="replace"):
        first = line.split("\t", 1)[0]
        if first.isdigit():
            tsv_ids.add(int(first))
    ids = {field: set() for field in FIELDS}
    exits = []
    for capture in captures:
        command = ["tshark", "-n", "-r", capture, "-T", "fields", "-E", "occurrence=a", "-E", "aggregator=,"]
        for field in FIELDS:
            command += ["-e", field]
        completed = subprocess.run(command, capture_output=True)
        exits.append(completed.returncode)
        for line in completed.stdout.decode(errors="replace").split("\n"):
            parts = line.rstrip("\r").split("\t")
            for field, value in zip(FIELDS, parts):
                for item in value.split(","):
                    if item.strip().isdigit():
                        ids[field].add(int(item))
    result = {"script": "tools/wireshark/measure_spell_ids.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "ldb_en_sha256_8": hashlib.sha256(open(LDB, "rb").read()).hexdigest()[:8],
              "tsw_ldb_strings_sha256_8": hashlib.sha256(open(TSV, "rb").read()).hexdigest()[:8],
              "captures": len(captures), "tshark_exit_codes": exits, "fields": {}}
    for field, values in ids.items():
        in_50210 = {v for v in values if 50210 in categories_of.get(v, ())}
        other = {v for v in values - in_50210 if categories_of.get(v)}
        other_categories = collections.Counter(c for v in other for c in categories_of[v])
        result["fields"][field] = {
            "distinct_ids": len(values), "with_text_in_50210": len(in_50210),
            "with_text_only_in_other_categories": len(other),
            "other_categories_top": other_categories.most_common(5),
            "in_no_category": len(values) - len(in_50210) - len(other),
            "in_tsw_ldb_strings_tsv": sum(1 for v in values if v in tsv_ids),
            "not_in_50210_but_in_tsv": sum(1 for v in values - in_50210 if v in tsv_ids)}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps(result))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
