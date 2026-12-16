"""Write tsw_spell_names.tsv for the Wireshark dissector: the spell (ability) names of LDB category 50210 from our own
text extraction protocol\\ldb\\ldb_en.tsv (tools\\ldb_extract.py), one "id<TAB>name" line each (the format the
dissector's load_ldb_strings reads). Category 50210 is the one the decoders use for spells (tools\\tsw_decoders.py);
tools\\wireshark\\measure_spell_ids.py found every scan spell id and most BCC spell ids there (HISTORY.md line 1350).
The output is game text: it is written to the Wireshark plugins folder (or --out), never into the repository.
Usage: python -I make_spell_names.py [--out PATH]
"""
import csv
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LDB = os.path.join(ROOT, "protocol", "ldb", "ldb_en.tsv")
DEFAULT_OUT = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data\plugins\tsw_spell_names.tsv")
CATEGORY = 50210


def main():
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else DEFAULT_OUT
    rows = []
    for row in csv.reader(open(LDB, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3 and row[0] == str(CATEGORY) and row[1].isdigit():
            text = " ".join(row[2].split())          # tabs and line breaks would break the dissector's line format
            if text:
                rows.append((int(row[1]), text))
    rows.sort()
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        for spell_id, text in rows:
            handle.write(f"{spell_id}\t{text}\n")
    print(f"{len(rows)} spell names (LDB {CATEGORY}) from {os.path.basename(LDB)} "
          f"{hashlib.sha256(open(LDB, 'rb').read()).hexdigest()[:8]} -> {out} "
          f"{hashlib.sha256(open(out, 'rb').read()).hexdigest()[:8]}")


if __name__ == "__main__":
    main()
