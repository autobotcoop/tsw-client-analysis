"""READ_ONLY (opus-derived; claims audit item (d) of HISTORY.md line 1348, the user's word "D"): where do the
dissector's start-up data come from? Counts only (no game text is written).
  T  tsw_ldb_strings.tsv (installed plugins folder; rows: id, category, text, from the user's earlier dissector work):
     rows; rows whose (category, id, text) is exactly a row of our extraction protocol\\ldb\\ldb_en.tsv
     (category, id, text, from tools\\ldb_extract.py); rows whose (category, id) exists there with other text; rows
     whose (category, id) does not exist there; categories in the TSV (rows per category, top 15); categories of
     ldb_en.tsv absent from the TSV (count)
  E  the 19 embedded ldb_strings entries of tools\\wireshark\\tsw_dissector.lua: id present in the TSV; label's name
     part (before " [") equal to a TSV text of that id
  R  tsw_bctgroup_actions.csv sources of RDB type 1010500 (RDB1010500_<id>): distinct; present in a COPY of le.idx
Usage: python -I audit_provenance.py LE_IDX_DIR OUT.json
"""
import collections
import csv
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGINS = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data\plugins")
TSV = os.path.join(PLUGINS, "tsw_ldb_strings.tsv")
BCT = os.path.join(PLUGINS, "tsw_bctgroup_actions.csv")
LDB = os.path.join(ROOT, "protocol", "ldb", "ldb_en.tsv")
DISSECTOR = os.path.join(ROOT, "tools", "wireshark", "tsw_dissector.lua")


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:8]


def main():
    index_dir, out_path = sys.argv[1:3]
    ours = {}
    for row in csv.reader(open(LDB, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3 and row[0].isdigit() and row[1].isdigit():
            ours[(int(row[0]), int(row[1]))] = row[2]
    our_categories = {c for c, _ in ours}
    rows, exact, other_text, absent = 0, 0, 0, 0
    other_text_equal_when_normalized, other_text_contained_in_ours = 0, 0

    def normalize(value):
        """markup tags removed, whitespace collapsed, case folded"""
        return " ".join(re.sub(r"<[^>]*>", " ", value).split()).casefold()
    per_category = collections.Counter()
    tsv_text = collections.defaultdict(set)
    with open(TSV, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                continue
            rows += 1
            rid, category, text = int(parts[0]), int(parts[1]), parts[2]
            per_category[category] += 1
            tsv_text[rid].add(text)
            known = ours.get((category, rid))
            if known is None:
                absent += 1
            elif known == text:
                exact += 1
            else:
                other_text += 1
                if normalize(known) == normalize(text):
                    other_text_equal_when_normalized += 1
                elif normalize(text) and normalize(text) in normalize(known):
                    other_text_contained_in_ours += 1
    lua = open(DISSECTOR, encoding="utf-8", errors="replace").read()
    block = re.search(r"local\s+ldb_strings\s*=\s*\{(.*?)\n\}", lua, re.S).group(1)
    embedded = {int(k): v for k, v in re.findall(r"\[\s*(\d+)\s*\]\s*=\s*\"([^\"]*)\"", block)}
    e_rows = [{"id": k, "in_tsv": k in tsv_text, "name_equals_a_tsv_text": v.split(" [", 1)[0] in tsv_text.get(k, ())}
              for k, v in sorted(embedded.items())]
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    from rdb import RDB
    rdb = RDB(root=index_dir)
    sources = set()
    for row in csv.DictReader(open(BCT, encoding="utf-8-sig", errors="replace", newline="")):
        m = re.fullmatch(r"RDB1010500_(\d+)", row["RDB_File"])
        if m:
            sources.add(int(m.group(1)))
    result = {
        "script": "tools/audit_provenance.py", "script_sha256_8": sha(os.path.abspath(__file__)),
        "inputs": {"tsw_ldb_strings.tsv": sha(TSV), "ldb_en.tsv": sha(LDB), "tsw_bctgroup_actions.csv": sha(BCT),
                   "dissector": sha(DISSECTOR), "le.idx": sha(os.path.join(index_dir, "le.idx"))},
        "T": {"rows": rows, "exact_rows_of_our_extraction": exact, "same_key_other_text": other_text,
              "other_text_equal_when_normalized": other_text_equal_when_normalized,
              "other_text_contained_in_ours_when_normalized": other_text_contained_in_ours,
              "key_absent_from_our_extraction": absent, "categories_in_tsv": len(per_category),
              "top_categories": per_category.most_common(15),
              "our_categories": len(our_categories),
              "our_categories_absent_from_tsv": len(our_categories - set(per_category))},
        "E": {"entries": len(e_rows), "id_in_tsv": sum(r["in_tsv"] for r in e_rows),
              "name_equals_a_tsv_text": sum(r["name_equals_a_tsv_text"] for r in e_rows)},
        "R": {"type_1010500_sources": len(sources),
              "present_in_le_idx": sum(1 for i in sources if (1010500, i) in rdb.entries)},
    }
    assert exact + other_text + absent == rows
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps(result))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
