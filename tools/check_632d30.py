"""READ_ONLY (opus-derived; claims audit finding A1, Ledger\\claims_audit_findings_20261119.md): which of the two
contradicting statements of protocol\\PASSBLOB.md about the local player's 0x632d30 list holds?
  line 94:  owned feats; all ids have names in LDB 50220; none is an owned inventory item
  line 131: every id is an "Item Data" (RDB type 1000620) template; probably an unlocked-items list
For each capture: the PassBlobs (tools\\passblobs.py), decoded by tools\\tsw_decoders.decode_passblob; every
SimpleCharFullUpdateIIR_t whose list_632d30 is not empty contributes its ids. COUNTS ONLY (no id, no name):
  instances, entries per instance, distinct ids, ids with text in LDB 50220 (feat names) / 50200 (item names),
  ids that are RDB (1000620, id) / (1000020, id) entries in le.idx (read from a COPY of le.idx), u8 values seen.
Usage: python -I check_632d30.py LE_IDX_DIR OUT.json CAPTURE [CAPTURE ...]
"""
import collections
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def main():
    index_dir, out_path, captures = sys.argv[1], sys.argv[2], sys.argv[3:]
    import tsw_decoders as T
    from rdb import RDB
    rdb = RDB(root=index_dir)                # reads le.idx only
    item_data = set(rdb.by_type.get(1000620, []))
    items_encrypted = set(rdb.by_type.get(1000020, []))
    rows, all_ids, u8_values = [], set(), collections.Counter()
    for capture in captures:
        handle, jsonl = tempfile.mkstemp(suffix=".jsonl")
        os.close(handle)
        try:
            subprocess.run([sys.executable, "-I", os.path.join(HERE, "passblobs.py"), capture, "--out", jsonl],
                           check=True, capture_output=True)
            instances, lengths, ids = 0, [], set()
            for line in open(jsonl, encoding="utf-8"):
                blob = bytes.fromhex(json.loads(line)["args_hex"])
                if len(blob) < 17:
                    continue
                head, fields, _ = T.decode_passblob(blob)
                if head.get("class") != "SimpleCharFullUpdateIIR_t" or not isinstance(fields, dict):
                    continue
                entries = fields.get("list_632d30") or []
                if not entries:
                    continue
                instances += 1
                lengths.append(len(entries))
                for value, flag in entries:
                    ids.add(value)
                    u8_values[flag] += 1
        finally:
            os.unlink(jsonl)
        all_ids |= ids
        rows.append({"capture_sha256_8": hashlib.sha256(open(capture, "rb").read()).hexdigest()[:8],
                     "capture_file": os.path.basename(capture), "instances": instances,
                     "entries_per_instance": sorted(set(lengths)), "distinct_ids": len(ids)})
    feat = T._ldb_names(50220, sorted(all_ids))
    item_names = T._ldb_names(50200, sorted(all_ids))
    result = {"script": "tools/check_632d30.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "le_idx_sha256_8": hashlib.sha256(open(os.path.join(index_dir, "le.idx"), "rb").read()).hexdigest()[:8],
              "captures": rows, "distinct_ids_all": len(all_ids),
              "ids_with_ldb_50220_feat_name": len(feat), "ids_with_ldb_50200_item_name": len(item_names),
              "ids_in_rdb_1000620_item_data": len(all_ids & item_data),
              "ids_in_rdb_1000020_items": len(all_ids & items_encrypted),
              "rdb_1000620_entries": len(item_data), "u8_values": {str(k): v for k, v in sorted(u8_values.items())}}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps({k: v for k, v in result.items() if k != "captures"}))
    for row in rows:
        print("  ", json.dumps(row))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
