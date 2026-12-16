"""Tally PassBlobs that are not decoded exactly, across several passblobs jsonl files.
Usage (project venv): remaining.py a.jsonl b.jsonl ...
"""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tsw_decoders import decode_passblob

c = collections.Counter(); total = exact = 0
for jl in sys.argv[1:]:
    for line in open(jl):
        a = bytes.fromhex(json.loads(line)["args_hex"])
        if len(a) < 17: continue
        head, f, st = decode_passblob(a); total += 1
        if st == "exact": exact += 1; continue
        reason = (f or {}).get("unhandled") or (f or {}).get("error") or st
        c[(head["class"], st.split(" ")[0], reason)] += 1
print(f"total {total}, exact {exact} ({100*exact/total:.1f}%), remaining {total-exact}")
for (cls, st, why), n in c.most_common():
    print(f"  {n:5}  {cls:32} {st:9} {why}")
