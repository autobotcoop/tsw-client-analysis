"""Coverage report: how many PassBlobs in a capture decode exactly with tools/tsw_decoders.py.
Usage (project venv for protobuf classes): pb_coverage.py <passblobs.jsonl> [--fail Class]
"""
import sys, os, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from tsw_decoders import decode_passblob

by = collections.defaultdict(collections.Counter)
examples = {}
for line in open(sys.argv[1]):
    a = bytes.fromhex(json.loads(line)["args_hex"])
    if len(a) < 17: continue
    head, fields, status = decode_passblob(a)
    s = status.split(" ")[0]
    by[head["class"]][s] += 1
    if s != "exact" and head["class"] not in examples:
        examples[head["class"]] = (status, a[17:17 + 64].hex(" "), fields)
tot = collections.Counter()
print(f"{'class':34} {'count':>6} {'exact':>6} {'mism':>5} {'err':>4} {'unhand':>6}")
for cls, c in sorted(by.items(), key=lambda kv: -sum(kv[1].values())):
    n = sum(c.values()); tot.update(c)
    print(f"{cls:34} {n:6} {c['exact']:6} {c['mismatch']:5} {c['error']:4} {c['unhandled']:6}")
n = sum(tot.values())
print(f"\nTOTAL {n} messages: exact {tot['exact']} ({100*tot['exact']/n:.1f}%), mismatch {tot['mismatch']}, "
      f"error {tot['error']}, unhandled {tot['unhandled']} ({100*tot['unhandled']/n:.1f}%)")
if "--fail" in sys.argv:
    c = sys.argv[sys.argv.index("--fail") + 1]
    print(c, examples.get(c))
