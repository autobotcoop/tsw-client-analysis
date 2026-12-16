"""Item A export-entrypoint regression case (reviewer ruling QA1 control 4, 2026-11-14): function 0x1657880.
Runs describe_functions.run() (the export entry point: recursion limit, thread stack, named fail-closed reason) with a
target that summarizes the dependency closure of 0x1657880 (its summary depends only on its callees):
  1. with Python's default limit (1000): the run must stop with ROOT_CAUSE_RECURSION_LIMIT_EXCEEDED, function_entry
     0x1657880, and write no export (only the FAILED record, here in a scratch folder);
  2. with the configured limit: the run must complete; the depth of desc_flow root_causes in 0x1657880 is measured
     (expected 1,429) and its summary row must equal the measured game dump's.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\itemA_entry_test.py [dump.json]"""
import sys, os, json, glob, hashlib, datetime, tempfile
GH = str(__import__("pathlib").Path(__file__).resolve().parents[1]); sys.path.insert(0, GH)
import describe_functions as D, desc_flow as F, sop_gates as S
FN = 0x1657880; EXPECT_DEPTH = 1429
FL = r"C:\TSW_Analysis\descriptions\function_list_20261114T114811Z.json"
OOB = r"C:\TSW_Analysis\descriptions\r137_oob_starts_20261114T114910Z.json"
DUMP = sys.argv[1] if len(sys.argv) > 1 else r"C:\TSW_Analysis\next_batch\s3a1w_after.json"
SCR = tempfile.mkdtemp(prefix="itemA_"); D.OUT = SCR                    # failure records of this test go here only
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def context():
    fl = json.load(open(FL, encoding="utf-8"))
    ctx = S.context()
    ctx["body"] = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"] if x["body"] and not x["external"]}
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe")); F.add_oob_starts(ctx, OOB, S.LOCKED_SHA256)
    entries = set(ctx["body"]); seen = {FN}; todo = [FN]
    while todo:
        f = todo.pop()
        for t in F.dependencies(F.decode(ctx, f), entries):
            if t not in seen: seen.add(t); todo.append(t)
    return ctx, seen


CTX, CLOSURE = context()
print("dependency closure of", hex(FN), ":", len(CLOSURE), "functions")
out = {}


def target(a, rt):
    sm = D.CheckedSummaries(CTX, CLOSURE)
    s = sm.get(FN); out["row"] = [s["cleanup"]] + [bool(s["pres"][r]) for r in F.SAVED] + [s["returns"], s.get("reason")] + \
        ([s.get("unavailable_callees")] if "unavailable_callees" in s else [])
    out["detail"] = {k: v for k, v in s.items() if k not in ("pres", "cleanup", "returns", "reason", "unavailable_callees", "external_entrypoints")}
    depth = {"cur": 0, "max": 0}

    def prof(frame, event, arg):
        if frame.f_code.co_name == "root_causes":
            if event == "call": depth["cur"] += 1; depth["max"] = max(depth["max"], depth["cur"])
            elif event == "return": depth["cur"] -= 1
    sys.setprofile(prof)
    try: sm._summarize(FN, F.decode(CTX, FN))
    finally: sys.setprofile(None)
    out["depth"] = depth["max"]; out["runtime"] = dict(rt)


res = {}
# 1. default limit: must fail closed, named, at 0x1657880
try:
    D.run(a=None or type("A", (), {})(), limit=1000, target=target); res["default_limit"] = "COMPLETED (unexpected)"
except SystemExit as e:
    fails = sorted(glob.glob(os.path.join(SCR, "*.FAILED.json")))
    rec = json.load(open(fails[-1])) if fails else {}
    res["default_limit"] = {"exit": e.code, "reason": rec.get("reason"), "function_entry": rec.get("function_entry"),
                            "status": rec.get("status"), "other_files": sorted(os.listdir(SCR))}
# 2. configured limit: must complete
out.clear()
D.run(a=type("A", (), {})(), target=target)
DM = json.load(open(DUMP))
res["configured_limit"] = {"completed": "row" in out, "root_causes_depth": out.get("depth"),
                           "row_equals_dump": out.get("row") == DM["s"][hex(FN)],
                           "detail_equals_dump": out.get("detail") == DM["d"].get(hex(FN), {}),
                           "runtime": out.get("runtime")}
ok = (isinstance(res["default_limit"], dict) and res["default_limit"]["exit"] == 2
      and res["default_limit"]["reason"] == D.RECURSION_FAIL and res["default_limit"]["function_entry"] == hex(FN)
      and res["default_limit"]["other_files"] == [os.path.basename(glob.glob(os.path.join(SCR, "*.FAILED.json"))[-1])]
      and res["configured_limit"]["completed"] and res["configured_limit"]["root_causes_depth"] == EXPECT_DEPTH
      and res["configured_limit"]["row_equals_dump"] and res["configured_limit"]["detail_equals_dump"])
rec = {"case": "export entry point, 0x1657880", "describe_functions_sha256": sha(D.__file__), "desc_flow_sha256": sha(F.__file__),
       "dump": os.path.basename(DUMP), "dump_sha256": sha(DUMP), "closure_functions": len(CLOSURE), "result": res, "pass": ok}
ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
p = rf"C:\TSW_Analysis\Ledger\itemA_entry_regression_{ts}.json"; json.dump(rec, open(p, "w"), indent=1)
print(json.dumps(res, indent=1)); print("PASS" if ok else "FAIL", p)
sys.exit(0 if ok else 1)
