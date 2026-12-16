"""READ_ONLY with respect to the game project (never opened): fixture check of plan_noreturn_fix.py against the expected
file tools/ghidra/noreturn_fixture_expected.json... namely tools/ghidra/noreturn_fix_expected.json (Fable's case tables
r58 P1-P7 and r59 P8-P12, copied verbatim; the planner cases). The committer cases (C1-C14) are checked by
commit_noreturn_fixture_check.py.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\noreturn_fixture_check.py --work <empty folder> [--planner <path>]

Builds one hand-assembled fixture (repair_fixture_build.py; one scenario per case shape, each with its own flagged
callee at 0x401000 + 0x100*k), runs the planner once per case (each run its own process, plan written into the work
folder), and compares the result with the structured transcription of the expected file. Exit 0 only if every case
matches. Writes C:\\TSW_Analysis\\Ledger\\noreturn_fixture_<UTC>.json (cases, planner SHA-256, expected-file SHA-256,
fixture manifest). --planner lets the mutant runner test a modified copy.
Scenario k (B = 0x401000 + 0x100*k): callee at B ("xor eax,eax; ret", flagged non-returning; P5: "jmp $", no RET);
caller1 at B+0x10 ends with "call callee", its fall-through B+0x15 is the entry of cont1 (ret), called by third1 at
B+0x18; caller2 at B+0x30 likewise with cont2 at B+0x35 and third2 at B+0x38, except: P2 B+0x35 lies in G's body
(G at B+0x50: jmp B+0x35), P3 B+0x35 undisassembled in no body, P4 B+0x35 inside caller2's body; caller3 at B+0x60
(scenarios 8, 12) with undisassembled bytes behind its call; P6 two tail jumps (B+0x70 plain, B+0x80 with CALL_RETURN);
every call carries CALL_RETURN except caller2's in P7 and caller3's in P12."""
import os, sys, json, glob, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(GH))
EXPECTED = os.path.join(GH, "noreturn_fix_expected.json")
RULING = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r59_unowned_code_rulings_20261115.txt"
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
LEDGER = r"C:\TSW_Analysis\Ledger"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
h = lambda v: f"{v:#x}"


def rel(op, at, to):
    return op + (to - (at + 5)).to_bytes(4, "little", signed=True).hex()


def scenario(k, kind):
    B = 0x401000 + 0x100 * k
    by, dis, fn, ovr = [], [], [], {}
    callee_bytes = ["ebfe"] if kind == "P5" else ["31c0", "c3"]
    n = sum(len(x) // 2 for x in callee_bytes)
    by.append([h(B)] + callee_bytes); dis.append([h(B), h(B + n - 1)]); fn.append({"entry": h(B), "body": [[h(B), h(B + n - 1)]], "no_return": True})

    def caller_with_cont(c, cont_kind, override=True):
        by.append([h(c), rel("e8", c, B)]); dis.append([h(c), h(c + 4)])
        if override: ovr[h(c)] = "CALL_RETURN"
        ft = c + 5
        body = [[h(c), h(c + 4)]]
        if cont_kind == "entry":                      # fall-through = entry of a continuation function called by a third
            by.append([h(ft), "c3"]); dis.append([h(ft), h(ft)]); fn.append({"entry": h(ft), "body": [[h(ft), h(ft)]]})
            t = ft + 3
            by.append([h(t), rel("e8", t, ft), "c3"]); dis.append([h(t), h(t + 5)]); fn.append({"entry": h(t), "body": [[h(t), h(t + 5)]]})
        elif cont_kind == "other_body":               # inside G's body, not its entry (P2)
            g = B + 0x50
            by.append([h(ft), "c3"]); dis.append([h(ft), h(ft)])
            by.append([h(g), rel("e9", g, ft)]); dis.append([h(g), h(g + 4)])
            fn.append({"entry": h(g), "body": [[h(ft), h(ft)], [h(g), h(g + 4)]]})
        elif cont_kind == "undisassembled":           # undecoded bytes in no body (P3, caller3)
            by.append([h(ft), "c3"])
        elif cont_kind == "own_body":                 # inside the caller's own body (P4)
            by.append([h(ft), "c3"]); dis.append([h(ft), h(ft)]); body = [[h(c), h(ft)]]
        fn.append({"entry": h(c), "body": body})

    caller_with_cont(B + 0x10, "entry")
    second = {"P2": "other_body", "P3": "undisassembled", "P4": "own_body"}.get(kind, "entry")
    caller_with_cont(B + 0x30, second, override=(kind != "P7"))
    if kind in ("S8", "S12"):
        caller_with_cont(B + 0x60, "undisassembled", override=(kind != "S12"))
    if kind == "P6":
        for t, o in ((B + 0x70, False), (B + 0x80, True)):
            by.append([h(t), rel("e9", t, B)]); dis.append([h(t), h(t + 4)]); fn.append({"entry": h(t), "body": [[h(t), h(t + 4)]]})
            if o: ovr[h(t)] = "CALL_RETURN"
    return B, by, dis, fn, ovr


SCEN = {1: "P1", 2: "P2", 3: "P3", 4: "P4", 5: "P5", 6: "P6", 7: "P7", 8: "S8", 12: "S12"}
# case -> (scenario k, planner exception, check)
RUNS = {"P1": (1, None), "P2": (2, None), "P3": (3, None), "P4": (4, None), "P5": (5, None), "P6": (6, None),
        "P7": (7, None), "P8": (8, "caller3"), "P9": (8, None), "P10": (8, "caller1"), "P11": (8, "callee"),
        "P12": (12, "caller3")}


def spec():
    s = {"name": "noreturn planner fixture (r58 P1-P7, r59 P8-P12)", "basis": "Fable-derived case tables; layout by Opus",
         "bytes": [], "disassemble": [], "functions": [], "flow_overrides": {}}
    for k, kind in SCEN.items():
        _, by, dis, fn, ovr = scenario(k, kind)
        s["bytes"] += by; s["disassemble"] += dis; s["functions"] += fn; s["flow_overrides"].update(ovr)
    for f in s["functions"]: f.setdefault("name", None); f.setdefault("no_return", False)
    return s


def judge(case, res, exp, B):
    c1, c2, c3 = h(B + 0x10), h(B + 0x30), h(B + 0x60)
    if res.get("stop"):
        return exp.get("result") == "STOP", "planner stopped"
    if exp.get("result") == "STOP": return False, "expected STOP, got a plan"
    p = res["plan"]; st = {s["call"].lower().replace("0x00", "0x"): s for s in p["call_sites"]}
    norm = lambda a: hex(int(a, 16))
    st = {norm(s["call"]): s for s in p["call_sites"]}
    blocking = {norm(x) for x in p["blocking_sites"]}
    if case == "P1": ok = p["action"] == exp["action"] and st[c1]["state"] == st[c2]["state"] == "shared_continuation_entry"
    elif case in ("P2", "P3"): ok = st[c2]["state"] == exp["site_state"] and p["action"] == "NOT_ACTIONABLE" and c2 in blocking
    elif case == "P4": ok = st[c2]["state"] == "ok" and p["action"] == "NOT_ACTIONABLE"
    elif case == "P5": ok = p["action"] == "NONE" and p["proof"]["returns"] is False
    elif case == "P6": ok = len(p["tail_jumps_excluded"]) == 2 and all(norm(t) not in st for t in p["tail_jumps_excluded"])
    elif case == "P7": ok = p["action"] == "NOT_ACTIONABLE" and c2 in blocking and st[c2]["flow_override"] != "CALL_RETURN"
    elif case == "P8": ok = (p["action"] == exp["action"] and sum(s["plan"] == "reset" for s in p["call_sites"]) == 2
                              and sum(s["plan"] == "left_unchanged" for s in p["call_sites"]) == 1 and st[c3]["plan"] == "left_unchanged"
                              and p["exception"]["ruling"]["sha256"] == sha(RULING))
    elif case == "P9": ok = p["action"] == "NOT_ACTIONABLE" and c3 in blocking and st[c3]["state"] == "fallthrough_undisassembled"
    else: ok = False
    return ok, f"action {p['action']}; by_state {p['count_verification']['by_state']}; by_plan {p['count_verification']['by_plan']}"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--planner", default=os.path.join(GH, "plan_noreturn_fix.py"))
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    exp = {c["id"]: c for c in json.load(open(EXPECTED, encoding="utf-8"))["cases"] if not c.get("superseded_by")}
    fx = os.path.join(a.work, "fixture")
    if not os.path.isdir(os.path.join(fx, "project")):
        os.makedirs(a.work, exist_ok=True)
        sp = os.path.join(a.work, "noreturn_fixture_spec.json"); json.dump(spec(), open(sp, "w"), indent=1)
        r = subprocess.run([PY, "-I", os.path.join(GH, "repair_fixture_build.py"), "--spec", sp, "--work", fx], capture_output=True, text=True)
        if r.returncode: print(r.stdout[-2000:], r.stderr[-2000:]); raise SystemExit("fixture build failed")
    man = json.load(open(os.path.join(fx, "manifest.json"), encoding="utf-8"))
    rows, allok = [], True
    for case, (k, exc) in RUNS.items():
        B = 0x401000 + 0x100 * k
        args = [PY, "-I", a.planner, "--function", h(B), "--project", os.path.join(fx, "project"), "--project-name", "repair_fixture",
                "--out-dir", os.path.join(a.work, "plans", case)]
        if exc:
            addr = {"caller1": B + 0x10, "caller3": B + 0x60, "callee": B}[exc]
            args += ["--leave-unchanged", h(addr), "--ruling", RULING]
        r = subprocess.run(args, capture_output=True, text=True)
        if r.returncode == 3 or "[STOP]" in r.stdout:
            res = {"stop": True, "message": [l for l in r.stdout.splitlines() if "[STOP]" in l][:1]}
        elif r.returncode == 0:
            pf = sorted(glob.glob(os.path.join(a.work, "plans", case, "noreturn_fix_plan_*.json")))[-1]
            res = {"plan": json.load(open(pf, encoding="utf-8")), "plan_file": pf}
        else:
            res = {"error": r.stdout[-800:] + r.stderr[-800:]}
        if "error" in res: ok, why = False, "planner error: " + res["error"][-300:]
        else: ok, why = judge(case, res, exp[case]["expected"], B)
        allok &= ok
        rows.append({"case": case, "basis": exp[case]["basis"], "expected": exp[case]["expected"], "ok": ok, "detail": why,
                     "stop": res.get("message")})
        print(("OK  " if ok else "FAIL"), case, "-", why if not res.get("stop") else f"STOP {res['message']}")
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "planner": a.planner, "planner_sha256": sha(a.planner), "expected_sha256": sha(EXPECTED), "fixture_exe_sha256": man["exe_sha256"],
           "fixture_spec_sha256": man["spec_sha256"], "builder_sha256": man["builder_sha256"], "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(LEDGER, f"noreturn_fixture_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']} / {res['total']} planner cases")
    sys.exit(0 if allok else 1)


if __name__ == "__main__":
    main()
