"""READ_ONLY with respect to the game store (never opened): fixture test of tools/ghidra/r137_string_index_repair.py, cases SR1-SR5
of tools/ghidra/bar_expected.json (HISTORY.md line 1168 ("Reviewer ruling on r100 and r101 RECORDED") (x)), through the lookup;
SR6 is the run on the game. The tool runs as a subprocess on a synthetic store (layout opus-derived):

    target      stored set S          listed set X               SR3 / SR4
    0x500000    a1, a2                (none)                     both added; index lists nothing
    0x500100    b1                    b1, b2 (b2 shared with O)  b2 removed; index lists more
    0x500200    c1, c2                c1                         c2 added; index lists fewer
    0x500300    d1, d2                d1, dx                     d2 added, dx removed; same count, other set
    0x500400    (none)                e1                         e1 removed; index lists more (the stored file holds none)
    O 0x500f00  b2, o1                b2, o1                     not a target; items unchanged
    OBS 0x500e00 obs                  (none)                     an obsolete entry, not a target; items unchanged (SR5)

and synthetic disposition files whose part C is the five targets and whose `obsolete_entries` is OBS. SR4 and SR5 also test the
tool's functions `fault` and `fault_totals` by import. Sub-cases marked (opus-derived) are Opus's, inside Fable's cases.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_string_index_repair_test.py --work <folder> [--tool <path>] [--only SR1 ...] [--no-ledger]
Exit 0 only if every case asked for passes. Writes C:\\TSW_Analysis\\Ledger\\r137_string_index_repair_test_<UTC>.json."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess, importlib.util
T = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(T); sys.path.insert(0, GH); sys.path.insert(0, T)
LEDGER = r"C:\TSW_Analysis\Ledger"
MARK = "// pseudocode: provider-specific; not original source"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
set_sha = lambda s: hashlib.sha256("\n".join(sorted(s)).encode("utf-8")).hexdigest()
T1, T2, T3, T4, T5, O, OBS = "0x500000", "0x500100", "0x500200", "0x500300", "0x500400", "0x500f00", "0x500e00"
STORE = {T1: (["sr a1", "sr a2"], []), T2: (["sr b1"], ["sr b1", "sr b2"]), T3: (["sr c1", "sr c2"], ["sr c1"]),
         T4: (["sr d1", "sr d2"], ["sr d1", "sr dx"]), T5: ([], ["sr e1"]), O: (["sr b2", "sr o1"], ["sr b2", "sr o1"]), OBS: (["sr obs"], [])}
C_TARGETS = [T1, T2, T3, T4, T5]
LABELS = {O: "fixture label"}
ALL_LITS = sorted({l for s, x in STORE.values() for l in s + x})
FAULT = {T1: "index lists nothing", T2: "index lists more", T3: "index lists fewer", T4: "same count, other set", T5: "index lists more"}
ADDREM = {T1: (2, 0), T2: (0, 1), T3: (1, 0), T4: (1, 1), T5: (0, 1)}
READ_BACK = ("targets_listed_as_stored", "files_unchanged", "other_addresses_equal", "labels_equal", "index_unchanged", "store_manifest_equal")


def text(ad, lits):
    return "\n".join(["// rea decompile_all", f"// address: {ad}", "// limitations: fixture text", MARK, "", "", "void fixture(void)", "{"]
                     + [f'  puts("{l}");' for l in lits] + ["  return;", "}", ""])


def make_store(d):
    if os.path.isdir(d): shutil.rmtree(d)
    os.makedirs(os.path.join(d, "functions"))
    ents, strings = [], {}
    for ad, (s, x) in STORE.items():
        p = os.path.join(d, "functions", f"{ad}.c"); open(p, "w", encoding="utf-8", newline="\n").write(text(ad, s))
        ents.append({"address": ad, "name": f"FUN_{int(ad, 16):08x}", "status": "written", "relative_path": f"functions/{ad}.c", "sha256": sha(p),
                     "body": {"available": True, "ranges": [{"start": ad, "end": ad}], "non_contiguous": False}, "limitations": ["fixture"]})
        for l in x: strings.setdefault(l, []).append(ad)
    json.dump({"version": 1, "functions": ents}, open(os.path.join(d, "decompile-index.json"), "w", encoding="utf-8", newline="\n"), indent=1)
    open(os.path.join(d, "strings_index.json"), "w", newline="\n").write(json.dumps({"labels": LABELS, "strings": strings}))
    return d


def rulings(work):
    rd = os.path.join(work, "rulings"); os.makedirs(rd, exist_ok=True); out = []
    for k in (1, 2):
        p = os.path.join(rd, f"fixture_ruling_{k}.txt")
        if not os.path.isfile(p): open(p, "w", newline="\n").write(f"fixture ruling file {k}\n")
        out.append({"file": os.path.basename(p), "sha256": sha(p)})
    return rd, out


def make_list(work, name, targets=None, rows=None, change=None):
    _, rul = rulings(work)
    C = []
    for ad in targets or C_TARGETS:
        s, x = STORE[ad]; lc = {"stored": len(s), "string_index": len(x), "new": len(s)}; lc.update((rows or {}).get(ad, {}))
        C.append({"address": ad, "literal_counts": lc})
    d = {"artifact": "r137_r100_disposition", "rulings": rul,
         "measurement": {"file": "fixture_merge.json", "sha256": "0" * 64, "rows_sha256": "0" * 64, "index_sha256": "1" * 64,
                         "strings_index_sha256": "2" * 64, "project_content_hash": "3" * 64},
         "parts": {"A": {"action": "refresh", "addresses": []}, "B": {"action": "keep and report", "addresses": []},
                   "C": {"action": "repair string index", "addresses": C}, "D": {"action": "longer-deadline attempt", "addresses": []},
                   "E": {"action": "longer-deadline attempt", "addresses": []}},
         "obsolete_entries": [OBS], "long_deadline_seconds": 600}
    if change: change(d)
    p = os.path.join(work, "lists", f"{name}.json"); os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(d, open(p, "w", encoding="utf-8", newline="\n"), indent=1); return p


def tree(d): return {os.path.relpath(os.path.join(p, f), d): sha(os.path.join(p, f)) for p, _, fs in os.walk(d) for f in fs}


def listed_of(store):
    s = json.load(open(os.path.join(store, "strings_index.json"), encoding="utf-8")); out = {}
    for lit, ads in s["strings"].items():
        for ad in ads: out.setdefault(ad, set()).add(lit)
    return s, out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--tool", default=os.path.join(GH, "r137_string_index_repair.py"))
    ap.add_argument("--only", nargs="*"); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    want = lambda c: not a.only or c in a.only
    import case_lookup as CL
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:600]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:220])
    try:
        CL.lookup(CL.load(os.path.join(GH, "bar_expected.json")), CL.T_1168, ["SR1", "SR2", "SR3", "SR4", "SR5", "SR6"]); case("expected-ids", True, "SR1-SR6")
    except LookupError as e: case("expected-ids", False, str(e))
    if os.path.isdir(a.work): shutil.rmtree(a.work)
    os.makedirs(a.work); rd, rul = rulings(a.work)
    n, cache, lists = [0], {}, {}
    def L(name, **kw):
        if name not in lists: lists[name] = make_list(a.work, name, **kw)
        return lists[name]
    def run(lp, lsha=None, store=None, write=False, reh=None, reh_sha=None, hook=None, partial=False):
        n[0] += 1; d = os.path.join(a.work, "runs", f"r{n[0]:03d}"); os.makedirs(d)
        store = store or make_store(os.path.join(d, "store"))
        args = [sys.executable, "-I", a.tool, "--list", lp, lsha or sha(lp), "--decomp-root", store, "--strings-index", os.path.join(store, "strings_index.json"),
                "--out-dir", os.path.join(d, "out")] + ([] if partial else ["--rulings-dir", rd])
        if write: args.append("--write")
        if reh: args += ["--rehearsal", reh, reh_sha or sha(reh)]
        if hook: args += ["--test-hook", hook]
        before = tree(store)
        r = subprocess.run(args, capture_output=True, text=True)
        res = sorted(glob.glob(os.path.join(d, "out", "r137_string_index_repair_*.json")))
        return {"rc": r.returncode, "out": r.stdout + r.stderr, "res": json.load(open(res[-1], encoding="utf-8")) if res else None,
                "res_path": res[-1] if res else None, "store": store, "before": before, "after": tree(store)}
    refused = lambda r: r["rc"] == 2 and r["before"] == r["after"]
    stopped = lambda r, tag: r["rc"] == 3 and r["before"] == r["after"] and tag in ((r["res"] or {}).get("verdict") or "")
    def base():                                   # the rehearsal of the list of the five targets
        if "b" not in cache: cache["b"] = run(L("c"))
        return cache["b"]
    def write_main():                             # a rehearsal and the write on it, one store
        if "w" not in cache:
            r = run(L("c")); cache["w"] = (r, run(L("c"), store=r["store"], write=True, reh=r["res_path"]) if r["res_path"] else None)
        return cache["w"]
    def edited_reh(nm, ch):
        x = json.load(open(base()["res_path"], encoding="utf-8")); ch(x)
        p = os.path.join(a.work, "lists", f"rehearsal_{nm}.json"); json.dump(x, open(p, "w", encoding="utf-8"), indent=1); return p
    try:
        spec = importlib.util.spec_from_file_location("_repair_under_test", a.tool); TM = importlib.util.module_from_spec(spec); spec.loader.exec_module(TM)
    except Exception as e: TM = None; print("tool module not loaded:", e)
    if want("SR1"):
        b = base(); c = L("c"); el = lambda nm, ch: make_list(a.work, nm, change=ch)
        rs = [("another SHA-256", run(c, lsha="0" * 64)),
              ("another artifact", run(el("art", lambda d: d.__setitem__("artifact", "other_list")))),
              ("a ruling file missing", run(el("rmiss", lambda d: d["rulings"][1].__setitem__("file", "missing_ruling.txt")))),
              ("a ruling file of another SHA-256", run(el("rsha", lambda d: d["rulings"][0].__setitem__("sha256", "0" * 64)))),
              ("--write without --rehearsal", run(c, write=True)),
              ("(opus-derived) --rehearsal without --write", run(c, reh=b["res_path"])),
              ("(opus-derived) a fixture store without --rulings-dir", run(c, partial=True))]
        ob = run(L("c2", change=lambda d: d.__setitem__("note", "another list")), store=b["store"])
        rs += [("a rehearsal of another list", run(c, store=b["store"], write=True, reh=ob["res_path"])),
               ("a rehearsal of another script", run(c, store=b["store"], write=True, reh=edited_reh("script", lambda x: x.__setitem__("script_sha256", "0" * 64)))),
               ("a rehearsal with another verdict", run(c, store=b["store"], write=True, reh=edited_reh("verdict", lambda x: x.__setitem__("verdict", "STOP: x")))),
               ("a rehearsal with other hashes", run(c, store=b["store"], write=True, reh=edited_reh("hashes", lambda x: x["state_before"].__setitem__("index_sha256", "0" * 64)))),
               ("a rehearsal given with another SHA-256", run(c, store=b["store"], write=True, reh=b["res_path"], reh_sha="0" * 64))]
        bad = [f"{nm}: rc {r['rc']}" for nm, r in rs if not refused(r)]
        r_obs = run(L("obs", targets=C_TARGETS + [OBS]))
        tg = [x["address"] for x in (b["res"] or {}).get("rows", [])]
        ok = b["rc"] == 0 and (b["res"] or {}).get("verdict") == "rehearsal held" and ob["rc"] == 0 and tg == C_TARGETS and not bad and stopped(r_obs, "(SR1)")
        case("SR1", ok, f"rehearsal rc {b['rc']}, targets exactly part C {tg == C_TARGETS}; refusals {len(rs) - len(bad)}/{len(rs)}; bad {bad}; "
                        f"a target among the obsolete entries: rc {r_obs['rc']}")
    if want("SR2"):
        b = base()
        def var(nm, fn, lp=None):
            n[0] += 1; d = make_store(os.path.join(a.work, "runs", f"sr2_{n[0]:03d}")); fn(d); return nm, run(lp or L("c"), store=d)
        def status_failed(d):
            p = os.path.join(d, "decompile-index.json"); x = json.load(open(p))
            for e in x["functions"]:
                if e["address"] == T1: e["status"] = "failed"
            json.dump(x, open(p, "w"), indent=1)
        vs = [var("an entry not of the status written", status_failed),
              var("a stored file not of the entry's hash", lambda d: open(os.path.join(d, "functions", f"{T2}.c"), "a", newline="\n").write("// changed\n")),
              ("a row's stored count not the store's", run(L("rows", rows={T3: {"stored": 9}}))),
              ("a target whose listed set is its stored set", run(L("same", targets=C_TARGETS + [O])))]
        ok = b["rc"] == 0 and all(stopped(r, "(SR2)") for _, r in vs)
        case("SR2", ok, f"as it stands: rc {b['rc']}; " + "; ".join(f"{nm}: rc {r['rc']}" for nm, r in vs))
    if want("SR3"):
        r, w = write_main(); _, lst = listed_of(w["store"]) if w else (None, {})
        s_, _ = listed_of(w["store"]) if w else ({"strings": {}}, None)
        exp = {ad: set(STORE[ad][0]) for ad in C_TARGETS}
        got = {ad: lst.get(ad, set()) for ad in C_TARGETS}
        ok = (w or {}).get("rc") == 0 and got == exp and "sr dx" not in s_["strings"] and "sr e1" not in s_["strings"] and s_["strings"].get("sr b2") == [O]
        case("SR3", ok, f"write rc {(w or {}).get('rc')}; each target's listed set is its stored set {got == exp}; the stale keys removed, the shared key kept for O")
    if want("SR4"):
        r, w = write_main(); wr = (w or {}).get("res") or {}; rws = {x["address"]: x for x in wr.get("rows", [])}
        idx = {e["address"]: e for e in json.load(open(os.path.join(w["store"], "decompile-index.json")))["functions"]} if w else {}
        ok = (w or {}).get("rc") == 0 and sorted(rws) == sorted(C_TARGETS); why = []
        for ad in C_TARGETS:
            x = rws.get(ad) or {}; s, l = STORE[ad]
            ok &= x.get("fault") == FAULT[ad] and (x.get("added"), x.get("removed")) == ADDREM[ad] and x.get("listed_count_before") == len(l) \
                and x.get("listed_count_after") == len(s) and x.get("file_sha256_before") == x.get("file_sha256_after") == idx.get(ad, {}).get("sha256") \
                and x.get("set_sha256_before") == set_sha(l) and x.get("set_sha256_after") == set_sha(s)
            why.append(f"{ad} {x.get('fault')}")
        ok &= wr.get("totals_by_fault") == {"index lists nothing": 1, "index lists more": 2, "index lists fewer": 1, "same count, other set": 1}
        sf = (wr.get("sets_file") or {}).get("file") or ""
        in_root = bool(sf) and os.path.normcase(os.path.dirname(sf)) == os.path.normcase(os.path.join(w["store"], "refresh_literal_sets")) and os.path.isfile(sf)
        if in_root:
            sd = json.load(open(sf, encoding="utf-8"))["functions"]
            ok &= sha(sf) == wr["sets_file"]["sha256"] and all(sorted(sd[ad]["stored"]) == sorted(STORE[ad][0]) and sorted(sd[ad]["string_index_old"]) == sorted(STORE[ad][1]) for ad in C_TARGETS)
        texts = json.dumps(r["res"]) + json.dumps(wr) + r["out"] + (w or {}).get("out", "")
        no_lit = not any(l in texts for l in ALL_LITS)
        pure = TM is not None and TM.fault({"a"}, set()) == "index lists nothing" and TM.fault({"a"}, {"a", "b"}) == "index lists more" \
            and TM.fault(set(), {"a"}) == "index lists more" and TM.fault({"a", "b"}, {"a"}) == "index lists fewer" and TM.fault({"a"}, {"b"}) == "same count, other set"
        try: TM.fault_totals([{"fault": "not a fault"}], 1); tot_stop = False
        except Exception as e: tot_stop = type(e).__name__ == "Stop"
        case("SR4", ok and in_root and no_lit and pure and tot_stop, f"rows {'; '.join(why)}; totals {wr.get('totals_by_fault')}; sets file under the root {in_root}; "
                                                                     f"no literal {no_lit}; (opus-derived) fault {pure}, totals that do not add up -> STOP {tot_stop}")
    if want("SR5"):
        b = base(); r, w = write_main(); wr = (w or {}).get("res") or {}; st = (w or {}).get("store") or ""
        reh_ok = b["rc"] == 0 and b["before"] == b["after"] and (b["res"] or {}).get("store_unchanged") is True
        cp = glob.glob(os.path.join(st, "strings_index.before-repair-*.json"))
        ref = make_store(os.path.join(a.work, "ref"))
        copy_ok = len(cp) == 1 and sha(cp[0]) == sha(os.path.join(ref, "strings_index.json"))
        s2, lst = listed_of(st) if w else ({}, {})
        fb = {k: v for k, v in (w or {}).get("before", {}).items() if k.startswith("functions" + os.sep)}
        fa = {k: v for k, v in (w or {}).get("after", {}).items() if k.startswith("functions" + os.sep)}
        others = lst.get(O) == set(STORE[O][1]) and OBS not in lst and "sr obs" not in s2.get("strings", {}) and s2.get("labels") == LABELS
        idx_eq = w is not None and sha(os.path.join(st, "decompile-index.json")) == sha(os.path.join(ref, "decompile-index.json"))
        wr_ok = (w or {}).get("rc") == 0 and wr.get("verdict") == "repaired and verified" and all((wr.get("read_back") or {}).get(k) is True for k in READ_BACK) \
            and wr.get("rehearsal") == {"file": os.path.basename(r["res_path"] or "-"), "sha256": sha(r["res_path"]) if r["res_path"] else None}
        r_ed = run(L("c"), store=b["store"], write=True, reh=edited_reh("set", lambda x: x["rows"][0].__setitem__("set_sha256_after", "0" * 64)))
        rt = run(L("c")); r_touch = run(L("c"), store=rt["store"], write=True, reh=rt["res_path"], hook="touch-file")
        touched = r_touch["rc"] == 1 and ((r_touch["res"] or {}).get("read_back") or {}).get("files_unchanged") is False
        ok = reh_ok and copy_ok and fb == fa and bool(fb) and others and idx_eq and wr_ok and stopped(r_ed, "(SR1)") and touched
        case("SR5", ok, f"rehearsal writes nothing {reh_ok}; copy beside the string index {copy_ok}; manifest of functions equal {fb == fa}; O and OBS and labels {others}; "
                        f"index equal {idx_eq}; write {wr_ok} {wr.get('read_back')}; (opus-derived) a rehearsal with another set hash: rc {r_ed['rc']}; "
                        f"(opus-derived) hook touch-file: rc {r_touch['rc']} ({touched})")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "test_sha256": sha(os.path.abspath(__file__)), "tool": a.tool,
           "tool_sha256": sha(a.tool), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "only": a.only, "cases": rows,
           "passed": sum(x["ok"] for x in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(LEDGER, f"r137_string_index_repair_test_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
