"""Fixture check of the bar and the closure credit in check 4 against tools/ghidra/bar_expected.json, TABLE O (check 4):
V1-V3 and V5 in r137_verify.py, V4.1-V4.15 in r137_credit.py (Fable's case texts, verbatim in the expected file), and
since step (3b) of HISTORY.md line 970 V4.16a-j and V4.16k'-V4.16v (V4.16t with V4.18 in 3c) with three opus-derived
cases; since step (3c) V4.17a-g, V4.18a-d (credit side) with V4.16t, V4.19a-e, V4.20c, V4.20d' and V4.20e (credit side,
on real temporary files); since step (3d) EX1, V4.20b, V4.20e, V5a, V5.2a-b, V4.18a's verifier part, V4.15' and V4.11
(the credit script's main() on a draw record without a fixture key, with a check-4 record built by r137_verify.py's own
credit_block() and check4_record()); V4.15 and V5 are superseded.
V4.16l' compares with the module before 3b (next_batch\\r137_credit_before_3b_3d3f3162.py; sys.path restored after
loading it). Synthetic dumps, draws, function lists and bar lists only; no
game file is read. V1 / V2 run r137_verify.py itself: both stop before the export is read or the game exe opened.
V4.11 compares the verifier's Summaries class with the pre-change verifier (next_batch\\r137_verify_before_credit.py,
8507f376, from git) and checks that the credit run changes neither the dump file nor the dump in memory.
Writes C:\\TSW_Analysis\\Ledger\\credit_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_credit_test.py [--credit <path>] [--verifier <path>] [--no-ledger]"""
import os, sys, ast, copy, glob, json, hashlib, argparse, datetime, subprocess, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
import r137_bar as BR
PY = os.path.join(os.path.dirname(os.path.dirname(GH)), "tools", ".venv", "Scripts", "python.exe")
BEFORE = r"C:\TSW_Analysis\next_batch\r137_verify_before_credit.py"
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT_PENDING_REPAIR"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
D, C, C2, B, B2, E, X, M = 0x1000, 0x1100, 0x1150, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600
call = lambda t: {"ft": "UNCONDITIONAL_CALL", "fl": [t]}
jmp = lambda t: {"ft": "UNCONDITIONAL_JUMP", "fl": [t]}
RET = {"ft": "TERMINATOR", "fl": []}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); sys.modules[name] = m; spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--credit", default=os.path.join(GH, "r137_credit.py"))
    ap.add_argument("--verifier", default=os.path.join(GH, "r137_verify.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    CR = load("r137_credit_ut", a.credit)
    sys.modules["r137_credit"] = CR                                     # the verifier's bar_check imports r137_credit
    V = load("r137_verify_ut", a.verifier)
    rows_out = []
    def case(cid, ok, detail=""): rows_out.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    tmp = tempfile.mkdtemp(prefix="credit_fx_")
    ALL = [D, C, C2, B, B2, E, X, M]
    fl_path = os.path.join(tmp, "function_list.json"); json.dump({"functions": [{"entry": hex(e)} for e in ALL]}, open(fl_path, "w"))
    def bar_file(entries, name="bar.json"):
        p = os.path.join(tmp, name); json.dump({"entries": [{"function_entry": hex(e), "input_status": ST, "reason": "fixture"} for e in entries]}, open(p, "w")); return p
    bar_p = bar_file([B]); bar2_p = bar_file([B, B2], "bar2.json")
    bar = BR.load(bar_p, fl_path, {}); bar2 = BR.load(bar2_p, fl_path, {})
    MN = {"UNCONDITIONAL_CALL": "CALL", "CONDITIONAL_CALL": "CALL", "CALL_TERMINATOR": "CALL", "UNCONDITIONAL_JUMP": "JMP",
          "CONDITIONAL_JUMP": "JZ", "JUMP_TERMINATOR": "JMP", "TERMINATOR": "RET", "FALL_THROUGH": "NOP"}
    def fn_entry(e, v):
        """a list of rows (old style: addresses e, e+1, ..., RET appended, body e..e+0x10) or an explicit {"body", "ins"}"""
        if isinstance(v, dict): return {"body": v["body"], "ins": v["ins"]}
        return {"body": [[e, e + 0x10]], "ins": [{"a": e + k, "n": 1, "m": MN.get(i["ft"], "NOP"), **i} for k, i in enumerate(v + [RET])]}
    def dump(fns, complete=True, entries=ALL, barred=(B, B2), extra_entries=()):
        f = {hex(e): fn_entry(e, v) for e, v in fns.items()}
        ents = sorted(set(entries) | set(extra_entries) | set(fns))
        return {"entries": {hex(e): {} for e in ents}, "functions": f,
                "barred_bodies": {hex(b): f.get(hex(b)) or fn_entry(b, []) for b in barred},
                "closure_complete": complete, "callers": {}, "datarefs": {}, "exe_sha256": "0" * 64, "tool_sha256": "0" * 64}
    def R(a, m, ft="FALL_THROUGH", fl=(), n=1): return {"a": a, "n": n, "m": m, "ft": ft, "fl": list(fl)}
    def ex(body, *rows): return {"body": body, "ins": list(rows)}
    base = {D: [], C: [], C2: [], B: [], B2: [], E: [call(X)], X: [], M: []}
    def with_(**kw):
        f = {k: list(v) for k, v in base.items()}
        for k, v in kw.items(): f[int(k[1:], 16)] = v
        return f
    def draw(sel=(D, E), N=2, awf=False, barsha=None, fixture=True, sample=()):
        return {"fixture": fixture, "barred": {"sha256": barsha or bar.sha256}, "strata": {"s": {"N": N, "awf": awf, "selected": [{"entry": hex(x)} for x in sel]}},
                "review_sample_members": [hex(x) for x in sample]}
    def stops(fn, *args):
        try: fn(*args); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"           # any other error fails the case (a crash is no catch)
    hx = lambda x: f"{x:#x}"
    # V4.1 direct call
    r = CR.credit(draw(), dump(with_(x1000=[call(B)])), bar)
    case("V4.1", r["rows"] == [{"drawn": hx(D), "barred": hx(B), "via": "entry", "path": [hx(D), hx(B)], "transfers": [], "fall_throughs": [],
                                "input_status": ST, "credited": False}], str(r["rows"]))         # row fields of V4.1 + those V4.16a adds
    # V4.2 two levels
    r = CR.credit(draw(), dump(with_(x1000=[call(C)], x1100=[call(B)])), bar)
    case("V4.2", [x["path"] for x in r["rows"]] == [[hx(D), hx(C), hx(B)]], str([x["path"] for x in r["rows"]]))
    # V4.3 only a direct jump to B's entry
    r = CR.credit(draw(), dump(with_(x1000=[jmp(B)])), bar)
    case("V4.3", [x["path"] for x in r["rows"]] == [[hx(D), hx(B)]], str([x["path"] for x in r["rows"]]))
    # V4.4 five dumps that differ only in B (its own body: may return / unknown / no pass / preservation / detail only)
    variants = [[], [jmp(B)], [{"ft": "TERMINATOR", "fl": []}], [call(X)], [{"ft": "FALL_THROUGH", "fl": []}, {"ft": "TERMINATOR", "fl": []}]]
    rs = [CR.credit(draw(), dump({**with_(x1000=[call(B)]), B: v}), bar)["rows"] for v in variants]
    case("V4.4", all(x == rs[0] for x in rs) and len(rs[0]) == 1 and set(rs[0][0]) == {"drawn", "barred", "via", "path", "transfers", "fall_throughs", "input_status", "credited"}
         and not rs[0][0]["credited"],
         "five B variants: equal rows, no summary field, credited false")
    # V4.5 no barred function in the closure
    r = CR.credit(draw(), dump(with_(x1000=[call(B)])), bar)
    case("V4.5", hx(E) not in r["members_without_credit"] and all(x["drawn"] != hx(E) for x in r["rows"]), "E (calls X only): no row, credited")
    # V4.6 B1 by direct call, B2 through C; D counted once
    r = CR.credit(draw(barsha=bar2.sha256), dump(with_(x1000=[call(B), call(C)], x1100=[call(B2)])), bar2)
    case("V4.6", len(r["rows"]) == 2 and r["strata"]["s"]["credited"] == 1 and r["strata"]["s"]["members_without_credit"] == [hx(D)],
         f"rows {len(r['rows'])}; credited {r['strata']['s']['credited']}")
    # V4.7 two shortest paths: the lowest address at the first difference; equal on a rerun; every pair a link
    dd = dump(with_(x1000=[call(C2), call(C)], x1100=[call(B)], x1150=[call(B)]))
    r1 = CR.credit(draw(), dd, bar); r2 = CR.credit(draw(), copy.deepcopy(dd), bar)
    adj, _ = CR.links(dd); p = [int(x, 16) for x in r1["rows"][0]["path"]]
    case("V4.7", r1["rows"][0]["path"] == [hx(D), hx(C), hx(B)] and r1 == r2 and all(p[i + 1] in adj[p[i]] for i in range(len(p) - 1)), str(r1["rows"][0]["path"]))
    # V4.8 a cycle
    r = CR.credit(draw(), dump(with_(x1000=[call(C)], x1100=[call(D), call(B)])), bar)
    case("V4.8", [x["path"] for x in r["rows"]] == [[hx(D), hx(C), hx(B)]], "walk ends, row written")
    # V4.9 a stratum that met its minimum loses one credit -> shortfall, PASS blocked
    r = CR.credit(draw(), dump(with_(x1000=[call(B)])), bar)
    case("V4.9", r["strata"]["s"]["raw"] == 2 and r["strata"]["s"]["credited"] == 1 and r["check3_pass_blocked"] and          # fields of V4.9 + kind, raw (V4.17a / V4.19b form)
         r["shortfalls"] == [{"kind": "stratum", "stratum": "s", "required_minimum": 2, "raw": 2, "credited": 1, "members_without_credit": [hx(D)],
                              "disposition_required": True}], str(r["shortfalls"]))
    # V4.10 the comparisons of a member without credit are kept and counted raw only
    ver = {"results": [{"function": hx(D), "facts": [{"kind": "k", "verdict": "agree"}, {"kind": "k", "verdict": "agree"}]},
                       {"function": hx(E), "facts": [{"kind": "k", "verdict": "agree"}]}]}
    t = CR.credited_tallies(ver, {hx(D)})
    case("V4.10", t["tally_facts_raw"] == {"k|agree": 3} and t["tally_facts_credited"] == {"k|agree": 1} and {"function": hx(D), "credited": False} in t["results"],
         f"raw {t['tally_facts_raw']}, credited {t['tally_facts_credited']}")
    # V4.11 nothing forced or removed: the verifier's summaries unchanged; the dump unchanged by the credit run
    def cls_src(path, name):
        src = open(path, encoding="utf-8").read(); node = next(n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == name)
        return ast.get_source_segment(src, node)
    # (since step 3d the credit script's main() needs the bindings and a check-4 record: the V4.11 run is at the end, with V4.15')
    # V4.12 incomplete closure / closure function absent from the dump
    s1 = stops(CR.credit, draw(), dump(with_(x1000=[call(B)]), complete=False), bar)
    f2 = with_(x1000=[call(M)]); del f2[M]
    s2 = stops(CR.credit, draw(), dump(f2), bar)
    case("V4.12", bool(s1 and "V4.12" in s1 and s2 and "V4.12" in s2), f"{s1} | {s2}")
    # V4.13 the bar-list hash differs from the draw's
    s = stops(CR.credit, draw(barsha="ee" * 32), dump(with_(x1000=[call(B)])), bar)
    case("V4.13", bool(s and "V4.13" in s), s or "no stop")
    # V4.14 no replacement: the draw is unchanged and no member is added
    dr = draw(); dr0 = copy.deepcopy(dr); r = CR.credit(dr, dump(with_(x1000=[call(B)])), bar)
    case("V4.14", dr == dr0 and r["strata"]["s"]["raw"] == 2 and r["selection_unchanged"] and set(r["strata"]["s"]["members_without_credit"]) <= {hx(D), hx(E)},
         "draw unchanged, drawn 2, no member added")
    # V4.15 is superseded by V4.15' (step 3d): see the end of this file
    # ---- V4.16a-j (r76 (b)) and V4.16k'-V4.16v (r85 (b)), step (3b) of HISTORY.md line 970; expected outcomes from the case
    # texts in bar_expected.json (Fable-derived unless the case name says opus-derived); V4.16t is built with V4.18 (3c)
    Y, C3, C4, C5, C7, Y8 = 0x1700, 0x11FB, 0x1203, 0x1260, 0x1800, 0x1801
    def T(s, at, t, ta, kind, b, dr, ae=False):
        return {"source_function": hx(s), "source_instruction": hx(at), "target_function": hx(t), "target_address": hx(ta),
                "transfer_kind": kind, "barred_function": hx(b), "direction": dr, "at_entry": ae}
    def FT(s, at, b, t, ta, dr):
        return {"source_function": hx(s), "source_instruction": hx(at), "barred_function": hx(b), "target_function": hx(t),
                "target_address": hx(ta), "kind": "FALL_THROUGH", "at_entry": True, "direction": dr}
    def ROW(b, via, path, trs=(), fts=(), d=D):
        return {"drawn": hx(d), "barred": hx(b), "via": via, "path": [hx(x) for x in path], "transfers": list(trs), "fall_throughs": list(fts),
                "input_status": ST, "credited": False}
    rowsfor = lambda r, d=D: [x for x in r["rows"] if x["drawn"] == hx(d)]
    r = CR.credit(draw(), dump(with_(x1000=[jmp(B + 4)])), bar)
    case("V4.16a", rowsfor(r) == [ROW(B, "non_entry_transfer", [D], [T(D, D, B, B + 4, "UNCONDITIONAL_JUMP", B, "into_barred")])], str(rowsfor(r)))
    r = CR.credit(draw(), dump(with_(x1000=[call(C)], x1100=[{"ft": "CONDITIONAL_JUMP", "fl": [B + 4]}])), bar)
    case("V4.16b", rowsfor(r) == [ROW(B, "non_entry_transfer", [D, C], [T(C, C, B, B + 4, "CONDITIONAL_JUMP", B, "into_barred")])], str(rowsfor(r)))
    r = CR.credit(draw(), dump(with_(x1000=[call(C)], x1200=[jmp(C + 4)])), bar)
    case("V4.16c", rowsfor(r) == [ROW(B, "non_entry_transfer", [D, C], [T(B, B, C, C + 4, "UNCONDITIONAL_JUMP", B, "out_of_barred")])], str(rowsfor(r)))
    r = CR.credit(draw(), dump(with_(x1000=[call(B), jmp(B + 4)])), bar)
    case("V4.16d", rowsfor(r) == [ROW(B, "entry", [D, B], [T(D, D + 1, B, B + 4, "UNCONDITIONAL_JUMP", B, "into_barred")])]
         and r["strata"]["s"]["members_without_credit"] == [hx(D)] and r["strata"]["s"]["credited"] == 1, str(rowsfor(r)))
    e1 = CR.credit(draw(), dump(with_(x1000=[jmp(B)])), bar); e2 = CR.credit(draw(), dump(with_(x1200=[jmp(B + 4)])), bar)
    e3 = CR.credit(draw(), dump(with_(x1200=[jmp(C2 + 4)])), bar)
    case("V4.16e", rowsfor(e1) == [ROW(B, "entry", [D, B])] and e2["rows"] == [] and e3["rows"] == [],
         "a transfer to B's entry: the E-link row only; inside B's own body and into a function outside the closure: no row")
    r = CR.credit(draw(), dump(with_(x1000=[call(C)], x1100=[jmp(Y + 4)], x1700=[call(B)])), bar)
    case("V4.16f", rowsfor(r) == [] and hx(D) not in r["members_without_credit"] and r["non_entry_transfers_not_followed"] ==
         [{"source_function": hx(C), "source_instruction": hx(C), "target_function": hx(Y), "target_address": hx(Y + 4)}], str(r["non_entry_transfers_not_followed"]))
    r = CR.credit(draw(), dump(with_(x1000=[call(C)], x1100=[jmp(Y + 4)])), bar)
    case("V4.16f-2 (opus-derived) the target's body not in the dump: listed with target_function null",
         r["non_entry_transfers_not_followed"] == [{"source_function": hx(C), "source_instruction": hx(C), "target_function": None, "target_address": hx(Y + 4)}],
         str(r["non_entry_transfers_not_followed"]))
    dd = dump(with_(x1000=[call(C)])); dd["datarefs"] = {hx(C): [[C, B + 4, "DATA"]], hx(D): [[D, B + 4, "DATA"]]}
    r = CR.credit(draw(), dd, bar)
    case("V4.16g", rowsfor(r) == [], "a data reference (handler / continuation by exception data) into B's body: no row")
    dd = dump(with_(x1000=[call(B)])); del dd["barred_bodies"]
    h1 = stops(CR.credit, draw(), dd, bar); h2 = stops(CR.credit, draw(barsha=bar2.sha256), dump(with_(x1000=[call(B)]), barred=(B,)), bar2)
    case("V4.16h", bool(h1 and "V4.16h" in h1 and h2 and "V4.16h" in h2), f"{h1} | {h2}")
    r = CR.credit(draw(), dump(with_(x1000=[jmp(B + 1)], x1200=ex([[B, B + 0x10]], R(B, "NOP", n=3), R(B + 3, "RET", "TERMINATOR")))), bar)
    case("V4.16i", rowsfor(r) == [ROW(B, "non_entry_transfer", [D], [T(D, D, B, B + 1, "UNCONDITIONAL_JUMP", B, "into_barred")])], str(rowsfor(r)))
    dd = dump(with_(x1000=[call(C), jmp(B + 6)], x1100=[jmp(B + 4)]))
    r1 = CR.credit(draw(), dd, bar); r2 = CR.credit(draw(), copy.deepcopy(dd), bar)
    case("V4.16j", rowsfor(r1) == [ROW(B, "non_entry_transfer", [D], [T(D, D + 1, B, B + 6, "UNCONDITIONAL_JUMP", B, "into_barred"),
                                                                     T(C, C, B, B + 4, "UNCONDITIONAL_JUMP", B, "into_barred")])] and r1 == r2, str(rowsfor(r1)))
    c3 = lambda m="CALL", ft="CALL_TERMINATOR", fl=(M,), n=5: ex([[C3, C3 + 4]], R(C3, m, ft, fl, n))
    kexp = [ROW(B, "entry", [D, C3, B], fts=[FT(C3, C3, B, B, B, "into_barred")])]
    r = CR.credit(draw(), dump(with_(x1000=[call(C3)], x11fb=c3())), bar)
    case("V4.16k'", rowsfor(r) == kexp and hx(D) in r["members_without_credit"], str(rowsfor(r)))
    dd = dump(with_(x1000=[call(C)], x1100=[call(B)])); r = CR.credit(draw(), dd, bar)
    keep_path = list(sys.path)                       # the old module puts its own folder (next_batch) on sys.path: restore it at once,
    OLD = load("r137_credit_before_3b", r"C:\TSW_Analysis\next_batch\r137_credit_before_3b_3d3f3162.py"); sys.path[:] = keep_path   # or a script there shadows a stdlib module
    ro = OLD.credit(draw(), copy.deepcopy(dd), bar)
    strip = lambda rows: [{k: v for k, v in x.items() if k not in ("via", "transfers", "fall_throughs")} for x in rows]
    same = all(r[k] == ro[k] for k in ("members_without_credit", "check3_pass_blocked", "selection_unchanged")) and strip(r["rows"]) == ro["rows"]
    # (since 3c the accounts have their own shapes, V4.17-V4.19; V4.16l' compares what the links decide)
    r0 = CR.credit(draw(), dump(with_(x1000=[call(C)], x1100=[call(X)])), bar)
    # V4.16l'' (step 7b; supersedes V4.16l'): no row with a FALL_THROUGH link, no fall_throughs entry; the rows without the
    # fields V4.16 added, the members without credit and check3_pass_blocked equal those of the module before 3b
    same2 = all(r[k] == ro[k] for k in ("members_without_credit", "check3_pass_blocked")) and strip(r["rows"]) == ro["rows"]
    no_ft_link = all(t.get("transfer_kind") != "FALL_THROUGH" and t.get("kind") != "FALL_THROUGH" for x in r["rows"] for t in x["transfers"] + x["fall_throughs"])
    case("V4.16l''", same2 and no_ft_link and all(x["fall_throughs"] == [] for x in r["rows"]) and r0["rows"] == [],
         "no fall-through of (c10): no FALL_THROUGH link, no fall_throughs entry; rows (without via / transfers / fall_throughs), members without credit "
         "and check3_pass_blocked equal to the module before 3b (3d3f3162) on the same fixture")
    bm = ex([[B, B + 2], [B + 4, B + 0x10]], R(B, "RET", "TERMINATOR"), R(B + 4, "RET", "TERMINATOR"))
    r = CR.credit(draw(), dump(with_(x1000=[call(C4)], x1200=bm, x1203=ex([[C4, C4]], R(C4, "NOP")))), bar)
    bm2 = ex([[B, B + 2], [B + 8, B + 0x10]], R(B, "RET", "TERMINATOR"), R(B + 8, "RET", "TERMINATOR"))       # the falling instruction a call
    rc = CR.credit(draw(), dump(with_(x1000=[call(C4)], x1200=bm2, x1203=ex([[C4, C4 + 4]], R(C4, "CALL", "UNCONDITIONAL_CALL", [M], n=5)))), bar)
    case("V4.16m", rowsfor(r) == [ROW(B, "non_entry_transfer", [D, C4], [T(C4, C4, B, B + 4, "FALL_THROUGH", B, "into_barred")])]
         and rowsfor(rc) == [ROW(B, "non_entry_transfer", [D, C4], [T(C4, C4, B, B + 8, "FALL_THROUGH", B, "into_barred")])], f"{rowsfor(r)} | {rowsfor(rc)}")
    bn = ex([[B, B + 3]], R(B, "NOP", n=3), R(B + 3, "NOP"))
    c5 = ex([[B + 4, B + 6], [C5, C5 + 2]], R(B + 4, "RET", "TERMINATOR"), R(C5, "RET", "TERMINATOR"))
    r = CR.credit(draw(), dump(with_(x1000=[call(C5)], x1200=bn, x1260=c5)), bar)
    case("V4.16n", rowsfor(r) == [ROW(B, "non_entry_transfer", [D, C5], [T(B, B + 3, C5, B + 4, "FALL_THROUGH", B, "out_of_barred")])], str(rowsfor(r)))
    c6 = ex([[B + 4, B + 6]], R(B + 4, "RET", "TERMINATOR"))
    r = CR.credit(draw(), dump(with_(x1000=[call(B + 4)], x1200=bn, x1204=c6)), bar)
    r2 = CR.credit(draw(), dump(with_(x1000=[call(B + 4), call(B)], x1200=bn, x1204=c6)), bar)
    case("V4.16o", rowsfor(r) == [ROW(B, "fall_through_at_entry", [D, B + 4], fts=[FT(B, B + 3, B, B + 4, B + 4, "out_of_barred")])]
         and r["dependent_by_out_of_barred_fall_through_at_entry_only"] == [hx(D)] and r2["dependent_by_out_of_barred_fall_through_at_entry_only"] == []
         and hx(D) in r["members_without_credit"], str(rowsfor(r)))
    yp = ex([[Y8, Y8 + 5]], R(Y8, "CALL", "UNCONDITIONAL_CALL", [B], n=5), R(Y8 + 5, "RET", "TERMINATOR"))
    r = CR.credit(draw(), dump(with_(x1000=[call(C7)], x1800=ex([[C7, C7]], R(C7, "NOP")), x1801=yp)), bar)
    case("V4.16p", rowsfor(r) == [] and hx(D) not in r["members_without_credit"] and r["non_entry_transfers_not_followed"] == [], str(r["rows"]))
    q1 = CR.credit(draw(), dump(with_(x1000=[call(C3)], x11fb=c3(ft="UNCONDITIONAL_CALL"))), bar)
    q2 = CR.credit(draw(), dump(with_(x1000=[call(C3)], x11fb=c3(ft="CALL_TERMINATOR"))), bar)
    case("V4.16q", rowsfor(q1) == kexp and rowsfor(q2) == kexp, "a call falls through under a no-return override and as a plain call")
    rj = CR.credit(draw(), dump(with_(x1000=[call(C3)], x11fb=c3("JMP", "UNCONDITIONAL_JUMP"))), bar)
    rr_ = [CR.credit(draw(), dump(with_(x1000=[call(C3)], x11fb=ex([[C3, C3 + 4]], R(C3, "NOP", n=4), R(C3 + 4, m, "TERMINATOR")))), bar)
           for m in ("RET", "INT3", "UD2", "HLT")]
    case("V4.16r", rowsfor(rj) == [] and all(rowsfor(x) == [] for x in rr_), "JMP, RET, INT3, UD2, HLT before B's entry: no row")
    r = CR.credit(draw(), dump(with_(x1000=[jmp(B), call(C3)], x11fb=c3())), bar)
    case("V4.16s", rowsfor(r) == [ROW(B, "entry", [D, B], fts=[FT(C3, C3, B, B, B, "into_barred")])] and r["strata"]["s"]["credited"] == 1
         and r["strata"]["s"]["members_without_credit"] == [hx(D)], str(rowsfor(r)))
    bu = ex([[B, B2 - 1]], R(B2 - 1, "NOP"))
    r = CR.credit(draw(barsha=bar2.sha256), dump(with_(x1000=[call(B)], x1200=bu)), bar2)
    r0 = CR.credit(draw(barsha=bar2.sha256), dump(with_(x1200=bu)), bar2)
    case("V4.16u", rowsfor(r) == [ROW(B, "entry", [D, B], fts=[FT(B, B2 - 1, B, B2, B2, "out_of_barred")]),
                                  ROW(B2, "entry", [D, B, B2], fts=[FT(B, B2 - 1, B2, B2, B2, "into_barred")])] and r0["rows"] == [], str(rowsfor(r)))
    r = CR.credit(draw(N=1), dump(with_(x1000=[call(C3)], x11fb=c3())), bar)
    case("V4.16v", rowsfor(r) == kexp and r["shortfalls"] == [] and r["check3_pass_blocked"] is False, "a fall-through row blocks nothing by itself")
    # ---- step (7b): V4.16w, V4.16x, V4.16o' (HISTORY.md line 1002 (vi), cast (c17)); expected outcomes from the case texts (Fable-derived)
    YW = 0x1900
    w_fns = with_(x1000=[call(C3)], x11fb=c3(), x1200=[call(B2), call(YW)]); w_fns[YW] = []
    rw = CR.credit(draw(barsha=bar2.sha256), dump(w_fns, extra_entries=(YW,)), bar2)
    case("V4.16w", rowsfor(rw) == [ROW(B, "entry", [D, C3, B], fts=[FT(C3, C3, B, B, B, "into_barred")]), ROW(B2, "entry", [D, C3, B, B2])]
         and rw["strata"]["s"]["members_without_credit"] == [hx(D)] and rw["strata"]["s"]["credited"] == rw["strata"]["s"]["raw"] - 1,
         str(rowsfor(rw)))
    x_fns = dict(w_fns); del x_fns[YW]
    sx = stops(CR.credit, draw(barsha=bar2.sha256), dump(x_fns, extra_entries=(YW,)), bar2)
    case("V4.16x", bool(sx and "V4.12" in sx), sx or "no stop")
    dd = dump(with_(x1000=[call(B)])); del dd["functions"][hx(C)]["ins"][0]["m"]
    o1 = stops(CR.credit, draw(), dd, bar)
    o2 = stops(CR.credit, draw(), dump(with_(x1000=[call(B)], x1100=ex([[C, C2 + 2]], R(C, "RET", "TERMINATOR")))), bar)
    o3 = stops(CR.credit, draw(), dump(with_(x1000=[call(C3)], x11fb=c3(), x1200=[call(Y)]), extra_entries=(Y,)), bar)
    case("V4.16-O (opus-derived) a row without m stops (DU3); overlapping bodies stop; a callee reached only beyond a barred function and absent from the dump stops (V4.12)",
         bool(o1 and "DU3" in o1 and o2 and "overlap" in o2 and o3 and "V4.12" in o3), f"{o1} | {o2} | {o3}")
    # ---- step (3c): V4.17a-g (r79 (i)), V4.18a-d with V4.16t (r79 (ii), credit side), V4.19a-e (r79 (iii)), V4.20c, V4.20d'
    # (credit side), V4.20e (a missing binding); expected outcomes from the case texts (Fable-derived)
    def SUB(name, M, among=(), added=(), counted=None, drop=None):
        x = {"name": name, "M": M, "members_among_selected_entries": [{"entry": hx(f)} for f in among], "added": [{"entry": hx(f)} for f in added],
             "counted": len(among) + len(added) if counted is None else counted}
        if drop: x.pop(drop)
        return x
    def draw2(strata, sample=(), barsha=None):
        return {"fixture": True, "barred": {"sha256": barsha or bar.sha256}, "review_sample_members": [hx(x) for x in sample],
                "strata": {s: {"N": n, "awf": awf, "selected": [{"entry": hx(x)} for x in sel], "sub_strata": list(subs)} for s, (n, awf, sel, subs) in strata.items()}}
    dB = dump(with_(x1000=[call(B)]))                                    # D depends on B; E, C, C2, X, M do not
    sf = lambda r, kind=None: [x for x in r["shortfalls"] if kind is None or x["kind"] == kind]
    r = CR.credit(draw2({"p": (3, False, (D, E, C), [SUB("p:a", 2, (D, E))])}), dB, bar)
    case("V4.17a", r["sub_strata"]["p:a"] == {"stratum": "p", "M": 2, "raw": 2, "credited": 1, "members_without_credit": [hx(D)]}
         and {"kind": "sub_stratum", "stratum": "p", "sub_stratum": "p:a", "required_minimum": 2, "raw": 2, "credited": 1, "members_without_credit": [hx(D)],
              "disposition_required": True} in r["shortfalls"] and r["check3_pass_blocked"], str(r["sub_strata"]))
    r = CR.credit(draw2({"p": (3, False, (E, C, C2), [SUB("p:b", 1, (), (D,))])}), dB, bar)
    case("V4.17b", r["sub_strata"]["p:b"]["credited"] == 0 and hx(D) in r["members_without_credit"] and r["strata"]["p"]["credited"] == 3
         and [x["kind"] for x in r["shortfalls"]] == ["sub_stratum"], str(r["shortfalls"]))
    r = CR.credit(draw2({"p": (3, False, (D, E, C), [SUB("p:a", 1, (D,)), SUB("p:c", 2, (D, E))])}), dB, bar)
    case("V4.17c", r["sub_strata"]["p:a"]["credited"] == 0 and r["sub_strata"]["p:c"]["credited"] == 1
         and sorted(x["sub_stratum"] for x in sf(r, "sub_stratum")) == ["p:a", "p:c"], str(r["sub_strata"]))
    r = CR.credit(draw2({"p": (3, False, (D, E, C), [SUB("p:a", 1, (D, E))])}), dB, bar)
    case("V4.17d", r["sub_strata"]["p:a"] == {"stratum": "p", "M": 1, "raw": 2, "credited": 1, "members_without_credit": [hx(D)]} and sf(r, "sub_stratum") == [],
         str(r["sub_strata"]))
    r0 = CR.credit(draw2({"p": (3, False, (D, E, C), [SUB("p:a", 3, (E,))])}), dB, bar)
    r1 = CR.credit(draw2({"p": (3, False, (D, E, C), [SUB("p:a", 3, (D, E))])}), dB, bar)
    case("V4.17e", sf(r0, "sub_stratum") == [] and "draw_shortfall" in r0["sub_strata"]["p:a"]
         and [x["sub_stratum"] for x in sf(r1, "sub_stratum")] == ["p:a"], f"{r0['sub_strata']} | {sf(r1, 'sub_stratum')}")
    dr = draw2({"p": (3, False, (D, E, C), [SUB("p:a", 2, (D,), (C2,))])}); dr0 = copy.deepcopy(dr); r = CR.credit(dr, dB, bar)
    case("V4.17f", dr == dr0 and r["sub_strata"]["p:a"]["raw"] == 2 and r["sub_strata"]["p:a"]["credited"] == 1, "draw unchanged; nothing added or replaced")
    g1 = stops(CR.credit, draw2({"p": (3, False, (D, E, C), [SUB("p:a", 2, counted=0, drop="members_among_selected_entries")])}), dB, bar)
    g2 = stops(CR.credit, draw2({"p": (3, False, (D, E, C), [SUB("p:a", 2, (D, E), counted=3)])}), dB, bar)
    g3 = stops(CR.credit, draw2({"p": (3, False, (D, E, C), [SUB("p:a", 2, (D, E), drop="added")])}), dB, bar)
    case("V4.17g", all(x and "V4.17g" in x for x in (g1, g2, g3)), f"{g1} | {g2} | {g3}")
    dC = dump(with_(x1100=[call(B), call(B2)]))
    r = CR.credit(draw2({"p": (2, False, (E, C2), [])}, sample=(C,), barsha=bar2.sha256), dC, bar2)
    pth = lambda b: {"via": "entry", "path": [hx(C), hx(b)], "transfers": [], "fall_throughs": []}
    case("V4.18a (credit side; the verifier's comparison is step 3d)", r["review_sample"]["members"] ==
         [{"entry": hx(C), "credited": False, "barred": hx(B), "barred_dependency_path": pth(B)},
          {"entry": hx(C), "credited": False, "barred": hx(B2), "barred_dependency_path": pth(B2)}] and r["rows"] == [], str(r["review_sample"]))
    r = CR.credit(draw2({"p": (2, False, (E, C2), [])}, sample=(C3,)), dump(with_(x11fb=c3())), bar)
    case("V4.16t", r["review_sample"]["members"] == [{"entry": hx(C3), "credited": False, "barred": hx(B),
         "barred_dependency_path": {"via": "entry", "path": [hx(C3), hx(B)], "transfers": [], "fall_throughs": [FT(C3, C3, B, B, B, "into_barred")]}}],
         str(r["review_sample"]))
    # V4.16o' (step 7b) here, after draw2
    ro1 = CR.credit(draw2({"p": (2, False, (E, C2), [])}, sample=(C,)), dump(with_(x1100=[call(B + 4)], x1200=bn, x1204=c6)), bar)
    ro2 = CR.credit(draw2({"p": (2, False, (E, C2), [])}, sample=(C,)), dump(with_(x1100=[call(B + 4), call(B)], x1200=bn, x1204=c6)), bar)
    ro3 = CR.credit(draw2({"p": (2, False, (D, E), [])}, sample=(C,)), dump(with_(x1000=[call(B + 4)], x1100=[call(B + 4)], x1200=bn, x1204=c6)), bar)
    case("V4.16o'", ro1["review_sample_dependent_by_out_of_barred_fall_through_at_entry_only"] == [hx(C)]
         and ro1["dependent_by_out_of_barred_fall_through_at_entry_only"] == []
         and ro2["review_sample_dependent_by_out_of_barred_fall_through_at_entry_only"] == []
         and ro3["dependent_by_out_of_barred_fall_through_at_entry_only"] == [hx(D)]
         and ro3["review_sample_dependent_by_out_of_barred_fall_through_at_entry_only"] == [hx(C)],
         f"{ro1['review_sample_dependent_by_out_of_barred_fall_through_at_entry_only']} | {ro2['review_sample_dependent_by_out_of_barred_fall_through_at_entry_only']} | "
         f"{ro3['dependent_by_out_of_barred_fall_through_at_entry_only']}")
    r = CR.credit(draw2({"p": (2, False, (E, C2), [])}, sample=(C, X)), dump(with_(x1100=[call(B)])), bar)
    case("V4.18b", {k: r["review_sample"][k] for k in ("raw_size", "barred_dependent_members", "credited_size")} ==
         {"raw_size": 2, "barred_dependent_members": [hx(C)], "credited_size": 1} and r["shortfalls"] == [], str(r["review_sample"]))
    r = CR.credit(draw2({"p": (2, False, (D, E), [])}, sample=(D,)), dB, bar)
    case("V4.18c", len(rowsfor(r)) == 1 and [m["entry"] for m in r["review_sample"]["members"] if not m["credited"]] == [hx(D)]
         and hx(D) in r["strata"]["p"]["members_without_credit"], "one row in the stratum account, one member entry in the review sample")
    r = CR.credit(draw2({"p": (2, False, (D, E), [])}, sample=(X,)), dB, bar)
    case("V4.18d", r["review_sample"]["members"] == [{"entry": hx(X), "credited": True}], str(r["review_sample"]))
    r = CR.credit(draw2({"a": (3, True, (E, C2), [])}), dB, bar)
    case("V4.19a", r["strata"]["a"] == {"N": 3, "awf": True, "raw": 2, "credited": 2, "members_without_credit": [], "raw_shortfall_waived_awf": True}
         and r["shortfalls"] == [], str(r["strata"]["a"]))
    r = CR.credit(draw2({"a": (3, True, (D, E), [])}), dB, bar)
    case("V4.19b", r["shortfalls"] == [{"kind": "awf_stratum", "stratum": "a", "required_minimum": 3, "raw": 2, "credited": 1, "members_without_credit": [hx(D)],
                                        "disposition_required": True}] and r["check3_pass_blocked"], str(r["shortfalls"]))
    r = CR.credit(draw2({"a": (2, True, (D, E), [])}), dB, bar)
    case("V4.19c", [(x["kind"], x["raw"], x["credited"]) for x in r["shortfalls"]] == [("stratum", 2, 1)] and r["check3_pass_blocked"], str(r["shortfalls"]))
    r1 = CR.credit(draw2({"n": (3, False, (D, E), [])}), dB, bar); r0 = CR.credit(draw2({"n": (3, False, (E, C2), [])}), dB, bar)
    case("V4.19d", [(x["kind"], x["credited"]) for x in r1["shortfalls"]] == [("stratum", 1)] and r0["shortfalls"] == []
         and "draw_shortfall" in r0["strata"]["n"], f"{r1['shortfalls']} | {r0['strata']}")
    r = CR.credit(draw2({"a": (3, True, (), [])}), dB, bar)
    case("V4.19e", r["rows"] == [] and r["shortfalls"] == [] and not r["check3_pass_blocked"], str(r["strata"]))
    # V4.20c / V4.20d' / V4.20e (credit side): real temporary files; the tool hashes from the files on disk
    V_ = load("r137_validation_for_credit_ut", os.path.join(GH, "r137_validation.py")); import r137_d10_dump as DD
    flb = os.path.join(tmp, "function_list_b.json"); fns_b = [{"entry": hex(e), "external": False, "body": [[hex(e), hex(e + 0x10)]]} for e in ALL]
    json.dump({"functions": fns_b}, open(flb, "w"))
    content = DD.function_list_sha256({e: [(e, e + 0x10)] for e in ALL})
    barb = BR.load(bar_p, flb, {})
    exp_p = os.path.join(tmp, "descriptions_x.jsonl"); open(exp_p, "w").write("{}\n")
    def meta(fh=None): json.dump({"runtime": ({"function_list_file_sha256": fh} if fh != "none" else {})}, open(os.path.join(tmp, "descriptions_x.meta.json"), "w"))
    ta, tb = sha(os.path.join(GH, "desc_flow.py")), sha(os.path.join(GH, "describe_functions.py")); pipe = V_.pipeline_sha(ta, tb)
    def bdraw(**kw):
        d = draw(); d.update({"dumps": {"d10": {"trailer": {"function_list_sha256": content}}, "negthis": {"trailer": {"function_list_sha256": content}}},
                              "export_sha256": sha(exp_p), "summary_tool_sha256": ta, "exporter_sha256": tb, "selection_pipeline_sha256": pipe})
        for k, v in kw.items():
            if k == "trailer_negthis": d["dumps"]["negthis"]["trailer"]["function_list_sha256"] = v
            elif k == "no_trailer": d["dumps"]["negthis"]["trailer"].pop("function_list_sha256")
            else: d[k] = v
        p = os.path.join(tmp, "bdraw.json"); json.dump(d, open(p, "w")); return d, p
    ddump = dump(with_(x1000=[call(B)])); dpp = os.path.join(tmp, "bdump.json"); json.dump(ddump, open(dpp, "w"))
    def bind(dd=None, dumpd=None, fl=flb, **kw):
        d, p = bdraw(**kw)
        try: return CR.bindings(d, p, dumpd or ddump, dpp, barb, fl, exp_p)
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    meta(sha(flb)); good = bind()
    gd, gp = bdraw()
    case("V4.20c", isinstance(good, tuple) and set(good[0]) == set(CR.BINDING_KEYS) and len(CR.BINDING_KEYS) == 11
         and good[0]["draw_record_sha256"] == sha(gp) and good[0]["selection_pipeline_sha256"] == pipe and good[0]["summary_tool_sha256"] == ta
         and good[0]["exporter_sha256"] == tb and good[0]["verifier_sha256"] == sha(a.verifier) and good[0]["credit_script_sha256"] == sha(a.credit)
         and good[0]["dump_sha256"] == sha(dpp) and good[0]["function_list_sha256"] == content and good[0]["function_list_file_sha256"] == sha(flb)
         and good[0]["appendix_bar_list_sha256"] == bar.sha256 and good[0]["verifier_dump_tool_sha256"] == ddump["tool_sha256"],
         str(good if not isinstance(good, tuple) else good[0]))
    c1 = bind(summary_tool_sha256="ab" * 32); c2 = bind(selection_pipeline_sha256="cd" * 32); c3s = bind(exporter_sha256="ef" * 32)
    case("V4.20c-stop the summary-tool, exporter or pipeline value of the draw differs from the recomputed one -> STOP",
         all(isinstance(x, str) and "V4.20c" in x for x in (c1, c2, c3s)), f"{c1} | {c2} | {c3s}")
    d1 = bind(barred={"sha256": "ee" * 32}); d2 = bind(trailer_negthis="12" * 32); d3 = bind(no_trailer=True); d4 = bind(export_sha256="34" * 32)
    meta("none"); d5 = bind(); meta("56" * 32); d6 = bind(); meta(sha(flb))
    case("V4.20d'", isinstance(good, tuple) and all(good[1][k]["equal"] for k in ("appendix_bar_list", "function_list_content", "export", "function_list_file"))
         and all(isinstance(x, str) and "V4.20d'" in x for x in (d1, d2, d3, d4, d5, d6)) and "without function_list_sha256" in d3
         and "without runtime.function_list_file_sha256" in d5,
         f"good checks {good[1] if isinstance(good, tuple) else good} | {d1} | {d2} | {d3} | {d4} | {d5} | {d6}")
    nd = copy.deepcopy(ddump); nd["tool_sha256"] = None; e1 = bind(dumpd=nd)
    case("V4.20e' (credit side: a binding missing -> STOP; the two records' comparison below)", isinstance(e1, str) and "V4.20e" in e1, str(e1))
    # V2 (credit side) a drawn record on the list
    s = stops(CR.credit, draw(sel=(B, E)), dump(base), bar)
    # V1 / V2 / V3 / V5 in the verifier
    def run_verify(drw):
        p = os.path.join(tmp, "vdraw.json"); json.dump(drw, open(p, "w")); dp2 = os.path.join(tmp, "vdump.json"); json.dump(dump(with_(x1000=[call(B)])), open(dp2, "w"))
        nx = os.path.join(tmp, "missing.json")
        return subprocess.run([PY, "-I", a.verifier, "--draw", p, "--dump", dp2, "--export", nx, "--inbound-index", nx, "--catch-index", nx,
                               "--bar-list", bar_p, "--function-list", fl_path], capture_output=True, text=True)
    v1a = run_verify(draw(barsha="ee" * 32)); nob = draw(); nob.pop("barred"); v1b = run_verify(nob)
    case("V1", v1a.returncode != 0 and "[STOP] bar list" in v1a.stderr + v1a.stdout and "L8" in v1a.stderr + v1a.stdout and
         v1b.returncode != 0 and "(V1)" in v1b.stderr + v1b.stdout, "hash differs -> STOP (L8); no barred block -> STOP (V1)")
    v2 = run_verify(draw(sel=(B, E)))
    case("V2", v2.returncode != 0 and "(V2)" in v2.stderr + v2.stdout and bool(s and "V2" in s), "verifier and credit script stop on a drawn barred record")
    bb, blk = V.bar_check(draw(sel=(D, E), sample=(X,)), dump(with_(x1000=[call(B)])), {D, E, X}, {}, bar_p, fl_path)
    case("V3", blk["file"] == "bar.json" and blk["sha256"] == bar.sha256 and blk["entries"] == [{"entry": hx(B), "input_status": ST, "reason": "fixture", "closure_of": [hx(D)]}],
         str(blk["entries"]))
    def part3d():
        # ---- step (3d): the check-4 record (V4.20b, V4.20e, V5a, V5.2a-b, V4.18a's verifier part), V4.15', V4.11, EX1
        case("EX1 (opus-derived)", v1a.returncode != 0 and "[STOP]" in v1a.stderr + v1a.stdout, f"a [STOP] of r137_verify.py exits {v1a.returncode}")
        d3dump = dump(with_(x1000=[call(B)], x1100=[call(B)], x1200=[call(X)])); d3p = os.path.join(tmp, "d3dump.json"); json.dump(d3dump, open(d3p, "w"))
        d3draw, _ = bdraw(review_sample_members=[hx(C), hx(X)]); d3draw.pop("fixture")         # no fixture key: the guard is gone (V4.15')
        d3dp = os.path.join(tmp, "d3draw.json"); json.dump(d3draw, open(d3dp, "w"))
        agree = lambda n: [{"kind": "k", "verdict": "agree"}] * n
        res3 = [{"function": hx(D), "facts": agree(3), "unresolved": [{"item": "u", "verdict": "MISSING"}]},
                {"function": hx(E), "facts": agree(1), "unresolved": []},
                {"function": hx(C), "facts": agree(2), "unresolved": [{"item": "u", "verdict": "MISSING"}]},
                {"function": hx(X), "facts": agree(1), "unresolved": []}]
        block, binds, checks, without = V.credit_block(d3draw, d3dp, d3dump, d3p, barb, flb, exp_p)
        vrec = V.check4_record({"check": "fixture"}, res3, barb, block, binds, checks, without, {"file": "bar.json"})
        cres = CR.credit(d3draw, d3dump, barb); cres["bindings"], cres["binding_checks"] = CR.bindings(d3draw, d3dp, d3dump, d3p, barb, flb, exp_p)
        def cmp(v):
            try: CR.compare_check4(cres, v, barb); return None
            except SystemExit as e: return str(e)
            except Exception as e: return f"not a stop: {e!r}"
        def tamper(f): v = copy.deepcopy(vrec); f(v); return cmp(v)
        b1 = tamper(lambda v: v["credit"]["strata"]["s"].__setitem__("credited", 2)); b2 = tamper(lambda v: v["credit"].pop("sub_strata"))
        b3 = tamper(lambda v: v.pop("credit")); b4 = tamper(lambda v: v["credit"].__setitem__("extra", 1))
        case("V4.20b", set(vrec["credit"]) == set(CR.BLOCK_KEYS) and all(vrec["credit"][k] == cres[k] for k in CR.BLOCK_KEYS) and cmp(vrec) is None
             and all(x and "V4.20b" in x for x in (b1, b2, b3, b4)), f"{cmp(vrec)} | {b1} | {b2} | {b3} | {b4}")
        e2 = tamper(lambda v: v["bindings"].pop("dump_sha256")); e3 = tamper(lambda v: v["bindings"].__setitem__("dump_sha256", "00" * 32))
        e4 = tamper(lambda v: v["bindings"].__setitem__("credit_script_sha256", "11" * 32))
        e5 = tamper(lambda v: v["bindings"].__setitem__("verifier_sha256", "22" * 32))
        keep_b = cres["bindings"]; cres["bindings"] = {k: x for k, x in keep_b.items() if k != "verifier_sha256"}
        e6 = cmp(vrec); cres["bindings"] = keep_b                          # missing in the credit record (the other side)
        e7 = [tamper(lambda v, k=k: v["bindings"].__setitem__(k, "33" * 32)) for k in CR.BINDING_KEYS]
        case("V4.20e'", vrec["bindings"] == {**cres["bindings"]} and cmp(vrec) is None and len(CR.BINDING_KEYS) == 11
             and all(x and "V4.20e'" in x for x in [e2, e3, e4, e5, e6] + e7),
             f"{e2} | {e3} | credit script hash differs: {e4} | verifier hash differs: {e5} | missing in the credit record: {e6} | "
             f"each of the 11 fields: {sum(bool(x and 'V4.20e' in x) for x in e7)}/11")
        fs = vrec["tally_facts_split"]; us = vrec["tally_unresolved_split"]
        case("V5a", fs["barred"]["functions"] == [] and fs["barred_dependent"]["functions"] == sorted([hx(C), hx(D)]) and fs["raw"] == {"k|agree": 7}
             and fs["credited"] == {"k|agree": 2} and fs["barred_dependent"]["tallies"] == {"k|agree": 5}
             and tamper(lambda v: v["tally_facts_split"]["credited"].__setitem__("k|agree", 7)) not in (None,) and "V5a" in (tamper(lambda v: v["tally_facts_split"]["credited"].__setitem__("k|agree", 7)) or ""),
             str(fs))
        ok52 = all(s["raw"][k] == s["barred"]["tallies"].get(k, 0) + s["barred_dependent"]["tallies"].get(k, 0) + s["credited"][k] for s in (fs, us) for k in s["raw"])
        case("V5.2a", ok52 and us["raw"] == {"u|MISSING": 2} and us["credited"] == {"u|MISSING": 0} and "V5a" in (tamper(lambda v: v["tally_unresolved_split"].pop("raw")) or ""),
             str(us))
        case("V5.2b", hx(C) in fs["barred_dependent"]["functions"] and hx(X) not in fs["barred_dependent"]["functions"]
             and vrec["credit"]["review_sample"]["barred_dependent_members"] == [hx(C)], "the review-sample member without credit is in barred_dependent")
        case("V4.18a (verifier side)", {D, E, C, C2} <= V.records_to_compare(draw2({"p": (2, False, (D, E), [SUB("p:a", 1, (), (C2,))])}, sample=(C,))),
             "the review-sample member and the record added for a sub-stratum are read and compared as any member")
        # V4.15' and V4.11: the credit script's main() on a draw record without a fixture key
        vp = os.path.join(tmp, "vrec.json"); json.dump(vrec, open(vp, "w"))
        runc = lambda dumpp, drawp=d3dp: subprocess.run([PY, "-I", a.credit, "--draw", drawp, "--dump", dumpp, "--bar-list", bar_p, "--function-list", flb,
                                                          "--export", exp_p, "--verify", vp, "--out-dir", tmp], capture_output=True, text=True)
        def cls_src(path, name):
            src = open(path, encoding="utf-8").read(); node = next(n for n in ast.parse(src).body if isinstance(n, ast.ClassDef) and n.name == name)
            return ast.get_source_segment(src, node)
        before_sha, before_mem = sha(d3p), copy.deepcopy(d3dump)
        for f in glob.glob(os.path.join(tmp, "r137_credit_*.json")): os.remove(f)
        good_run = runc(d3p); recs = glob.glob(os.path.join(tmp, "r137_credit_*.json"))
        rec = json.load(open(recs[0])) if recs else {}
        nb = copy.deepcopy(d3dump); nb.pop("barred_bodies"); nbp = os.path.join(tmp, "nobb.json"); json.dump(nb, open(nbp, "w")); r_nb = runc(nbp)
        meta("none"); r_nm = runc(d3p); meta(sha(flb))
        case("V4.15'", good_run.returncode == 0 and "pending" not in rec and rec.get("bindings") == cres["bindings"]
             and r_nb.returncode != 0 and "V4.16h" in r_nb.stdout + r_nb.stderr and r_nm.returncode != 0 and "V4.20d'" in r_nm.stdout + r_nm.stderr,
             f"good rc {good_run.returncode} {good_run.stderr[-300:]}; no barred_bodies rc {r_nb.returncode}; no binding rc {r_nm.returncode}")
        case("V4.11", d3dump == before_mem and sha(d3p) == before_sha and good_run.returncode == 0 and cls_src(a.verifier, "Summaries") == cls_src(BEFORE, "Summaries"),
             f"dump unchanged in memory and on disk; Summaries class equal to 8507f376's; credit run rc {good_run.returncode}")
    try: part3d()
    except BaseException as exc:                                 # a stop or error in the 3d setup fails a case (a crash is no catch)
        case("V4.15' (the 3d section on a draw without a fixture key ran to its end)", False, repr(exc))
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "credit_sha256": sha(a.credit), "verifier_sha256": sha(a.verifier), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "cases": rows_out, "passed": sum(r["ok"] for r in rows_out), "total": len(rows_out)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"credit_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
