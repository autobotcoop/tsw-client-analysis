"""READ_ONLY: r137_validation.py (5c-1c) selection -- the name table and the sub-stratum / shortfall rules (DRAFT
0db44f26 lines 2319-2385, unchanged since 035bf5f3; at 0f9fade1 the table is lines 2327-2393 after the r67 sentence) with Fable's readings r8, r9 (as changed by the user) and r10, on synthetic populations.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_select3_test.py

Expected orders come from this file's own SHA-256 of the rank text (the rank formula itself is tested with values
hand-computed outside Python in r137_select2_test.py). The table case reads the DRAFT in C:\\TSW_Analysis\\SOP and
fails on purpose if the DRAFT file changes (its SHA-256 is asserted)."""
import os, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
import r137_validation as V

PIPE = "78388ccac0e985e4bd239fea92dc5f3ae5630b1c0e577181a53431daa00392bf"
DRAFT_SHA = "2d08e708"          # (7b-0), r87 (b) wording: +4 lines above the table (was 0f9fade1; R3f1bd: 614a0c2b); table unchanged
ok = n = 0


def check(name, cond):
    global ok, n
    n += 1; ok += bool(cond); print(("OK   " if cond else "FAIL ") + name)


def rk(name, f): return hashlib.sha256(f"{PIPE}|{name}|{f:08X}".encode()).hexdigest()
def order(pool, name): return sorted(pool, key=lambda f: (rk(name, f), f))
def entries(lst): return [int(x["entry"], 16) for x in lst]


# --- the name table equals the DRAFT's
check(f"DRAFT file is {DRAFT_SHA}", hashlib.sha256(open(V.DRAFT, "rb").read()).hexdigest().startswith(DRAFT_SHA))
dt = V.draft_table()
check("TABLE equals the DRAFT name table (names, N, awf, sub-strata and M, order)", dt == V.TABLE)
check("table has 34 strata and 20 sub-strata (counted by hand in the DRAFT, lines 2340-2385 at 614a0c2b = 2348-2393 at 0f9fade1)",
      len(V.TABLE) == 34 and sum(len(t[3]) for t in V.TABLE) == 20)

# --- synthetic table
T = (("p", 3, False, [("p:a", 2), ("p:b", 2)]), ("q", 4, True, [("q:x", 1)]), ("s", 2, False, []),
     ("u", 3, False, [("u:a", 1), ("u:b", 2)]))
P = set(range(0x1000, 0x100A))
op = order(P, "p"); first = op[:3]; rest = op[3:]
X, Y, Z, W = rest[0], rest[1], rest[2], rest[3]
A = order({X, Y}, "p:a")[0]                                   # the one p:a adds
mem = {"p": P, "p:a": {first[0], X, Y}, "p:b": {A, Z}, "q": {0x2000, 0x2001}, "q:x": set(), "s": {0x3000},
       "_rmw_literal": {0x1000}}
U = set(range(0x4000, 0x400A)); ou = order(U, "u")
mem.update({"u": U, "u:a": set(ou[:2]), "u:b": {ou[3], ou[4], ou[5]}})
draw, sf = V.select(mem, PIPE, T)
dp = draw["p"]; sa, sb = dp["sub_strata"]
check("parent: first N by rank, never replaced", entries(dp["selected"]) == first)
check("p:a: one member among the first N, one added (the higher-ranked under p:a)",
      sa["members_among_selected"] == 1 and entries(sa["added"]) == [A] and sa["counted"] == 2)
check("r9: the record added for p:a counts nothing toward p:b and is not added twice",
      A not in entries(sb["added"]) and sb["drawn_for_earlier_sub_strata"] == 1 and entries(sb["added"]) == [Z])
check("r9: p:b exhausted because its other member was drawn for p:a -> shortfall with the earlier count",
      any(s["stratum"] == "p:b" and s["counted"] == 1 and s["drawn_for_earlier_sub_strata"] == 1 and s["disposition_required"]
          and s["required_minimum"] == 2 and s["actual_size"] == 2 for s in sf))
check("parent may hold more than N records", dp["records"] == 5)
mem2 = dict(mem); mem2["p:b"] = {A, Z, W}
d2, sf2 = V.select(mem2, PIPE, T)
check("r9: p:b with a third member adds two, still not A, no shortfall",
      entries(d2["p"]["sub_strata"][1]["added"]) == order({Z, W}, "p:b") and not any(s["stratum"] == "p:b" for s in sf2))
check("awf parent below N: recorded, no disposition", any(s["stratum"] == "q" and s["awf"] and not s["disposition_required"]
                                                           and s["actual_size"] == 2 and s["required_minimum"] == 4 for s in sf))
check("awf parent: all members drawn", sorted(entries(draw["q"]["selected"])) == [0x2000, 0x2001])
check("r8: empty sub-stratum inside an awf parent is a shortfall for disposition",
      any(s["stratum"] == "q:x" and not s["awf"] and s["disposition_required"] and s["actual_size"] == 0 for s in sf))
check("non-awf parent below N: shortfall for disposition", any(s["stratum"] == "s" and s["disposition_required"] for s in sf))
check("u:a met by the first N: nothing added", draw["u"]["sub_strata"][0]["added"] == [] and draw["u"]["sub_strata"][0]["counted"] == 2)
check("u:b: no member among the first N, two added in u:b rank order",
      entries(draw["u"]["sub_strata"][1]["added"]) == order({ou[3], ou[4], ou[5]}, "u:b")[:2])
check("selected ranks are the rank text's SHA-256", all(x["rank"] == rk("p", int(x["entry"], 16)) for x in dp["selected"]))
check("exactly the shortfalls p:b, q, q:x, s", sorted(s["stratum"] for s in sf) == ["p:b", "q", "q:x", "s"])
try: V.select({**mem, "zzz": {1}}, PIPE, T); r = False
except ValueError: r = True
check("undeclared stratum name raises", r)
try: V.select({**mem, "s": {0x3000}, "p:a": {first[0], 0x9999}}, PIPE, T); r = False
except ValueError: r = True
check("sub-stratum member outside its parent raises", r)

# --- register under the same rule, real table
R = set(range(0x10000, 0x10000 + 300)); orr = order(R, "register")
regs = {"register": R}
for k, reg in enumerate(("eax", "ebx", "edx", "esi", "edi")):
    regs[f"register:{reg}"] = set(orr[k * 60:(k + 1) * 60]) if reg != "edi" else set(orr[250:253])
dr, sr = V.select(regs, PIPE)
g = dr["register"]
check("register: first 100 under `register`", entries(g["selected"]) == orr[:100])
exp = []
for k, reg in enumerate(("eax", "ebx", "edx", "esi", "edi")):
    sp = regs[f"register:{reg}"]; among = len(sp & set(orr[:100]))
    exp.append((reg, among, min(len(sp) - among, max(0, 15 - among))))
check("register sub-strata topped up to 15 from their own rank (none for 60-member eax / ebx whose first 100 hold >= 15)",
      [(s["name"][9:], s["members_among_selected"], len(s["added"])) for s in g["sub_strata"]] == exp)
check("register:edi with 3 members: shortfall for disposition, no synthetic record",
      any(s["stratum"] == "register:edi" and s["actual_size"] == 3 and s["counted"] == 3 for s in sr))
check("no undrawn strata: every table stratum in the draw", list(dr) == [t[0] for t in V.TABLE])

# --- SEL1, SEL3 (HISTORY.md line 970 (vi), step (2c); expected outcomes from Fable's case table, `basis` Fable-derived)
def sel1_ok(dw, mm):
    for name, d in dw.items():
        sel = entries(d["selected"])
        for s in d["sub_strata"]:
            e = s["members_among_selected_entries"]; sp = set(mm.get(s["name"], ()))
            if entries(e) != [f for f in sel if f in sp] or len(e) != s["members_among_selected"]: return False
            if any(x not in d["selected"] for x in e): return False      # the parent's entries as in `selected` (entry and parent rank)
    return True
check("SEL1 members_among_selected_entries = the parent's first N in the sub-stratum, in the order of `selected`; length = members_among_selected (synthetic table)",
      sel1_ok(draw, mem) and sel1_ok(d2, mem2))
check("SEL1 the same on the real table (register sub-strata)", sel1_ok(dr, regs))
check("SEL1 p:a lists exactly first[0]; u:b lists none; u:a lists ou[0], ou[1]",
      entries(sa["members_among_selected_entries"]) == [first[0]] and draw["u"]["sub_strata"][1]["members_among_selected_entries"] == []
      and entries(draw["u"]["sub_strata"][0]["members_among_selected_entries"]) == [x for x in entries(draw["u"]["selected"]) if x in set(ou[:2])])
def keys_of(o, out=None):
    out = set() if out is None else out
    if isinstance(o, dict):
        for k, v in o.items(): out.add(k); keys_of(v, out)
    elif isinstance(o, list):
        for v in o: keys_of(v, out)
    return out
ks = keys_of([draw, sf, d2, sf2, dr, sr])
check("SEL3 the draw holds no closure, path or credit key", not any(w in k.lower() for k in ks for w in ("closure", "path", "credit")))
# --- SEL3' (HISTORY.md line 1002 (ii) and (vi), step 7b; supersedes SEL3; Fable-derived): no key of the ten names at any
# depth; call_on_path / call_since_copy inside p2_unproven_call_data are the P2 block and are allowed by name
SEL3P_FORBIDDEN = {"closure", "closure_of", "path", "barred_dependency_path", "dependency_path", "transfers", "fall_throughs",
                   "via", "credit", "credited"}
SEL3P_ALLOWED_IN_P2 = {"call_on_path", "call_since_copy"}
def sel3p_bad(o, in_p2=False, where="$"):
    """every forbidden key of a draw record, with its place; a call_on_path / call_since_copy outside the P2 block is
    reported too (allowed by name only inside p2_unproven_call_data)"""
    bad = []
    if isinstance(o, dict):
        for k, v in o.items():
            if k in SEL3P_FORBIDDEN or (k in SEL3P_ALLOWED_IN_P2 and not in_p2): bad.append(f"{where}.{k}")
            bad += sel3p_bad(v, in_p2 or k == "p2_unproven_call_data", f"{where}.{k}")
    elif isinstance(o, list):
        for n, v in enumerate(o): bad += sel3p_bad(v, in_p2, f"{where}[{n}]")
    return bad
p2x = V.p2_entries({0x10: [V.UNPROVEN], 0x20: ["other"]},
                   {"negthis": {"0x10": {"candidates": [{"a": 0x11, "base": "ecx", "call_on_path": True, "call_since_copy": False,
                                                          "reasons": [V.UNPROVEN]}]}}})
p2_rec = {"strata": draw, "shortfalls": sf, "p2_unproven_call_data": p2x}
neg1 = {"strata": draw, "p2_unproven_call_data": p2x, "x": [{"barred_dependency_path": {}}]}
neg2 = {"p2_unproven_call_data": p2x, "y": {"call_on_path": True}}
check("SEL3' synthetic draws and a draw with a P2 block (call_on_path / call_since_copy inside it): no forbidden key",
      sel3p_bad([draw, sf, d2, sf2, dr, sr]) == [] and sel3p_bad(p2_rec) == [] and p2x == {"0x10": [{"a": "0x11", "base": "ecx", "call_on_path": True, "call_since_copy": False}]})
check("SEL3' a key barred_dependency_path at depth is found; call_on_path outside the P2 block is found; inside it is allowed",
      sel3p_bad(neg1) == ["$.x[0].barred_dependency_path"] and sel3p_bad(neg2) == ["$.y.call_on_path"])
import glob as _glob, json
full = [p for p in sorted(_glob.glob(r"C:\TSW_Analysis\Ledger\r137_validation_draw_*.json"))
        if "p2_unproven_call_data" in json.load(open(p, encoding="utf-8"))]
if full:
    check(f"SEL3' the newest full draw record ({os.path.basename(full[-1])}, read-only): no forbidden key",
          sel3p_bad(json.load(open(full[-1], encoding="utf-8"))) == [])
else:
    print("NOTE SEL3': no full draw record (one holding p2_unproven_call_data) exists and main() needs the game image: "
          "stated; the case is run on the designated draw before check 4 (HISTORY.md line 1002 (ii))")
print(f"{ok}/{n} OK")
sys.exit(0 if ok == n else 1)
