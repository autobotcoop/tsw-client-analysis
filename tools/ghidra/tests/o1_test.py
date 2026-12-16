"""O1 test (read-only; batch B-5; Part A implementation ruling r35, Fable's CASE TABLE O1): `and esp, -2^k` begins a
bounded child epoch only from a known position in the entry-rooted model; at an unknown position it is an unknown esp
change (DRAFT 0db44f26 lines 687, 720-726, 2416-2421). Two-sided, the pattern of the 3c suites: the tool (desc_flow) on
hand-assembled bytes, the verifier (r137_verify) on hand-built instruction records of the same code; expected results by
hand from the text, never from either implementation; the verifier is not changed and must pass every case.

Judged on each side's own state immediately after the `and` (an instrumentation-only replay: the tool's blocks replayed
from their fixed-point in-states with an unchanged desc_flow.Machine; the verifier's fixed-point out-state): "child of E"
(a bounded child epoch whose parent is the entry epoch), "child of child", or "root" (an unknown esp change: an epoch
with no parent). O1-6 / O1-7 also judge the tool's event strata (r137_strata.events), and every case compares the two
sides' callee summaries (preservation, cleanup, status, primary and contributing reasons) cross-side only.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\o1_test.py"""
import sys, re
HERE = __import__("pathlib").Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE))
import desc_flow as F, r137_verify as V, r137_strata as R
import vfake; vfake.install(V)

B, G = 0x1000, 0x1100
STATUS = {True: "MAY_RETURN", False: "PROVEN_NO_NORMAL_RETURN", None: "UNKNOWN"}
# (name, bytes as (hex, verifier text) per instruction, index of the judged `and`, expected kind, extra checks)
FRAME = [("55", "PUSH EBP"), ("8bec", "MOV EBP, ESP")]
RESTORE = [("8be5", "MOV ESP, EBP"), ("5d", "POP EBP"), ("c3", "RET")]
AL16, AL32, UNK = ("83e4f0", "AND ESP, 0xfffffff0"), ("83e4e0", "AND ESP, 0xffffffe0"), ("83e4f3", "AND ESP, 0xfffffff3")


def call_at(off):
    return ("e8" + (G - (B + off + 5)).to_bytes(4, "little", signed=True).hex(), f"CALL 0x{G:08x}")


CASES = [
    ("O1-1 push ebp; mov ebp,esp; and esp,-16: a child epoch of the entry epoch (lines 160-161; DRAFT 687)",
     FRAME + [AL16] + RESTORE, 2, "child of E"),
    ("O1-2 the same, then sub esp,8; and esp,-32: a child of that child (known position) (160-161)",
     FRAME + [AL16, ("83ec08", "SUB ESP, 0x8"), AL32] + RESTORE, 4, "child of child"),
    ("O1-3 and esp,0xfffffff3 (unknown change); push esi; and esp,-16: an unknown esp change, a new root (163; DRAFT 722-726)",
     FRAME + [UNK, ("56", "PUSH ESI"), AL16] + RESTORE, 4, "root"),
    ("O1-4 mov esp,eax (no proven position); and esp,-16: a new root (163)",
     FRAME + [("8be0", "MOV ESP, EAX"), AL16] + RESTORE, 3, "root"),
    ("O1-5 a merge of unequal positions, then and esp,-16: a new root (163; DRAFT 720-721)",
     FRAME + [("85c0", "TEST EAX, EAX"), ("7401", "JZ +1"), ("50", "PUSH EAX"), AL16] + RESTORE, 5, "root"),
    ("O1-6 as O1-3, then a call: the and begins a root, the call is no call_removed_slots:in_child_epoch event (163)",
     FRAME + [UNK, ("56", "PUSH ESI"), AL16, None] + RESTORE, 4, "root"),
    ("O1-7 after an unknown change: mov ebp,esp; and esp,-16; push eax; mov esp,ebp: the and begins a root; no "
     "child_epoch:return_through_ebp, no leave_stack_region:bounded_alignment (163)",
     FRAME + [UNK, ("8bec", "MOV EBP, ESP"), AL16, ("50", "PUSH EAX"), ("8be5", "MOV ESP, EBP"), ("5d", "POP EBP"), ("c3", "RET")],
     4, "root"),
]


def lay(seq):
    """Byte offsets per instruction; the call placeholder (None) becomes a call to G at its offset; the JZ +1 skips
    one instruction (its verifier target is the instruction after the next)."""
    out, off = [], 0
    for x in seq:
        if x is None: x = call_at(off)
        out.append((off, x[0], x[1])); off += len(bytes.fromhex(x[0]))
    return out


def tool_side(seq, k_and):
    code = lay(seq); hx = "".join(h for _, h, _ in code); img = bytes.fromhex(hx)
    ctx = {"img": bytearray(img) + bytearray(b"\xcc" * (G - B - len(img))) + bytearray(b"\xc3"), "B": B,
           "body": {B: [(B, B + len(img) - 1)], G: [(G, G)]}}
    S = F.Summaries(ctx, [B, G]); ins = F.decode(ctx, B)
    nr = lambda t: (S.get(t) or {}).get("returns") is False
    IN, OUT, (starts, succ, preds, bend), E, reach = F.run(ins, "summary", S.get, {r: ("in", r) for r in F.SAVED}, None, nr)
    a_and = B + code[k_and][0]; m = F.Machine(ins, "summary", S.get, E); after = None
    for b in starts:
        if b not in reach: continue
        cur = IN[b].copy()
        for k in range(b, bend[b] + 1):
            m.step(cur, ins[k])
            if ins[k].a == a_and: after = cur.pos
    kind = None
    if after is not None:
        par = E.info.get(after[0])
        kind = "root" if par is None else ("child of E" if par[0] == "E" else
                                           "child of child" if E.info.get(par[0]) is not None and E.info[par[0]][0] == "E" else "child of other")
    s = S.get(B)
    summ = {"pres": tuple(bool(s["pres"][r]) for r in F.SAVED), "cleanup": s["cleanup"], "status": STATUS[s["returns"]],
            "primary": s.get("reason"), "contributing": sorted(s.get("contributing_reasons") or [])}
    raw = lambda x, n: bytes(ctx["img"][x - B:x - B + n])
    ev = R.events(F.decode(ctx, B), S, {"ecx": "this"}, True, raw) or {}
    return kind, summ, ev, code


def verifier_side(seq, k_and):
    code = lay(seq); idx = {}
    recs = []
    for k, (off, h, t) in enumerate(code):
        recs.append({"a": B + k, "text": t}); idx[k] = B + k
    REG = {"EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP"}
    ins = []
    for k, r in enumerate(recs):
        t = r["text"]; m, _, rest = t.partition(" "); ops = [o.strip() for o in rest.split(",")] if rest else []
        rin, rout, rt, ft, fl = [], [], [], "FALL_THROUGH", []
        if m in ("PUSH", "POP", "RET", "CALL"): rin.append("ESP"); rout.append("ESP")
        if m == "PUSH": rin += [o for o in ops if o in REG]; rt = ["READ"]
        elif m == "POP": rout += [o for o in ops if o in REG]; rt = ["WRITE"]
        elif m == "MOV": rt = ["WRITE", "READ"]; rout.append(ops[0]); rin.append(ops[1])
        elif m in ("SUB", "AND"): rt = ["READ_WRITE", "DATA"]; rin.append(ops[0]); rout.append(ops[0])
        elif m == "TEST": rt = ["READ", "READ"]; rin += ops
        elif m == "CALL": rt = ["READ"]; rout += ["EAX", "ECX", "EDX"]; ops = [f"0x{0x2000:08x}"]
        elif m == "JZ": ft = "CONDITIONAL_JUMP"; fl = [B + k + 2]; ops = [f"0x{B + k + 2:08x}"]; m = "JZ"
        elif m == "RET": ft = "TERMINATOR"
        ins.append({"a": B + k, "n": 1, "m": m, "t": t, "ops": ops, "rt": rt, "in": rin, "out": rout, "ft": ft, "fl": fl})
    fn = V.Fn(B, {"ins": ins, "body": [[B, B + len(ins) - 1]]})
    callee = V.Fn(0x2000, {"ins": [{"a": 0x2000, "n": 1, "m": "RET", "t": "RET", "ops": [], "rt": [], "in": ["ESP"], "out": ["ESP"],
                                     "ft": "TERMINATOR", "fl": []}], "body": [[0x2000, 0x2000]]})
    fns = {B: fn, 0x2000: callee}; S = V.Summaries(fns, set(fns))
    tr = V.Tracker(fn, "summary", S, {r: ("in", r) for r in V.SAVED}, set(fns))
    IN, OUT, succ = tr.run(no_return=S.returns_false)
    P = OUT[k_and].P if k_and in OUT else None
    kind = None
    if P is not None:
        e = P[0]
        if not (isinstance(e, tuple) and e[0] == "a"): kind = "root"
        else:
            par = e[2]
            kind = "child of E" if par == V.E0 else ("child of child" if isinstance(par, tuple) and par[0] == "a" and par[2] == V.E0 else "child of other")
    s = S(B)
    summ = {"pres": tuple(bool(s["pres"][r]) for r in V.SAVED), "cleanup": s["cleanup"], "status": s["normal_return_status"],
            "primary": s.get("reason"), "contributing": sorted(s.get("contributing_reasons") or [])}
    return kind, summ


def main():
  T = []
  for name, seq, k_and, want in CASES:
      tk, ts, ev, code = tool_side(seq, k_and)
      vk, vs = verifier_side(seq, k_and)
      T.append((f"{name} -- tool", tk == want, tk))
      T.append((f"{name} -- verifier", vk == want, vk))
      T.append((f"{name} -- summaries equal cross-side", ts == vs, (ts, vs)))
      if name.startswith("O1-6"):
          a_call = B + code[k_and + 1][0]
          T.append((f"{name} -- tool: no in_child_epoch event at the call", a_call not in ev.get("call_removed_slots:in_child_epoch", []), ev.get("call_removed_slots:in_child_epoch")))
      if name.startswith("O1-7"):
          a_restore = B + code[k_and + 2][0]
          T.append((f"{name} -- tool: no return_through_ebp / bounded_alignment at mov esp,ebp",
                    a_restore not in ev.get("child_epoch:return_through_ebp", []) and a_restore not in ev.get("leave_stack_region:bounded_alignment", []),
                    (ev.get("child_epoch:return_through_ebp"), ev.get("leave_stack_region:bounded_alignment"))))
  ok = sum(1 for _, v, _ in T if v)
  for n, v, got in T: print(("OK   " if v else "FAIL ") + n + ("" if v else f"  -> {got}"))
  print(f"{ok}/{len(T)} OK")
  sys.exit(0 if ok == len(T) else 1)


if __name__ == "__main__":
    main()
