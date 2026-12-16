"""Receiver proofs from dynamic_cast (read-only; for vertical slices and the callgraph kind).

  python -I tools/ghidra/dyncast_hops.py [--all]

Finds vtable calls whose receiver is the result of `__RTDynamicCast` (0x1108a3f) to a class C:

  cast     a direct `call 0x1108a3f` whose pushes give the target type descriptor (4th argument, pushed second);
           the descriptor's mangled name gives C
  path     every path explored from the cast keeps the proof: a block is entered only if it has exactly one way in
           (fall-through: the instruction is not a jump target; taken branch: exactly one jump targets it and the
           instruction before it is a jmp or ret, so nothing falls into it). The result (eax) may be copied to
           registers and to stack slots (`[ebp - x]` / `[esp + x]`, adjusted for pushes on the path); a slot whose
           address is taken (`lea`) is dropped; calls clobber eax/ecx/edx only
  call     `call [vt + off]` (or `mov r, [vt + off]; call r`) where vt was loaded from [result] and ecx holds the result
  dispatch C must have no subclasses in the RTTI data, so the object is exactly C and slot off/4 of C's primary
           vtable is the only possible target

Prints the proven hops into functions with Identity + Source (own Class::Method log string and own .cpp); with
--all every proven hop.
"""
import os, re, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

RTDC = 0x1108a3f
CLOBBER = ("eax", "ecx", "edx")
MAX_STEPS = 120


def class_of_td(ctx, td):
    m = ctx["rn"].td_name(td)
    return ctx["rn"].demangle(m) if m else None


def norm_slot(op, esp_delta):
    """Canonical name of a stack slot operand, or None."""
    m = re.fullmatch(r"dword ptr \[ebp ([+-]) (0x[0-9a-f]+|\d+)\]", op)
    if m: return f"ebp{m.group(1)}{int(m.group(2), 0)}"
    m = re.fullmatch(r"dword ptr \[esp(?: \+ (0x[0-9a-f]+|\d+))?\]", op)
    if m: return f"esp@{int(m.group(1) or '0', 0) - 4 * esp_delta}"
    return None


def explore(ins, k0, targets, single_entry, pos):
    """Paths from the instruction after the cast. Returns ([(vtable offset, call site)], failure reasons)."""
    found, why, seen = [], set(), set()
    stack = [(k0 + 1, frozenset({"eax"}), frozenset(), (), 0, 0)]   # index, res, vt, loaded, esp delta, steps
    while stack:
        k, res, vt, loaded, dsp, steps = stack.pop()
        res, vt, loaded = set(res), set(vt), dict(loaded)
        first = True
        while True:
            if k >= len(ins) or steps > MAX_STEPS: why.add("budget"); break
            j = ins[k]; steps += 1
            key = (k, frozenset(res), frozenset(vt))
            if key in seen: break
            seen.add(key)
            if j.address in targets and not (first and j.address in single_entry): why.add("join"); break
            first = False
            m, ops = j.mnemonic, [x.strip() for x in j.op_str.split(",")]
            if m in ("ret", "retn"): why.add("returns"); break
            if m == "jmp":
                t = int(j.op_str, 16) if j.op_str.startswith("0x") else None
                if t in single_entry and t in pos:
                    stack.append((pos[t], frozenset(res), frozenset(vt), tuple(loaded.items()), dsp, steps))
                else: why.add("jmp")
                break
            if m.startswith("j"):
                t = int(j.op_str, 16) if j.op_str.startswith("0x") else None
                if t in single_entry and t in pos:
                    stack.append((pos[t], frozenset(res), frozenset(vt), tuple(loaded.items()), dsp, steps))
                k += 1; continue
            if m == "call":
                mm = re.fullmatch(r"dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+))?\]", j.op_str)
                off = None
                if mm and mm.group(1) in vt: off = int(mm.group(2) or "0", 16)
                elif j.op_str in loaded: off = loaded[j.op_str]
                if off is not None:
                    if "ecx" in res: found.append((off, j.address))
                    else: why.add("ecx not the result")
                    break
                res -= set(CLOBBER); vt -= set(CLOBBER)
                for r in CLOBBER: loaded.pop(r, None)
                k += 1; continue
            if m == "push": dsp += 1
            elif m == "pop":
                res.discard(ops[0]); vt.discard(ops[0]); loaded.pop(ops[0], None); dsp -= 1
            elif m in ("add", "sub") and ops[0] == "esp" and len(ops) == 2 and re.fullmatch(r"0x[0-9a-f]+|\d+", ops[1]):
                dsp += (-1 if m == "add" else 1) * int(ops[1], 0) // 4
            elif m == "lea" and len(ops) == 2:
                sl = norm_slot("dword ptr " + ops[1], dsp)
                if sl: res.discard(sl)                        # address taken: the slot may change behind our back
                res.discard(ops[0]); vt.discard(ops[0]); loaded.pop(ops[0], None)
            elif m == "mov" and len(ops) == 2:
                d, src = ops
                dn, sn = norm_slot(d, dsp) or d, norm_slot(src, dsp) or src
                if sn in res: res.add(dn); vt.discard(dn); loaded.pop(dn, None)
                else:
                    mm = re.fullmatch(r"dword ptr \[(e[a-z]{2})\]", src)
                    mo = re.fullmatch(r"dword ptr \[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]", src)
                    res.discard(dn); vt.discard(dn); loaded.pop(dn, None)
                    if mm and mm.group(1) in res: vt.add(dn)
                    elif mo and mo.group(1) in vt: loaded[dn] = int(mo.group(2), 16)
            elif ops and ops[0] and m not in ("test", "cmp"):
                dn = norm_slot(ops[0], dsp) or ops[0]
                res.discard(dn); vt.discard(dn); loaded.pop(dn, None)
            k += 1
    return found, why


def scan(ctx):
    rn = ctx["rn"]
    derived = collections.defaultdict(set)
    for c, bs in rn.bases.items():
        for b in bs:
            if b != c: derived[b].add(c)
    hops, fails = [], collections.Counter()
    by_fn = collections.defaultdict(list)
    for s, kind in S.call_index(ctx).get(RTDC, []):
        f = S.containing(ctx, s) if kind == "call" else None
        if f: by_fn[f].append(s)
    for f, ss in by_fn.items():
        ins = S.instructions(ctx, f)
        pos = {i.address: n for n, i in enumerate(ins)}
        refs = collections.Counter(int(i.op_str, 16) for i in ins
                                   if (i.mnemonic.startswith("j") or i.mnemonic.startswith("loop")) and i.op_str.startswith("0x"))
        targets = set(refs)
        single_entry = {t for t, n in refs.items() if n == 1 and t in pos and pos[t] > 0
                        and ins[pos[t] - 1].mnemonic in ("jmp", "ret", "retn")}
        for s in ss:
            k = pos.get(s)
            if k is None: fails["cast site not an instruction"] += 1; continue
            pushes = [j.op_str for j in S._arg_window(ins, k) if j.mnemonic == "push"]
            if len(pushes) < 4 or not re.fullmatch(r"0x[0-9a-f]+", pushes[-4]): fails["target type not an immediate"] += 1; continue
            cls = class_of_td(ctx, int(pushes[-4], 16))
            if not cls: fails["target type not a descriptor"] += 1; continue
            found, why = explore(ins, k, targets, single_entry, pos)
            if not found: fails["no proven vtable call (" + ",".join(sorted(why)) + ")"] += 1; continue
            if derived.get(cls): fails["target class has subclasses"] += 1; continue
            slots = rn.prim_vt.get(cls, [])
            for off, site in found:
                if off // 4 >= len(slots): fails["slot outside the vtable"] += 1; continue
                hops.append({"caller": f, "cast": s, "call": site, "class": cls, "slot": off // 4, "target": slots[off // 4]})
    return hops, fails


def main():
    ctx = S.context()
    hops, fails = scan(ctx)
    print(f"dynamic_cast call sites: {sum(1 for _, k in S.call_index(ctx).get(RTDC, []) if k == 'call')}; "
          f"proven receiver hops: {len(hops)} into {len({h['target'] for h in hops})} functions")
    print("not proven:", dict(fails.most_common(12)))
    cand = 0
    for h in sorted(hops, key=lambda h: h["target"]):
        t = h["target"]
        lm = sorted({S.log_methods(x)[:2] for x in ctx["own"].get(t, []) if S.log_methods(x)})
        cpp = any(re.search(r"\.cpp", x, re.I) for x in ctx["own"].get(t, []))
        mark = "CANDIDATE " if lm and cpp else ""
        cand += bool(mark)
        if mark or "--all" in sys.argv:
            print(f"   {mark}{h['class']} slot {h['slot']} -> {t:#x} {lm} (cast {h['cast']:#x}, call {h['call']:#x} in {h['caller']:#x})")
    print(f"hops into functions with Identity + Source: {cand}")


if __name__ == "__main__":
    main()
