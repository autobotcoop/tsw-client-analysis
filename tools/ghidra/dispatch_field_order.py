"""READ_ONLY: the order in which every server-to-client dispatcher reads its fields, from the disassembly.

Generated dispatchers ("<X>InterfaceDispatch_t::Dispatch<Msg>") read one field, then check the stream's bad flag;
when it is set they log "...stream bad after '<field>'!". Every such error block starts by testing the log-enabled
flag: `cmp byte ptr [0x1ac80e3], 0` (or against a byte register the function keeps at zero). So:
  1. a conditional jump either of whose successors (after up to two unconditional jmps) starts such an error block is
     the check of one field;
  2. walking that error block (falling through conditional jumps, following jmp, stopping at ret or after 60
     instructions) reaches the push of exactly one dispatch string, which names the field;
  3. the fields sorted by the address of their check give the read order.
No decompiler output is used, so Ghidra's if/else layout (innermost-first nesting) cannot reorder anything.

Writes protocol/dispatch_field_order.json: {interface: {message: {"function": hex, "order": [...],
"complete": bool}}}, where complete = every field string the function references was placed.
Cross-checks printed every run (they are the method's standing validation):
  - the decoder's field names (tools/rpc_args.dispatcher_layout, read order) against this order;
  - the hand-written decoder overrides (tools/rpc_args.OVERRIDES) whose keys are the dispatcher's field names.
Usage: python -I tools/ghidra/dispatch_field_order.py                  (write the table, print the cross-checks)
       python -I tools/ghidra/dispatch_field_order.py --apply-catalog  (reorder only the "fields" lists in
                                                                        protocol/rpc_catalog.json from the table)
"""
import os, re, sys, json, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.dirname(HERE))
import sop_gates as S

ERR = re.compile(r"byte ptr \[0x1ac80e3\], (0|[abcd][lh])")
OUT = S.P("protocol", "dispatch_field_order.json")


def _cstr(ctx, va):
    img, B = ctx["img"], ctx["B"]; o = va - B
    if not (0 <= o < len(img)): return None
    e = img.find(b"\0", o, o + 400)
    return img[o:e].decode("latin-1") if e > 0 else None


def read_order(ctx, f):
    """(order, unplaced fields) for dispatcher function f."""
    srt = sorted(S.instructions(ctx, f), key=lambda i: i.address)
    pos = {i.address: k for k, i in enumerate(srt)}
    sref = {}
    for i in srt:
        for v in re.findall(r"0x[0-9a-f]{6,8}", i.op_str):
            s = _cstr(ctx, int(v, 16))
            m = S.DISPATCH_RE.match(s) if s else None
            if m: sref[i.address] = m.group(3)

    def thru(s):
        for _ in range(2):
            if s in pos and srt[pos[s]].mnemonic == "jmp":
                try: s = int(srt[pos[s]].op_str, 16)
                except ValueError: return None
        return s

    first = {}
    for n, i in enumerate(srt):
        if not i.mnemonic.startswith("j") or i.mnemonic == "jmp": continue
        try: tgt = int(i.op_str, 16)
        except ValueError: continue
        succ = [s for s in (thru(tgt), thru(srt[n + 1].address) if n + 1 < len(srt) else None) if s in pos]
        err = [s for s in succ if srt[pos[s]].mnemonic == "cmp" and ERR.fullmatch(srt[pos[s]].op_str)]
        if len(err) != 1: continue
        k, seen, hit = pos[err[0]], 0, None
        while k < len(srt) and seen < 60:
            x = srt[k]; seen += 1
            if x.address in sref: hit = sref[x.address]; break
            if x.mnemonic.startswith("ret"): break
            if x.mnemonic == "jmp":
                try: t2 = int(x.op_str, 16)
                except ValueError: break
                if t2 not in pos: break
                k = pos[t2]; continue
            k += 1
        if hit and hit not in first: first[hit] = i.address
    order = [x for x, _ in sorted(first.items(), key=lambda kv: kv[1])]
    return order, sorted(set(sref.values()) - set(order))


def main():
    ctx = S.context(); ix = S._dispatch_index(ctx)
    table = collections.defaultdict(dict); counts = collections.Counter()
    for (cls, meth), fns in sorted(ix.items()):
        iface = cls[:-2]
        for f in sorted(fns):
            order, unplaced = read_order(ctx, f)
            table[iface][meth] = {"function": f"{f:#x}", "order": order, "complete": not unplaced}
            counts["complete" if not unplaced else "incomplete"] += 1
    json.dump(table, open(OUT, "w", encoding="utf-8"), indent=1, sort_keys=True)
    print(f"dispatchers: {dict(counts)} -> {OUT}")

    # standing validation 1: catalog field order (text order of the decompiled code) - informational
    cat = ctx["_rpc_cat"]["server_to_client"]; cc = collections.Counter()
    for iface, ms in table.items():
        for meth, e in ms.items():
            cf = (cat.get(iface, {}).get(meth) or {}).get("fields") or []
            if not e["complete"] or len(e["order"]) < 2: continue
            cc["same" if cf == e["order"] else "reversed" if cf == e["order"][::-1] else "other"] += 1
    print(f"catalog field order vs code (multi-field, complete): {dict(cc)}")

    # standing validation 2 and 3: the decoder
    import rpc_args as R
    dc = collections.Counter(); bad = []
    for iface, ms in sorted(table.items()):
        for meth, e in sorted(ms.items()):
            if not e["complete"] or len(e["order"]) < 2: continue
            full = iface.replace("Dispatch", "") + "." + meth
            if full in R.OVERRIDES: continue
            lay, _ = R.dispatcher_layout(e["function"])
            named = [n for n, k in (lay or []) if not n.startswith("arg")]
            if not named: dc["decoder leaves fields unnamed"] += 1
            elif named == e["order"]: dc["agree"] += 1
            else: dc["DIFFER"] += 1; bad.append((full, e["order"], named))
    print(f"decoder names vs code: {dict(dc)}")
    for b in bad: print("   DIFFER", *b)
    oc = collections.Counter(); obad = []
    for full, fn in R.OVERRIDES.items():
        iface_s, meth = full.rsplit(".", 1)
        e = table.get(iface_s + "Dispatch", {}).get(meth)
        if not e or not e["complete"]: continue
        keys = re.findall(r'"(\w+)":', _lambda_src(R, full))
        used = list(dict.fromkeys(k for k in keys if k in e["order"]))
        if not used: oc["override uses other names"] += 1
        elif used == [x for x in e["order"] if x in used]: oc["agree"] += 1
        else: oc["DIFFER"] += 1; obad.append((full, e["order"], used))
    print(f"decoder overrides vs code: {dict(oc)}")
    for b in obad: print("   DIFFER", *b)


def apply_catalog():
    """Reorder only the dispatcher "fields" lists in protocol/rpc_catalog.json to the disassembly order (entries whose
    order is complete and has the same field set); every other key and value is left as it is. Marks each multi-field
    entry with "field_order": "disassembly" or "decompiler text". Prints what changed."""
    cp = S.P("protocol", "rpc_catalog.json")
    cat = json.load(open(cp, encoding="utf-8")); fo = json.load(open(OUT, encoding="utf-8"))
    c = collections.Counter()
    for iface, ms in cat["server_to_client"].items():
        for msg, e in ms.items():
            fl = e.get("fields") or []
            if len(fl) < 2: continue
            o = fo.get(iface, {}).get(msg)
            if o and o["complete"] and sorted(o["order"]) == sorted(fl):
                c["reordered" if fl != o["order"] else "already in code order"] += 1
                e["fields"] = list(o["order"]); e["field_order"] = "disassembly"
            else:
                c["kept decompiler text order"] += 1; e["field_order"] = "decompiler text"
    json.dump(cat, open(cp, "w"), indent=1)
    print(f"rpc_catalog.json field order: {dict(c)}")


def _lambda_src(R, full):
    """Source text of one OVERRIDES entry: from its key to the next top-level entry or comment."""
    src = open(R.__file__, encoding="utf-8").read()
    i = src.index(f'"{full}":')
    j = len(src)
    for m in re.finditer(r'\n    (#|")', src[i + 1:]):
        j = i + 1 + m.start(); break
    return src[i:j]


if __name__ == "__main__":
    if "--apply-catalog" in sys.argv: apply_catalog()
    else: main()
