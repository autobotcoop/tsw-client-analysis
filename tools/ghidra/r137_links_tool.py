"""READ_ONLY: the tool decoder's link file for the dependents record (step (5) part 5d of HISTORY.md line 970's NEXT;
r81 (c): "the tool-decoder link set"; the form is that of tools/ghidra/r137_dependents.py, side `tool`). Every
instruction comes from the description tool's own decoder (desc_flow.decode) over the bodies of the function list, as in
next_batch\\a6b_full_measure.py. The project is not opened.

Kinds from the tool's canonical class (S3.10 / S3.11): DIRECT_CALL, NEAR_INDIRECT_CALL -> call; DIRECT_JUMP -> jump;
CONDITIONAL_DIRECT_JUMP, LOOP_FAMILY_DIRECT_JUMP, JECXZ_DIRECT_JUMP -> cond; NEAR_INDIRECT_JUMP, NEAR_RET,
NEAR_RET_WITH_CLEANUP, TRAP -> nofall; UNCLASSIFIED_CONTROL_TRANSFER and NOT_A_CONTROL_TRANSFER -> fall (cast (c10)
names three classes that do not fall through: an unconditional jump, a return, a trap; an unclassified transfer is
none of them: the harder side, a note for Fable). Another class -> STOP.
Rows: every instruction with a direct target (call / jump / cond), and every instruction that falls through whose next
address (a + length; the tool records no other) lies outside its function's body and inside the body of another
function where one of the two is barred (DEP10's rule, applied to the tool side). No other row.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_links_tool.py --function-list <fl> --bar-list <appendix>
        --oob <r137_oob_starts json> [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r137_links_tool_<UTC>.json (never overwrites)."""
import os, sys, json, hashlib, argparse, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r137_bar
from r137_dependents import Bodies, function_list_sha256, TRANSFER, FALLS

KIND = {"DIRECT_CALL": "call", "NEAR_INDIRECT_CALL": "call", "DIRECT_JUMP": "jump", "CONDITIONAL_DIRECT_JUMP": "cond",
        "LOOP_FAMILY_DIRECT_JUMP": "cond", "JECXZ_DIRECT_JUMP": "cond", "NEAR_INDIRECT_JUMP": "nofall", "NEAR_RET": "nofall",
        "NEAR_RET_WITH_CLEANUP": "nofall", "TRAP": "nofall", "UNCLASSIFIED_CONTROL_TRANSFER": "fall", "NOT_A_CONTROL_TRANSFER": "fall"}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def link_rows(F, ctx, body, barred):
    """[[function, instruction, length, kind, targets, None]] for every function of body (ascending)."""
    Bd = Bodies(body); rows = []
    for f in sorted(body):
        for i in F.decode(ctx, f):
            kind = KIND.get(i.xc)
            if kind is None: raise SystemExit(f"[STOP] links (tool): class {i.xc!r} at {i.a:#x} has no kind")
            targets = [i.target] if kind in TRANSFER and i.target is not None else []
            keep = bool(targets)
            if not keep and kind in FALLS:
                t = i.a + i.size
                keep = not Bd.inbody(f, t) and any(f in barred or g in barred for g in Bd.owners(t) - {f})
            if keep: rows.append([f, i.a, i.size, kind, targets, None])
    return rows


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list", "--oob"): ap.add_argument(k, required=True)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions"); a = ap.parse_args()
    import sop_gates as S, desc_flow as F
    fl = json.load(open(a.function_list, encoding="utf-8"))["functions"]
    proj = {int(x["entry"], 16): x for x in fl if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    bar = r137_bar.load(a.bar_list, a.function_list, formal)
    ctx = S.context()
    ctx["body"] = body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x.get("body")}
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe")); F.add_oob_starts(ctx, a.oob, S.LOCKED_SHA256)
    rows = link_rows(F, ctx, body, set(bar.addresses))
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"artifact": "r137_links", "side": "tool", "utc": utc, "function_list": os.path.basename(a.function_list),
           "function_list_sha256": function_list_sha256(body), "function_list_file_sha256": sha(a.function_list),
           "bar_list_sha256": bar.sha256, "producer_sha256": sha(os.path.abspath(__file__)),
           "decoder": "desc_flow.py " + sha(F.__file__), "exe_sha256": S.LOCKED_SHA256, "oob_file_sha256": sha(a.oob),
           "functions": len(body), "rows_count": len(rows), "rows": rows}
    p = os.path.join(a.out_dir, f"r137_links_tool_{utc}.json")
    if os.path.exists(p): raise SystemExit(f"[STOP] {p} exists")
    json.dump(out, open(p, "w", encoding="utf-8"), separators=(",", ":"))
    print(f"tool links: {len(body)} functions, {len(rows)} rows"); print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
