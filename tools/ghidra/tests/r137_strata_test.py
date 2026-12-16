"""Check 3 membership predicates, part 1 (read-only): r137_strata on byte-encoded functions. Expected memberships are
derived by hand from the DRAFT membership paragraph (R3f1ay 035bf5f3, "(Ruling 2026-11-15 on the step 5c-1b paper, Q1
to Q9) Membership.") and the stack-slot / epoch / leaving-a-region text, not from the predicates. Each case lists names
that must be present and names that must be absent. Function at 0x1000; callee G at 0x1100 = `ret` (preserves ebx,
esi, edi, ebp; cleanup 0). Readings r12 / r13 / r15 (Fable's decision of 2026-11-15 on R-a / R-b / R-d) are marked
where a case rests on them.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_strata_test.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D
import r137_strata as R
B, G = 0x1000, 0x1100
FRAME = "55 8b ec "


def call(at): return "e8 " + (G - (B + at + 5)).to_bytes(4, "little", signed=True).hex(" ") + " "
def at(hx): return len(bytes.fromhex(hx.replace(" ", "")))


def ctx_of(hx):
    code = bytes.fromhex(hx.replace(" ", ""))
    img = bytearray(code) + bytearray(b"\xcc" * (G - B - len(code))) + bytearray(b"\xc3")
    return {"img": img, "B": B, "body": {B: [(B, B + len(code) - 1)], G: [(G, G)]}}


def run(hx, at_entry=True, extra=None):
    ctx = ctx_of(hx); S = D.Summaries(ctx, [B, G]); ins = D.decode(ctx, B)
    raw = lambda a, n: bytes(ctx["img"][a - B:a - B + n])
    init = {"ecx": "this", **(extra or {})}
    ev = R.events(ins, S, init, at_entry, raw)
    return {k for k, v in ev.items() if v and not k.startswith("_")}


def h(*parts):
    """Concatenate hex parts; a part given as ("call",) becomes a call to G at its own offset."""
    s = ""
    for p in parts: s += call(at(s)) if p == "call" else p + " "
    return s


ESI = {"esi": ("in", "esi")}
CASES = [
    # Q8 leaving a stack region, Q5 child epoch, existing epoch_reset
    ("Q8 all six sub-strata: frame, align, temp slot, mov esp,ebp",
     h(FRAME, "83 ec 04", "89 75 fc", "83 e4 f0", "89 34 24", "8b e5", "5d c3"), True, ESI,
     {"leave_stack_region", "leave_stack_region:bounded_alignment", "leave_stack_region:temp_slot_in_aligned_area",
      "leave_stack_region:exact_restore", "leave_stack_region:slot_retained", "leave_stack_region:slot_dropped",
      "leave_stack_region:ebp_saved_value_valid", "child_epoch", "child_epoch:return_through_ebp", "epoch_reset"}, set()),
    ("Q8 negative: mov esp,ebp inside the same epoch", h(FRAME, "8b e5 5d c3"), True, None, set(),
     {"leave_stack_region", "child_epoch", "epoch_reset"}),
    ("Q8 leave from a child epoch: no temp slot, nothing dropped by the region rule", h(FRAME, "83 e4 f0 c9 c3"), True, None,
     {"leave_stack_region", "leave_stack_region:exact_restore", "leave_stack_region:bounded_alignment",
      "leave_stack_region:slot_retained", "leave_stack_region:ebp_saved_value_valid", "child_epoch:return_through_ebp"},
     {"leave_stack_region:temp_slot_in_aligned_area", "leave_stack_region:slot_dropped"}),
    ("Q8 / Q5 mov esp,r (token) is not an exact restore and no return through ebp", h("8b dc", "83 e4 f0", "8b e3", "c3"), True, None,
     {"leave_stack_region", "leave_stack_region:bounded_alignment", "child_epoch", "escape_esp"},
     {"leave_stack_region:exact_restore", "child_epoch:return_through_ebp", "escape_esp:used"}),
    ("Q8 / r15 negative: slot of an intermediate epoch of a nested alignment",
     h(FRAME, "83 e4 f0", "56", "83 e4 e0", "8b e5", "5d c3"), True, ESI,
     {"leave_stack_region", "leave_stack_region:bounded_alignment", "leave_stack_region:slot_dropped"},
     {"leave_stack_region:temp_slot_in_aligned_area"}),
    ("Q8 / r15 negative: slot pushed in an unrelated root that mov esp,ebp leaves",
     h(FRAME, "8b e0", "56", "8b e5", "5d c3"), True, ESI, {"leave_stack_region"},
     {"leave_stack_region:temp_slot_in_aligned_area", "leave_stack_region:bounded_alignment"}),
    ("Q8 / r15 positive: slot pushed in the innermost epoch of a nested alignment",
     h(FRAME, "83 e4 f0", "83 e4 e0", "56", "8b e5", "5d c3"), True, ESI,
     {"leave_stack_region", "leave_stack_region:temp_slot_in_aligned_area"}, set()),
    ("Q5 return to a more distant ancestor does not qualify", h(FRAME, "83 e4 f0", "83 e4 e0", "8b e5", "5d c3"), True, None,
     {"child_epoch", "leave_stack_region", "leave_stack_region:bounded_alignment"}, {"child_epoch:return_through_ebp"}),
    ("Q5 and esp at an unknown position begins no child epoch", h("8b e0", "83 e4 f0", "c3"), True, None, {"epoch_reset"}, {"child_epoch"}),
    # Q4 call_removed_slots
    ("Q4 a call with the incoming argument slots active", h("call", "c3"), True, None, {"call_removed_slots"},
     {"call_removed_slots:ebp_slot", "call_removed_slots:in_child_epoch"}),
    ("Q4 :ebp_slot with a frame", h(FRAME, "call", "c9 c3"), True, None, {"call_removed_slots", "call_removed_slots:ebp_slot"},
     {"call_removed_slots:in_child_epoch"}),
    ("Q4 :in_child_epoch", h(FRAME, "83 e4 f0", "call", "c9 c3"), True, None,
     {"call_removed_slots", "call_removed_slots:in_child_epoch", "call_removed_slots:ebp_slot"}, set()),
    ("Q4 negative: no active slot before the call", h("8b e0", "call", "c3"), True, None, set(), {"call_removed_slots"}),
    # Q4 ebp_slot_kept_unknown_esp
    ("Q4 ebp slot kept across mov esp,eax", h(FRAME, "8b e0", "c9 c3"), True, None, {"ebp_slot_kept_unknown_esp"}, set()),
    ("Q4 negative: no frame", h("8b e0 c3"), True, None, set(), {"ebp_slot_kept_unknown_esp"}),
    ("Q4 (Part 1) a merge of unequal positions", h(FRAME, "85 c0", "74 03", "83 ec 04", "c9 c3"), True, None,
     {"ebp_slot_kept_unknown_esp", "merge"}, set()),
    # Q6 lea esp
    ("Q6 lea esp,[esp+8]", h("8d 64 24 08 c3"), True, None, {"lea_esp_esp", "lea_esp_esp:d_nonzero"},
     {"lea_esp_esp:d_zero", "lea_esp_ebp", "lea_esp_other"}),
    ("Q6 lea esp,[esp]", h("8d 24 24 c3"), True, None, {"lea_esp_esp", "lea_esp_esp:d_zero"}, {"lea_esp_esp:d_nonzero", "lea_esp_other"}),
    ("Q6 lea esp,[ebp-8] with a frame", h(FRAME, "8d 65 f8 c3"), True, None, {"lea_esp_ebp"}, {"lea_esp_other", "lea_esp_esp"}),
    ("Q6 lea esp,[ebp-8] without a proven ebp: also other", h("8d 65 f8 c3"), True, None, {"lea_esp_ebp", "lea_esp_other"}, set()),
    ("Q6 lea esp,[eax+4]", h("8d 60 04 c3"), True, None, {"lea_esp_other"}, {"lea_esp_esp", "lea_esp_ebp"}),
    ("Q6 lea esp,[esp+eax] (index)", h("8d 24 04 c3"), True, None, {"lea_esp_other"}, {"lea_esp_esp"}),
    ("Q6 lea esp,[disp32]", h("8d 25 34 12 00 00 c3"), True, None, {"lea_esp_other"}, {"lea_esp_esp", "lea_esp_ebp"}),
    ("Q6 prefix 67", h("67 8d 24 c3"), True, None, {"lea_esp_other"}, {"lea_esp_esp", "lea_esp_ebp"}),
    ("Q6 prefix 67 with a bp base (lea esp,[bp+8]) is other only", h(FRAME, "67 8d 66 08 c3"), True, None, {"lea_esp_other"},
     {"lea_esp_esp", "lea_esp_ebp"}),
    ("Q6 lea sp is in no lea esp stratum", h("66 8d 64 24 04 c3"), True, None, set(),
     {"lea_esp_esp", "lea_esp_ebp", "lea_esp_other"}),
    ("Q1 an unreached lea esp makes no member", h("eb 04", "8d 64 24 08", "c3"), True, None, set(), {"lea_esp_esp"}),
    # Q3 escapes
    ("Q3 escape used as a memory-write base", h("8d 44 24 04", "89 08", "c3"), True, None, {"escape_esp", "escape_esp:used"}, set()),
    ("Q3 negative: the definition is killed before the write", h("8d 44 24 04", "31 c0", "89 08", "c3"), True, None,
     {"escape_esp"}, {"escape_esp:used"}),
    ("Q3 push esp then a call", h("54", "call", "c3"), True, None, {"escape_esp", "escape_esp:used"}, set()),
    ("Q3 negative: the pushed slot is popped before the call", h("54", "59", "call", "c3"), True, None,
     {"escape_esp"}, {"escape_esp:used"}),
    ("Q3 mov eax,esp; push eax; call", h("8b c4", "50", "call", "c3"), True, None, {"escape_esp", "escape_esp:used"}, set()),
    ("Q3 stored into an esp argument slot, then a call", h("8b c4", "89 44 24 04", "call", "c3"), True, None,
     {"escape_esp", "escape_esp:used"}, set()),
    ("Q3 negative: address held in ecx at a call is not passed", h("8d 4c 24 04", "call", "c3"), True, None,
     {"escape_esp"}, {"escape_esp:used"}),
    ("Q3 ebp-derived escape pushed to a call", h(FRAME, "8d 45 f8", "50", "call", "c9 c3"), True, None,
     {"escape_ebp", "escape_ebp:used"}, {"escape_esp"}),
    ("Q3 no instruction window", h("8d 44 24 04", "90 " * 12, "89 08", "c3"), True, None, {"escape_esp:used"}, set()),
    ("Q3 / r12 a call defines eax", h("8d 44 24 04", "call", "89 08", "c3"), True, None, {"escape_esp"}, {"escape_esp:used"}),
    ("Q3 / r12 a call defines esi although the callee's summary proves it preserved", h("8d 74 24 04", "call", "89 0e", "c3"),
     True, None, {"escape_esp"}, {"escape_esp:used"}),
    ("Q3 / r12 a call defines ebx although the callee's summary proves it preserved", h("8d 5c 24 04", "call", "89 0b", "c3"),
     True, None, {"escape_esp"}, {"escape_esp:used"}),
    ("Q3 / r12 control: esi escape written through without a call", h("8d 74 24 04", "90", "89 0e", "c3"), True, None,
     {"escape_esp", "escape_esp:used"}, set()),
    ("Q3 a second escape on the same path is seen", h("8d 44 24 04", "31 c0", "8d 5c 24 08", "89 0b", "c3"), True, None,
     {"escape_esp", "escape_esp:used"}, set()),
    # Q1 seed filter on the existing event strata
    ("Q1 partial write of the seed, this at entry", h("b1 01 c3"), True, None, {"partial_or_implicit_write"}, set()),
    ("Q1 partial write of the seed, no this at entry", h("b1 01 c3"), False, None, set(), {"partial_or_implicit_write"}),
    ("partial write of a live-in value counts without this at entry", h("66 8b f0 c3"), False, ESI, {"partial_or_implicit_write"}, set()),
    ("Q1 push of the seed, this at entry", h("51 c3"), True, None, {"push_store"}, set()),
    ("Q1 push of the seed, no this at entry", h("51 c3"), False, None, set(), {"push_store"}),
    ("Q1 seed kept across a call in ebx, this at entry", h("8b d9", "call", "c3"), True, None, {"kept_across_direct_call"}, set()),
    ("Q1 seed kept across a call in ebx, no this at entry", h("8b d9", "call", "c3"), False, None, set(), {"kept_across_direct_call"}),
]


def callafter(hx, offs):
    """offs: the offsets of the read addresses the record states (r13); "stop" when the predicate raises StopList."""
    ctx = ctx_of(hx); S = D.Summaries(ctx, [B, G])
    try:
        return R.call_after_livein_read(D.decode(ctx, B), S, {B + o for o in offs})
    except R.StopList:
        return "stop"


CALLAFTER = [
    ("r13 a call after a stated read of live-in esi", h("8b 06", "call", "c3"), [0], True),
    ("r13 negative: the call only before the stated read", h("call", "8b 06", "c3"), [5], False),
    ("r13 / Q1 negative: the call after the read is unreached", h("8b 06", "eb 05", "call", "c3"), [0], False),
    ("r13 negative: a call follows only a read the record does not state", h("8b 06", "call", "8b 1e", "c3"), [7], False),
    ("r13 same bytes, the earlier read stated", h("8b 06", "call", "8b 1e", "c3"), [0, 7], True),
    ("r13 no stated read", h("8b 06", "call", "c3"), [], False),
    ("r13 stop: a stated address inside an instruction", h("8b 06", "call", "c3"), [1], "stop"),
    ("r13 stop: a stated address in unreached code", h("eb 02", "8b 06", "call", "c3"), [2], "stop"),
]

SIG = [{"n": 1, "kind": "signature", "text": "reads esi (all or part) before writing it (2 qualifying reads)", "addresses": ["0x1000", "0x1007"]},
       {"n": 2, "kind": "signature", "text": "reads ebx before writing it only as a push operand (only pushed: ...); pushes: 0x1010",
        "addresses": ["0x1010"]},
       {"n": 3, "kind": "this_fields", "text": "before writing it (", "addresses": ["0x1020"]}]


def recstrata(fields, live_in, hx):
    ctx = ctx_of(hx); ins = D.decode(ctx, B)
    facts = [{"n": 1, "kind": "this_fields", "text": "", "addresses": [f"{i.a:#x}" for i in ins if i.mn == "mov"]}]
    r = {"signature": {"live_in": live_in, "stack_arg_slots": 1, "this_at_entry": True}, "this_fields": fields, "facts": facts}
    return R.record_strata(r, ins)


NP = {"only_pushed": False, "reads": [], "pushes": []}
RECORD = [
    ("Q2 eax fact enters register and register:eax", {}, {"eax": NP}, "c3", {"register", "register:eax"}, set()),
    ("Q2 negative: an ebp fact enters no register stratum", {}, {"ebp": NP}, "c3", set(), {"register", "register:ebp"}),
    ("Q2 negative: only pushed", {}, {"esi": {"only_pushed": True, "reads": [], "pushes": []}}, "c3", {"only_pushed"},
     {"register", "register:esi"}),
    # B-3 (r33, Fable's placement): record_strata gives the parent only; the sub-strata are the script's
    ("Q9 negative this: the parent only, the sub-strata are decided by r137_negthis (r33)", {"-0x8": "r", "0x4": "r"}, {},
     "8b 41 f8 8b 46 f8 c3", {"this", "negative_this_displacement"},
     {"negative_this_displacement:direct", "negative_this_displacement:copied_register"}),
    ("Q9 (Part 1) negative: only positive displacements", {"0x4": "r"}, {}, "8b 41 04 c3", {"this"},
     {"negative_this_displacement", "negative_this_displacement:direct"}),
]

bad = n = 0
def judge(name, got, present, absent):
    global bad, n
    miss, extra = present - got, absent & got
    ok = not miss and not extra; bad += not ok; n += 1
    print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   missing {sorted(miss)} unexpected {sorted(extra)}"))


for name, hx, ae, extra, present, absent in CASES: judge(name, run(hx, ae, extra), present, absent)
for name, hx, offs, want in CALLAFTER:
    got = callafter(hx, offs); n += 1; ok = got == want; bad += not ok
    print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got!r} want {want!r}"))
got = R.livein_read_addrs({"facts": SIG}); n += 1; ok = got == {0x1000, 0x1007}; bad += not ok
print(("OK   " if ok else "FAIL ") + "r13 stated reads: non-only-pushed signature facts only" + ("" if ok else f"   got {sorted(got)}"))
for name, fields, li, hx, present, absent in RECORD: judge(name, recstrata(fields, li, hx), present, absent)
print(f"{n - bad}/{n} OK")
sys.exit(1 if bad else 0)
