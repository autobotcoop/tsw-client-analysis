"""S3.12 FWAIT representation difference (Rev 1.37 step 3 text, amendment 14; ruling 2026-11-15 on the step 5b paper,
Q3; drafting note n13, the assistant's reading). Used by comparisons only (next_batch\\a14_export.py, the closure / R4
export comparison; xfer_fixture_check.py, the cross-side comparison of the control-transfer fixture). Neither export
is changed and neither implementation imitates the other's decoder.

Only these byte-span forms: 9B D9 /7 (FWAIT + FNSTCW m16, ModRM mod != 3), 9B DD /7 (FWAIT + FNSTSW m16, mod != 3),
9B DF E0 (FWAIT + FNSTSW AX). A Ghidra (verifier) instruction at A with the span bytes is matched against the tool's
(Capstone) WAIT at A plus the unprefixed instruction at A+1 when: same span start / end / bytes; all three
NOT_A_CONTROL_TRANSFER with one FALL_THROUGH successor (the WAIT's to A+1; the inner instruction's and the verifier's
out of the span, at the span end, to the same address); none a stack form of S3.11 (fixed opcodes, never one); no other
tool instruction has A+1 as a successor (n13 (3): a transfer to the inner address stays a failure). Then the pair is
compared as one instruction at A with the span bytes and the inner instruction's successors, and A+1 is dropped from
the tool's entry-reachable list. Instructions are export records: address / successor addresses as hex text, bytes
as lowercase hex."""
import collections


def fwait_form(inner_hex):
    """The S3.12 form of the unprefixed instruction's bytes, or None: D9 /7 m16, DD /7 m16, DF E0."""
    b = bytes.fromhex(inner_hex)
    if len(b) < 2: return None
    mod, reg = b[1] >> 6, (b[1] >> 3) & 7
    if b[0] == 0xD9 and reg == 7 and mod != 3: return "9B D9 /7 FNSTCW m16"
    if b[0] == 0xDD and reg == 7 and mod != 3: return "9B DD /7 FNSTSW m16"
    if b[0] == 0xDF and b[1] == 0xE0 and len(b) == 2: return "9B DF /4 FNSTSW AX"
    return None


def _ft_only(i, to=None):
    s = i["successors"]
    return (i["canonical_control_transfer_classification"] == "NOT_A_CONTROL_TRANSFER" and len(s) == 1
            and s[0]["successor_kind"] == "FALL_THROUGH" and (to is None or s[0]["successor_instruction_address"] == to))


def fwait_normalize(ti, vi, treach):
    """(tool instructions, tool entry-reachable list, uses, refused) with every S3.12 pair merged; vi untouched."""
    vat = {i["address"]: i for i in vi}
    into = collections.defaultdict(set)
    for i in ti:
        for e in i["successors"]:
            if e["successor_instruction_address"] is not None: into[e["successor_instruction_address"]].add(i["address"])
    out, uses, refused, drop, k = [], [], [], set(), 0
    while k < len(ti):
        i = ti[k]; j = ti[k + 1] if k + 1 < len(ti) else None
        if i["bytes"] == "9b" and j is not None and int(j["address"], 16) == int(i["address"], 16) + 1 and fwait_form(j["bytes"]):
            form, v, why = fwait_form(j["bytes"]), vat.get(i["address"]), None
            span = "9b" + j["bytes"]
            if v is None or v["bytes"] != span: why = "verifier has no instruction with the span bytes at the span start"
            elif not _ft_only(i, j["address"]): why = "tool WAIT not a lone fall-through into the inner instruction"
            elif not _ft_only(j): why = "tool inner instruction not a lone fall-through"
            elif not _ft_only(v, j["successors"][0]["successor_instruction_address"]): why = "verifier instruction not a lone fall-through to the same address"
            elif j["successors"][0]["successor_instruction_address"] != f"{int(i['address'], 16) + len(span) // 2:#x}":
                why = "fall-through not at the span end"
            elif into[j["address"]] - {i["address"]}: why = "transfer to the inner address (n13 (3))"
            if why is None:
                out.append({"address": i["address"], "bytes": span, "canonical_control_transfer_classification": "NOT_A_CONTROL_TRANSFER",
                            "successors": j["successors"]})
                uses.append({"address": i["address"], "form": form, "bytes": span}); drop.add(j["address"]); k += 2; continue
            refused.append({"address": i["address"], "form": form, "reason": why})
        out.append(i); k += 1
    return out, [a for a in treach if a not in drop], uses, refused
