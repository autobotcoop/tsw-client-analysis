"""READ_ONLY (opus-derived; the user's "Option 1": does the description export leave out caller facts?).
Part 1: decodes, from the exe's own bytes (pefile + Capstone), the instructions at the four sites that Ghidra types
  UNCONDITIONAL_CALL into 0xb91c80 / 0xb91d50 / 0xb91e20 (Ledger\\item18_trace_20261119.json): mnemonic and target.
Part 2: over a description export (descriptions_<UTC>.jsonl): records; records with callers.count == 0; of those, how
  many are the structure.tail_target of at least one other record (reached by a tail jump only, as far as the export
  counts); records with structure.tail_jump true; tail targets that are a function entry of the export.
Counts only. Usage: python -I check_tail_callers.py DESCRIPTIONS.jsonl OUT.json
"""
import hashlib
import json
import sys

import capstone
import pefile

EXE = r"C:\TSW_Analysis\ghidra_work\TheSecretWorldDX11.exe"
SITES = {"0xb91d41": "0xb91c80", "0xb91e11": "0xb91d50", "0xb91ec7": "0xb91e20", "0xb91ed8": "0xb91e20"}


def part1():
    pe = pefile.PE(EXE, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    out = {}
    for site, expected in SITES.items():
        va = int(site, 16)
        data = pe.get_data(va - base, 16)
        insn = next(md.disasm(data, va), None)
        out[site] = {"mnemonic": insn.mnemonic if insn else None, "operand": insn.op_str if insn else None,
                     "ghidra_target": expected}
    return out


def part2(path):
    records = {}
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        records[r["function"]] = r
    tail_targets = {}
    tail_jumps = 0
    for f, r in records.items():
        s = r.get("structure") or {}
        if s.get("tail_jump"):
            tail_jumps += 1
            t = s.get("tail_target")
            if t:
                tail_targets.setdefault(t, set()).add(f)
    no_callers = [f for f, r in records.items() if (r.get("callers") or {}).get("count") == 0]
    reached_by_tail_only = [f for f in no_callers if f in tail_targets]
    return {"records": len(records), "callers_count_0": len(no_callers),
            "callers_0_but_tail_target_of_another": len(reached_by_tail_only),
            "records_with_tail_jump": tail_jumps,
            "distinct_tail_targets": len(tail_targets),
            "tail_targets_that_are_export_functions": sum(1 for t in tail_targets if t in records),
            "the_three_in_reached_by_tail_only": sorted(set(SITES.values()) & set(reached_by_tail_only))}


def main():
    path, out_path = sys.argv[1:3]
    result = {"script": "tools/ghidra/check_tail_callers.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "exe_sha256_8": hashlib.sha256(open(EXE, "rb").read()).hexdigest()[:8],
              "descriptions": path, "descriptions_sha256_8": hashlib.sha256(open(path, "rb").read()).hexdigest()[:8],
              "part1_sites": part1(), "part2_export": part2(path)}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps(result["part1_sites"]))
    print(json.dumps(result["part2_export"]))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
