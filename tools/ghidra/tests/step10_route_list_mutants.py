"""Negative controls of tools\\ghidra\\step10_route_list.py (the RV and SC1 mutants of HISTORY.md line 1386 (x); the ids and descriptions Fable's,
the replacement texts Opus's) under (M1)-(M4), MR5 and MR6 (tools\\ghidra\\tests\\mutant_harness.py; the copy beside the script in tools\\ghidra).
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\step10_route_list_mutants.py [--out-dir <dir>]
Writes C:\\TSW_Analysis\\Ledger\\mutants_step10_route_list_<UTC>.json; exit 0 when the baseline holds and every mutant is caught, 1 else, 2 when
the copy path exists."""
import os, sys, argparse
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE); sys.path.insert(0, HERE); import mutant_harness as MH
TGT = os.path.join(GH, "step10_route_list.py"); TEST = os.path.join(HERE, "step10_route_list_test.py"); COPY_NAME = "_mut_step10_route_list.py"
M = [
    ("rv-class-not-read", "the class not read (no run listed) (RV1)", [("        if ad in cls:", "        if False:")], ["RV1"]),
    ("rv-other-address-accepted", "a route record of another address accepted (RV2)",
     [('        if not d.get("function_entry") or hexnum(d["function_entry"], "route function_entry") != ad: raise Stop(', "        if False: raise Stop(")], ["RV2"]),
    ("rv-review-without-route-accepted", "a review without a route record accepted (RV2)",
     [('        if not rp or os.path.abspath(rp) not in routes: raise Stop(f"review of {ad:#x}: no route record (RV2)")',
       "        if not rp or os.path.abspath(rp) not in routes: continue")], ["RV2"]),
    ("sc1-date-not-read", "the date not read (SC1)",
     [("        if ad in rows and rows[ad] >= sd:", "        if ad in rows:"),
      ('            if e.get("result") == "PROMOTED" and hexnum(e.get("function_entry"), "log function_entry") in adds and ld >= sd:',
       '            if e.get("result") == "PROMOTED" and hexnum(e.get("function_entry"), "log function_entry") in adds:')], ["SC1"]),
]


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args(argv)
    return MH.run(TGT, TEST, "--script", M, os.path.join(GH, COPY_NAME), "mutants_step10_route_list", a.out_dir, runner_file=os.path.abspath(__file__))


if __name__ == "__main__":
    sys.exit(main()[0])
