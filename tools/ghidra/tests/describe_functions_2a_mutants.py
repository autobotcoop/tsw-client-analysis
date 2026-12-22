"""The mutants of the new tool and the scan, MST509 to MST528 (item 344).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\describe_functions_2a_mutants.py

The tool writes the kind "assert_source_component". Each mutant is a copy of the tool, the
module or the scan, in a temporary folder, with one planted defect;
describe_functions_2a_test.py runs on it. It is caught only when EVERY case the expected file
names for it here is a "FAIL" of that run, a compared value. MST510 (c) stands on ST390 here
and on ST387 in desc_source_component_mutants.py; MST526 on ST407 here and on ST400 there.
A copy of the module lies beside the copies of the tool, which load it from their own folder.
Printed: one line for each mutant, the totals, the result file. Written:
Ledger\\mutants_describe_functions_2a_<UTC>.json. Exit code 0 when all are caught.
"""
import datetime
import hashlib
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve()
TEST = HERE.with_name("describe_functions_2a_test.py")
FILES = {"tool": HERE.parents[1] / "describe_functions_2a.py",
         "module": HERE.parents[1] / "desc_source_component.py",
         "scan": HERE.with_name("source_component_scan.py")}
HASH = "    if found != COMPONENT_MODULE_SHA256:\n"
MADE = "    exec(compile(data, path, \"exec\"), module.__dict__)\n"
HELD = '            "withheld": len(held),\n'
NONES = '            "determinate_no_fact": sum(one.state == "NONE" for one in given),\n'
MANY = '{"+".join(names): several[names] for names in sorted(several)}'
OLD_LIMIT = ("The assert source-file component is withheld for a function to which a held "
             "reading (r614, r615, r616, r618) applies; such a function has no fact of the "
             "kind.")
UNTAKEN = ('            raise SystemExit(f"[STOP] {_hx(entry)}: its instructions cannot be '
           'taken, so the "\n                             "direct targets of the function '
           'list are not whole")\n')
UNREAD = ('        raise SystemExit(\n            f"[STOP] the base relocation table cannot '
          'be read: {error}") from error\n')
LAST = '    return {**record, "facts": [*record["facts"], fact]}\n'
MUTANTS = [
    ("MST509a", "tool", [(LAST, '    return {**record, "facts": [record["facts"][0], fact, '
                                '*record["facts"][1:]]}\n')], ["ST388"]),
    ("MST509b", "tool", [(LAST, LAST.replace(
        "fact]}", 'fact],\n            "summary": record["summary"] + fact["component"]}'))],
     ["ST389"]),
    ("MST510c", "module", [('        return Result("NONE")\n',
                            '        return Result("NONE", (), {})\n')], ["ST390"]),
    ("MST513a", "scan", [('        if any(part.startswith(".venv") for part in parts):\n',
                          '        if any(part.startswith(".venv") for part in parts) or '
                          '"plan_" in path.name:\n')], ["ST396i"]),
    ("MST513b", "scan", [("""FACTS = ('["facts"]', 'get("facts"')\n""",
                          """FACTS = ('["facts"]',)\n""")], ["ST396i"]),
    ("MST514", "scan", [("        if PLATE in text:\n", "        if False:\n")], ["ST396i"]),
    ("MST515", "tool", [(HASH, "    if False:\n")], ["ST398b"]),
    ("MST522a", "tool", [(HELD, HELD.replace("len(held)", "sum(len(one) for one in held)"))],
     ["ST405"]),
    ("MST522b", "tool", [(MANY, "{}")], ["ST405"]),
    ("MST522c", "tool", [(NONES, NONES.replace("in given)", "in given)\n            "
                                                            "+ len(results) - len(given)"))],
     ["ST405"]),
    ("MST523", "tool", [(MADE, "    import importlib.util\n"
                               "    spec = importlib.util.spec_from_file_location(\n"
                               '        "desc_source_component", path)\n'
                               "    module = importlib.util.module_from_spec(spec)\n"
                               "    spec.loader.exec_module(module)\n")], ["ST398c"]),
    ("MST524", "tool", [("[*KNOWN_LIMITS, *SOURCE_LIMITS]",
                         f"[*KNOWN_LIMITS, {OLD_LIMIT!r}, *SOURCE_LIMITS]")], ["ST406"]),
    ("MST526", "module", [('        return Result("FAILED")\n',
                           '        return Result("WITHHELD", ("CALL_FORM",))\n')], ["ST407"]),
    ("MST527a", "tool", [('    if result.state == "FAILED":\n', "    if False:\n")],
     ["ST407"]),
    ("MST527b", "tool", [(UNTAKEN, "            continue\n")], ["ST408"]),
    ("MST528", "tool", [(UNREAD, "        sections, relocated = [], {}\n")], ["ST409"])]


def try_mutant(folder, name, kind, changes, wanted):
    """Run the cases on one mutant; return its row."""
    text = FILES[kind].read_text(encoding="utf-8")
    for old, new in changes:
        if text.count(old) != 1:
            raise SystemExit(f"{name}: found {text.count(old)} times, not once: {old[:60]}")
        text = text.replace(old, new)
    path = Path(folder) / f"{name}.py"
    path.write_text(text, encoding="utf-8", newline="\n")
    done = subprocess.run(
        [sys.executable, "-I", "-B", str(TEST), "--no-ledger", f"--{kind}", str(path)],
        capture_output=True, text=True, timeout=300, check=False)
    lines = done.stdout.splitlines()
    fails = sorted({line.split()[1] for line in lines if line.startswith("FAIL")})
    errors = [line for line in lines if line.startswith("ERROR")]
    return {"mutant": name, "of": kind, "named": wanted, "caught": set(wanted) <= set(fails),
            "fails": fails, "errors": errors, "exit": done.returncode,
            "stderr": done.stderr.strip().splitlines()[-1:]}


def main():
    """Run the mutants side by side, print and write."""
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(8) as pool:
        Path(folder, FILES["module"].name).write_bytes(FILES["module"].read_bytes())
        rows = list(pool.map(lambda one: try_mutant(folder, *one), MUTANTS))
    for row in rows:
        print("caught  " if row["caught"] else "SURVIVED", row["mutant"], "of the", row["of"],
              "| named", ", ".join(row["named"]), "| fails", ", ".join(row["fails"]),
              f"| errors {len(row['errors'])}", *row["stderr"])
    caught = sum(row["caught"] for row in rows)
    print(f"{caught} of {len(rows)} caught")
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = Path(r"C:\TSW_Analysis\Ledger") / f"mutants_describe_functions_2a_{stamp}.json"
    hashes = {one.name: hashlib.sha256(one.read_bytes()).hexdigest()
              for one in (HERE, TEST, *FILES.values())}
    with path.open("x", encoding="utf-8") as handle:
        json.dump({"sha256": hashes, "caught": caught, "total": len(rows), "mutants": rows},
                  handle, indent=1)
    print(f"{path} {hashlib.sha256(path.read_bytes()).hexdigest()[:8]}")
    return 0 if caught == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
