"""The mutants of desc_source_component.py, MST477 to MST526 (item 344).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\desc_source_component_mutants.py

The module makes the kind "assert_source_component".
Each mutant is a copy of the module, in a temporary folder, with one planted defect; the case
script runs on it. It is caught only when EVERY case the expected file names for it is a
"FAIL" of that run, a compared value; an "ERROR" (an exception) catches nothing. The mutants
of the tool and the scan (MST509, MST513 to MST515, MST522 to MST524, MST527, MST528) are run
by describe_functions_2a_mutants.py; so are MST510 (c) on its ST390 and MST526 on its ST407.
Printed: one line for each mutant, the totals, the result file. Written:
Ledger\\mutants_desc_source_component_<UTC>.json. Exit code 0 when all are caught.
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
MODULE = HERE.parents[1] / "desc_source_component.py"
TEST = HERE.with_name("desc_source_component_test.py")
ENDINGS = 'rb"\\.(?:cpp|cc|cxx|c|hpp|hxx|h|inl)(?![A-Za-z0-9_])", re.IGNORECASE)'
AFTER = "(?![A-Za-z0-9_])"
HEADER = "    return len(hits) == 1 and hits[-1].lower() in HEADERS\n"
PLAIN = ("    plain = [one for one in carried if not is_header(values.strings[one.start])]\n")
PARTS = "    parts = {component(values.strings[one.start]) for one in plain}\n"
CONFLICT = "len({part.lower() for part in parts}) != 1"
GIVEN = ("    given = [one for one in plain if one.instruction in pushes\n"
         "             and ends_in_source(values.strings[one.start])]\n")
ROW = '    rows = [{"role": "ASSERT_PATH" if one in given else "OTHER_CARRIED_PATH",\n'
FOR_ROWS = '.decode("latin-1")} for one in plain]'
WINDOW = "    window = ins[max(0, place - 4):place]\n"
CHAIN = "    if any(chain[at].address + chain[at].size != chain[at + 1].address"
CLEAN = "            if before == 0 and lowest == run:\n"
KEPT = "                found.unresolved[run] = (end, ENDING.search(hit[0]) is not None)\n"
ENTRIES = "    entries = (others, direct_targets(ins), values.goals)\n"
GUARD = "for one in chain[1:] for held in entries"
FORM = "    if cell not in values.strings:\n"
CELL = "    cell = values.relocated.get(push.address + 1)\n"
HELD = "        if push is None or indirect:\n"
FAILED = '        return Result("FAILED")\n'
INDIRECT = 'one.mnemonic == "jmp" and number(one.op_str) is None'
PLACES = "    places = {one.instruction for one in plain} | {one.start for one in plain}\n"
CARRIED = "    carried = carryings(ins, values)\n"
MUTANTS = [
    ("MST477", [("cxx|c|", "c|")], ["ST355"]),
    ("MST478", [(ENDINGS, ENDINGS.replace(", re.IGNORECASE", ""))], ["ST359"]),
    ("MST479", [('HEADERS = {b".h", ', "HEADERS = {")], ["ST357a", "ST358"]),
    ("MST480", [(AFTER, "(?![A-Za-z_])")], ["ST365a"]),
    ("MST481", [(AFTER, "(?![A-Za-z0-9])")], ["ST365b"]),
    ("MST482", [(AFTER, "(?![0-9_])")], ["ST365c"]),
    ("MST483", [("return last.end() == len(value) and last", "return last")], ["ST363"]),
    ("MST484", [(PARTS, "    parts = {component(values.strings[one.start]) for one in plain\n"
                        "             if list(ENDING.finditer(values.strings[one.start]))[-1]"
                        ".end()\n             == len(values.strings[one.start])}\n")],
     ["ST366"]),
    ("MST485", [("    if len(hits) != 1:\n", "    if not hits:\n")],
     ["ST367a", "ST367b", "ST368a"]),
    ("MST486", [(HEADER, "    return hits[-1].lower() in HEADERS\n")], ["ST368b"]),
    ("MST487", [("    before = value[:hits[-1].start()]\n",
                 "    before = value[:hits[-1].start()]\n"
                 '    if b"/" not in before and b"\\\\" not in before:\n'
                 "        return None\n")], ["ST369a"]),
    ("MST488", [(CONFLICT, "len({values.strings[one.start].lower() for one in plain}) != 1")],
     ["ST360", "ST370"]),
    ("MST489", [(CONFLICT, "len(parts) != 1")], ["ST360", "ST361"]),
    ("MST490", [("min(one.start for one in given)", "given[0].start")], ["ST361"]),
    ("MST491", [('for one in given)]).decode("latin-1")',
                 'for one in given)]).decode("latin-1").lower()')], ["ST359", "ST361"]),
    ("MST492", [("    name = component(values.strings[min(one.start for one in given)])",
                 "    name = values.strings[min(one.start for one in given)]")],
     ["ST353", "ST386"]),
    ("MST493", [(PARTS, PARTS.replace("in plain", "in given"))], ["ST375b"]),
    ("MST494", [(FOR_ROWS, FOR_ROWS.replace("in plain", "in given"))], ["ST370", "ST371"]),
    ("MST495", [(ROW, '    rows = [{"role": "ASSERT_PATH",\n')], ["ST370", "ST371", "ST364"]),
    ("MST496", [(GIVEN, GIVEN + "    given = given or plain\n")], ["ST372"]),
    ("MST497", [(FOR_ROWS, FOR_ROWS.replace("in plain", "in carried"))], ["ST358"]),
    ("MST498", [(PARTS, PARTS.replace("in plain", "in carried"))], ["ST358"]),
    ("MST499", [(CARRIED, CARRIED
                 + '    shown = {one.encode("latin-1") for one in body.text_strings}\n'
                 "    carried += [Carrying(ins[0].address, start, start, True)\n"
                 "                for start, value in values.strings.items()\n"
                 "                if value in shown]\n")], ["ST376a"]),
    ("MST500", [("            start = values.owner.get(target)\n",
                 "            target = values.relocated.get(target, target)\n"
                 "            start = values.owner.get(target)\n")], ["ST376c"]),
    ("MST501", [("    push = window[2]\n", "    push = window[3]\n")], ["ST353"]),
    ("MST502", [(WINDOW, "    window = [one for one in ins[max(0, place - 6):place]\n"
                         '              if one.mnemonic == "push"][-4:]\n'),
                (CHAIN, "    if False and any(chain[at].address + chain[at].size"
                        " != chain[at + 1].address")], ["ST377"]),
    ("MST503", [(ENTRIES, ENTRIES.replace("direct_targets(ins)", "set()"))], ["ST379"]),
    ("MST504", [(HELD, '        if (push is None and ins[place - 2].mnemonic == "push"\n'
                       "                and number(ins[place - 2].op_str) is None):\n"
                       "            pass\n        elif push is None or indirect:\n")],
     ["ST380b"]),
    ("MST505", [(FORM, FORM.replace("strings", "owner"))], ["ST374b"]),
    ("MST506", [("number(one.op_str) == handler", "number(one.op_str) is not None")],
     ["ST381b"]),
    ("MST507", [(KEPT, "                begin = lowest or run\n"
                       "                found.strings[begin] = hit[0][begin - run:]\n"
                       "                if ENDING.search(found.strings[begin]):\n"
                       "                    found.owner.update("
                       "dict.fromkeys(range(begin, end), begin))\n")],
     ["ST382a", "ST382b"]),
    ("MST508a", [('        holds.add("WIDE_VALUE")\n', "        pass\n")], ["ST383"]),
    ("MST508b", [("start, alone and fixed))", "start, alone))")], ["ST384a"]),
    ("MST508c", [("start, alone and fixed))", "start, fixed))")], ["ST384b"]),
    ("MST510a", [(PLACES, PLACES + '    places |= {one.address for one in ins '
                                   'if one.mnemonic == "call"}\n')], ["ST386"]),
    ("MST510b", [(PLACES, "    places = {one.instruction for one in plain}\n")],
     ["ST353", "ST386"]),
    ("MST510c", [('        return Result("NONE")\n',
                  '        return Result("NONE", (), {})\n')], ["ST387"]),
    ("MST511a", [(CLEAN, CLEAN.replace("before == 0", "before < 0x20"))],
     ["ST394a", "ST394b"]),
    ("MST511b", [(CLEAN, CLEAN.replace("before == 0", "not 0 < before < 0x7f"))], ["ST394c"]),
    ("MST512a", [("if hit.start() else 0\n", "if hit.start() else 1\n")], ["ST395a"]),
    ("MST512b", [(CLEAN, "            if before == 0:\n")], ["ST395b"]),
    ("MST516", [(GUARD, GUARD.replace("chain[1:]", "chain[2:]"))], ["ST399b", "ST399e"]),
    ("MST517", [(GUARD, GUARD.replace("chain[1:]", "chain"))], ["ST399a", "ST400c"]),
    ("MST518a", [(ENTRIES, ENTRIES.replace(", values.goals", ""))], ["ST400b"]),
    ("MST518b", [(ENTRIES, ENTRIES.replace("others, ", ""))], ["ST400a"]),
    ("MST518c", [(FAILED, "        others = set()\n")], ["ST400d"]),
    ("MST518d", [(ENTRIES, "    entries = (others, direct_targets(\n"
                           '        one for one in ins if one.mnemonic != "call"), '
                           "values.goals)\n")], ["ST399e"]),
    ("MST519a", [(FORM, "    if cell is None:\n")], ["ST374b", "ST402a"]),
    ("MST519b", [(FORM, "    if cell not in values.strings or cell not in values.owner:\n")],
     ["ST381c"]),
    ("MST519c", [(FORM, "    if cell is not None and cell not in values.strings:\n")],
     ["ST402b"]),
    ("MST519d", [(CELL, "    cell = number(push.op_str)\n"
                        "    cell = cell if cell in values.goals else None\n")], ["ST402c"]),
    ("MST520a", [(KEPT, KEPT.replace("[run]", "[lowest or run]"))], ["ST403a", "ST403b"]),
    ("MST520b", [(KEPT, "                rest = hit[0][(lowest or run) - run:]\n"
                        + KEPT.replace("hit[0]", "rest"))], ["ST403c"]),
    ("MST520c", [("    return target < end and ending\n", "    return target < end\n")],
     ["ST403d"]),
    ("MST520d", [(CLEAN, CLEAN.replace("lowest == run", "lowest in (run, None)"))],
     ["ST403e"]),
    ("MST521", [("tuple(name for name in HOLDS if name in holds))",
                 "tuple(name for name in HOLDS if name in holds)[:1])")],
     ["ST404a", "ST404b", "ST402c"]),
    ("MST525a", [(INDIRECT, "False")], ["ST401a", "ST401c"]),
    ("MST525b", [(INDIRECT, INDIRECT.replace('== "jmp"', 'in ("jmp", "call")'))], ["ST401d"]),
    ("MST525c", [("    pushes, holds = set(), set()\n",
                  '    pushes, holds = set(), {"CALL_FORM"} if indirect else set()\n')],
     ["ST401e"]),
    ("MST526", [(FAILED, '        return Result("WITHHELD", ("CALL_FORM",))\n')], ["ST400d"])]


def try_mutant(folder, name, changes, wanted):
    """Run the cases on one mutant; return its row."""
    text = MODULE.read_text(encoding="utf-8")
    for old, new in changes:
        if text.count(old) != 1:
            raise SystemExit(f"{name}: found {text.count(old)} times, not once: {old[:60]}")
        text = text.replace(old, new)
    path = Path(folder) / f"{name}.py"
    path.write_text(text, encoding="utf-8", newline="\n")
    done = subprocess.run(
        [sys.executable, "-I", "-B", str(TEST), "--no-ledger", "--module", str(path)],
        capture_output=True, text=True, timeout=300, check=False)
    lines = done.stdout.splitlines()
    fails = [line.split()[1] for line in lines if line.startswith("FAIL")]
    errors = [line.split()[1] for line in lines if line.startswith("ERROR")]
    return {"mutant": name, "named": wanted, "caught": set(wanted) <= set(fails),
            "fails": fails, "errors": errors, "exit": done.returncode,
            "stderr": done.stderr.strip().splitlines()[-1:]}


def main():
    """Run the mutants side by side, print and write."""
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(lambda one: try_mutant(folder, *one), MUTANTS))
    for row in rows:
        print("caught  " if row["caught"] else "SURVIVED", row["mutant"], "named",
              ", ".join(row["named"]), "| fails", ", ".join(row["fails"]),
              f"| errors {len(row['errors'])}", *row["stderr"])
    caught = sum(row["caught"] for row in rows)
    print(f"{caught} of {len(rows)} caught")
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = Path(r"C:\TSW_Analysis\Ledger") / f"mutants_desc_source_component_{stamp}.json"
    hashes = {one.name: hashlib.sha256(one.read_bytes()).hexdigest()
              for one in (HERE, MODULE, TEST)}
    with path.open("x", encoding="utf-8") as handle:
        json.dump({"sha256": hashes, "caught": caught, "total": len(rows), "mutants": rows},
                  handle, indent=1)
    print(f"{path} {hashlib.sha256(path.read_bytes()).hexdigest()[:8]}")
    return 0 if caught == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
