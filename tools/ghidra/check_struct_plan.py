r"""Check every member of a struct plan again, on the machine code. READ_ONLY.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

The second method of commit_structs.py (RULES_REFERENCE.md, "Second method before a bulk
COMMIT"; HISTORY.md line 2692, part 4). plan_structs.py takes `this` from the decompiler; here
each access the plan lists is followed again in the instructions, registers and stack cells,
without Ghidra. A plan lists at most six accesses per member; a member with more is `list cut`.
Known faults: (a) a stack cell that held `this` was handed to a call by its address and read
afterwards; (b) the stack height after a call through a register was taken wrongly, so that a
neighbouring cell was read. For (b) the bytes such a call takes off the stack are found from
the function itself: saved registers must come back, the return must find the entry height,
paths must meet at one height. Where no such numbers are found, or two sets fit and the answer
differs, an access through a stack cell stays unsettled.
Row verdicts. Sound: register; cell; cell above (an address lower in the frame was handed to
a call); just before (the same offset through `this` in one of the four instructions before,
as when a value moves in two halves). Wrong:
handed (the cell's own address was an argument, or in EAX, ECX, EDX, at a call;
that the call wrote it is not shown); held (the address stood in EBX, ESI, EDI at a call);
other offset; another value (loaded, a result, a number). Unsettled: all else, with the reason.
Member: sound with one sound row; wrong when every row is wrong and the list is not cut; else
unsettled.

    check_struct_plan.py --plan <struct_plan> --plan-sha256 <hex>
        --known <rows known to be wrong> --known-sha256 <hex>
        [--log <COMMIT log> <sha256>]... [--out-dir <folder>]

A member that a log placed is followed on the evidence of that log's own plan (group `log`),
every other consistent member on the plan's (group `plan only`).
Refused, exit code 1, no result: a SHA-256 that differs; a plan or log not in its form or of
another program; a known file without rows.
Control: every known row is found with its verdict, and that verdict makes a member wrong; a
known row that no plan read here lists fails it. Failed: the result is written, exit code 1.
Writes <out-dir>\struct_check_<UTC>.json (default the Ledger; mode x), no code in it, and
nothing else. No SOP evidence.
"""

import argparse
import collections
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import plan_structs
import run_manifest
import sop_gates as S

SCRIPT, PLANNER = "tools/ghidra/check_struct_plan.py", "tools/ghidra/plan_structs.py"
COMMITTER = "tools/ghidra/commit_structs.py"
COOKIE_CHECK = "0x1106184"
REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
SAVED = ("ebx", "esi", "edi", "ebp")
VOLATILE = ("eax", "ecx", "edx")
FAMILY = {r: r for r in REGISTERS} | {
    f"{x}{y}": f"e{x}x" for x in "abcd" for y in "xlh"} | {
    "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp"}
RANKS = ("register", "cell", "cell above", "held", "handed")
SOUND, WRONG = {*RANKS[:3], "just before"}, {"held", "handed", "other offset", "another value"}
MEMORY = re.compile(r"(?:(\w+) ptr )?(?:\w\w:)?\[([^\]]*)\]")
WIDTH = {"byte": 1, "word": 2, "dword": 4, "fword": 6, "qword": 8, "xword": 10, "tbyte": 10,
         "xmmword": 16, "ymmword": 32}
NUMBER = re.compile(r"-?(0x[0-9a-f]+|\d+)$")
STRING = re.compile(r"(movs|stos|lods|scas|cmps)[bwd]$")
READS = {"cmp", "test", "bt", "nop", "call", "jmp", "mul", "div", "idiv", "comiss", "ucomiss",
         "comisd", "ucomisd", "ldmxcsr", "prefetchnta", "prefetcht0"}
X87_STORES = {"fst", "fstp", "fist", "fistp", "fisttp", "fnstcw", "fnstsw", "fstcw", "fstsw"}
IMPLICIT = {"cdq": ("edx",), "cwde": ("eax",), "mul": ("eax", "edx"), "div": ("eax", "edx"),
            "idiv": ("eax", "edx"), "cpuid": ("eax", "ebx", "ecx", "edx"),
            "rdtsc": ("eax", "edx"), "cmpxchg": ("eax",), "cmpxchg8b": ("eax", "edx"),
            "loop": ("ecx",), "lahf": ("eax",), "popal": REGISTERS[:7]}


def unknown(why: str, at: int = 0) -> tuple:
    """A value that is not followed, with the reason."""
    return ("unknown", why, at)


def plus(value: tuple, more: int) -> tuple:
    """A value `more` bytes higher."""
    if value[0] == "this":
        return ("this", value[1] + more, value[2])
    if value[0] == "stack":
        return ("stack", value[1], value[2] + more)
    if value[0] == "number":
        return ("number", (value[1] + more) & 0xffffffff)
    return value if value[0] == "unknown" or not more else unknown("another value")


def meet(one: tuple, two: tuple, where: int) -> tuple:
    """The value where two paths join."""
    if one == two:
        return one
    if one[0] == two[0] == "this" and one[1] == two[1]:
        return ("this", one[1], max(one[2], two[2]))
    return unknown("paths join", where)


class Walk:
    """The program's code, and what a called function does to registers and stack."""

    def __init__(self, ctx: dict) -> None:
        self.ctx, self.bodies, self.effects = ctx, {}, {}
        self.image, self.base = bytes(ctx["img"]), ctx["B"]

    def code(self, address: int) -> list[tuple]:
        """Address, mnemonic and operands of a function's instructions."""
        if address not in self.bodies:
            self.bodies[address] = [
                (at, word.split(" ")[-1], operands)
                for low, high in sorted(self.ctx["body"].get(address, ()))
                for at, _, word, operands in self.ctx["md"].disasm_lite(
                    self.image[low - self.base:high - self.base + 1], low)]
        return self.bodies[address]

    def effect(self, address: int, level: int = 0) -> tuple[int | None, frozenset, bool]:
        """Bytes taken off at the return, volatile registers written, a stack probe or not."""
        if address in self.effects:
            return self.effects[address]
        code, takes, writes = self.code(address), set(), set()
        if not code or level > 6:
            return None, frozenset(VOLATILE), False
        self.effects[address] = (None, frozenset(VOLATILE), False)
        inside = {one[0] for one in code}
        probe = odd = False
        for at, word, operands in code:
            parts = operands.split(", ")
            if word == "ret":
                takes.add(int(operands, 0) if operands else 0)
            elif word == "xchg" and set(parts) == {"eax", "esp"}:
                probe = True
            elif word in ("call", "jmp") and not (word == "jmp" and operands.startswith("0x")
                                                  and int(operands, 16) in inside):
                if operands.startswith("0x"):
                    inner = self.effect(int(operands, 16), level + 1)
                    writes |= inner[1]
                    if word == "jmp":
                        takes.add(inner[0])
                elif word == "call" or "*4" not in operands:
                    writes |= set(VOLATILE)
                    if word == "jmp":
                        takes.add(None)
            elif (goal := FAMILY.get(parts[0])) and word not in READS and word != "push":
                writes.add(goal)
            odd |= "fs:" in operands and at < code[0][0] + 0x20 and any(
                one[2].startswith("ebp, [esp") and one[1] == "lea" for one in code)
            writes |= set(IMPLICIT.get(word, ()))
            if STRING.match(word):
                writes |= {"eax", "ecx"}
        take = next(iter(takes)) if len(takes) == 1 and not odd else None
        self.effects[address] = (take, frozenset(writes & set(VOLATILE)), probe)
        return self.effects[address]


class Function:
    """One function: the values at every instruction, for given bytes per unknown call."""

    def __init__(self, walk: Walk, address: int) -> None:
        self.walk, self.address, self.lines = walk, address, walk.code(address)
        self.index = {one[0]: n for n, one in enumerate(self.lines)}
        self.after, starts = {}, {0}
        for n, (_, word, operands) in enumerate(self.lines):
            if not word.startswith(("j", "loop", "ret")):
                continue
            goals = []
            if operands.startswith("0x") and word != "ret":
                goals = [self.index[g] for g in [int(operands, 16)] if g in self.index]
            elif word == "jmp" and (table := re.search(r"\*4 \+ (0x[0-9a-f]+)\]", operands)):
                cell = int(table[1], 16)
                while (goal := walk.ctx["rn"].u(cell)) in self.index:
                    goals.append(self.index[goal])
                    cell += 4
            if word not in ("jmp", "ret") and n + 1 < len(self.lines):
                goals.append(n + 1)
            self.after[n] = goals
            starts |= {*goals, n + 1}
        order = sorted(s for s in starts if s < len(self.lines))
        self.ends = dict(zip(order, [*order[1:], len(self.lines)], strict=True))
        self.open = {}
        for n, (at, word, operands) in enumerate(self.lines):
            if word == "call" and (not operands.startswith("0x")
                                   or walk.effect(int(operands, 16))[0] is None):
                self.open[at] = self.first_guess(n)

    def first_guess(self, n: int) -> int:
        """The pushes just before a call, or nothing when the caller clears them."""
        for _, word, operands in self.lines[n + 1:n + 7]:
            if word == "add" and operands.startswith("esp, "):
                return 0
            if word.startswith("j") or word in ("call", "ret"):
                break
        pushed = 0
        for _, word, _ in reversed(self.lines[max(0, n - 25):n]):
            if word.startswith(("j", "ret")) or word == "call":
                break
            pushed += (word == "push") - (word == "pop")
        return max(0, 4 * pushed)

    def address_of(self, state: dict, text: str) -> tuple:
        """The address in the brackets of a memory operand."""
        base, more = None, 0
        for sign, part in re.findall(r"([+-]?)\s*([^\s+-]+)", text):
            if part in FAMILY and base is None and sign != "-":
                base = part
            elif NUMBER.match(part):
                more += -int(part, 0) if sign == "-" else int(part, 0)
            else:
                return unknown("index")
        return ("number", more & 0xffffffff) if base is None else plus(state[base], more)

    def get(self, state: dict, operand: str) -> tuple:
        """The value of a 32-bit source operand."""
        if operand in REGISTERS:
            return state[operand]
        if NUMBER.match(operand):
            return ("number", int(operand, 0) & 0xffffffff)
        found = MEMORY.search(operand)
        if not found or found[1] != "dword":
            return unknown("another value")
        where = self.address_of(state, found[2])
        if where[0] == "stack":
            value = state["cells"].get(where[1:], unknown("cell not written here"))
            return ("this", value[1], max(1, value[2])) if value[0] == "this" else value
        if where[0] == "unknown" and "esp" in found[2]:
            return unknown("stack height")
        return unknown("another value")

    def put(self, state: dict, where: tuple, width: int, value: tuple | None) -> None:
        """Write a value to a stack cell; other places are not followed."""
        if where[0] != "stack":
            return
        _, base, low = where
        for near in range(low - 3, low + width):
            state["cells"].pop((base, near), None)
        if value is not None and width == 4:
            state["cells"][base, low] = value

    def call(self, state: dict, at: int, operands: str, takes: dict) -> None:
        """Carry the state over a call."""
        cells, top = state["cells"], state["esp"]
        effect = (None, frozenset(VOLATILE), False)
        if operands.startswith("0x"):
            effect = self.walk.effect(int(operands, 16))
        if effect[2]:
            state["esp"] = (plus(top, -state["eax"][1]) if state["eax"][0] == "number"
                            else unknown("stack height", at))
            return
        number = takes.get(at, effect[0])
        given = [(state[r], 4) for r in VOLATILE]
        given += [(state[r], 3) for r in ("ebx", "esi", "edi")]
        if top[0] == "stack":
            for n in range(number // 4 if number else 10):
                cell = cells.get((top[1], top[2] + 4 * n))
                if cell is None and not number:
                    break
                if cell:
                    given.append((cell, 4))
        for value, rank in given:
            if value[0] != "stack":
                continue
            for key, old in cells.items():
                if key[0] != value[1] or key[1] < value[2]:
                    continue
                exact = key[1] == value[2]
                if old[0] == "this":
                    cells[key] = ("this", old[1], max(old[2], rank if exact else 2))
                elif exact and rank == 4:
                    cells[key] = unknown("another value")
        for name in effect[1]:
            state[name] = unknown("another value" if name == "eax"
                                  else "register after a call")
        if top[0] == "stack":
            state["esp"] = plus(top, number)
            for key in [k for k in cells if k[0] == top[1] and k[1] < top[2] + number]:
                del cells[key]

    def step(self, state: dict, one: tuple, takes: dict) -> None:
        """Carry the state over one instruction."""
        at, word, operands = one
        parts = operands.split(", ")
        goal = FAMILY.get(parts[0])
        found = MEMORY.search(parts[0])
        if word == "call":
            self.call(state, at, operands, takes)
        elif word in ("push", "pushfd", "pushal"):
            value = self.get(state, operands) if word == "push" else None
            state["esp"] = plus(state["esp"], -32 if word == "pushal" else -4)
            self.put(state, state["esp"], 4, value)
        elif word in ("pop", "popfd", "leave"):
            if word == "leave":
                state["esp"], goal = state["ebp"], "ebp"
            value = self.get(state, "dword ptr [esp]")
            state["esp"] = plus(state["esp"], 4)
            if goal:
                state[goal] = value
            elif found:
                self.put(state, self.address_of(state, found[2]), 4, value)
        elif word in READS or word.startswith("j") or word == "ret":
            pass
        elif word == "mov" and goal and goal == parts[0]:
            state[goal] = self.get(state, parts[1])
        elif word == "lea" and goal:
            state[goal] = self.address_of(state, MEMORY.search(parts[1])[2])
        elif word in ("add", "sub") and goal == parts[0] and NUMBER.match(parts[1]):
            number = int(parts[1], 0)
            state[goal] = plus(state[goal], number if word == "add" else -number)
        elif word in ("xor", "sub") and goal and parts[0] == parts[1]:
            state[goal] = ("number", 0) if goal == parts[0] else unknown("another value")
        elif word == "and" and parts[0] == "esp":
            state["esp"] = ("stack", at, 0)
        elif word == "xchg" and goal == parts[0] and parts[1] in REGISTERS:
            state[goal], state[parts[1]] = state[parts[1]], state[goal]
        elif STRING.match(word) and "xmm" not in operands:
            state.update(dict.fromkeys(("eax", "ecx", "esi", "edi"), unknown("another value")))
        elif goal:
            state[goal] = unknown("stack height" if goal == "esp" else "another value")
        elif found and (not word.startswith("f") or word in X87_STORES):
            value = self.get(state, parts[1]) if word == "mov" and len(parts) == 2 else None
            self.put(state, self.address_of(state, found[2]), WIDTH.get(found[1], 4), value)
        if word in ("xchg", "xadd") and len(parts) == 2 and not (
                goal == parts[0] and parts[1] in REGISTERS) and parts[1] in FAMILY:
            state[FAMILY[parts[1]]] = unknown("another value")
        for name in IMPLICIT.get(word, ()):
            state[name] = unknown("another value")

    def entry(self) -> dict:
        """The state at the first instruction."""
        place, name = plan_structs.THIS_LOCATION.get(self.address, ("register", "ECX"))
        state = {r: ("entry", r) for r in REGISTERS}
        state["esp"], state["cells"] = ("stack", "entry", 0), {}
        if place == "register":
            state[name.lower()] = ("this", 0, 0)
        else:
            state["cells"]["entry", name] = ("this", 0, 0)
        return state

    def run(self, takes: dict, wanted: set[int]) -> tuple[int, dict[int, dict]]:
        """Follow the function: the breaks of balance, and the state at the wanted places."""
        into, todo, rounds = {0: self.entry()}, [0], 0
        while todo:
            rounds += 1
            if rounds > 40 * len(self.ends):
                return 1000, {}
            start = todo.pop()
            state = {**into[start], "cells": dict(into[start]["cells"])}
            for n in range(start, self.ends[start]):
                self.step(state, self.lines[n], takes)
            last = self.ends[start] - 1
            for goal in self.after.get(last, [last + 1] if last + 1 < len(self.lines) else []):
                old = into.get(goal)
                if old is None:
                    new = {**state, "cells": dict(state["cells"])}
                else:
                    new = {r: meet(old[r], state[r], goal) for r in REGISTERS}
                    new["cells"] = {k: meet(v, state["cells"][k], goal)
                                    for k, v in old["cells"].items() if k in state["cells"]}
                if new != old:
                    into[goal] = new
                    todo.append(goal)
        breaks, seen = 0, {}
        for start, first in into.items():
            state = {**first, "cells": dict(first["cells"])}
            breaks += first["esp"][0] == "unknown" and first["esp"][1] == "paths join"
            last = self.ends[start] - 1
            ends_here = self.lines[last][1] == "ret"
            for n in range(start, last + 1):
                at, word, operands = self.lines[n]
                if at in wanted:
                    seen[at] = {**state, "cells": dict(state["cells"])}
                if ends_here and word == "ret":
                    breaks += state["esp"] != ("stack", "entry", 0)
                if ends_here and word == "pop" and operands in SAVED and not any(
                        w == "call" and goal != COOKIE_CHECK
                        for _, w, goal in self.lines[n:last]):
                    breaks += self.get(state, "dword ptr [esp]") != ("entry", operands)
                self.step(state, self.lines[n], takes)
        return breaks, seen

    def verdict(self, state: dict | None, at: int, offset: int) -> str:
        """What an access listed at `this` + offset really goes through."""
        if state is None:
            return "not reached" if at in self.index else "no instruction there"
        _, word, operands = self.lines[self.index[at]]
        places = [(self.address_of(state, text), WIDTH.get(size, 4))
                  for size, text in MEMORY.findall(operands)]
        if STRING.match(word):
            places += [(state["esi"], 4), (state["edi"], 4)]
        if word == "call":
            places += [(state[r], 1) for r in REGISTERS[:6]]
            if state["esp"][0] == "stack":
                top = state["esp"]
                none = unknown("no cell")
                places += [(state["cells"].get((top[1], top[2] + 4 * n), none), 1)
                           for n in range(10)]
        mine = [(value, width) for value, width in places if value[0] == "this"]
        if fits := [v[2] for v, w in mine if v[1] <= offset < v[1] + w]:
            return RANKS[min(fits)]
        if mine:
            return "other offset"
        reasons = {"another value" if v[0] != "unknown" else v[1] for v, _ in places}
        return min(reasons) if reasons else "no memory operand"

    def changes(self, takes: dict) -> list[dict]:
        """Other numbers for one unknown call, or one number for two near ones."""
        places = sorted(takes)
        if len(places) > 60:
            return []
        groups = [(at,) for at in places]
        if len(places) <= 24:
            groups += [(at, near) for n, at in enumerate(places) for near in places[n + 1:n + 4]]
        return [dict.fromkeys(group, number) for group in groups for number in range(0, 44, 4)
                if any(takes[at] != number for at in group)]

    def settle(self, rows: list[tuple[int, int]]) -> dict[tuple[int, int], str]:
        """The verdict of each (place, offset)."""
        before = {at: [one[0] for one in self.lines[max(0, self.index.get(at, 0) - 4):
                                                    self.index.get(at, 0)]] for at, _ in rows}
        wanted = {at for at, _ in rows} | {one for near in before.values() for one in near}
        takes = dict(self.open)

        def answers(seen: dict) -> dict[tuple[int, int], str]:
            found = {(at, offset): self.verdict(seen.get(at), at, offset)
                     for at, offset in rows}
            for (at, offset), text in found.items():
                if text == "other offset" and any(
                        self.verdict(seen.get(one), one, offset) in RANKS[:3]
                        for one in before[at]):
                    found[at, offset] = "just before"
            return found

        breaks, seen = self.run(takes, wanted)
        for _ in range(2):
            for change in self.changes(takes) if breaks else ():
                now, then = self.run(takes | change, wanted)
                if now < breaks:
                    breaks, seen, takes = now, then, takes | change
                if not breaks:
                    break
        result = answers(seen)
        through = {row for row, text in result.items() if text not in ("register", "handed")}
        if breaks:
            return result | dict.fromkeys(through, "function does not balance")
        for change in self.changes(takes) if through else ():
            now, then = self.run(takes | change, wanted)
            if not now:
                other = answers(then)
                result |= {row: "two heights fit" for row in through
                           if other[row] != result[row]}
        if len(takes) > 60:
            return result | dict.fromkeys(through, "too many calls to settle")
        return result


def judge(verdicts: list[str], cut: bool) -> str:
    """The verdict of a member from those of its rows."""
    if any(v in SOUND for v in verdicts):
        return "sound"
    wrong = verdicts and not cut and all(v in WRONG for v in verdicts)
    return "wrong" if wrong else "unsettled"


def load(path: Path, wanted: str, form: tuple | None = None) -> dict:
    """An input whose SHA-256 is given; with `form`, of that type, script and run mode."""
    if (found := run_manifest.sha256(path)) != wanted.lower():
        raise SystemExit(f"refused: the SHA-256 of {path.name} is {found}, not the one given")
    data = json.loads(path.read_text(encoding="utf-8"))
    if form:
        made = data.get("provenance", {})
        if (data.get("artifact_type"), made.get("script_name"), made.get("run_mode")) != form:
            raise SystemExit(f"[SCHEMA_MISMATCH] {path.name} is not a {form[2]} {form[0]} "
                             f"of {form[1]}")
        if made["program_sha256"].lower() != S.LOCKED_SHA256.lower():
            raise SystemExit(f"refused: {path.name} is of another program")
    return data


def read_members(args: argparse.Namespace) -> tuple[dict[str, dict], list[tuple]]:
    """The plans by SHA-256, and every member: group, plan, class, offset, name."""
    main_plan, form = args.plan_sha256.lower(), ("struct_plan", PLANNER, "READ_ONLY")
    plans, members = {main_plan: load(args.plan, main_plan, form)}, []
    for name, sha in args.log:
        log = load(Path(name), sha, ("struct_log", COMMITTER, "COMMIT"))
        source = log["provenance"]["plan_sha256"].lower()
        if source not in plans:
            plans[source] = load(Path(log["provenance"]["plan"]), source, form)
        members += [("log", source, e["class"], m["offset"], m["name"])
                    for e in log["entries"] for m in e["members"]]
    logged = {(c, o) for _, _, c, o, _ in members}
    members += [("plan only", main_plan, c, m["offset"], m["name"])
                for c, one in plans[main_plan]["classes"].items() for m in one["members"]
                if (c, m["offset"]) not in logged and m["status"] == "CANDIDATE_PENDING_GATES"]
    return plans, members


def main() -> int:
    """Check, control and store."""
    parser = argparse.ArgumentParser()
    for name in ("--plan", "--known"):
        parser.add_argument(name, type=Path, required=True)
        parser.add_argument(f"{name}-sha256", required=True)
    parser.add_argument("--log", nargs=2, action="append", default=[])
    parser.add_argument("--out-dir", type=Path, default=Path(S.LEDGER))
    args = parser.parse_args()
    known = load(args.known, args.known_sha256)["rows"]
    if not known:
        raise SystemExit("refused: the known file holds no row")
    plans, members = read_members(args)
    found, wanted = {}, collections.defaultdict(set)
    for _, source, owner, offset, _ in members:
        one = next(m for m in plans[source]["classes"][owner]["members"]
                   if m["offset"] == offset)
        rows = [(e["function"], e["at"]) for e in one["evidence"] if e["size"]]
        cut = sum(one["kinds"].values()) > len(one["evidence"])
        found[source, owner, offset] = (rows, cut)
        for function, at in rows:
            wanted[function].add((int(at, 16), int(offset, 16)))
    walk, answers = Walk(S.context()), {}
    for function, rows in sorted(wanted.items()):
        settled = Function(walk, int(function, 16)).settle(sorted(rows))
        answers |= {(function, hex(at), offset): text
                    for (at, offset), text in settled.items()}
    table = []
    for group, source, owner, offset, name in members:
        rows, cut = found[source, owner, offset]
        verdicts = [answers[f, at, int(offset, 16)] for f, at in rows]
        table.append({"group": group, "plan_sha256": source, "class": owner, "offset": offset,
                      "name": name, "verdict": judge(verdicts, cut), "list cut": cut,
                      "rows": [[*row, text]
                               for row, text in zip(rows, verdicts, strict=True)]})
    seen = {f"{row['function']} {row['at']}": sorted({
        text for (function, at, _), text in answers.items()
        if (function, at) == (row["function"], row["at"])}) for row in known}
    control = all(seen[f"{row['function']} {row['at']}"] == [row["verdict"]]
                  and judge([row["verdict"]], False) == "wrong" for row in known)
    counts = {group: dict(collections.Counter(
        one["verdict"] for one in table if one["group"] == group))
        for group in ("log", "plan only")}
    stamp = S.utc_stamp()
    target = args.out_dir / f"struct_check_{stamp}.json"
    with target.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump({
            "artifact_type": "second_method_result",
            "plan": args.plan.name, "plan_sha256": args.plan_sha256.lower(),
            "provenance": {
                "program_sha256": S.LOCKED_SHA256.lower(), "script_name": SCRIPT,
                "script_sha256": run_manifest.sha256(Path(__file__)), "run_mode": "READ_ONLY",
                "generated_utc": stamp,
                "logs": {Path(name).name: sha.lower() for name, sha in args.log},
                "known": args.known.name, "known_sha256": args.known_sha256.lower()},
            "run_manifest": run_manifest.make_manifest(
                __file__, ("capstone",), native=("capstone",), modules=(S, plan_structs)),
            "count_verification": {"members": len(table), **counts},
            "controls": {"known rows found as wrong": control}, "known rows": seen,
            "members": table}, handle, indent=0)
    for one in table:
        if one["group"] == "plan only" and one["verdict"] != "sound":
            print(one["verdict"], one["class"], one["offset"], one["rows"][:2])
    print(len(table), "members", counts, "\nknown rows found as wrong:", control)
    print(f"result: {target}\nresult sha256: {run_manifest.sha256(target)}")
    return 0 if control else 1


if __name__ == "__main__":
    raise SystemExit(main())
