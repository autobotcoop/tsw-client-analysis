r"""Decide every template-class row of a promotion plan again, from the image. READ_ONLY.

Runtime:
    Python: >=3.13
    Environments: analysis, .venv313
    Compatibility: Does not require Python features newer than 3.13.

The second method of commit_promotion.py for the rows of SOP Rev 1.47, Amendment V (case table
SM; RULES_REFERENCE.md, "Second method before a bulk COMMIT"). The fact: an entry is the scalar
deleting destructor of the class whose type descriptor is the record R, and its symbol is S.
Read here, with nothing of the planner or the gate code: names, type descriptors, locators and
primary tables by a walk of the image; the class path by a call of `undname` (clause 3); the
body by the small decoder below, which knows a closed set of instruction forms and stops at any
other. The plan gives only the four claims, compared after the deciding.

Verdicts: confirmed; contradicted, one ground is enough; unsettled, something could not be
read and nothing contradicts. Body: `ret 4`; a test of flag 1 on a stack cell; the first store
at the object's start is the own table's address.
Not looked at: that the stack cell is the first argument, what the calls do, the free itself.

    check_template_rows.py --plan <promotion_plan> --plan-sha256 <hex>
        --known <functions known to be wrong rows> --known-sha256 <hex> [--out-dir <folder>]

Refused, no result: a file or program with another SHA-256; a plan without a row of the item.
Controls: wrong rows made from the plan's rows, and every known function put as a row for each
of its classes, right in all but the fact. Each must come out as told, for its ground. One that
does not: the result is written, controls_ok is false, no row has `agrees` true, exit code 1.
Writes <out-dir>\template_second_method_<UTC>.json (default the Ledger; mode x), no code in it.
No SOP evidence.
"""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path

SCRIPT = "tools/ghidra/check_template_rows.py"
WORK = Path(__file__).resolve().parents[2]
PROGRAM, LEDGER = WORK / "TheSecretWorldDX11.exe", WORK.parent / "Ledger"
UNDNAME = r"C:\Tools\vc2010\VS10\VC\bin\undname.exe"
SUFFIX = " `RTTI Type Descriptor'"
SCALAR = "`scalar_deleting_destructor'"
NAME = re.compile(rb"(\.\?A[VU][\x21-\x7e]+)(\0?)")
HIDDEN = re.compile(r"\?A0x[0-9a-f]{8}@")  # an anonymous namespace
INSIDE = re.compile(r"\?(?:\d|[A-P]+@)\?\?")  # a scope inside a function
UNKNOWN_SCOPE = re.compile(r"\?A(?:0x(?![0-9a-f]{8}@)|@)")  # neither a type nor the above
BOUND = 256  # bytes of a body
EXECUTABLE = 0x20000000
EAX, ECX, EDX, ESP, EBP, ESI, EDI = 0, 1, 2, 4, 5, 6, 7
CALLS, RETURNS = {0xE8, (0xFF, 2)}, (0xC2, 0xC3)
# Forms without an operand byte: opcode (with its prefix) -> length.
PLAIN = {b"\xc3": 1, b"\xc2": 3, b"\x6a": 2, b"\x68": 5, b"\xe8": 5, b"\x3d": 5, b"\xa1": 5,
         b"\x64\xa1": 6, b"\x64\xa3": 6, b"\xf3\xa5": 2}
PLAIN |= {bytes([n]): 1 for n in range(0x50, 0x60)}
PLAIN |= {bytes([n]): 5 for n in range(0xB8, 0xC0)}
JUMPS = (0x72, 0x73, 0x74, 0x75, 0x77, 0x79, 0x7E, 0xEB)
PLAIN |= {bytes([n]): 2 for n in JUMPS}
# Forms with one: opcode -> (bytes after the operand, what is written: the register, the
# operand, neither; the numbers of the form that are known, where the opcode has several).
R, M, NONE = "register", "operand", ""
OPERAND = {
    b"\x03": (0, R, None), b"\x2b": (0, R, None), b"\x33": (0, R, None),
    b"\x8b": (0, R, None), b"\x8d": (0, R, None), b"\x8a": (0, "low", None),
    b"\x0f\xaf": (0, R, None), b"\x0f\xbd": (0, R, None), b"\x39": (0, NONE, None),
    b"\x3b": (0, NONE, None), b"\x84": (0, NONE, None), b"\x85": (0, NONE, None),
    b"\x88": (0, "low operand", None), b"\x0f\x94": (0, "low operand", None),
    b"\x89": (0, M, None), b"\x64\x89": (0, NONE, None), b"\x80": (1, NONE, (7,)),
    b"\x81": (4, M, (5,)), b"\x83": (1, M, (0, 1, 4, 5, 7)), b"\xc1": (1, M, (4,)),
    b"\xd3": (0, M, (4,)), b"\xc6": (1, "low operand", (0,)), b"\xc7": (4, M, (0,)),
    b"\xf6": (1, NONE, (0,)), b"\xff": (0, NONE, (2, 6)),
    b"\xf3\x0f\x7e": (0, NONE, None), b"\x66\x0f\xd6": (0, NONE, None)}

@dataclass(frozen=True)
class Image:
    """The sections as they are loaded, and changes laid over them (for the controls)."""

    sections: dict[int, bytes]
    code: list[tuple[int, int]]
    changes: dict[int, int] = field(default_factory=dict)

    def read(self, at: int, size: int) -> bytes:
        """Bytes at an address; fewer at the end of a section, none outside."""
        for start, body in self.sections.items():
            if start <= at < start + len(body):
                found = bytearray(body[at - start:at - start + size])
                for n in range(len(found)):
                    found[n] = self.changes.get(at + n, found[n])
                return bytes(found)
        return b""

    def word(self, at: int) -> int:
        """The 32-bit word at an address, 0 where there is none."""
        found = self.read(at, 4)
        return struct.unpack("<I", found)[0] if len(found) == 4 else 0


@dataclass(frozen=True)
class Walk:
    """Class names by record, empty where one does not end; for each function the tables it
    begins: (table, record)."""

    names: dict[int, str]
    begins: dict[int, list[tuple[int, int]]]
    tables: frozenset[int]


@dataclass(frozen=True)
class Step:
    """One instruction: address, opcode, operand form, its register, constant and target."""

    at: int
    opcode: int
    mode: int = 3
    rest: int = 0
    base: int | None = None
    constant: int = 0
    target: int | None = None
    constant_at: int = 0
    writes: frozenset[int] = frozenset()

@dataclass
class Decision:
    """What the image says of one entry, and what speaks against it or stays open."""

    record: int | None = None
    decorated: str | None = None
    symbol: str | None = None
    against: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)


def load(data: bytes) -> Image:
    """The sections of a 32-bit PE file at their addresses."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    count, optional = struct.unpack_from("<H12xH", data, pe + 6)
    base = struct.unpack_from("<I", data, pe + 52)[0]
    sections, code = {}, []
    for n in range(count):
        at = pe + 24 + optional + 40 * n
        _, place, size, raw = struct.unpack_from("<4I", data, at + 8)
        sections[base + place] = data[raw:raw + size]
        if struct.unpack_from("<I", data, at + 36)[0] & EXECUTABLE:
            code.append((base + place, base + place + size))
    return Image(sections, code)


def walk(image: Image) -> Walk:
    """Name -> type descriptor -> locator of a primary table -> table -> its slot 0."""
    names = {start + m.start() - 8: m[1].decode("ascii") if m[2] else ""
             for start, body in image.sections.items() for m in NAME.finditer(body)}
    views = {start: memoryview(body[:len(body) // 4 * 4]).cast("I")
             for start, body in image.sections.items()}
    locators = {}
    for start, view in views.items():
        for n, value in enumerate(view):
            at = start + 4 * n - 12
            if value in names and image.word(at) == 0 and image.word(at + 4) == 0:
                tree = image.word(at + 16)
                if tree and 0 < image.word(tree + 8) < BOUND:
                    locators[at] = value
    begins, tables = defaultdict(list), set()
    for start, view in views.items():
        for n, value in enumerate(view):
            if value in locators:
                table = start + 4 * n + 4
                slot = image.word(table)
                if any(a <= slot < b for a, b in image.code):
                    begins[slot].append((table, locators[value]))
                    tables.add(table)
    return Walk(names, dict(begins), frozenset(tables))


def ask_undname(names: list[str], size: int = 40) -> dict[str, str]:
    """Clause 3: decorated name -> class path, `_` for spaces; a failing text is left out."""
    wanted = {f"??_R0{name[1:]}@8": name for name in dict.fromkeys(names)}
    inputs = list(wanted)

    def ask(group: list[str]) -> dict[str, str]:
        said = subprocess.run([UNDNAME, "0x1000", *group], capture_output=True, text=True,
                              check=True).stdout
        found = {}
        for block in said.split("Undecoration of :- ")[1:]:
            asked, _, answer = block.partition("is :- ")
            found[asked.strip()[1:-1]] = answer.strip()[1:-1]
        return found

    paths = {}
    with ThreadPoolExecutor(4) as pool:
        for found in pool.map(ask, (inputs[n:n + size] for n in range(0, len(inputs), size))):
            for asked, text in found.items():
                path = text.removesuffix(SUFFIX)
                if asked in wanted and text.count(SUFFIX) == 1 and path != text and path and (
                        "??" not in path):
                    paths[wanted[asked]] = path.replace(" ", "_")
    return paths


def plain(at: int, key: bytes, code: bytes) -> tuple[Step, int]:
    """A form without an operand byte."""
    opcode, length = int.from_bytes(key), PLAIN[key]
    target, writes = None, set()
    if opcode in JUMPS:
        target = at + 2 + int.from_bytes(code[1:2], signed=True)
    elif 0x58 <= opcode <= 0x5F or 0xB8 <= opcode <= 0xBF:
        writes = {opcode & 7}
    elif opcode in (0xA1, 0x64A1):
        writes = {EAX}
    elif opcode == 0xF3A5:
        writes = {ECX, ESI, EDI}
    elif opcode in CALLS:
        writes = {EAX, ECX, EDX}
    constant = int.from_bytes(code[1:3], "little") if opcode == 0xC2 else 0
    return Step(at, opcode, constant=constant, target=target, constant_at=at + 1,
                writes=frozenset(writes)), length


def step(image: Image, at: int) -> tuple[Step, int] | None:
    """The instruction at an address and its length; None: not one of the known forms."""
    code = image.read(at, 16).ljust(16, b"\0")
    for size in (3, 2, 1):
        if code[:size] in PLAIN:
            return plain(at, code[:size], code)
        if code[:size] in OPERAND:
            break
    else:
        return None
    after, written, known = OPERAND[code[:size]]
    opcode, form = int.from_bytes(code[:size]), code[size]
    mode, rest, base = form >> 6, form >> 3 & 7, form & 7
    if (known and rest not in known) or (opcode, mode) == (0xF6, 3):
        return None  # a flag tested in a register is not followed
    length = size + 1
    if mode != 3 and base == ESP:
        index, base = code[length] >> 3 & 7, code[length] & 7
        length += 1
        if mode == 0 and base == EBP:
            base, length = None, length + 4
        elif index != ESP:
            base = None  # more than one register: no object's start
    elif mode == 0 and base == EBP:
        base, length = None, length + 4
    length += {1: 1, 2: 4}.get(mode, 0)
    writes = {R: {rest}, "low": {rest & 3}}.get(written, set())
    if mode == 3 and not (opcode == 0x83 and rest == 7):
        writes = {M: {base}, "low operand": {base & 3}}.get(written, writes)
    if (opcode, rest) in CALLS:
        writes = {EAX, ECX, EDX}
    constant = int.from_bytes(code[length:length + after], "little")
    return Step(at, opcode, mode, rest, base, constant, None, at + length,
                frozenset(writes)), length + after

def body(image: Image, entry: int) -> tuple[list[Step], str]:
    """The instructions from the entry to the return that no jump passes, and why it could
    not be read."""
    if image.read(entry, 1) in (b"\xe9", b"\xeb"):
        return [], "the entry begins with a jump; it is not followed"
    steps, at = [], entry
    while at < entry + BOUND:
        made = step(image, at)
        if made is None or len(image.read(at, made[1])) < made[1]:
            return steps, f"no known instruction at {at:#x}"
        steps.append(made[0])
        at += made[1]
        if made[0].opcode in RETURNS and not any((s.target or 0) >= at for s in steps):
            places = {s.at for s in steps}
            astray = [s for s in steps if s.target is not None and s.target not in places]
            return steps, "a jump leaves the body" if astray else ""
    return steps, f"no return within {BOUND} bytes"


def stores(steps: list[Step], tables: frozenset[int]) -> tuple[list[Step], bool]:
    """The constants stored at the object's start, in order; whether a table goes elsewhere."""
    this, found, elsewhere = {ECX}, [], False
    for s in steps:
        if s.opcode == 0xC7:
            if s.mode == 0 and s.base in this:
                found.append(s)
            elif s.constant in tables and s.base not in this:
                elsewhere = True
        copied = (s.opcode, s.mode) == (0x8B, 3) and s.base in this
        this -= s.writes
        if copied:
            this.add(s.rest)
    return found, elsewhere


def look(image: Image, seen: Walk, entry: int, made: Decision, own: int | None) -> None:
    """The four questions to the body."""
    steps, unread = body(image, entry)
    if unread:
        made.unread.append(unread)
        return
    if any((s.opcode, s.constant) != (0xC2, 4) for s in steps if s.opcode in RETURNS):
        made.against.append("no `ret 4`")
    flags = {s.constant for s in steps
             if s.opcode == 0xF6 and s.mode != 3 and s.base in (ESP, EBP)}
    if 2 in flags:
        made.against.append("the body has the vector form")
    if 1 not in flags:
        made.against.append("no test of flag 1")
    found, elsewhere = stores(steps, seen.tables)
    if elsewhere:
        made.unread.append("a table is stored through a register not followed")
    elif own not in [s.constant for s in found]:
        made.against.append("the own table's address is not stored")
    elif found[0].constant != own:
        made.against.append("another class's table is stored before the own")


def decide(image: Image, seen: Walk, paths: dict[str, str], entry: int) -> Decision:
    """What the image says of an entry; no claim of the plan is known here."""
    made, begun = Decision(), seen.begins.get(entry, [])
    records = {record for _, record in begun}
    if not begun:
        made.against.append("the entry stands in no slot 0 of a primary table")
    elif len(records) > 1:
        made.against.append("more than one record")
    else:
        made.record = begun[0][1]
        made.decorated = seen.names[made.record] or None
    if made.record is not None and made.decorated is None:
        made.unread.append("the decorated name does not end inside the image")
    elif made.decorated is not None:
        if not made.decorated.startswith("?$", 4):
            made.against.append("the class is no template by its decorated name")
        if HIDDEN.search(made.decorated):
            made.against.append("anonymous namespace in the decorated name (clause 2)")
        if INSIDE.search(made.decorated):
            made.against.append("function-local scope in the decorated name (clause 2)")
        if UNKNOWN_SCOPE.search(made.decorated):
            made.unread.append("a scope in the decorated name cannot be read (clause 2)")
        path = paths.get(made.decorated)
        if path is None:
            made.unread.append("undname gives no text that passes the checks of clause 3")
        else:
            made.symbol = f"{path}::{SCALAR}"
    if len(begun) == 1:
        look(image, seen, entry, made, begun[0][0])
    elif begun and len(records) == 1:
        made.unread.append("the class has more than one primary table")
    return made


def compare(made: Decision, claim: dict) -> tuple[str, list[str]]:
    """The verdict on a claimed row, and its grounds."""
    against = list(made.against)
    if made.record is not None:
        if int(claim["record"], 16) != made.record:
            against.append(f"record place: here {made.record:#x}")
        if made.decorated and claim["decorated_name"] != made.decorated:
            against.append(f"decorated name: here {made.decorated}")
    if made.symbol is not None and claim["proposed_name"] != made.symbol:
        against.append(f"symbol: here {made.symbol}")
    if against:
        return "contradicted", against
    return ("unsettled", made.unread) if made.unread else ("confirmed", [])


def claims_of(plan: dict) -> list[dict]:
    """The four claims of every row of the item."""
    return [{"function_entry": r["function_entry"], "proposed_name": r["proposed_name"],
             "decorated_name": r["facts"]["amendment_v"]["decorated_name"],
             "record": r["facts"]["amendment_v"]["record"]}
            for r in plan["records"] if (r["facts"] or {}).get("amendment_v")]


def changed_bodies(image: Image, seen: Walk, claims: list[dict]) -> list[tuple]:
    """Controls: a body with one change, as (label, claim, image, expected, ground)."""
    out = []
    for claim in claims:
        entry = int(claim["function_entry"], 16)
        steps, unread = body(image, entry)
        found, _ = stores(steps, seen.tables)
        flag = next((s for s in steps if s.opcode == 0xF6), None)
        if unread or flag is None or not found:
            continue

        def put(at: int, value: int, size: int = 4) -> Image:
            return replace(image, changes={
                at + n: b for n, b in enumerate(value.to_bytes(size, "little"))})

        if not out:
            out += [
                ("no `ret 4`", claim, put(steps[-1].constant_at, 8, 2), "contradicted",
                 "no `ret 4`"),
                ("no test of flag 1", claim, put(flag.constant_at, 4, 1), "contradicted",
                 "no test of flag 1"),
                ("the vector form's flag", claim, put(flag.constant_at, 2, 1), "contradicted",
                 "the body has the vector form"),
                ("the own table not stored", claim, put(
                    found[0].constant_at, found[0].constant + 4), "contradicted",
                 "the own table's address is not stored"),
                ("a jump at the entry", claim, put(entry, 0xE9, 1), "unsettled", "jump"),
                ("an unknown instruction", claim, put(entry, 0x0F, 1), "unsettled",
                 "no known instruction")]
        if len(found) > 1 and found[0].constant != found[1].constant:
            swapped = {**put(found[0].constant_at, found[1].constant).changes,
                       **put(found[1].constant_at, found[0].constant).changes}
            return [*out, ("another table stored first", claim, replace(
                image, changes=swapped), "contradicted", "stored before the own")]
    return out


def known_rows(image: Image, seen: Walk, paths: dict[str, str], known: dict) -> list[tuple]:
    """Every known function as a row for each of its classes, with the ground it must have."""
    out = []
    for sort, functions in known["functions"].items():
        for text in functions:
            for record in sorted({r for _, r in seen.begins.get(int(text, 16), ())}):
                name = seen.names[record]
                out.append((sort, {
                    "function_entry": f"{int(text, 16):08X}", "record": f"{record:#x}",
                    "decorated_name": name,
                    "proposed_name": f"{paths.get(name, '')}::{SCALAR}"}, image,
                    "contradicted", tuple(known["grounds"][sort])))
    return out


def controls_of(image: Image, seen: Walk, claims: list[dict]) -> list[tuple]:
    """Wrong rows made from the plan's rows."""
    first = claims[0]
    symbol, entry = first["proposed_name"], int(first["function_entry"], 16)
    other = next((r for r in seen.begins if len(seen.begins[r]) == 1 and r != entry
                  and seen.names[seen.begins[r][0][1]].startswith("?$", 4)), None)
    out = [
        ("one letter changed", first | {"proposed_name": "Q" + symbol[1:]}, image,
         "contradicted", "symbol"),
        ("a space taken back", first | {"proposed_name": symbol.replace("_", " ", 1)}, image,
         "contradicted", "symbol"),
        ("the vector form's name", first | {"proposed_name": symbol.replace(
            "`scalar_", "`vector_")}, image, "contradicted", "symbol"),
        ("no slot 0 of a primary table", first | {"function_entry": f"{entry + 1:08X}"}, image,
         "contradicted", "no slot 0")]
    if other is not None:
        place = seen.begins[other][0][1]
        out += [
            ("the decorated name of another class", first | {
                "decorated_name": seen.names[place]}, image, "contradicted", "decorated name"),
            ("the record of another class", first | {
                "decorated_name": seen.names[place], "record": f"{place:#x}"}, image,
             "contradicted", "record place")]
    if len(claims) > 1:
        out += [("two symbols exchanged", a | {"proposed_name": b["proposed_name"]}, image,
                 "contradicted", "symbol") for a, b in (claims[:2], claims[1::-1])]
    return out + changed_bodies(image, seen, claims)


def check(plan: dict, image: Image, known: dict) -> dict:
    """Rows with their verdicts, the controls, and whether these hold."""
    claims, seen = claims_of(plan), walk(image)
    entries = {int(c["function_entry"], 16) for c in claims}
    listed = {int(a, 16) for functions in known["functions"].values() for a in functions}
    names = {seen.names[r] for e in entries | listed for _, r in seen.begins.get(e, ())} - {""}
    paths = ask_undname(sorted(names))
    decided = {e: decide(image, seen, paths, e) for e in sorted(entries)}
    rows = []
    for claim in claims:
        verdict, ground = compare(decided[int(claim["function_entry"], 16)], claim)
        rows.append(claim | {"verdict": verdict, "ground": ground})
    controls = []
    met = set()
    for label, claim, shown, expected, ground in [
            *controls_of(image, seen, claims), *known_rows(image, seen, paths, known)]:
        met.add(int(claim["function_entry"], 16))
        wanted = (ground,) if isinstance(ground, str) else ground
        verdict, given = compare(
            decide(shown, seen, paths, int(claim["function_entry"], 16)), claim)
        controls.append({"control": label, "input": claim, "expected": expected,
                         "given": verdict, "ground": given,
                         "held": verdict == expected and any(
                             w in g for w in wanted for g in given)})
    sound = bool(listed) and listed <= met and all(c["held"] for c in controls)
    for row in rows:
        row["agrees"] = sound and row["verdict"] == "confirmed"
    counts = Counter(r["verdict"] for r in rows)
    return {"rows": rows, "controls": controls, "controls_ok": sound, "counts": {
        v: counts[v] for v in ("confirmed", "contradicted", "unsettled")}}


def main() -> int:
    """Read the plan and the program, decide, write the result."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--known", required=True, type=Path)
    parser.add_argument("--known-sha256", required=True)
    parser.add_argument("--out-dir", type=Path, default=LEDGER)
    given = parser.parse_args()
    text, data = given.plan.read_bytes(), PROGRAM.read_bytes()
    known = given.known.read_bytes()
    plan_sha, known_sha = (hashlib.sha256(t).hexdigest() for t in (text, known))
    if plan_sha != given.plan_sha256.lower():
        raise SystemExit("refused: the plan has another SHA-256 than given")
    if known_sha != given.known_sha256.lower():
        raise SystemExit("refused: the known functions have another SHA-256 than given")
    plan, program_sha = json.loads(text), hashlib.sha256(data).hexdigest()
    if plan["provenance"]["program_sha256"].lower() != program_sha:
        raise SystemExit("refused: the plan is for another program")
    if not claims_of(plan):
        raise SystemExit("refused: the plan holds no row of a template class")
    now = datetime.now(UTC)
    result = {
        "artifact_type": "template_second_method", "run_mode": "READ_ONLY",
        "script_name": SCRIPT,
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "created_utc": f"{now:%Y-%m-%dT%H:%M:%SZ}", "program_sha256": program_sha,
        "plan": given.plan.name, "plan_sha256": plan_sha,
        "known": given.known.name, "known_sha256": known_sha,
        **check(plan, load(data), json.loads(known))}
    out = given.out_dir / f"template_second_method_{now:%Y%m%dT%H%M%SZ}.json"
    made = json.dumps(result, indent=1).encode()
    with out.open("xb") as handle:
        handle.write(made)
    held = sum(c["held"] for c in result["controls"])
    print(f"{result['counts']}; controls held {held} of {len(result['controls'])}")
    for bad in [c for c in result["controls"] if not c["held"]][:20]:
        print("control failed:", bad["control"], bad["input"]["function_entry"], bad["given"])
    print(out, hashlib.sha256(made).hexdigest())
    return 0 if result["controls_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
