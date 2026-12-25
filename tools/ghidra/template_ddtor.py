"""Template classes in the deleting-destructor kind: item 2 of SOP Rev 1.47 (Amendment V).

Used by sop_gates.py alone (evaluate_ddtor, evaluate_ctordtor, ddtor_validation). A class is
its type descriptor in the image: the decorated name with the place of the record. The first
part (class path, checks of clause 3, collisions of clause 4) is taken over unchanged from
next_batch/amendment_v_names_20261223.py (SHA-256 340906c2...), whose cases and controls the
adoption record names; the second part joins it to the gate code.
Read-only: nothing here opens the Ghidra project or writes a file.
Runtime: Python >=3.13; environment: .venv313 (pydemumble 0.1.3, asked by its file's hash).
"""

import collections
import hashlib
import importlib.util
import itertools
import json
import re
import subprocess
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

UNDNAME = r"C:\Tools\vc2010\VS10\VC\bin\undname.exe"
ANSWER = re.compile(r'Undecoration of :- "(.*?)"\s*is :- "(.*?)"\s*(?=Undecoration|\Z)',
                    re.DOTALL)
SUFFIX = " `RTTI Type Descriptor'"
DIRECT = "`RTTI Type Descriptor Name'"
KINDS = {"V": "class ", "U": "struct "}
# replacement (2) is made by separated(), at the closers of template arguments alone
SIGN = re.compile(r"(?<!\w)operator\s*(>>=|<<=|->\*|<=|>=|>>|<<|->|<|>|\(\))")
BEFORE = re.compile("[A-Za-z0-9_]")
CLOSERS = "(2)"
REPLACEMENTS = ((r", ", ","), (CLOSERS, " >"),
                (r"(?<![A-Za-z0-9_])const(?=[>,])", "const "),
                (r"__cdecl \*\)", "__cdecl*)"), (r"\) const(?![A-Za-z0-9_])", ")const"),
                (r"\*const(?![A-Za-z0-9_])", "* const"))
PATH, FULL, REGRESSION = "0x1000", "0x0000", "0x3000"
UNRESOLVED = "[UNRESOLVED]"
LIMITS = ("a sign changed inside a name so that another good name results (class and struct "
          "exchanged, an @ put in) passes every check of clause 3; only the complete read of "
          "the name stands against it")
SPELLING = ("the two readers are compared in the form with the words; this does not verify "
            "the name-only spelling")


@dataclass
class Read:
    """A decorated name as read from an image, and whether it was read to its zero byte."""

    name: str
    complete: bool = True
    record: int = 0


@dataclass
class Outcome:
    """The class path of a name, or the checks that turned it away."""

    name: str
    path: str = ""
    reasons: list[str] = field(default_factory=list)
    difference: tuple[str, str] | None = None
    record: int = 0

    @property
    def written(self) -> str:
        """The path as it is written, or the mark of an open class."""
        return UNRESOLVED if self.reasons else class_name(self.path)


@dataclass
class Readers:
    """undname for a list of inputs with one option; the binding for one name."""

    undname: Callable[[list[str], str], list[str]]
    binding: Callable[[str], str]


def undname(inputs: list[str], option: str, size: int = 40) -> list[str]:
    """The texts of Microsoft's tool, in order; empty where it gives none."""
    groups: list[list[str]] = [[]]
    for text in inputs:
        if len(groups[-1]) == size or sum(map(len, groups[-1])) + len(text) > 25000:
            groups.append([])
        groups[-1].append(text)

    def ask(group: list[str]) -> list[str]:
        if not group:
            return []
        run = subprocess.run([UNDNAME, option, *group], capture_output=True, text=True,
                             check=True)
        found = dict(ANSWER.findall(run.stdout))
        return [found.get(text, "") for text in group]

    with ThreadPoolExecutor(4) as pool:
        return [text for found in pool.map(ask, groups) for text in found]


def read_name(image: bytes, at: int, limit: int | None = None) -> Read:
    """The bytes from a place to the zero byte; incomplete when the image or a limit ends."""
    end = image.find(b"\0", at)
    stop = len(image) if end < 0 else end
    complete = end >= 0 and at >= 0
    if limit is not None and stop - at > limit:
        stop, complete = at + limit, False
    return Read(image[at:stop].decode("latin1"), complete)


def wrapped(name: str) -> str:
    """The input of clause 3: the name without its first point, as a type descriptor."""
    return f"??_R0{name[1:]}@8"


def cut(text: str) -> tuple[str, str]:
    """The text before the literal suffix, and what is wrong with it (empty: nothing)."""
    if text.count(SUFFIX) != 1 or not text.endswith(SUFFIX):
        return "", "clause 3, the output check: the suffix"
    path = text.removesuffix(SUFFIX)
    if not path:
        return "", "clause 3, the output check: an empty path"
    if "??" in path:
        return "", "clause 3, the output check: ?? in the path"
    return path, ""


def class_name(path: str) -> str:
    """The path with each space replaced; nothing else is changed."""
    return path.replace(" ", "_")


def encoding(name: str) -> str:
    """What is wrong with the form of a name (empty: nothing)."""
    if not name.startswith(".?A") or len(name) < 5:
        return "clause 3, the encoding"
    if name[3] not in KINDS:
        return "clause 3, the kind"
    return ""


def direct(name: str, binding: Callable[[str], str]) -> tuple[str, str]:
    """The binding's text for the whole name without its ending, and what is wrong."""
    if " " in name or "`" in name:
        return "", "clause 3, the direct route: a sign that may not stand in a name"
    text = binding(name)
    if text.count(DIRECT) != 1 or not text.endswith(DIRECT):
        return "", "clause 3, the direct route"
    rest = text.removesuffix(DIRECT).rstrip(" ")
    if not rest:
        return "", "clause 3, the direct route"
    if not rest.startswith(KINDS.get(name[3:4], "")):
        return rest, "clause 3, the kind"
    return rest, ""


def closers(text: str) -> set[int] | None:
    """The places of the `>` that close template arguments; None: not established.

    Every way of cutting the signs after the word operator is tried; those on which the text
    matches whole must leave the same brackets, and each `<` left must follow a word sign.
    """
    cuts = [[range(m.start(1), m.start(1) + n) for n in range(1, len(m[1]) + 1)
             if SIGN.fullmatch("operator" + m[1][:n])] for m in SIGN.finditer(text)]
    ways = [signs for way in itertools.product(*cuts)
            if matched(text, signs := set().union(*way)) is not None]
    left = {tuple(k for k, c in enumerate(text) if c in "<>()" and k not in signs)
            for signs in ways}
    if len(left) != 1:
        return None
    brackets = left.pop()
    if any(text[k] == "<" and not BEFORE.match(text[k - 1:k]) for k in brackets):
        return None
    return matched(text, ways[0])


def matched(text: str, signs: set[int]) -> set[int] | None:
    """The places of the `>` that close a `<`; None: the brackets do not match whole."""
    stack, found = [], set()
    for k, sign in enumerate(text):
        if k in signs:
            continue
        if sign in "<(":
            stack.append(sign)
        elif sign in ">)":
            if not stack or stack.pop() != {">": "<", ")": "("}[sign]:
                return None
            if sign == ">":
                found.add(k)
    return None if stack else found


def separated(text: str) -> str:
    """Replacement (2): adjacent closers parted; a text not established as it is."""
    found = closers(text) or set()
    return "".join(" >" if k in found and k - 1 in found else sign
                   for k, sign in enumerate(text))


def comparison(first_text: str, second_rest: str) -> bool:
    """The rule of the adoption record: undname's full text against the binding's rest."""
    first, wrong = cut(first_text)
    if wrong or not second_rest or closers(second_rest) is None:
        return False
    for old, new in REPLACEMENTS:
        if old == CLOSERS:
            second_rest = separated(second_rest)
            continue
        second_rest = re.sub(old, new, second_rest)
    return first == second_rest


def input_check(read: Read, full_text: str, binding: Callable[[str], str]) -> list[str]:
    """The second and third paragraph of clause 3, without a look at the path."""
    if not read.complete:
        return ["clause 3, the read"]
    form = encoding(read.name)
    if form == "clause 3, the encoding":
        return [form]
    rest, wrong = direct(read.name, binding)
    reasons = [r for r in dict.fromkeys((form, wrong)) if r]
    if closers(rest) is None:
        return [*reasons, "clause 3, replacement (2)"]
    if not comparison(full_text, rest):
        reasons.append("clause 3, the comparison")
    return reasons


def judge(reads: list[Read], readers: Readers) -> list[Outcome]:
    """Clause 3 for names as read: the path, or every check that fails."""
    usable = [r for r in reads if r.complete and encoding(r.name) != "clause 3, the encoding"]
    names = list(dict.fromkeys(r.name for r in usable))
    inputs = [wrapped(n) for n in names]
    paths = dict(zip(names, readers.undname(inputs, PATH), strict=True))
    full = dict(zip(names, readers.undname(inputs, FULL), strict=True))
    again = dict(zip(names, readers.undname([n[1:] for n in names], REGRESSION), strict=True))
    out = []
    for read in reads:
        made = Outcome(read.name, record=read.record)
        made.reasons = input_check(read, full.get(read.name, ""), readers.binding)
        if read.name in paths and read.complete:
            made.path, wrong = cut(paths[read.name])
            if wrong:
                made.reasons.append(wrong)
            elif again[read.name] != made.path:
                made.reasons.append("clause 3, the regression check")
                made.difference = (made.path, again[read.name])
        out.append(made)
    return out


def collisions(outcomes: Iterable[Outcome]) -> list[Outcome]:
    """Clause 4: different descriptors with one path, extracted or written, are all open."""
    kept = list(outcomes)
    groups: dict[str, set[tuple]] = collections.defaultdict(set)
    for made in kept:
        if made.path:
            groups[made.path].add((made.name, made.record))
            groups[class_name(made.path)].add((made.name, made.record))
    for made in kept:
        if made.path and (len(groups[made.path]) > 1
                          or len(groups[class_name(made.path)]) > 1):
            made.reasons.append("clause 4")
    return kept


# ---- the joint to the gate code ----
READER_SHA256 = "800eedf35ed47234291be32acfe9f56352b309d5bd9a1734f9c3c9d7d7764ae2"
ANONYMOUS = re.compile(r"\?A0x[0-9a-f]{8}@")
LOCAL = re.compile(r"\?(?:[0-9]|[A-P]+@)\?\?")
NAME = re.compile(rb"\.\?A[VU][\x21-\x7e]+(?=\0)")
EXCLUSION = ("template classes and classes in an anonymous namespace are `[UNRESOLVED]`, "
             "whatever name can be read for them (Amendment V)")
CTOR_DTOR = ("under this subsection a class D that is a template class or lies in an "
             "anonymous namespace is `[UNRESOLVED]` (Amendment V)")
ROUND_TRIP = "template_round_trip"
# the two template builds of the adoption record, point 7, without and with folding
NAMED_BUILDS = {
    ("plain", "gt_noicf.exe"):
        "f5a67912278cdbf8a35c11a9248be5902cf644ff181a53fe2c733a4d38cbe345",
    ("plain", "gt_icf.exe"):
        "cab184a94ac7598788ace9c6192f9914608b249d040d90893b390e044afeb1ff",
    ("ltcg", "gt_noicf.exe"):
        "b304c95a995b9dc36e24b615b1b4285e1124c7ce1deb863d47cd783bfc45526c",
    ("ltcg", "gt_icf.exe"):
        "20a2a00ad88c35b4d68d13d8522b074c17463c18f24e7d4028ce721ee07c0baa"}
SECOND_METHOD = "template_second_method"
VERDICTS = ("confirmed", "contradicted", "unsettled")
NOT_VERIFIED = "clause 3, the independent reader: cannot be verified"


@dataclass
class Row:
    """What item 2 says of one function: its class's record, the path, the open clauses."""

    decorated: str
    record: int
    path: str
    clauses: list[str]
    inlined: bool


def is_template(name: str) -> bool:
    """Whether the class itself is an instance of a class template."""
    return name.startswith("?$", 4)


def touched(name: str) -> bool:
    """Whether the exclusion of item 1 is about this class, by its decorated name."""
    return "?$" in name or bool(ANONYMOUS.search(name))


def excluded_scope(name: str) -> bool:
    """Clause 2, on the decorated name: a scope in the path or in any argument."""
    return bool(ANONYMOUS.search(name) or LOCAL.search(name))


def load_binding() -> tuple[Callable[[str], str] | None, dict]:
    """The independent reader when its installed file is the pinned one, and that file."""
    spec = importlib.util.find_spec("pydemumble")
    if spec is None or spec.origin is None:
        return None, {"file": None, "sha256": None}
    file = Path(spec.origin).with_name("pydemumble.pyd")
    digest = hashlib.sha256(file.read_bytes()).hexdigest() if file.exists() else None
    known = {"file": file.name, "sha256": digest}
    if digest != READER_SHA256:
        return None, known
    import pydemumble  # only after its file's hash was asked
    return pydemumble.demangle, known


def word(ctx: dict, place: int | None) -> int | None:
    """The 32-bit word at an address of the image."""
    at = -1 if place is None else place - ctx["B"]
    return int.from_bytes(ctx["img"][at:at + 4], "little") if (
        0 <= at <= len(ctx["img"]) - 4) else None


def name_at(ctx: dict, record: int | None) -> Read | None:
    """The whole decorated name of a type descriptor, or None where none begins."""
    at = -1 if record is None else record + 8 - ctx["B"]
    if at < 0 or ctx["img"][at:at + 3] != b".?A":
        return None
    read = read_name(ctx["img"], at)
    read.record = record
    return read


def records(ctx: dict) -> dict:
    """The classes of the image by record: pointer, places, and slot 0 -> its records."""
    if "_v_records" not in ctx:
        image, start = ctx["img"], ctx["B"]
        met = [m.start() - 8 for m in NAME.finditer(image) if m.start() >= 8]
        pointer = collections.Counter(image[p:p + 4] for p in met).most_common(1)[0][0]
        owners: dict[int, set[int]] = collections.defaultdict(set)
        rn = ctx["rn"]
        for place in range(rn.r0, rn.r1 - 4, 4):
            locator = word(ctx, place)
            if (locator is None or not rn.r0 <= locator < rn.r1 or word(ctx, locator) != 0
                    or word(ctx, locator + 4) != 0):
                continue
            record, first = word(ctx, locator + 12), word(ctx, place + 4)
            if first in ctx["body"] and name_at(ctx, record):
                owners[first].add(record)
        ctx["_v_records"] = {
            "pointer": int.from_bytes(pointer, "little"), "owners": dict(owners),
            "places": {p + start for p in met if image[p:p + 4] == pointer}}
    return ctx["_v_records"]


def outcomes(ctx: dict) -> dict[int, Outcome]:
    """Clauses 3 and 4 for every type descriptor of the image, by its place."""
    if "_v_outcomes" not in ctx:
        known = records(ctx)
        places = sorted(known["places"].union(*known["owners"].values()))
        binding, ctx["_v_reader"] = load_binding()
        usable = binding is not None and Path(UNDNAME).exists()
        reads = [name_at(ctx, place) for place in places]
        if usable:
            made = collisions(judge(reads, Readers(undname, binding)))
        else:
            made = [Outcome(r.name, reasons=[NOT_VERIFIED], record=r.record) for r in reads]
        ctx["_v_outcomes"] = dict(zip(places, made, strict=True))
    return ctx["_v_outcomes"]


def by_record(ctx: dict) -> dict:
    """The same image with every class keyed by its record (clause 6)."""
    rn, pointer = ctx["rn"], records(ctx)["pointer"]

    def at(place: int | None) -> int | None:
        return word(ctx, place)

    def key(place: int | None) -> str | None:
        read = name_at(ctx, place)
        return f"{read.name}|{place:x}" if read else None

    bases: dict[str, set] = {}
    primary: dict[str, list] = {}
    slots = collections.defaultdict(list)
    for place in range(rn.r0, rn.r1 - 4, 4):
        locator = at(place)
        if locator is None or not rn.r0 <= locator < rn.r1 or at(locator) != 0:
            continue
        own = key(at(locator + 12))
        if own is None or at(at(locator + 12)) != pointer:
            continue
        if own not in bases:
            tree = at(locator + 16)
            many, table = at(tree + 8) or 0, at(tree + 12)
            listed = (at(at(table + 4 * i)) for i in range(min(many, 200)))
            found = (key(place) for place in listed if at(place) == pointer)
            bases[own] = {own, *filter(None, found)}
        first, offset = at(place + 4), at(locator + 4)
        if first in ctx["body"]:
            slots[first].append((own, offset, 0))
            if offset == 0:
                primary.setdefault(own, [first])
    reader = SimpleNamespace(u=at, r0=rn.r0, r1=rn.r1, td_name=key, demangle=lambda n: n,
                             prim_vt=primary, bases=bases, vt_slots=slots)
    shared = {k: v for k, v in ctx.items() if not k.startswith("_")}
    body = {f: ctx["body"][f] for f in {v[0] for v in primary.values()}}
    return {**shared, "rn": reader, "body": body, "_formal": {}}


def inlined(ctx: dict) -> set[int]:
    """The functions that Anchor 2 takes by the inlined route with classes as records."""
    if "_v_inlined" not in ctx:
        import sop_gates  # the gate code imports this file
        ctx["_v_inlined"] = set(sop_gates._ddtor(by_record(ctx))["pred"])
    return ctx["_v_inlined"]


def by_text(ctx: dict, function: int, name: str) -> bool:
    """Whether the inlined route holds when equal stand-in names are one class."""
    import sop_gates
    chain = sop_gates._ctordtor(ctx)["info"].get(function, ((),))[0]
    bases = ctx["rn"].bases
    return bool(chain) and chain[0] == name and all(
        b == a or b in bases.get(a, ()) for a, b in itertools.pairwise(chain))


def class_of(ctx: dict, function: int) -> Outcome | None:
    """The class whose primary vtable begins with a function, when item 1 is about it."""
    found = sorted(records(ctx)["owners"].get(function, ()))
    if not any(touched(name_at(ctx, place).name) for place in found):
        return None
    made = outcomes(ctx)[found[0]]
    if len(found) > 1 and "clause 4" not in made.reasons:
        made = Outcome(made.name, made.path, [*made.reasons, "clause 4"], None, made.record)
    return made


def row(ctx: dict, function: int, form: str, name: str) -> Row | None:
    """Clauses 1 to 4 and 6 for a deleting destructor; None: a class item 1 leaves alone."""
    made = class_of(ctx, function)
    if made is None:
        return None
    holds = function in inlined(ctx)
    alone = not holds and by_text(ctx, function, name)
    clauses = []
    if not is_template(made.name) or form != "scalar" or not (holds or alone):
        clauses.append("clause 1")
    if excluded_scope(made.name):
        clauses.append("clause 2")
    clauses += made.reasons
    if alone:
        clauses.append("clause 6")
    path = "" if any(r.startswith("clause 3") for r in made.reasons) else class_name(made.path)
    return Row(made.name, made.record, path, clauses, holds or alone)


def round_trip_rows(ctx: dict) -> tuple[list[dict], dict | None]:
    """The saved round-trip result the run was given (clause 5), and its file."""
    file = ctx.get("round_trip")
    if not file:
        return [], None
    if "_v_round_trip" not in ctx:
        data = Path(file).read_bytes()
        result = json.loads(data)
        if (result.get("artifact_type") != ROUND_TRIP
                or result.get("program_sha256") != ctx["sha"]):
            raise SystemExit(f"refused: {file} is no {ROUND_TRIP} of this program")
        ctx["_v_round_trip"] = (result["rows"], {
            "file": Path(file).name, "sha256": hashlib.sha256(data).hexdigest()})
    return ctx["_v_round_trip"]


def came_back(ctx: dict, function: int, symbol: str, decorated: str) -> bool:
    """Clause 5: the result holds this entry with this symbol and this decorated name."""
    return any(int(r["function_entry"], 16) == function and r["proposed_name"] == symbol
               and r["decorated_name"] == decorated and r["came_back_whole"] is True
               for r in round_trip_rows(ctx)[0])


def close(ctx: dict, function: int, rec: dict, found: Row, fails: list[str]) -> None:
    """The facts, and the status and reason, of a row that the other checks let through."""
    import fold_gates
    clauses = found.clauses or ([] if came_back(
        ctx, function, rec["proposed_name"], found.decorated) else ["clause 5"])
    standing = Path(fold_gates.LEDGER) / fold_gates.standing()["groundtruth_result"]
    rec["facts"]["amendment_v"] = {
        "decorated_name": found.decorated, "record": f"{found.record:#x}",
        "path": found.path, "clauses_not_holding": clauses,
        "reader": ctx["_v_reader"],
        "fold_validation": {"file": standing.name, "sha256": hashlib.sha256(
            standing.read_bytes()).hexdigest()},
        "round_trip": round_trip_rows(ctx)[1]}
    if clauses:
        rec.update(status=UNRESOLVED, reason=EXCLUSION + "; not holding: "
                   + "; ".join(clauses)
                   + (f"; gate preview: failing {', '.join(fails)}" if fails else ""))
    else:
        rec["reason"] = ("all three anchors present; every clause of Amendment V holds; gate "
                         "preview: " + ("all five pass" if not fails else "failing "
                                        + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a "
                         "user COMMIT")


def for_round_trip(rec: dict, passes: Callable[[str, dict], bool]) -> bool:
    """Whether clause 5 is the one clause not holding and every gate of the preview passes."""
    facts = rec["facts"].get("amendment_v") or {}
    return (rec["status"] == UNRESOLVED and facts.get("clauses_not_holding") == ["clause 5"]
            and all(passes(k, v) for k, v in rec["gate_preview"].items()))


def require_builds(standing: dict) -> None:
    """Clause 7: the fold validation a plan reads holds the four named executables, each by
    its hash and as its link; a count of builds does not stand for them. Refuses the plan."""
    import fold_gates
    name = standing["groundtruth_result"]
    builds = json.loads((Path(fold_gates.LEDGER) / name).read_bytes())["builds"]
    missing = [
        f"{build} {link} {digest}" for (build, link), digest in NAMED_BUILDS.items()
        if not any(b["exe_sha256"].get(link) == digest for b in builds)]
    if missing:
        raise SystemExit(f"refused (Amendment V, clause 7): the fold validation {name} "
                         f"lacks {'; '.join(missing)}")


def of_item(rec: dict) -> bool:
    """Whether a plan record is a row of item 2."""
    return bool((rec["facts"] or {}).get("amendment_v"))


def require_results(given: object, rows: list[dict], plan_sha256: str) -> dict:
    """The committer: the round trip and the second method's result are given, the latter by
    its hash and its script's name and hash, made for this plan, with controls that held, and
    it confirms every row with the same entry, name, decorated name and record. Refuses the
    run; else what the log keeps of the result."""
    if not given.round_trip:
        raise SystemExit("refused (Amendment V, clause 5): no round-trip result given")
    second, script = given.second_method, given.second_method_script
    if not (second and given.second_method_sha256 and script
            and given.second_method_script_sha256):
        raise SystemExit("refused (Amendment V): no result of the second method given with "
                         "its SHA-256 and its script's name and SHA-256")
    data = Path(second).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != given.second_method_sha256.lower():
        raise SystemExit(f"refused (Amendment V): {second} has another SHA-256 than given")
    result = json.loads(data)
    if (result.get("artifact_type") != SECOND_METHOD
            or result.get("program_sha256") != given.baseline_sha256.lower()):
        raise SystemExit(f"refused (Amendment V): {second} is no {SECOND_METHOD} of this "
                         "program")
    if result.get("plan_sha256") != plan_sha256:
        raise SystemExit(f"refused (Amendment V): {second} is for another plan")
    made_by = result.get("script_name"), result.get("script_sha256")
    if made_by != (script, given.second_method_script_sha256.lower()):
        raise SystemExit(f"refused (Amendment V): {second} was not written by the script "
                         "given")
    controls = result.get("controls") or []
    if (result.get("controls_ok") is not True
            or any(c["given"] != c["expected"] for c in controls)
            or not any(c["expected"] == "contradicted" for c in controls)):
        raise SystemExit(f"refused (Amendment V): {second}: a control failed, or it has none "
                         "that can fail")
    met = collections.Counter(r["verdict"] for r in result["rows"])
    if (any((r["agrees"] is True) != (r["verdict"] == "confirmed") for r in result["rows"])
            or result.get("counts") != {v: met[v] for v in VERDICTS}):
        raise SystemExit(f"refused (Amendment V): {second}: verdicts, counts and rows do not "
                         "fit together")
    held = {(int(r["function_entry"], 16), r["proposed_name"], r["decorated_name"],
             r["record"]) for r in result["rows"] if r["agrees"] is True}
    for rec in rows:
        facts = rec["facts"]["amendment_v"]
        if (int(rec["function_entry"], 16), rec["proposed_name"], facts["decorated_name"],
                facts["record"]) not in held:
            raise SystemExit(f"refused (Amendment V): {rec['function_entry']} "
                             f"{rec['proposed_name']} is not in the second method's result "
                             "with this entry, name, decorated name and record")
    return {"file": Path(second).name, "sha256": digest, "counts": result["counts"]}


def same_record(rec: dict, now: dict) -> bool:
    """Whether the committer's own judging gives the planner's record, sign for sign."""
    return json.loads(json.dumps(now)) == rec


def standing_symbols(program: object, rows: list[dict]) -> dict[str, list]:
    """Every symbol of the project, of any kind, that has the last part of a row's name:
    whole name -> [(address, kind)]."""
    import symbol_parts
    found: dict[str, list] = collections.defaultdict(list)
    for last in {(symbol_parts.parts(r["proposed_name"]) or [""])[-1] for r in rows}:
        for symbol in program.getSymbolTable().getSymbols(last):
            found[str(symbol.getName(True))].append(
                (str(symbol.getAddress()), str(symbol.getSymbolType())))
    return found


def project_refusal(program: object, rec: dict, standing: dict[str, list]) -> str:
    """Clauses 4 and 5 before any change: why the project bars a row; empty: it does not."""
    import symbol_parts
    name, entry = rec["proposed_name"], rec["function_entry"].lower()
    for address, kind in standing.get(name, ()):
        if address.lower() != entry:
            return (f"[COLLISION_ALERT] clause 4: the complete symbol stands at {address} "
                    f"({kind})")
    *outer, last, _ = symbol_parts.parts(name)
    symbols, parent = program.getSymbolTable(), program.getGlobalNamespace()
    for part in outer:
        parent = symbols.getNamespace(part, parent)
        if parent is None:
            return ""
    for symbol in symbols.getSymbols(last, parent):
        kind = str(symbol.getSymbolType())
        if kind != "Class":
            return f"clause 5: the terminal component exists and is no class ({kind})"
    return ""


def belongs(ctx: dict, function: int, scope: str | None) -> bool | None:
    """Standing validation: the scope is the path of the class; None: a class of item 1's
    other side, compared as ever. A path that is not worked out belongs to nobody."""
    made = class_of(ctx, function)
    if made is None:
        return None
    return not made.reasons and scope == class_name(made.path)


def text_touched(ctx: dict, name: str) -> bool:
    """Whether a class given by the name of the RTTI table is one of item 1."""
    if "_v_texts" not in ctx:
        rn = ctx["rn"]
        ctx["_v_texts"] = {rn.demangle(rn.td_name(p)) for p in records(ctx)["places"]
                           if touched(name_at(ctx, p).name) and rn.td_name(p)}
    return name in ctx["_v_texts"]
