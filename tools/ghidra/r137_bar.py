"""The bar list of the Rev 1.37 validation (ruling SOP\\Rev1.37_reviewer_supplement3_rulings_20261115.txt 1dcf9c71,
r65 (b), r66 (a), r67 (b); DRAFT 0f9fade1 lines 2335-2341; Fable's CASE TABLE L in OPEN_ITEMS bullet "Supplement-3
paper RULED"; expected file tools/ghidra/bar_expected.json). The ONLY code that reads the known-input-defects
appendix (C:\\TSW_Analysis\\Ledger\\r137_known_input_defects.json).

    import r137_bar
    bar = r137_bar.load(appendix_path, function_list_path, formal_names, required_sha256=None)
    bar.entries   -> [(entry int, input_status, reason)], ascending by entry     (L1)
    bar.sha256    -> SHA-256 of the file's bytes                                 (L1, L8)
    bar.addresses -> frozenset of entry ints (compare on the integer, L7)
    bar.block()   -> {"file", "sha256", "entries": [{"entry", "input_status", "reason"}]} for draw / stop / meta records

Rules: only the items of `entries` are on the list; `named_known_limits` and `candidate_classes` never are (L2). Every
item needs `input_status` FUNCTION_BOUNDARY_INPUT_DEFECT or FUNCTION_BOUNDARY_INPUT_DEFECT_PENDING_REPAIR (L3); its
address must be the entry of a function of the given function list (L4) and must carry no formal name (L5); no
address may occur twice in any spelling (L6); with required_sha256 the file's SHA-256 must equal it (L8). Any breach
raises BarListError (STOP; fail closed). There is no default list and no empty list: load() needs the path, and an
appendix without entries is refused."""
import os, json, hashlib

STATUSES = ("FUNCTION_BOUNDARY_INPUT_DEFECT", "FUNCTION_BOUNDARY_INPUT_DEFECT_PENDING_REPAIR")


class BarListError(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] bar list: {msg}"); self.msg = msg


class BarList:
    def __init__(self, path, sha256, entries):
        self.path, self.sha256, self.entries = path, sha256, entries
        self.addresses = frozenset(e for e, _, _ in entries)

    def block(self):
        return {"file": os.path.basename(self.path), "sha256": self.sha256,
                "entries": [{"entry": f"{e:#x}", "input_status": s, "reason": r} for e, s, r in self.entries]}


def _int(v):
    if isinstance(v, int): return v
    return int(str(v).strip(), 16)


def load(path, function_list_path, formal_names, required_sha256=None):
    if not path: raise BarListError("no bar list given (no default, no empty list)")
    raw = open(path, "rb").read(); h = hashlib.sha256(raw).hexdigest()
    if required_sha256 is not None and h != required_sha256.lower():
        raise BarListError(f"SHA-256 {h} differs from the required {required_sha256} (L8)")
    d = json.loads(raw.decode("utf-8"))
    items = d.get("entries")
    if not isinstance(items, list) or not items: raise BarListError("the appendix has no entries (no empty list)")
    fl = json.load(open(function_list_path, encoding="utf-8"))
    entries_fl = {int(x["entry"], 16) for x in fl["functions"]}
    out, seen = [], set()
    for it in items:
        st = it.get("input_status")
        if st not in STATUSES: raise BarListError(f"entry {it.get('function_entry')}: input_status {st!r} is not one of the two words (L3)")
        try: a = _int(it["function_entry"])
        except Exception: raise BarListError(f"entry {it.get('function_entry')!r}: not an address")
        if a in seen: raise BarListError(f"{a:#x} occurs twice (L6)")
        seen.add(a)
        if a not in entries_fl: raise BarListError(f"{a:#x} is not the entry of a function in {os.path.basename(function_list_path)} (L4)")
        if a in formal_names: raise BarListError(f"{a:#x} has a formal name ({formal_names[a]}) (L5)")
        out.append((a, st, it.get("reason")))
    return BarList(path, h, sorted(out))
