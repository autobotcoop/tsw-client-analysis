"""READ_ONLY for the game project (it is never opened): Ghidra instruction dump of the summary ground-truth builds
for the independent verifier (SOP Rev 1.37 DRAFT validation, batch R3d).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_gt_dump.py --work <empty scratch folder>

Imports groundtruth_summaries/neg_plain.exe and neg_ltcg.exe into a temporary Ghidra project under --work, runs the
auto-analysis, and dumps every function in the format of r137_verify_dump.py (Ghidra's own decoding: mnemonic, operand
texts, operand reference types, the registers read and written per p-code, flow type, flows, fall-through). The
linker map gives the truth side only: which addresses are function symbols, their names, and which are static. A map
function symbol where the analysis made no function gets one from Ghidra's CreateFunctionCmd (body by Ghidra's flow
following, listed under "created"); a symbol where that fails is listed under "missing". Function bodies are always
Ghidra's, never the map's.

Controls for functions created at map starts (DRAFT v4, check 2, "Ground-truth functions created at map starts";
batch R3f2b-2):
  (1) the created entry is the map symbol address exactly;
  (2) the body comes from the fixed procedure in PROCEDURE (recorded in the dump);
  (3) no body edit: the script never sets or changes a body;
  (4) the dump records the map and executable hashes, the Ghidra release, language and compiler specification, this
      script's hash, every created entry and its body ranges; every function carries `body_source`
      (GHIDRA_AUTO_ANALYSIS or GHIDRA_FLOW_FROM_MAP_START);
  (5) map_start_controls(): STOP when the entry lay inside another function before creation, when the body does not
      hold its entry, when it intersects another function's body or holds another map-declared function start;
      HOLD when it holds any other map symbol (the map gives no kind for it). Only an in-body symbol can be excused,
      by an exception record in groundtruth_summaries/map_start_exceptions.json with exactly the eight fields of
      EXC_FIELDS, reviewer_read_status READ and reviewer_disposition ACCEPTED_NOT_A_FUNCTION_BOUNDARY (reviewer's
      rulings of 2026-11-13: no other value and no provisional record is valid; nothing else has an exception
      route; bodies the auto-analysis formed itself are listed with their inner symbols, not held). With a stop or
      a hold no dump is written (exit code 2).
Deterministic recreation: run the script twice (two processes, two empty --work folders = two fresh projects), then

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_gt_dump.py --compare <dump A> <dump B>

which requires the same targets, map hashes, environment and script hash and identical entries and body ranges
(created functions and all functions; the instruction records are compared as well) and writes
C:\\TSW_Analysis\\Ledger\\r137_gt_dump_compare_<UTC>.json.

Supplemental inputs per build (batch (b2c)), produced in the same run from the same open program with the real
exporters (no second code path): the verifier's two indexes (r137_verify_index.build / write; the closure is every
function of the dump) and the tool's out-of-body instruction-start list (r137_oob_starts.collect). Files, next to the
dump: r137_inbound_index_<build>_<UTC>.json, r137_catch_index_<build>_<UTC>.json, r137_oob_starts_<build>_<UTC>.json
(the indexes' `utc` field holds `<build>_<UTC>`); the dump lists the names under `supplements`. The indexes carry the
dump's name and SHA-256 (closure_dump, closure_dump_sha256), so their content hashes differ between two runs;
--compare therefore compares their rows, counts, fields and provenance without those two values, and the start lists
by content hash.

Writes C:\\TSW_Analysis\\descriptions\\r137_gt_dump_<UTC>.json. The temporary project can be deleted afterwards."""
import os, re, sys, json, uuid, hashlib, argparse, datetime, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import r137_verify_index, r137_oob_starts          # standard library only at import time
GT = os.path.join(HERE, "groundtruth_summaries")
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
OUT = r"C:\TSW_Analysis\descriptions"
LEDGER = r"C:\TSW_Analysis\Ledger"
SYM = re.compile(r"^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(?:i\s+)?(\S+)?\s*$")
BUILDS = ("neg_plain", "neg_ltcg")
EXC_FILE = os.path.join(GT, "map_start_exceptions.json")
EXC_FIELDS = ("build", "fixture_entry", "inner_symbol", "inner_symbol_address", "map_symbol_kind_or_best_available_classification",
              "reason_it_is_not_a_separate_function_boundary", "reviewer_read_status", "reviewer_disposition")
EXC_READ, EXC_ACCEPTED = "READ", "ACCEPTED_NOT_A_FUNCTION_BOUNDARY"
SRC_ANALYSIS, SRC_MAP_START = "GHIDRA_AUTO_ANALYSIS", "GHIDRA_FLOW_FROM_MAP_START"
PROCEDURE = ("GhidraProject.importProgram(exe) with the default loader and language; GhidraProject.analyze(program, "
             "True) with default analysis options; then, in ascending address order, for every map function symbol "
             "(flag f) in an executable block without a function at that address: DisassembleCommand(address, None, "
             "True) only when no instruction starts there, then CreateFunctionCmd(address) with its default flow "
             "following. No body is set or edited by the script.")
# Reviewer's ruling and corrected record of 2026-11-13: the analysis profile stays as it is (no analyzer is switched
# off). Two separate facts; the exception is NOT stated or implied to cause the missing function starts.
ANALYSIS_RECORD = {"analysis_profile": "normal Ghidra auto-analysis profile, unchanged",
                   "map_start_functions": "auto-analysis as a whole does not create every mapped function start; "
                                          "those functions are created through the controlled map-start / "
                                          "flow-following procedure (listed under created)",
                   "diagnostic_note": {"analyzer": "WindowsResourceReferenceAnalyzer",
                                       "event": "nonfatal exception",
                                       "scope": "resource-reference/resource-data markup",
                                       "effect on map-start creation": "not asserted",
                                       "analysis continuation": "completed sufficiently to produce the recorded "
                                                                "function/body output"}}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def load_exceptions(path=EXC_FILE):
    """{(build, fixture_entry, inner_symbol_address): record} of the usable exception records; a record that lacks a
    field or the reviewer's read / acceptance is not usable and is returned in the second list."""
    recs = json.load(open(path, encoding="utf-8")).get("exceptions", []) if os.path.exists(path) else []
    ok, unusable = {}, []
    for r in recs:
        if (set(r) == set(EXC_FIELDS) and all(r.get(k) not in (None, "") for k in EXC_FIELDS)
                and r["reviewer_read_status"] == EXC_READ and r["reviewer_disposition"] == EXC_ACCEPTED):
            ok[(r["build"], int(str(r["fixture_entry"]), 16), int(str(r["inner_symbol_address"]), 16))] = r
        else:
            unusable.append(r)
    return ok, unusable


def map_start_controls(build, created, bodies, mapsyms, exceptions):
    """Control (5). created: [{"a", "names", "inside"}]; bodies: {entry: [[lo, hi], ...]} of every function;
    mapsyms: {va: {"names", "f"}}; exceptions: load_exceptions()[0]. Returns (stops, holds, exceptions_used)."""
    stops, holds, used = [], [], []
    inb = lambda x, body: any(lo <= x <= hi for lo, hi in body)
    for c in created:
        a = c["a"]; body = bodies[a]; rec = {"build": build, "fixture_entry": hex(a), "names": c["names"]}
        if c.get("inside") is not None:
            stops.append(dict(rec, why=f"entry lay inside function {c['inside']:#x} before creation"))
        if not inb(a, body):
            stops.append(dict(rec, why="body does not hold its entry"))
        for e, ob in bodies.items():
            if e != a and any(lo <= h2 and l2 <= hi for lo, hi in body for l2, h2 in ob):
                stops.append(dict(rec, why=f"body intersects the body of function {e:#x}"))
        for va, md in mapsyms.items():
            if va == a or not inb(va, body): continue
            inner = dict(rec, inner_symbol=md["names"], inner_symbol_address=hex(va), map_function_flag=bool(md["f"]))
            if (build, a, va) in exceptions:
                used.append(dict(inner, exception=exceptions[(build, a, va)]))
            elif md["f"]:
                stops.append(dict(inner, why="body holds another map-declared function start"))
            else:
                holds.append(dict(inner, why="inner map symbol not classified (no exception record)"))
    return stops, holds, used


def compare(pa, pb):
    """Deterministic recreation: two dumps of independent runs must agree."""
    A, B = (json.load(open(p, encoding="utf-8")) for p in (pa, pb))
    res = {"check": "SOP Rev 1.37 DRAFT validation, R3f2b-2: deterministic recreation of the ground-truth dump",
           "dumps": [os.path.basename(pa), os.path.basename(pb)], "dump_sha256": [sha(pa), sha(pb)],
           "run_ids": [A.get("run_id"), B.get("run_id")], "differences": [], "builds": {}}
    D = res["differences"]
    if not A.get("run_id") or A.get("run_id") == B.get("run_id"): D.append("not two independent runs (run_id)")
    for k in ("tool_sha256", "environment", "procedure", "analysis_record", "exceptions_sha256"):
        if A.get(k) != B.get(k): D.append(f"{k} differs")
    for b in BUILDS:
        x, y = A["builds"][b], B["builds"][b]; c = collections.Counter()
        for k in ("exe_sha256", "map_sha256", "language_id", "language_version", "compiler_spec_id"):
            if x.get(k) != y.get(k): D.append(f"{b}: {k} differs")
        cx = {c_["a"]: c_["body"] for c_ in x["created"]}; cy = {c_["a"]: c_["body"] for c_ in y["created"]}
        c["created_a"], c["created_b"] = len(cx), len(cy)
        c["created_same_entry_and_body"] = sum(1 for a in cx if cy.get(a) == cx[a])
        if cx != cy: D.append(f"{b}: created entries or body ranges differ: {sorted(hex(a) for a in set(cx) ^ set(cy) | {a for a in set(cx) & set(cy) if cx[a] != cy[a]})[:10]}")
        fx, fy = x["functions"], y["functions"]
        c["functions_a"], c["functions_b"] = len(fx), len(fy)
        c["functions_same_body"] = sum(1 for e in fx if e in fy and fx[e]["body"] == fy[e]["body"])
        c["functions_same_instructions"] = sum(1 for e in fx if e in fy and fx[e]["ins"] == fy[e]["ins"])
        if set(fx) != set(fy): D.append(f"{b}: function entries differ: {sorted(set(fx) ^ set(fy))[:10]}")
        bad = [e for e in fx if e in fy and fx[e]["body"] != fy[e]["body"]]
        if bad: D.append(f"{b}: body ranges differ: {bad[:10]}")
        bad = [e for e in fx if e in fy and fx[e]["ins"] != fy[e]["ins"]]
        if bad: D.append(f"{b}: instruction records differ: {bad[:10]}")
        if x["entries"] != y["entries"]: D.append(f"{b}: entry records (source, name, body_source) differ")
        if x["missing"] != y["missing"]: D.append(f"{b}: missing lists differ")
        res["builds"][b] = dict(c)
        # supplemental inputs (batch (b2c)): both runs must have produced the same indexes and start list
        sx, sy = (load_supplements(p, d_, b) for p, d_ in ((pa, A), (pb, B)))
        if sx is None or sy is None: D.append(f"{b}: a dump has no supplemental inputs"); continue
        skip = ("utc", "content_sha256", "closure_dump", "closure_dump_sha256")
        for tag in ("inbound_index", "catch_index"):
            for k in sorted((set(sx[tag]) | set(sy[tag])) - set(skip)):
                if sx[tag].get(k) != sy[tag].get(k): D.append(f"{b}: {tag}: {k} differs")
            res["builds"][b][tag + "_rows"] = [len(sx[tag]["rows"]), len(sy[tag]["rows"])]
        if sx["oob_starts"]["content_sha256"] != sy["oob_starts"]["content_sha256"]: D.append(f"{b}: out-of-body start lists differ")
        res["builds"][b]["oob_starts"] = [sx["oob_starts"]["instruction_start_count"], sy["oob_starts"]["instruction_start_count"]]
        res["builds"][b]["oob_starts_content_sha256"] = sx["oob_starts"]["content_sha256"]
    res["identical"] = not D
    res["utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(LEDGER, f"r137_gt_dump_compare_{res['utc']}.json")
    json.dump(res, open(path, "w", encoding="utf-8"), indent=1)
    for b, c in res["builds"].items(): print(b, c)
    for d in D: print("  DIFFERENCE", d)
    print("IDENTICAL" if not D else "[DIFFERENT]", path)
    return 0 if not D else 2


def load_supplements(dump_path, dump, build):
    """{"inbound_index", "catch_index", "oob_starts"} (loaded JSON) of one build, read from the dump's folder by the
    names the dump lists; None when the dump lists none. Stops when an index is not of this dump file."""
    names = (dump.get("supplements") or {}).get(build)
    if not names: return None
    d = os.path.dirname(os.path.abspath(dump_path)); dump_sha = sha(dump_path)
    out = {k: json.load(open(os.path.join(d, names[k]), encoding="utf-8")) for k in ("inbound_index", "catch_index", "oob_starts")}
    for k in ("inbound_index", "catch_index"):
        if out[k].get("closure_dump") != os.path.basename(dump_path) or out[k].get("closure_dump_sha256") != dump_sha:
            raise SystemExit(f"[STOP] {names[k]} is not an index of {os.path.basename(dump_path)}")
    return out


def read_map(path):
    """{va: {"names": [...], "f": bool, "static": bool}} for every symbol line of the map."""
    syms = collections.OrderedDict(); in_static = False
    for line in open(path, encoding="latin-1"):
        if line.strip() == "Static symbols": in_static = True
        m = SYM.match(line)
        if not m: continue
        va = int(m.group(4), 16)
        d = syms.setdefault(va, {"names": [], "f": False, "static": False})
        d["names"].append(m.group(3)); d["f"] |= bool(m.group(5)); d["static"] |= in_static
    return syms


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work"); ap.add_argument("--compare", nargs=2)
    a = ap.parse_args()
    if a.compare: raise SystemExit(compare(*a.compare))
    if not a.work: raise SystemExit("--work <empty scratch folder> or --compare <dump A> <dump B>")
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    exceptions, exc_unusable = load_exceptions()
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from java.io import File
    from java.lang import System
    from ghidra.framework import Application
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.lang import Register
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.util.task import TaskMonitor
    from ghidra.program.model.address import AddressSet
    supp = {}
    proj = GhidraProject.createProject(a.work, "r137_gt", True)
    out = {"run_id": uuid.uuid4().hex, "project": "created new in an empty folder by this run",
           "environment": {"ghidra_version": str(Application.getApplicationVersion()),
                           "ghidra_release_name": str(Application.getApplicationReleaseName()),
                           "ghidra_build_date": str(Application.getBuildDate()),
                           "java_version": str(System.getProperty("java.version")),
                           "pyghidra_version": getattr(pyghidra, "__version__", None)},
           "procedure": PROCEDURE, "analysis_record": ANALYSIS_RECORD,
           "exceptions_sha256": sha(EXC_FILE) if os.path.exists(EXC_FILE) else None,
           "exceptions_unusable": exc_unusable, "builds": {}}
    stops_all, holds_all = [], []
    try:
        for b in BUILDS:
            exe = os.path.join(GT, b + ".exe"); mp = os.path.join(GT, b + ".map")
            prog = proj.importProgram(File(exe))
            proj.analyze(prog, True)
            fm = prog.getFunctionManager(); listing = prog.getListing()
            sp = prog.getAddressFactory().getDefaultAddressSpace()
            A = lambda x: sp.getAddress(x)
            mem = prog.getMemory()
            syms = read_map(mp)
            code = {va: d for va, d in syms.items()
                    if mem.contains(A(va)) and mem.getBlock(A(va)).isExecute()}
            created, missing = [], []
            tx = prog.startTransaction("r137_gt_dump: functions at map symbols")
            try:
                for va, d in code.items():
                    if not d["f"] or fm.getFunctionAt(A(va)) is not None: continue
                    if listing.getInstructionAt(A(va)) is None:
                        DisassembleCommand(A(va), None, True).applyTo(prog, TaskMonitor.DUMMY)
                    inside = fm.getFunctionContaining(A(va))
                    ok = CreateFunctionCmd(A(va)).applyTo(prog, TaskMonitor.DUMMY) and fm.getFunctionAt(A(va)) is not None
                    (created if ok else missing).append(
                        {"a": va, "names": d["names"],
                         "inside": inside.getEntryPoint().getOffset() if inside is not None else None})
            finally:
                prog.endTransaction(tx, True)
            entries = {}; fns = {}
            for f in fm.getFunctions(True):
                if f.isExternal(): continue
                e = f.getEntryPoint().getOffset()
                entries[e] = {"source": str(f.getSymbol().getSource())}
                if e in code: entries[e]["name"] = code[e]["names"][0]
                body = f.getBody(); ins = []
                it = listing.getInstructions(body, True)
                while it.hasNext():
                    i = it.next()
                    regs_in = [str(o.getName()) for o in i.getInputObjects() if isinstance(o, Register)]
                    regs_out = [str(o.getName()) for o in i.getResultObjects() if isinstance(o, Register)]
                    nops = i.getNumOperands()
                    ins.append({"a": i.getAddress().getOffset(), "n": i.getLength(),
                                "b": bytes([x & 0xff for x in i.getBytes()]).hex(),
                                "m": str(i.getMnemonicString()), "t": str(i),
                                "ops": [str(i.getDefaultOperandRepresentation(k)) for k in range(nops)],
                                "rt": [str(i.getOperandRefType(k)) for k in range(nops)],
                                "in": regs_in, "out": regs_out, "ft": str(i.getFlowType()),
                                "fl": [x.getOffset() for x in (i.getFlows() or [])],
                                "ff": (i.getFallThrough().getOffset() if i.getFallThrough() is not None else None)})
                fns[e] = {"body": [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()]
                                   for r in body.getAddressRanges()], "ins": ins}
            made = {c["a"] for c in created}
            bodies = {e: d["body"] for e, d in fns.items()}
            for c in created:
                c["entry_equals_map_symbol"] = c["a"] in fns and c["a"] in code      # control (1)
                c["body"] = bodies[c["a"]]; c["body_source"] = SRC_MAP_START
                if not c["entry_equals_map_symbol"]:
                    stops_all.append({"build": b, "fixture_entry": hex(c["a"]), "why": "entry is not the map symbol address"})
            for e in entries: entries[e]["body_source"] = SRC_MAP_START if e in made else SRC_ANALYSIS
            stops, holds, used = map_start_controls(b, created, bodies, code, exceptions)
            stops_all += stops; holds_all += holds
            inner_analysis = [{"entry": hex(e), "inner_symbol": md["names"], "inner_symbol_address": hex(va),
                               "map_function_flag": bool(md["f"])}
                              for e, body in sorted(bodies.items()) if e not in made
                              for va, md in code.items() if va != e and any(lo <= va <= hi for lo, hi in body)]
            lang = prog.getLanguage()
            out["builds"][b] = {
                "exe_sha256": sha(exe), "map_sha256": sha(mp),
                "language_id": str(prog.getLanguageID()),
                "language_version": f"{lang.getVersion()}.{lang.getMinorVersion()}",
                "compiler_spec_id": str(prog.getCompilerSpec().getCompilerSpecID()),
                "map_start_controls": {"stops": stops, "holds": holds, "exceptions_used": used,
                                       "created_checked": len(created)},
                "inner_map_symbols_in_analysis_bodies": inner_analysis,     # informative: not map-start fixtures
                "map": {f"{va:#x}": d for va, d in code.items()},
                "created": created, "missing": missing,
                "entries": {f"{e:#x}": v for e, v in sorted(entries.items())},
                "functions": {f"{e:#x}": d for e, d in sorted(fns.items())}}
            print(f"{b}: {len(fns)} functions, map function symbols {sum(1 for d in code.values() if d['f'])}, "
                  f"created {len(created)}, missing {len(missing)}, stops {len(stops)}, holds {len(holds)}, "
                  f"exceptions used {len(used)}, inner map symbols in analysis bodies {len(inner_analysis)}", flush=True)
            # supplemental inputs from the same open program, with the real exporters (batch (b2c))
            closure = sorted(fns); exe_sha = sha(exe)
            flist_sha = hashlib.sha256("\n".join(f"{e:#x}" for e in closure).encode()).hexdigest()
            img = r137_verify_index.Image(exe); fis, rejected = r137_verify_index.funcinfos(img)
            supp[b] = (r137_verify_index.build(prog, Application, closure, img, fis, rejected, exe_sha, flist_sha, None, None),
                       r137_oob_starts.collect(prog, Application, AddressSet, exe_sha))
            proj.close(prog)
    finally:
        proj.close()
    if stops_all or holds_all:
        for s in stops_all[:20]: print("  [STOP]", json.dumps(s))
        for h in holds_all[:20]: print("  [HOLD]", json.dumps(h))
        print(f"[STOP] map-start controls: {len(stops_all)} stops, {len(holds_all)} holds; no dump written")
        raise SystemExit(2)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out["utc"] = stamp
    out["tool_sha256"] = sha(os.path.abspath(__file__))
    path = os.path.join(OUT, f"r137_gt_dump_{stamp}.json")
    out["supplements"] = {b: {"inbound_index": f"r137_inbound_index_{b}_{stamp}.json",
                              "catch_index": f"r137_catch_index_{b}_{stamp}.json",
                              "oob_starts": f"r137_oob_starts_{b}_{stamp}.json"} for b in BUILDS}
    with open(path, "w", encoding="utf-8") as fh: json.dump(out, fh)
    dump_sha = sha(path)
    for b in BUILDS:
        (prov, rows_a, counts_a, rows_b, counts_b), body = supp[b]
        prov["closure_dump"], prov["closure_dump_sha256"] = os.path.basename(path), dump_sha
        r137_verify_index.write(OUT, f"{b}_{stamp}", prov, rows_a, counts_a, rows_b, counts_b)
        csha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with open(os.path.join(OUT, out["supplements"][b]["oob_starts"]), "w", encoding="utf-8") as fh:
            json.dump({"utc": stamp, "content_sha256": csha, **body}, fh)
        print(f"{b}: out-of-body starts {body['instruction_start_count']} of {body['decoded_instructions_in_program']} "
              f"decoded instructions; content_sha256 {csha}")
    print(path)


if __name__ == "__main__":
    main()
