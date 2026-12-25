"""Shared SOP-REV-001 library: evidence, anchors, Phase 7 gates, review ledger, snapshot and plan checks, provenance
comments. Used by plan_promotion.py, commit_promotion.py, review_packet.py and make_snapshot.py (see NAMING.md).
Read-only: nothing here changes the Ghidra project.

Candidate kinds (detected from the function's own strings)
  proxy   outgoing RPC proxy: own log string "<Class>::<Method>(<params>) streamed payload of size"
  reader  PassBlob reader: own log string "<Class>::<Method>(" and a single vtable binding at slot 8 of an info-item
          class (the message's ReadSubClass)
  callgraph  everything else with an own log string that starts "<Class>::<Method>(...)" followed by message text
          (call-graph Mechanical anchor, decided by the user on 2026-11-09; see evaluate_callgraph)

Anchors (SOP Section 2.2)
  Identity    single RTTI vtable binding whose class (last component of the RTTI name) equals the log string's class
              exactly + the own log string(s); the name is the full RTTI class path + the method
  Source      own .cpp path string(s) and the assert-handler (0x4643f0) call sites with their line numbers
  Mechanical  proxy:  calls to the serializer primitives 0x895f90 (raw write), 0x899ce0 (ID32), 0x45f010 (u64) and the
                      send through the proxy's vtable slot 0 with a pushed method id (hash or index)
              reader: calls to the stream readers 0x442820 (u32), 0x896020 (bytes), 0x458470 (string)
              both:   byte-exact decode of the message/call in the local captures (counts files below)
Gates (SOP Phase 7; Gate 1 call-site rule approved by the user on 2026-11-09)
  1 arity      the Anchor 1 parameter list, counted in stack slots (64-bit integers and doubles by value count 2 and
               must be confirmed by 8-byte writes; see param_slots), equals the physical argument count (every
               `ret N` gives N/4); if the
               string has no parameter list, call-site arity: the pushes at each reviewed call site (which must load
               the target from [vtable + 4*slot]) equal the physical count
  2 namespace  exactly one .cpp stem, equal to the class name (lower case, one trailing "_<letter>" removed)
  3 byte sum   the class's PassBlob messages (reader) or the method's client calls (proxy) decode byte-exactly in the
               captures: exact == total > 0
  4 vtable     slot < number of slots in the class's primary vtable
  5 uniqueness exactly one vtable binding and one .cpp file; the opcode (reader) or method id (proxy, within its class) belongs to
               this function alone (proxy: within its class)
"""
import struct, os, re, sys, json, glob, shutil, hashlib, datetime, collections, importlib.util, io, contextlib

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
P = lambda *a: os.path.join(PROJ, *a)
GH = P("tools", "ghidra")
ROOT = r"C:\TSW_Analysis"
LEDGER = os.path.join(ROOT, "Ledger")
LIVE = P("ghidra_project")
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
ASSERT_HANDLER = 0x4643f0
READERS = {0x442820: "u32", 0x896020: "bytes", 0x458470: "string"}
WRITERS = {0x895f90: "raw write", 0x899ce0: "ID32", 0x45f010: "u64"}
REVIEWS_TSV = os.path.join(GH, "reviews.tsv")
CAP_CLASSES = os.path.join(GH, "capture_classes.json")
CAP_RPC = os.path.join(GH, "capture_rpc_methods.json")
CAP_RPC_S2C = os.path.join(GH, "capture_rpc_server_methods.json")   # server-to-client methods (Rev 1.16 Gate 3)
DEFAULT_CAPS = r"D:\Projects\TSW Decomp\work\captures"


# ---- generic helpers -------------------------------------------------------------------------------------------------
def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()):
        spec.loader.exec_module(m)                      # the generators only write their lists when run as main
    return m


def utc_stamp():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_file(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def tree_signature(path):
    """(files, bytes) of a project folder, lock files excluded."""
    files, total = 0, 0
    for d, _, fs in os.walk(path):
        for f in fs:
            if ".lock" in f.lower(): continue
            files += 1; total += os.path.getsize(os.path.join(d, f))
    return files, total


def verify_snapshot(name):
    """Snapshot folder C:\\TSW_Analysis\\<name> must hold TSW.gpr + TSW.rep and match the live project. Returns
    (path, signature) or raises SystemExit with the reason."""
    snap = os.path.join(ROOT, name)
    if not (os.path.isfile(os.path.join(snap, "TSW.gpr")) and os.path.isdir(os.path.join(snap, "TSW.rep"))):
        raise SystemExit(f"refused: snapshot {snap} does not hold TSW.gpr and TSW.rep")
    s, l = tree_signature(snap), tree_signature(LIVE)
    if s != l:
        raise SystemExit(f"refused: snapshot {s} (files, bytes) differs from the live project {l}; take a fresh snapshot")
    import snapshot_record
    if snapshot_record.tree_digest(snap) != snapshot_record.tree_digest(LIVE):
        raise SystemExit("refused: the snapshot's content differs from the live project's; take a fresh snapshot")
    return snap, s


def make_snapshot():
    """Copy the live project to C:\\TSW_Analysis\\ghidra_project_backup_<UTC> and verify it. Returns (name, signature)."""
    name = f"ghidra_project_backup_{utc_stamp()}"
    dst = os.path.join(ROOT, name)
    if os.path.exists(dst): raise SystemExit(f"refused: {dst} exists")
    shutil.copytree(LIVE, dst, ignore=shutil.ignore_patterns("*.lock", "*.lock~"))
    snap, sig = verify_snapshot(name)
    return name, sig


def check_plan(path, plan_sha_arg, artifact_type, planner_script, plan_keys, rec_keys, rec_optional=frozenset()):
    """Load an approved plan: SHA-256, artifact type, READ_ONLY planner, exact keys (record keys = rec_keys plus any of
    rec_optional, e.g. the Rev 1.33 review_flag written only on flagged records). Returns (plan, sha)."""
    raw = open(path, "rb").read()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != plan_sha_arg.lower():
        raise SystemExit(f"refused: plan SHA-256 {sha} != --plan-sha256")
    plan = json.loads(raw.decode("utf-8-sig"))
    if set(plan) != plan_keys or plan.get("artifact_type") != artifact_type or \
       plan["provenance"].get("run_mode") != "READ_ONLY" or plan["provenance"].get("script_name") != planner_script:
        raise SystemExit(f"[SCHEMA_MISMATCH] not a READ_ONLY {artifact_type} from {planner_script}")
    if any(set(r) - set(rec_optional) != rec_keys for r in plan["records"]):
        raise SystemExit("[SCHEMA_MISMATCH] plan record keys differ from the planner's output")
    return plan, sha


# ---- review ledger ---------------------------------------------------------------------------------------------------
REVIEW_COLS = ["address", "decomp_sha256", "reviewed", "call_sites", "wire_payload", "notes"]


def read_reviews():
    """tools/ghidra/reviews.tsv -> {address: review}. wire_payload items are separated by ' | '."""
    out = {}
    if not os.path.exists(REVIEWS_TSV): return out
    for line in open(REVIEWS_TSV, encoding="utf-8-sig"):
        if line.startswith("#") or not line.strip(): continue
        f = line.rstrip("\n").split("\t")
        if len(f) != len(REVIEW_COLS): raise SystemExit(f"[SCHEMA_MISMATCH] reviews.tsv row has {len(f)} columns: {f[0]}")
        r = dict(zip(REVIEW_COLS, f))
        out[int(r["address"], 16)] = {"decomp_sha256": r["decomp_sha256"], "reviewed": r["reviewed"],
                                      "call_sites": [int(x, 16) for x in r["call_sites"].split(",") if x.strip()],
                                      "wire_payload": [x.strip() for x in r["wire_payload"].split(" | ") if x.strip()],
                                      "notes": r["notes"]}
    return out


def record_review(a, reviewed, call_sites, wire_payload, notes):
    """Append or replace the review of function a; the decompiled file's current SHA-256 is recorded with it."""
    for v in (reviewed, notes, *wire_payload):
        if "\t" in v or "\n" in v: raise SystemExit("refused: tabs/newlines in review text")
    dsha = sha256_file(P("decomp_raw", "functions", f"{a:#x}.c"))
    rows = []
    if os.path.exists(REVIEWS_TSV):
        rows = [l.rstrip("\n") for l in open(REVIEWS_TSV, encoding="utf-8-sig")]
        rows = [l for l in rows if l.startswith("#") or not l.strip() or int(l.split("\t", 1)[0], 16) != a]
    if not rows:
        rows = ["# address\tdecomp_sha256\treviewed\tcall_sites\twire_payload\tnotes",
                "# One row per function whose decompiled code was read in full (SOP: code read). Written by "
                "tools/ghidra/review_packet.py --record; a review goes stale when the decompiled file changes."]
    rows.append("\t".join([f"{a:#x}", dsha, reviewed, ",".join(f"{c:#x}" for c in call_sites),
                           " | ".join(wire_payload), notes]))
    open(REVIEWS_TSV, "w", encoding="utf-8", newline="\n").write("\n".join(rows) + "\n")
    return dsha


# ---- Gate 3, static form, outgoing RPC proxies (SOP Rev 1.26) --------------------------------------------------------
# Writer functions and the token each produces. Raw write 0x895f90 gives raw<size> (constant size argument) or raw?;
# a run of string-length calls (0x45efc0 / 0x4428e0) followed by raw? is one string. Composite writers as in the kind
# table of tools/rpc_args.py; 0x899890 is the IOBuffer writer (own assert "cIOBuffer.GetSize() < 0xffffffff",
# BinaryStream.cpp). Validated before adoption: 120 of 120 captured proxies agree, 0 disagree.
SG3_RAW, SG3_ID32, SG3_U64, SG3_LEN = 0x895f90, 0x899ce0, 0x45f010, (0x45efc0, 0x4428e0)
SG3_COMPOSITE = {0x4fc0e0: "u32list", 0x8999a0: "blob", 0x8996a0: "blob", 0x899890: "blob", 0x4c2b00: "u32map",
                 0x4c2810: "id32list", 0x45ee60: "u64list", 0x4c2c40: "strlist", 0x590ef0: "strstrmap",
                 0x835780: "strstrmap", 0x4fae50: "tradepostsearch", 0xf3f400: "tradepostsearchproject",
                 0x500260: "guildmember", 0x4ffa50: "guild", 0x717b20: "itemprice"}
SG3_SIMPLE = {"u32": ["raw4"], "f32": ["raw4"], "u16": ["raw2"], "u8": ["raw1"], "f64": ["raw8"], "u64": ["u64"],
              "id32": ["id32"], "str": ["STR"]}


# Rev 1.27: a writer kind (anything but the raw-write primitives, whose size the proxy's own instruction shows) that no
# capture-agreeing method uses must have its writer's instruction-level output read; the reads, with what they showed:
SG3_RAW_KINDS = {"u32", "f32", "u16", "u8", "f64"}
SG3_WRITER_READ = {
    "id32list": "0x4c2810 read 2026-11-11: count (n+1)*1009 (as u32list), then ID32 writer 0x899ce0 per 8-byte element",
    "u64list": "0x45ee60 read 2026-11-11: count (n+1)*1009, then u64 writer 0x45f010 per element",
    "u32map": "0x4c2b00 read 2026-11-11: count (n+1)*1009, then per map node u32 key and u32 value (raw 4 each)",
    "guildmember": "0x500260 read 2026-11-11: field for field the reader _guild_member (captured server messages exact)",
    "guild": "0x4ffa50 read 2026-11-11: all four type branches equal the reader _guild (captured server messages exact)",
    "tradepostsearch": "0x4fae50 read 2026-11-11: branch-free sequence of capture-validated primitives (string 0x45f0e0, "
                       "u32list 0x4fc0e0, u32 raw 4, u64 0x45f010, u8 raw 1)"}
_RPC_ARGS = None


def _rpc_args_module():
    # loaded by path, and sys.path restored afterwards (rpc_args inserts tools\ itself): tools\ on sys.path would make
    # tools\ghidra\ shadow the real ghidra package under pyghidra (the committers re-run this before pyghidra.start)
    global _RPC_ARGS
    if _RPC_ARGS is None:
        saved = list(sys.path)
        try: _RPC_ARGS = load_module("rpc_args", P("tools", "rpc_args.py"))
        finally: sys.path[:] = saved
    return _RPC_ARGS


def capture_covered_kinds(ctx):
    """Rev 1.27: kind -> captured client methods (all calls exact) whose catalog signature uses it."""
    if "sg3_cov" not in ctx:
        rpc, cov = _rpc_args_module(), collections.defaultdict(list)
        c2s = rpc.CAT["client_to_server"]
        for key, v in ctx["cap_rpc"].items():
            if not v.get("total") or v.get("exact") != v.get("total"): continue
            iface, _, m = key.partition(".")
            e = c2s.get(iface + "Proxy", {}).get(m)
            for _, k in (rpc.params_layout(e["params"]) if e else None) or []: cov[k].append(key)
        ctx["sg3_cov"] = dict(cov)
    return ctx["sg3_cov"]


def static_payload(ins, signature, ctx=None):
    """Rev 1.26: {'result', 'expected', 'observed', 'reason'} for a proxy's Anchor 1 signature and its instructions."""
    rpc_args = _rpc_args_module()
    lay = rpc_args.params_layout(signature[signature.index("(") + 1:signature.rindex(")")]) if signature else None
    if lay is None:
        return {"result": None, "reason": "a parameter type is not mapped by the capture-validated type table"}
    exp = []
    for _, k in lay:
        if k in SG3_SIMPLE: exp += SG3_SIMPLE[k]
        elif k in SG3_COMPOSITE.values(): exp.append(k)
        else: return {"result": None, "reason": f"kind {k} has no mapped writer"}
    writer_reads = []                                     # Rev 1.27
    if ctx is not None:
        cov = capture_covered_kinds(ctx)
        for k in sorted({k for _, k in lay} - SG3_RAW_KINDS):
            if k in cov: continue
            if k not in SG3_WRITER_READ:
                return {"result": None, "expected": exp, "reason": f"writer kind {k}: no capture-agreeing method uses it "
                        "and its writer's instruction-level output has not been read (Rev 1.27)"}
            writer_reads.append(f"{k}: {SG3_WRITER_READ[k]}")
    toks = []
    for n, x in enumerate(ins):
        if x.mnemonic != "call": continue
        try: t = int(x.op_str, 16)
        except ValueError: continue
        if t == SG3_RAW:
            p = [y for y in ins[max(0, n - 6):n] if y.mnemonic == "push"][-2:]
            toks.append(f"raw{int(p[0].op_str, 0)}" if len(p) == 2 and re.fullmatch(r"0x[0-9a-f]+|\d+", p[0].op_str) else "raw?")
        elif t == SG3_ID32: toks.append("id32")
        elif t == SG3_U64: toks.append("u64")
        elif t in SG3_LEN: toks.append("len")
        elif t in SG3_COMPOSITE: toks.append(SG3_COMPOSITE[t])
    obs, i = [], 0
    while i < len(toks):
        if toks[i] == "len":
            j = i
            while j < len(toks) and toks[j] == "len": j += 1
            if j < len(toks) and toks[j] == "raw?": obs.append("STR"); i = j + 1; continue
            obs.append("len?"); i = j; continue
        obs.append(toks[i]); i += 1
    return {"result": "PASS" if obs == exp else "[PAYLOAD_SUM_ERROR]", "expected": exp, "observed": obs,
            "reason": "token sequences equal" if obs == exp else "token sequences differ", "writer_reads": writer_reads}


# ---- capture evidence (counts only) ----------------------------------------------------------------------------------
def refresh_capture_counts(caps_dir=DEFAULT_CAPS):
    """Recount, from the local captures, PassBlob classes and client-to-server RPC methods that decode exactly.
    Writes only counts (no capture content) to capture_classes.json and capture_rpc_methods.json."""
    sys.path.insert(0, P("tools"))
    import tsw_decoders as T, rpc_args
    caps = sorted(glob.glob(os.path.join(caps_dir, "**", "*.pcapng"), recursive=True))
    cc = collections.defaultdict(collections.Counter)
    for jl in glob.glob(P("tools", ".census_cache", "*.jsonl")):
        for line in open(jl):
            b = bytes.fromhex(json.loads(line)["args_hex"])
            if len(b) < 17: continue
            head, _, status = T.decode_passblob(b)
            if head["class"]:
                cc[head["class"]]["total"] += 1; cc[head["class"]]["exact"] += status == "exact"
    json.dump({"note": "PassBlob classes seen in the local captures (counts only) and classes with a hand-written "
                       "decoder; written by sop_gates.refresh_capture_counts",
               "classes": {k: dict(v) for k, v in sorted(cc.items())}, "hand_written_decoders": sorted(T.DECODERS)},
              open(CAP_CLASSES, "w", encoding="utf-8"), indent=1)
    rm = collections.defaultdict(collections.Counter)
    for cap in caps:
        for d, name, args, fields, st in rpc_args.iter_rpc(cap):
            if d != "C->S" or not name: continue
            m = name.split("(")[0]
            rm[m]["total"] += 1; rm[m]["exact"] += st.split(" (")[0] == "exact"
    # rpc_args skips PassBlob carriers; the client's PassBlobs go through GameAgent.SignalPassBlob (PASSBLOB.md),
    # so count them from the PassBlob extracts (direction C->S) with the PassBlob decoders' status
    for jl in glob.glob(P("tools", ".census_cache", "*.jsonl")):
        for line in open(jl):
            e = json.loads(line)
            if e.get("dir") != "C->S": continue
            b = bytes.fromhex(e["args_hex"])
            if len(b) < 17: continue
            _, _, status = T.decode_passblob(b)
            rm["GameAgent.SignalPassBlob"]["total"] += 1; rm["GameAgent.SignalPassBlob"]["exact"] += status == "exact"
    json.dump({"note": "client-to-server RPC methods seen in the local captures (counts only); written by "
                       "sop_gates.refresh_capture_counts", "captures": len(caps),
               "methods": {k: dict(v) for k, v in sorted(rm.items())}},
              open(CAP_RPC, "w", encoding="utf-8"), indent=1)
    # server-to-client methods (Rev 1.16 Gate 3), named by the frame's source endpoint as the client dispatches them
    sm = collections.defaultdict(collections.Counter)
    for cap in caps:
        for d, name, args, fields, st in rpc_args.iter_rpc(cap):
            if d != "S->C" or not name: continue
            m = name.split("(")[0]
            sm[m]["total"] += 1; sm[m]["exact"] += st.split(" (")[0] == "exact"
    json.dump({"note": "server-to-client RPC methods seen in the local captures (counts only); written by "
                       "sop_gates.refresh_capture_counts", "captures": len(caps),
               "methods": {k: dict(v) for k, v in sorted(sm.items())}},
              open(CAP_RPC_S2C, "w", encoding="utf-8"), indent=1)
    return len(cc), len(rm), len(caps)


# ---- evidence context ------------------------------------------------------------------------------------------------
def context():
    """Load the evidence once: exe (hash-checked), RTTI, strings, decompile index, capture counts, opcodes."""
    import capstone
    exe = open(P("TheSecretWorldDX11.exe"), "rb").read()
    sha = hashlib.sha256(exe).hexdigest()
    if sha != LOCKED_SHA256:
        raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {sha} != locked {LOCKED_SHA256}; stopping")
    rn = load_module("rn", os.path.join(GH, "rtti_names.py"))
    idx = json.load(open(P("decomp_raw", "decompile-index.json"), encoding="utf-8-sig"))["functions"]
    strings = json.load(open(P("strings_index.json"), encoding="utf-8-sig"))["strings"]
    own = collections.defaultdict(list)
    for lit, fns in strings.items():
        for x in fns: own[int(x, 16) if isinstance(x, str) else x].append(lit.replace("\\\\", "\\"))
    ctx = {"sha": sha, "rn": rn, "img": rn.img, "B": rn.B, "md": capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32),
           "body": {int(f["address"], 16): [(int(r["start"], 16), int(r["end"], 16)) for r in f["body"]["ranges"]]
                    for f in idx if (f.get("body") or {}).get("ranges")},
           "own": own,
           "cap": json.load(open(CAP_CLASSES, encoding="utf-8-sig"))["classes"] if os.path.exists(CAP_CLASSES) else {},
           "cap_rpc": json.load(open(CAP_RPC, encoding="utf-8-sig"))["methods"] if os.path.exists(CAP_RPC) else {},
           "cap_rpc_s2c": json.load(open(CAP_RPC_S2C, encoding="utf-8-sig"))["methods"] if os.path.exists(CAP_RPC_S2C) else {},
           "names": json.load(open(P("protocol", "passblob_names.json"), encoding="utf-8-sig"))["names"]}
    ctx["proxy_hashes"] = proxy_hash_table(ctx)
    return ctx


def instructions(ctx, a):
    img, B, md = ctx["img"], ctx["B"], ctx["md"]
    return [i for s, e in ctx["body"].get(a, []) for i in md.disasm(bytes(img[s - B:e - B + 1]), s)]


def containing(ctx, va):
    for f, rs in ctx["body"].items():
        if any(s <= va <= e for s, e in rs): return f
    return None


def proxy_string(ctx, a):
    return next((s for s in ctx["own"][a] if re.match(r"[\w:]+::~?\w+\(.*\)\s*streamed payload", s)), None)


def send_hash(ctx, a, ins=None):
    """Proxy send through vtable slot 0 with an immediate method id among the pushes before it. Two encodings:
    `call dword ptr [reg]`, or `mov reg, dword ptr [reg2]` (slot 0, no displacement) followed by `call reg`."""
    ins = ins if ins is not None else instructions(ctx, a)
    for k, i in enumerate(ins):
        if i.mnemonic != "call": continue
        prev = max([n for n in range(k) if ins[n].mnemonic == "call"] or [-1])
        window = ins[prev + 1:k]
        slot0 = re.fullmatch(r"dword ptr \[e[a-z]{2}\]", i.op_str) or \
            (re.fullmatch(r"e[a-z]{2}", i.op_str) and
             [j for j in window if j.mnemonic == "mov" and j.op_str.startswith(i.op_str + ",")][-1:] and
             re.fullmatch(re.escape(i.op_str) + r", dword ptr \[e[a-z]{2}\]",
                          [j for j in window if j.mnemonic == "mov" and j.op_str.startswith(i.op_str + ",")][-1].op_str))
        if slot0:
            # the method id is pushed first (last argument): a 32-bit hash (PlayerAgentProxy_t) or a small index
            pushes = [j for j in window if j.mnemonic == "push"]
            imms = [int(j.op_str, 0) for j in pushes if re.fullmatch(r"0x[0-9a-f]+|\d+", j.op_str)]
            if imms: return imms[0], f"{i.address:#x}"
            # id 0 pushed from a register (2026-11-10): `push r` with r callee-saved (calls preserve it), and the only
            # write to r in the whole function, apart from the epilogue's `pop r`, is `xor r, r` before the function's
            # first branch (so it runs on every path to the send)
            if pushes and pushes[0].op_str in ("ebx", "esi", "edi") and zero_register(ins, pushes[0].op_str, i.address):
                return 0, f"{i.address:#x}"
            # id pushed from a register set to a constant on every path (2026-11-12, RequestMoreSlots 0x9eadb0: `mov
            # esi, 0x10` after the first branch): reaching definitions over the function's control flow
            if pushes and re.fullmatch(r"e[a-z]{2}", pushes[0].op_str):
                v = const_register(ctx, a, pushes[0].op_str, pushes[0].address)
                if v is not None: return v, f"{i.address:#x}"
    return None, None


_SUBREGS = {"eax": {"eax", "ax", "al", "ah"}, "ebx": {"ebx", "bx", "bl", "bh"}, "ecx": {"ecx", "cx", "cl", "ch"},
            "edx": {"edx", "dx", "dl", "dh"}, "esi": {"esi", "si"}, "edi": {"edi", "di"}}


_LIVE_REGS = {s: r for r, subs in _SUBREGS.items() for s in subs}


def live_in_registers(ctx, a):
    """SOP Rev 1.33: the registers among eax, ecx, edx, ebx, esi, edi that are live on entry to function a. Backward
    liveness over the function's instructions; reads and writes from Capstone's register-access sets; a call writes
    eax, ecx and edx; saving or restoring ebx, esi, edi or ebp (push/pop) is not a use; neither is `mov edi, edi` nor
    `xor/sub r, r`. Returns a set, or None when the function has no instructions."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    img, B = ctx["img"], ctx["B"]
    ins = sorted((i for s, e in ctx["body"][a]                       # e: the last byte
                  for i in md.disasm(bytes(img[s - B:e + 1 - B]), s)), key=lambda i: i.address)
    if not ins: return None
    at = {i.address: k for k, i in enumerate(ins)}
    saved = {"ebx", "esi", "edi", "ebp"}

    def use_def(i):
        ops = [o.strip() for o in i.op_str.split(",")]
        if i.mnemonic == "push" and i.op_str in saved: return set(), set()
        if i.mnemonic == "pop" and i.op_str in saved: return set(), {i.op_str} & set(_SUBREGS)
        if i.mnemonic == "mov" and len(ops) == 2 and ops[0] == ops[1]: return set(), set()
        try: r, w = i.regs_access()
        except Exception: return set(), set()
        u = {_LIVE_REGS[i.reg_name(x)] for x in r if i.reg_name(x) in _LIVE_REGS}
        d = {_LIVE_REGS[i.reg_name(x)] for x in w if i.reg_name(x) in _LIVE_REGS}
        if i.mnemonic in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1]: u = set()
        if i.mnemonic == "call": d |= {"eax", "ecx", "edx"}
        return u, d
    succ = {}
    for k, i in enumerate(ins):
        t = int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
        nxt = [k + 1] if k + 1 < len(ins) else []
        if i.mnemonic in ("ret", "retn"): succ[k] = []
        elif i.mnemonic == "jmp": succ[k] = [at[t]] if t in at else []
        elif i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"): succ[k] = ([at[t]] if t in at else []) + nxt
        else: succ[k] = nxt
    ud = [use_def(i) for i in ins]; live = [set() for _ in ins]; changed = True
    while changed:
        changed = False
        for k in range(len(ins) - 1, -1, -1):
            out = set().union(*[live[s] for s in succ[k]]) if succ[k] else set()
            new = ud[k][0] | (out - ud[k][1])
            if new != live[k]: live[k] = new; changed = True
    return live[0]


def gate1_link_time(ctx, a, slots_read, pops, total_slots):
    """SOP Rev 1.33 link-time route of Gate 1: a register other than ecx is live on entry, every ret pops 4 x S (S =
    stack argument slots read), and S + R == T (R = live-in registers, T = the signature's slots with `this`).
    Returns (passes, detail)."""
    live = live_in_registers(ctx, a)
    detail = {"live_in_registers": sorted(live) if live is not None else None, "stack_slots_read": slots_read,
              "signature_slots_with_this": total_slots, "rets_pop": sorted(pops)}
    ok = (live is not None and slots_read is not None and total_slots is not None and bool(live - {"ecx"})
          and pops == {4 * slots_read} and slots_read + len(live) == total_slots)
    return ok, detail


GATE1_LTCG_NOTE = ("passes Gate 1 ONLY under the Rev 1.33 link-time rule: higher false-acceptance risk (9.3% out of "
                   "sample); per the user's adoption note the code review must confirm the behavior matches the named "
                   "function beyond the arity check")


def const_register(ctx, a, reg, at):
    """The constant `reg` holds at instruction address `at` when every definition of `reg` that reaches `at` (reaching
    definitions over the function's basic blocks) is `mov reg, imm` or `xor reg, reg` with one and the same value; else
    None. Writes come from Capstone's register-write sets (implicit writes included: string instructions, mul/div,
    cdq); a call writes eax, ecx and edx; the function entry is an unknown definition; any indirect jump -> None."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    img, B = ctx["img"], ctx["B"]
    ins = sorted((i for s, e in ctx["body"][a]                       # e: the last byte
                  for i in md.disasm(bytes(img[s - B:e + 1 - B]), s)), key=lambda i: i.address)
    if not ins or reg not in _SUBREGS: return None
    addr = {i.address: k for k, i in enumerate(ins)}
    if at not in addr: return None
    sub = _SUBREGS[reg]

    def target(i):
        return int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
    leaders = {ins[0].address}
    for k, i in enumerate(ins):
        if i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"):
            t = target(i)
            if t is None: return None                                   # indirect jump: give up
            if t in addr: leaders.add(t)
            if k + 1 < len(ins): leaders.add(ins[k + 1].address)
        elif i.mnemonic in ("ret", "retn") and k + 1 < len(ins): leaders.add(ins[k + 1].address)
    starts = sorted(leaders); blocks = {}
    for n, s in enumerate(starts):
        e = starts[n + 1] if n + 1 < len(starts) else ins[-1].address + 1
        blocks[s] = [i for i in ins[addr[s]:] if i.address < e]
    succ = {}
    for s, bl in blocks.items():
        last = bl[-1]; nxt = ins[addr[last.address] + 1].address if addr[last.address] + 1 < len(ins) else None
        if last.mnemonic in ("ret", "retn"): succ[s] = []
        elif last.mnemonic == "jmp": succ[s] = [t for t in [target(last)] if t in blocks]
        elif last.mnemonic.startswith("j") or last.mnemonic.startswith("loop"):
            succ[s] = [t for t in [target(last), nxt] if t in blocks]
        else: succ[s] = [nxt] if nxt in blocks else []

    def defs_of(i):
        if i.mnemonic == "call" and reg in ("eax", "ecx", "edx"): return ("?",)
        try: _, w = i.regs_access()
        except Exception: return None
        if not any(i.reg_name(r) in sub for r in w): return None
        ops = [x.strip() for x in i.op_str.split(",")]
        if i.mnemonic == "mov" and ops[0] == reg and re.fullmatch(r"0x[0-9a-f]+|\d+", ops[1]): return ("imm", int(ops[1], 0))
        if i.mnemonic == "xor" and ops == [reg, reg]: return ("imm", 0)
        return ("?", i.address)
    preds = collections.defaultdict(list)
    for s, ts in succ.items():
        for t in ts: preds[t].append(s)
    out = {s: set() for s in blocks}; IN = {s: set() for s in blocks}
    changed = True
    while changed:
        changed = False
        for s, bl in blocks.items():
            cur = {("entry",)} if s == ins[0].address else set()
            for p in preds[s]: cur |= out[p]
            IN[s] = cur
            st = set(cur)
            for i in bl:
                d = defs_of(i)
                if d is not None: st = {d}
            if st != out[s]: out[s] = st; changed = True
    blk = max(s for s in blocks if s <= at)
    st = set(IN[blk])
    for i in blocks[blk]:
        if i.address >= at: break
        d = defs_of(i)
        if d is not None: st = {d}
    vals = {d[1] for d in st if d[0] == "imm"}
    return next(iter(vals)) if st and all(d[0] == "imm" for d in st) and len(vals) == 1 else None


def zero_register(ins, reg, before):
    """True when `reg` provably holds 0 at address `before`: its only writes are one `xor reg, reg` located before the
    function's first branch, plus `pop reg` instructions after `before` (the epilogue restore)."""
    first_branch = next((j.address for j in ins if j.mnemonic.startswith("j") or j.mnemonic.startswith("loop")), None)
    writes = []
    for j in ins:
        ops = [x.strip() for x in j.op_str.split(",")]
        if ops and ops[0] == reg and j.mnemonic not in ("push", "cmp", "test"):
            writes.append(j)
        elif j.mnemonic in ("xchg", "cmpxchg", "xadd") and reg in ops:
            writes.append(j)
    zeros = [j for j in writes if j.mnemonic == "xor" and j.op_str == f"{reg}, {reg}"]
    others = [j for j in writes if j not in zeros and not (j.mnemonic == "pop" and j.address > before)]
    return (len(zeros) == 1 and not others and zeros[0].address < before
            and (first_branch is None or zeros[0].address < first_branch))


def proxy_hash_table(ctx):
    """(proxy class, method id) -> [functions] over every function with a proxy log string (for Gate 5). Ids are
    per interface, so uniqueness is checked within the class named by the log string."""
    t = collections.defaultdict(list)
    for a in list(ctx["own"]):
        s = proxy_string(ctx, a) if a in ctx["body"] else None
        if s:
            h, _ = send_hash(ctx, a)
            if h is not None: t[(s.split("(")[0].rsplit("::", 1)[0], h)].append(a)
    return t


# ---- anchors and gates -----------------------------------------------------------------------------------------------
# Gate 1, 64-bit parameters (approved by the user on 2026-11-09): on 32-bit x86 a 64-bit integer or a double passed
# by value occupies two 4-byte stack slots. Such a parameter counts 2, everything else (references and pointers
# included) counts 1; each one must be confirmed by an 8-byte write in the body (u64 writer 0x45f010 for integers,
# a raw 8-byte write for doubles), so a type name alone never adds a slot.
INT64_TYPES = {"uint64", "int64", "__int64", "unsigned __int64", "long long", "unsigned long long", "uint64_t",
               "int64_t", "Instance64_t", "Explicit64_c"}


def param_slots(plist):
    """(stack slots, 64-bit integer params, double params) for a parameter list from an Anchor 1 string."""
    slots = n64 = ndbl = 0
    for p in plist:
        t = re.sub(r"\bconst\b", "", p).strip()
        if "&" in t or "*" in t: slots += 1; continue
        words = t.split()
        typ = " ".join(words[:-1]) if len(words) > 1 else t      # drop the parameter name
        typ = typ.split("::")[-1] if "::" in typ else typ
        if typ in INT64_TYPES: slots += 2; n64 += 1
        elif typ == "double": slots += 2; ndbl += 1
        else: slots += 1
    return slots, n64, ndbl


# Gate 1, by-value std::string (adopted by the user on 2026-11-10): VC++ 2010 (/MT release, the game's compiler)
# gives sizeof(std::string) = 28, i.e. 7 stack slots (measured with the portable compiler). 0x402300 is that string's
# cleanup (_Tidy: frees the buffer at +0 when the capacity at +0x14 is >= 16, then capacity 15, size +0x10 = 0).
STD_STRING_SLOTS = 7
STD_STRING_CLEANUP = 0x402300
OPERATOR_DELETE = 0x883070     # the buffer free inside 0x402300 (and inside its inlined form)
BYVALUE_STRING = re.compile(r"^(const\s+)?(std::)?(String|string)\s+\w+$")


INLINED_STRING_CLEANUP = False   # see byvalue_strings; pending the user's decision (OPEN_ITEMS)


def byvalue_strings(ins, plist):
    """Slot count with by-value String/std::string parameters counted as 7 slots, or None. Each such parameter must be
    proven a std::string by the function itself: its stack slot [ebp + offset] (offset = 8 + 4 x the slots of the
    parameters before it, thiscall) is destroyed by the std::string cleanup 0x402300 (`lea ecx, [ebp + offset]` right
    before the call). Other by-value objects keep failing the gate."""
    if len(ins) < 2 or (ins[0].mnemonic, ins[0].op_str) != ("push", "ebp") or \
            (ins[1].mnemonic, ins[1].op_str) != ("mov", "ebp, esp"):
        return None
    cleanups = {}
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(STD_STRING_CLEANUP):
            for j in reversed(ins[max(0, k - 3):k]):
                m = re.fullmatch(r"ecx, \[ebp \+ (0x[0-9a-f]+|\d+)\]", j.op_str)
                if j.mnemonic == "lea" and m: cleanups[int(m.group(1), 0)] = f"destroyed by {STD_STRING_CLEANUP:#x}"; break
        # the same cleanup inlined (2026-11-10, GuildApplication): `cmp dword ptr [ebp + off + 0x14], 0x10`, a jump
        # past the free, then the buffer pointer [ebp + off] pushed to operator delete 0x883070 (the reset stores are
        # dropped as dead because the parameter ends there). SOP Rev 1.6 names only the out-of-line cleanup; the
        # inlined form is a pending rule question for the user, so it is off (user agreed 2026-11-10 to defer it).
        m = re.fullmatch(r"dword ptr \[ebp \+ (0x[0-9a-f]+)\], 0x10", i.op_str) if INLINED_STRING_CLEANUP else None
        if i.mnemonic == "cmp" and m and k + 4 < len(ins):
            off = int(m.group(1), 16) - 0x14
            j1, j2, j3, j4 = ins[k + 1:k + 5]
            if (j1.mnemonic == "jb" and j2.mnemonic == "mov" and re.fullmatch(rf"e[a-z]x, dword ptr \[ebp \+ {off:#x}\]", j2.op_str)
                    and j3.mnemonic == "push" and j3.op_str == j2.op_str.split(",")[0]
                    and j4.mnemonic == "call" and j4.op_str == hex(OPERATOR_DELETE)):
                cleanups[off] = f"destroyed by the inlined std::string cleanup at {i.address:#x}"
    off, total, proven = 8, 0, []
    for p in plist:
        if BYVALUE_STRING.match(p.strip()):
            if off not in cleanups: return None
            proven.append(f"[ebp + {off:#x}] {cleanups[off]}")
            n = STD_STRING_SLOTS
        else:
            n = param_slots([p])[0]
        off += 4 * n; total += n
    return {"slots": total, "proven": proven} if proven else None


def norm_class(c):
    return re.sub(r"_[a-z]$", "", c.split("::")[-1].lower())


def evaluate(ctx, a, rv):
    """The plan record for one reviewed candidate (_evaluate_kind), plus SOP Rev 1.35 fold ground 1 on every record
    that would otherwise be CANDIDATE_PENDING_GATES: a fold proof makes it QUARANTINED_SHARED_ICF (Gate 5
    [COLLISION_ALERT]); UNDECIDED changes nothing. The result sits in gate_preview['5_uniqueness']['fold_check']."""
    rec = _evaluate_kind(ctx, a, rv)
    g5 = rec.get("gate_preview", {}).get("5_uniqueness")
    if rec["status"] == "CANDIDATE_PENDING_GATES" and rec.get("proposed_name") and g5 is not None:
        import fold_gates as FG
        g1 = FG.ground1(ctx, a, rec["proposed_name"])
        g5["fold_check"] = {"rule": "SOP Rev 1.35 fold ground 1 (address context)", "verdict": g1["verdict"],
                            "proofs": g1["proofs"][:6], "undecided": g1["undecided"][:3]}
        if g1["holds"]:
            g5["result"] = "[COLLISION_ALERT]"
            rec.update(status=FOLD_STATUS, reason="SOP Rev 1.35 fold proof (ground 1): " + "; ".join(g1["proofs"][:3])
                       + (f"; before: {rec['reason']}" if rec.get("reason") else ""))
    return close_quarantined(ctx, rec)


FOLD_STATUS = "QUARANTINED_SHARED_ICF"
# a withdrawal that its log calls QUARANTINED (r695)
WITHDRAWN_ENTRIES = {("library_quarantine_log_20261111T170237Z_COMMIT.json", 0x15D7970)}


def quarantined(ctx):
    """{entry: log} of every body a quarantine COMMIT log took the name from and no later
    COMMIT log gave one (SOP Rev 1.35, Restore); built once per context. The
    bodies of WITHDRAWN_ENTRIES stand in ctx["_withdrawn"] instead."""
    if "_quarantined" not in ctx:
        state, gone = {}, {}
        stamp_of = lambda p: re.search(r"_log_(\d{8}T\d{6}Z)_COMMIT\.json$", p).group(1)
        for p in sorted(glob.glob(os.path.join(LEDGER, "*_log_*_COMMIT.json")),
                        key=lambda p: (stamp_of(p), p)):
            log = os.path.basename(p)
            for e in json.load(open(p, encoding="utf-8")).get("entries", []):
                if not e.get("function_entry"):
                    continue
                entry, result = int(e["function_entry"], 16), str(e.get("result", "")).upper()
                if result == "PROMOTED":
                    state.pop(entry, None)
                    gone.pop(entry, None)
                elif result == "QUARANTINED" and log.startswith(
                        ("library_quarantine_log_", "fold_quarantine_log_")):
                    held = gone if (log, entry) in WITHDRAWN_ENTRIES else state
                    held[entry] = log
        ctx["_quarantined"], ctx["_withdrawn"] = state, gone
    return ctx["_quarantined"]


def close_quarantined(ctx, rec, restore=frozenset()):
    """A candidate at a quarantined body is closed for every name, but in a restore plan
    (restore: the addresses of that plan). Returns the record."""
    a = int(rec["function_entry"], 16) if rec["function_entry"] else None
    log = quarantined(ctx).get(a)
    gone = ctx.get("_withdrawn", {}).get(a)
    if (log or gone) is None or rec["status"] != "CANDIDATE_PENDING_GATES" or a in restore:
        return rec
    if log is None:
        rec.update(status="[UNRESOLVED]",
                   reason=f"withdrawn by {gone}: closed for every name (r695)"
                   + (f"; before: {rec['reason']}" if rec.get("reason") else ""))
        return rec
    rec.update(status=FOLD_STATUS, reason=f"quarantined by {log}: a name comes back by a "
               "restore plan alone (SOP Rev 1.35, Restore)"
               + (f"; before: {rec['reason']}" if rec.get("reason") else ""))
    return rec


def _evaluate_kind(ctx, a, rv):
    """Anchors, proposed name and the five gates for one reviewed candidate. Returns the plan record."""
    rn, own, names = ctx["rn"], ctx["own"], ctx["names"]
    rec = {"function_entry": f"{a:08X}", "kind": None, "status": "CANDIDATE_PENDING_GATES", "reason": "",
           "proposed_name": None, "review": {k: rv[k] for k in ("reviewed", "decomp_sha256", "notes", "wire_payload")},
           "anchors": {"identity": [], "source": [], "mechanical": []}, "gate_preview": {}, "facts": {}}
    dpath = P("decomp_raw", "functions", f"{a:#x}.c")
    if not os.path.exists(dpath) or sha256_file(dpath) != rv["decomp_sha256"]:
        rec.update(status="[UNRESOLVED]", reason="decompiled code changed since the review (or is missing); re-read it")
        return rec
    up = _uihandler(ctx)["pred"].get(a)                   # Rev 1.32 / 1.34: UI handler registered by ActionScriptClassDecl
    if up:
        rec["kind"] = "uihandler"
        other = _other_kind_claims(ctx, a)
        if other:
            rec.update(status="[UNRESOLVED]", reason=f"claimed by Rev 1.32 (UI handler) and by {', '.join(other)}")
            return rec
        return evaluate_uihandler(ctx, a, rv, rec, up)
    ins = instructions(ctx, a)
    binds = sorted({(c, o, s) for c, o, s in rn.vt_slots.get(a, ())})
    cls = binds[0][0] if len(binds) == 1 else None
    short = cls.split("::")[-1] if cls else None          # log strings use the class without its C++ namespace
    psig = proxy_string(ctx, a)
    if any(DISPATCH_RE.match(s) for s in own[a]):
        rec["kind"] = "dispatcher"; return evaluate_dispatcher(ctx, a, rv, rec, ins, binds)
    if not psig and not any("::ReadSubClass(" in s for s in own[a]) and not (short and any(s.startswith(short + "::") for s in own[a])):
        cp = _cvtable(ctx)["pred"].get(a)                 # Rev 1.23: slot named by the compiled vtable of the same class
        if cp:
            rec["kind"] = "cvtable"; return evaluate_cvtable(ctx, a, rv, rec, cp)
        p = _ddtor(ctx)["pred"].get(a)                    # Rev 1.19: deleting destructor at a primary slot 0
        if p:
            rec["kind"] = "ddtor"; return evaluate_ddtor(ctx, a, rv, rec, p)
        src = _override_source(ctx, a)                   # Rev 1.17: only where no other kind has identity evidence
        if src:
            rec["kind"] = "override"; return evaluate_override(ctx, a, rv, rec, src)
        hp = _handler(ctx)["pred"].get(a)                 # Rev 1.28: RPC handler reached through a vtordisp thunk
        if hp:
            rec["kind"] = "handler"
            if not binds and _ctordtor(ctx)["pred"].get(a):
                rec.update(status="[UNRESOLVED]", reason="claimed by both Rev 1.18 (constructor/destructor) and Rev 1.28 (RPC handler)")
                return rec
            return evaluate_handler(ctx, a, rv, rec, hp)
        if not binds:                                     # Rev 1.18: constructors and destructors are not vtable-bound
            p = _ctordtor(ctx)["pred"].get(a)
            if p:
                rec["kind"] = "ctordtor"; return evaluate_ctordtor(ctx, a, rv, rec, p)
        sp_ = _simscreen(ctx)["pred"].get(a)              # Rev 1.31: BSim screen + assert-line Identity (last: any other kind first)
        if sp_:
            rec["kind"] = "simscreen"; return _left_to_kind(ctx, a, evaluate_simscreen(ctx, a, rv, rec, sp_))
        why = _simscreen(ctx).get("refused", {}).get(a)
        if why:                                           # r668 (b): Anchor 1 fails; Gate 4 told as well
            rec["kind"] = "simscreen"; return _left_to_kind(ctx, a, refuse_simscreen(ctx, a, rec, why))
    rec["kind"] = "proxy" if psig else "reader" if any("::ReadSubClass(" in s for s in own[a]) else "callgraph"
    if rec["kind"] == "callgraph": return evaluate_callgraph(ctx, a, rv, rec, ins, binds)
    # --- Identity ---
    logs = [s for s in own[a] if cls and s.startswith(short + "::")]
    methods = sorted({m.group(1) for s in logs for m in [re.match(re.escape(short) + r"::(~?\w+)\(", s)] if m}) if cls else []
    if cls: rec["anchors"]["identity"].append(f"RTTI: vtable of {cls} (offset {binds[0][1]:#x}, slot {binds[0][2]})")
    rec["anchors"]["identity"] += [f"own log string: {s.strip()[:110]}" for s in logs]
    # --- Source ---
    cpps = sorted({m.group(0).lower() for s in own[a] for m in re.finditer(r"[\w\\/]+\.cpp", s, re.I)})
    stems = sorted({re.split(r"[\\/]", c)[-1][:-4] for c in cpps})
    asserts = []
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(ASSERT_HANDLER):
            pushes = [j.op_str for j in ins[max(0, k - 6):k] if j.mnemonic == "push"]
            # handler(expression, file, line, level): pushed in reverse, so the line is the third push back
            line = int(pushes[-3], 16) if len(pushes) >= 3 and re.fullmatch(r"0x[0-9a-f]+", pushes[-3]) else None
            asserts.append({"call": f"{i.address:#x}", "line": line})
    rec["anchors"]["source"] += [f"own path string: {c}" for c in cpps]
    rec["anchors"]["source"] += [f"assert handler call at {x['call']}" + (f", line {x['line']}" if x["line"] else "")
                                 for x in asserts]
    # --- Mechanical ---
    direct = [int(i.op_str, 16) for i in ins if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)]
    method = methods[0] if len(methods) == 1 else None
    iface_method = None
    if rec["kind"] == "proxy":
        w = collections.Counter(WRITERS[t] for t in direct if t in WRITERS)
        h, hsite = send_hash(ctx, a, ins)
        if w: rec["anchors"]["mechanical"].append("serializer calls: " + ", ".join(f"{k} x{v}" for k, v in sorted(w.items())))
        if h is not None: rec["anchors"]["mechanical"].append(f"send through vtable slot 0 at {hsite} with method id {h:#x}")
        if cls and method:
            iface_method = f"{re.sub(r'Proxy(_t)?$', '', short)}.{method}"
            cv = ctx["cap_rpc"].get(iface_method, {})
        else:
            cv = {}
    else:
        rd = collections.Counter(READERS[t] for t in direct if t in READERS)
        if rd: rec["anchors"]["mechanical"].append("stream reads: " + ", ".join(f"{k} x{v}" for k, v in sorted(rd.items())))
        cv = ctx["cap"].get(cls or "", {})
        h = hsite = None
    if cv.get("total"):
        rec["anchors"]["mechanical"].append(f"captures: {cv.get('exact')} of {cv['total']} "
                                            f"{'client calls' if rec['kind'] == 'proxy' else 'messages'} decode byte-exactly")
    if cls and method: rec["proposed_name"] = f"{cls}::{method}"
    # --- gates ---
    g = rec["gate_preview"]
    rets = [i for i in ins if i.mnemonic in ("ret", "retn")]
    phys = {int(i.op_str, 16) // 4 if i.op_str else 0 for i in rets}
    listed = [s for s in logs if re.search(r"::~?\w+\(\s*[^)\s]", s) or re.search(r"::~?\w+\(\s*(void)?\s*\)\s*streamed", s)]
    if listed:
        params = listed[0][listed[0].index("(") + 1:listed[0].index(")")].strip()
        plist = [] if params in ("", "void") else [p.strip() for p in params.split(",")]
        n = len(plist)
        slots, n64, ndbl = param_slots(plist)
        w64 = sum(1 for t in direct if t == 0x45f010)
        w8 = sum(1 for k, i in enumerate(ins) if i.mnemonic == "call" and i.op_str == "0x895f90"
                 and any(j.mnemonic == "push" and j.op_str == "8" for j in ins[max(0, k - 3):k]))
        confirmed = n64 <= w64 and ndbl <= w8
        ok = phys == {slots} and (slots == n or confirmed)
        byval = byvalue_strings(ins, plist) if not ok and confirmed else None
        if byval is not None and phys == {byval["slots"]}:
            ok = True; slots = byval["slots"]
        g["1_arity"] = {"result": "PASS" if ok else "[ARITY_MISMATCH]", "rule": "Anchor 1 parameter list",
                        "anchor1_params": n, "anchor1_slots": slots, "params_64bit": n64, "params_double": ndbl,
                        "u64_writes": w64, "raw_8byte_writes": w8, "physical_args_from_ret": sorted(phys),
                        "byvalue_strings": byval}
    else:
        sites = []
        for cs in rv["call_sites"]:
            caller = containing(ctx, cs)
            cins = instructions(ctx, caller) if caller else []
            k = next((n for n, i in enumerate(cins) if i.address == cs), None)
            if k is None: sites.append({"call": f"{cs:#x}", "pushes": None, "slot_load": False}); continue
            prev = max([n for n in range(k) if cins[n].mnemonic == "call"] or [-1])
            pushes = [j for j in cins[prev + 1:k] if j.mnemonic == "push"]
            target = cins[k].op_str
            load = [j for j in cins[prev + 1:k] if j.mnemonic == "mov" and j.op_str.startswith(target + ",")]
            slot_ok = bool(cls) and any(f"+ {4 * binds[0][2]:#x}]" in j.op_str for j in load + [cins[k]])
            sites.append({"call": f"{cs:#x}", "caller": f"{caller:#x}", "pushes": len(pushes),
                          "instructions": [f"{j.address:#x} {j.mnemonic} {j.op_str}" for j in cins[prev + 1:k + 1]],
                          "slot_load": slot_ok})
        ok = len(phys) == 1 and bool(sites) and all(s["pushes"] == next(iter(phys)) and s["slot_load"] for s in sites)
        g["1_arity"] = {"result": "PASS" if ok else "[ARITY_MISMATCH]", "rule": "call-site arity (no parameter list)",
                        "physical_args_from_ret": sorted(phys), "call_sites": sites}
    g["2_namespace"] = {"result": "PASS" if cls and len(stems) == 1 and stems[0] == norm_class(cls) else "[NAMESPACE_CONFLICT]",
                        "class": cls, "cpp_stems": stems}
    g["3_byte_sum"] = {"result": "PASS" if cv.get("total") and cv.get("exact") == cv.get("total") else "[PAYLOAD_SUM_ERROR]",
                       "captured": cv, "evidence": iface_method or cls, "form": "capture"}
    if rec["kind"] == "proxy" and not cv.get("total"):        # Rev 1.26: uncaptured proxy -> static form
        sp = static_payload(ins, listed[0][:listed[0].index(")") + 1] if listed else None, ctx)
        g["3_byte_sum"].update(form="static (Rev 1.26)", static=sp,
                               result="PASS" if sp["result"] == "PASS" else "[PAYLOAD_SUM_ERROR]")
    nslots = len(rn.prim_vt.get(cls, [])) if cls else 0
    g["4_vtable_bounds"] = {"result": "PASS" if cls and binds[0][2] < nslots else "[OOB_VTABLE]",
                            "slot": binds[0][2] if binds else None, "vtable_slots": nslots}
    if rec["kind"] == "proxy":
        owners = ctx["proxy_hashes"].get((short, h), []) if h is not None else []
        uniq = len(binds) == 1 and len(stems) == 1 and owners == [a]
        g["5_uniqueness"] = {"result": "PASS" if uniq else "[COLLISION_ALERT]", "vtable_bindings": len(binds),
                             "cpp_files": len(stems), "method_id": f"{h:#x}" if h is not None else None,
                             "functions_with_this_hash": [f"{x:#x}" for x in owners]}
        ops = [f"{h:#x}"] if h is not None else []
    else:
        ops = [k for k, v in names.items() if v and any(x["name"] == cls for x in v)] if cls else []
        uniq = len(binds) == 1 and len(stems) == 1 and len(ops) == 1 and len(names[ops[0]]) == 1
        g["5_uniqueness"] = {"result": "PASS" if uniq else "[COLLISION_ALERT]", "vtable_bindings": len(binds),
                             "cpp_files": len(stems), "opcodes": ops}
    rec["facts"] = {"class": cls, "slot": binds[0][2] if binds else None, "cpp": cpps, "asserts": asserts,
                    "log_strings": [s.strip() for s in logs], "opcodes": ops, "send_site": hsite,
                    "signature": listed[0][:listed[0].index(")") + 1] if listed else None}
    missing = [k for k in ("identity", "source", "mechanical") if not rec["anchors"][k]]
    fails = [k for k, v in g.items() if v["result"] != "PASS"]
    if not rec["proposed_name"]:
        rec.update(status="[UNRESOLVED]", reason="no single name from RTTI class + own log strings")
    elif missing:
        rec.update(status="[UNRESOLVED]", reason="missing anchors: " + ", ".join(missing))
    else:
        rec["reason"] = ("all three anchors present; gate preview: " +
                         ("all five pass" if not fails else "failing " + ", ".join(fails)) +
                         "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gate_ok(k, v):
    """PASS, or NOT_APPLICABLE for Gates 3 and 4 only (approved by the user on 2026-11-09)."""
    return v["result"] == "PASS" or (v["result"] == "NOT_APPLICABLE" and k in ("3_byte_sum", "4_vtable_bounds"))


def all_gates_pass(rec):
    return rec["status"] == "CANDIDATE_PENDING_GATES" and all(rec["anchors"].values()) and \
           all(gate_ok(k, v) for k, v in rec["gate_preview"].items())


# ---- call-graph kind (decided by the user on 2026-11-09) -------------------------------------------------------------
# Mechanical anchor = call-graph hops proven at instruction level. Only direct hops are evaluated automatically: a
# `call rel32` / `jmp rel32` whose bytes decode, at an instruction boundary of the containing function's own
# disassembly, as a call or jump to this function. A vtable hop needs the receiver's class proven, which is a manual
# finding (VERTICAL_SLICES.md); a slot offset alone never counts.
LOG_METHOD = re.compile(r"\s*((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)::(~?[A-Za-z_]\w*)\s*\(([^()]*)\)[^\w%]*([\w%].*)?$", re.S)
PAYLOAD_PRIMS = set(READERS) | set(WRITERS)


def log_methods(s):
    """(class, method, params) when the string starts with Class::Method(...) followed by message text."""
    m = LOG_METHOD.match(s)
    return (m.group(1), m.group(2), m.group(3).strip()) if m and m.group(4) else None


def call_index(ctx):
    """target -> [(site, kind 'call'|'jmp')] over every E8/E9 rel32 in .text whose target starts a function. Raw byte
    matches; direct_hops() verifies each one at an instruction boundary."""
    if "_calls" in ctx: return ctx["_calls"]
    import struct
    img, B = ctx["img"], ctx["B"]
    text = next(s for s in ctx["rn"].pe.sections if s.Name.rstrip(b"\0") == b".text")
    t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    out = collections.defaultdict(list)
    for op, kind in ((b"\xe8", "call"), (b"\xe9", "jmp")):
        o = t0
        while True:
            o = img.find(op, o, t1 - 4)
            if o == -1: break
            tgt = B + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
            if tgt in ctx["body"]: out[tgt].append((B + o, kind))
            o += 1
    ctx["_calls"] = out
    return out


def log_owners(ctx):
    """(class, method) -> functions whose own strings contain a log string for it (Gate 5)."""
    if "_log_owners" in ctx: return ctx["_log_owners"]
    t = collections.defaultdict(set)
    for f, ss in ctx["own"].items():
        for s in ss:
            lm = log_methods(s)
            if lm: t[lm[:2]].add(f)
    ctx["_log_owners"] = t
    return t


def _arg_window(cins, k):
    """Instructions between the previous call, ret or unconditional jmp (or the end of the prologue) and the call at
    index k; pushes before a ret/jmp are not on the call's path."""
    prev = max([n for n in range(k) if cins[n].mnemonic in ("call", "ret", "retn", "jmp")] or [-1])
    if prev == -1:                                   # no earlier call: skip the frame / SEH / register-save prologue
        seh = [n for n in range(min(k, 30)) if cins[n].mnemonic == "mov" and "fs:[0]," in cins[n].op_str.replace(" ", "")]
        if seh: prev = seh[-1]
        else:
            n = 0
            while n < k and ((cins[n].mnemonic == "push" and cins[n].op_str in ("ebp", "ebx", "esi", "edi", "ecx"))
                             or (cins[n].mnemonic == "mov" and cins[n].op_str == "ebp, esp")
                             or (cins[n].mnemonic in ("sub", "and") and cins[n].op_str.startswith("esp,"))):
                n += 1
            prev = n - 1
    return cins[prev + 1:k]


def _callee_pops(ctx, t, cache={}):
    """Stack slots a direct callee removes with `ret N` (0 for a plain ret); None if unknown."""
    if t not in cache:
        rs = {i.op_str for i in instructions(ctx, t) if i.mnemonic in ("ret", "retn")} if t in ctx["body"] else set()
        cache[t] = (0 if rs == {""} else int(next(iter(rs)), 16) // 4) if len(rs) == 1 else None
    return cache[t]


def count_args(ctx, cins, k):
    """Stack arguments of the call at index k, counted backwards inside its basic block: pushes (and `sub esp, N`
    outside the frame setup) that the call consumes; pushes consumed by an inner call (its `ret N`, or the caller's
    `add esp` right after it) are skipped; pushes of saved registers (popped before a `ret` in the caller and not
    yet written) and the frame setup are not arguments. Stops at the block start (a jump target, or after a jump or
    return). Returns None when an inner call's stack effect is unknown."""
    targets = {int(i.op_str, 16) for i in cins if (i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"))
               and i.op_str.startswith("0x")}
    saved = set()
    for n, i in enumerate(cins):                     # epilogue restores: callee-saved pops shortly before a ret
        if i.mnemonic in ("ret", "retn"):
            for x in cins[max(0, n - 12):n]:
                if x.mnemonic == "pop" and x.op_str in ("ebx", "esi", "edi", "ebp"): saved.add(x.op_str)
    first_call = next((n for n, i in enumerate(cins) if i.mnemonic == "call"), k)
    # leading prologue run: push <reg> (saves, and `push ecx` reserving locals), mov ebp, esp, and/sub esp
    prologue_end = 0
    while prologue_end < len(cins) and (
            (cins[prologue_end].mnemonic == "push" and re.fullmatch(r"e[a-z]{2}", cins[prologue_end].op_str))
            or (cins[prologue_end].mnemonic == "mov" and cins[prologue_end].op_str == "ebp, esp")
            or (cins[prologue_end].mnemonic in ("and", "sub") and cins[prologue_end].op_str.startswith("esp,"))):
        prologue_end += 1
    written = {}
    for n, i in enumerate(cins[:k]):                 # first index where each register is written
        ops = [x.strip() for x in i.op_str.split(",")]
        if ops and ops[0] in ("ebx", "esi", "edi", "ebp") and i.mnemonic not in ("push", "cmp", "test"):
            written.setdefault(ops[0], n)
    args, skip, cleanup = 0, 0, None
    j = k - 1
    while j >= prologue_end:                         # nothing in the prologue run is an argument
        i = cins[j]
        m, ops = i.mnemonic, [x.strip() for x in i.op_str.split(",")]
        if m in ("ret", "retn", "jmp") or (m.startswith("j") and m != "jmp") or m.startswith("loop"): break
        if m == "add" and ops[0] == "esp" and len(ops) == 2 and re.fullmatch(r"0x[0-9a-f]+|\d+", ops[1]):
            if j > 0 and cins[j - 1].mnemonic == "call": cleanup = int(ops[1], 0) // 4
            else: break
        elif m == "call":
            if cleanup is None and not i.op_str.startswith("0x"):
                # indirect call, stack effect unknown: earlier pushes in the block are taken as its own arguments;
                # sound only if no inner call is still owed arguments
                if skip: return None
                break
            p = cleanup if cleanup is not None else _callee_pops(ctx, int(i.op_str, 16))
            if p is None: return None
            skip += p; cleanup = None
        elif m == "pop": skip += 1
        elif m == "push":
            # a save: a register the epilogue restores, not written anywhere before this push (also shrink-wrapped
            # saves on a later path), and no later jump loops back over the push
            is_save = (i.op_str in saved or i.op_str == "ebp") and written.get(i.op_str, k) > j and not any(
                x.mnemonic.startswith("j") and x.op_str.startswith("0x") and int(x.op_str, 16) <= i.address
                for x in cins[j + 1:k])
            if not is_save:
                if skip: skip -= 1
                else: args += 1
        elif m == "sub" and ops[0] == "esp" and len(ops) == 2 and re.fullmatch(r"0x[0-9a-f]+|\d+", ops[1]):
            if j < first_call and not args: break     # frame allocation in the prologue
            if j > 0 and (cins[j - 1].op_str == "ebp, esp" and cins[j - 1].mnemonic == "mov"
                          or cins[j - 1].mnemonic == "and" and cins[j - 1].op_str.startswith("esp,")):
                break                                 # frame allocation right after the frame pointer is set up
            n4 = int(ops[1], 0) // 4
            take = min(skip, n4); skip -= take; args += n4 - take
        elif m == "mov" and i.op_str == "ebp, esp": break
        if i.address in targets: break               # this instruction starts the block
        j -= 1
    return args


def _block_bounds(cins):
    """Jump targets and, per instruction index, whether it starts a block; predecessor indices of a block start."""
    idx = {i.address: n for n, i in enumerate(cins)}
    preds = collections.defaultdict(list)
    for n, i in enumerate(cins):
        if (i.mnemonic.startswith("j") or i.mnemonic.startswith("loop")) and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
            t = int(i.op_str, 16)
            if t in idx: preds[idx[t]].append(n)
    for t in list(preds):                             # fall-through into a jump target
        if t > 0 and cins[t - 1].mnemonic not in ("jmp", "ret", "retn"): preds[t].append(t - 1)
    return preds


def pushes_across_blocks(ctx, cins, k, want):
    """Refinement of count_args (2026-11-09) for a call whose argument run starts in a predecessor block: when the
    count inside the call's block is below `want`, count the pushes of each predecessor block as well (back to that
    block's start, same rules as count_args). Returns the total only if EVERY predecessor gives the same total (a
    path-independent count), else None. Only one block level back, and only when the call's block was reached
    without an inner call still owed arguments."""
    preds = _block_bounds(cins)
    # the start of the call's block: the nearest index <= k that is a jump target (preds key), scanning back
    j = k - 1
    while j >= 0 and j not in preds:
        i = cins[j]
        if i.mnemonic in ("ret", "retn", "jmp") or i.mnemonic.startswith("j"): return None   # not a target-started block
        j -= 1
    if j < 0: return None
    start = j
    inner = [i for i in cins[start:k] if i.mnemonic == "call"]
    if inner: return None                             # keep it simple: no inner calls in the call's block
    here = sum(1 for i in cins[start:k] if i.mnemonic == "push")
    if any(i.mnemonic == "pop" or (i.mnemonic in ("add", "sub", "and", "mov", "lea")
                                   and i.op_str.replace(" ", "").startswith("esp,")) for i in cins[start:k]):
        return None
    if here >= want or not preds[start]: return None
    totals = set()
    for p in preds[start]:
        # the predecessor block: from its start up to p (p = its jump, or its last instruction on a fall-through)
        n = p - 1 if (cins[p].mnemonic.startswith("j") or cins[p].mnemonic.startswith("loop")) else p
        cnt = 0
        while n >= 0:
            i = cins[n]
            if i.mnemonic in ("ret", "retn") or i.mnemonic.startswith("j") or i.mnemonic.startswith("loop"):
                break                                 # the instruction before the predecessor block
            if i.mnemonic in ("call", "pop") or (i.mnemonic in ("add", "sub", "and", "mov", "lea")
                                                 and i.op_str.replace(" ", "").startswith("esp,")):
                return None                           # another stack effect in the predecessor: no claim
            if i.mnemonic == "push": cnt += 1
            if n in preds: break                      # the predecessor block's start (counted, then stop)
            n -= 1
        else:
            return None
        totals.add(here + cnt)
    return next(iter(totals)) if len(totals) == 1 else None


def reads_no_stack_params(ctx, t):
    """Callee-side proof that function t takes no stack arguments: it sets up an EBP frame at entry (push ebp;
    mov ebp, esp; with /Oy- parameters are addressed through EBP) and no instruction uses [ebp + d] with d >= 8."""
    ins = instructions(ctx, t) if t in ctx["body"] else []
    if len(ins) < 2 or (ins[0].mnemonic, ins[0].op_str) != ("push", "ebp") or \
            (ins[1].mnemonic, ins[1].op_str) != ("mov", "ebp, esp"):
        return False
    for i in ins:
        for m in re.finditer(r"\[ebp \+ (0x[0-9a-f]+|\d+)\]", i.op_str):
            if int(m.group(1), 0) >= 8: return False
    return True


def excess_to_next_call(ctx, cins, k, excess):
    """Refinement of count_args (2026-11-09): `excess` slots pushed before the call at k that the call does not consume
    (callee `ret N` / caller cleanup accounted for) belong to the NEXT call if, in straight-line code after k (no jump,
    no jump target, no pop / esp arithmetic other than that call's cleanup), the next call removes exactly the pushes
    made after k plus `excess` (its `add esp` cleanup, or its callee's `ret N`). Returns True only then.
    When the call at k returns with a plain `ret`, the same `add esp` could also be a merged cleanup of BOTH cdecl
    calls (the compiler combines them), so the callee at k must also be proven to read no stack parameters
    (reads_no_stack_params); a callee with `ret N` pops exactly N, so the excess cannot be its arguments."""
    c0 = cins[k]
    if not c0.op_str.startswith("0x"): return False
    t0 = int(c0.op_str, 16)
    if _callee_pops(ctx, t0) == 0 and not reads_no_stack_params(ctx, t0): return False
    preds = _block_bounds(cins)
    q = 0
    for n in range(k + 1, len(cins)):
        i = cins[n]
        if n in preds: return False
        if i.mnemonic.startswith("j") or i.mnemonic in ("ret", "retn", "pop") or \
                (i.mnemonic in ("sub", "add") and i.op_str.startswith("esp,")): return False
        if i.mnemonic == "push": q += 1; continue
        if i.mnemonic == "call":
            nxt = cins[n + 1] if n + 1 < len(cins) else None
            m = re.fullmatch(r"esp, (0x[0-9a-f]+|\d+)", nxt.op_str) if nxt is not None and nxt.mnemonic == "add" else None
            if m: c = int(m.group(1), 0) // 4
            elif i.op_str.startswith("0x"): c = _callee_pops(ctx, int(i.op_str, 16))
            else: return False
            return c is not None and c == q + excess
    return False


def direct_hops(ctx, a):
    """Proven direct hops into a: [{site, kind, caller, pushes, cleanup, instructions}], plus raw byte matches that
    are not instructions of a known function (unproven, excluded)."""
    proven, unproven = [], []
    for site, kind in sorted(call_index(ctx).get(a, ())):
        caller = containing(ctx, site)
        cins = instructions(ctx, caller) if caller else []
        k = next((n for n, i in enumerate(cins) if i.address == site), None)
        if k is None or cins[k].mnemonic != kind or cins[k].op_str != hex(a):
            unproven.append(f"{site:#x}"); continue
        h = {"site": f"{site:#x}", "kind": kind, "caller": f"{caller:#x}"}
        if kind == "call":
            win = _arg_window(cins, k)
            nxt = cins[k + 1] if k + 1 < len(cins) else None
            m = re.fullmatch(r"esp, (0x[0-9a-f]+|\d+)", nxt.op_str) if nxt is not None and nxt.mnemonic == "add" else None
            # arguments counted backwards in the call's basic block (count_args): pushes and by-value `sub esp, N`,
            # minus pushes consumed by inner calls, register saves and frame setup; None = not verifiable
            h.update(pushes=count_args(ctx, cins, k), cleanup=int(m.group(1), 0) // 4 if m else 0,
                     instructions=[f"{j.address:#x} {j.mnemonic} {j.op_str}" for j in win[-8:] + [cins[k]]])
            h["_cins"], h["_k"] = cins, k               # for the refinements in site_ok (not written to plans)
        proven.append(h)
    return proven, unproven


def assert_expressions(ctx, ins):
    """Strings the function passes to the assert handler as the expression (handler(expr, file, line, level): the
    last push before the call)."""
    out = set()
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(ASSERT_HANDLER):
            pushes = [j.op_str for j in ins[max(0, k - 6):k] if j.mnemonic == "push"]
            if pushes and re.fullmatch(r"0x[0-9a-f]+", pushes[-1]):
                va = int(pushes[-1], 16) - ctx["B"]
                if 0 <= va < len(ctx["img"]):
                    raw = bytes(ctx["img"][va:va + 400]).split(b"\0", 1)[0]
                    if raw and all(32 <= c < 127 for c in raw): out.add(raw.decode("latin-1").replace("\\\\", "\\"))
    return out


def evaluate_callgraph(ctx, a, rv, rec, ins, binds):
    """Anchors and gates for the callgraph kind.
    Identity    exactly one Class::Method among the function's own log strings (each starts with Class::Method(...)
                and continues with message text); a vtable binding, if any, must be a single one of that class. The name
                uses the RTTI class path when exactly one RTTI class has that name, else the log string's class.
    Source      own .cpp path string(s) and assert-handler line numbers, as for the other kinds.
    Mechanical  proven direct hops (see direct_hops); at least one proven `call`.
    Gates       1 arity: ret N gives N stack arguments; every proven call pushes N (stdcall/thiscall), or, when the
                  function returns with a plain ret, pushes as many as the caller removes with `add esp` (cdecl) or none;
                  a declaration-like parameter list in the log string must give the same slot count
                2 namespace: one .cpp stem equal to the class name (norm_class)
                3 byte sum: NOT_APPLICABLE when the function has no network payload (no serializer, stream reader or
                  proxy send); otherwise [PAYLOAD_SUM_ERROR] (no capture evidence for this kind)
                4 vtable bounds: NOT_APPLICABLE without a vtable binding; otherwise slot < primary vtable size
                5 uniqueness: at most one vtable binding, one .cpp file, and no other function carries a log string
                  for the same Class::Method"""
    rn, own = ctx["rn"], ctx["own"]
    # 2026-11-10: a string passed to the assert handler as the asserted expression is code, not a message naming the
    # function (`snd::GetDefinitions().GetOcclusionPropertiesCount() >= ...` was taken for snd::GetDefinitions)
    exprs = assert_expressions(ctx, ins)
    logs = [(s, log_methods(s)) for s in own[a] if s not in exprs]
    logs = [(s, lm) for s, lm in logs if lm]
    # any own string that starts with a qualified name ("n3Dynel::AddListener: ...", no parentheses) also names a
    # method; two different ones in one function (e.g. inlined code) are an Identity conflict
    named = {tuple(m.group(1).rsplit("::", 1)) for s in own[a] if s not in exprs
             for m in [re.match(r"\s*((?:[A-Za-z_]\w*::)+~?[A-Za-z_]\w*)\b(?!::)", s)] if m}
    keys = sorted({lm[:2] for _, lm in logs} | ({tuple(x) for x in named} if logs else set()))
    lc, method = keys[0] if len(keys) == 1 else (None, None)
    rtti = sorted(c for c in set(rn.bases) | set(rn.prim_vt) if lc and (c == lc or c.endswith("::" + lc)))
    cls = rtti[0] if len(rtti) == 1 else (lc if not rtti else None)
    bind_ok = not binds or (len(binds) == 1 and binds[0][0] == cls)
    for s, _ in logs: rec["anchors"]["identity"].append(f"own log string: {s.strip()[:110]}")
    if binds and bind_ok: rec["anchors"]["identity"].append(f"RTTI: vtable of {cls} (offset {binds[0][1]:#x}, slot {binds[0][2]})")
    if len(keys) > 1: rec["anchors"]["identity"] = []          # two methods' strings: possibly inlined code
    # --- Source ---
    cpps = sorted({m.group(0).lower() for s in own[a] for m in re.finditer(r"[\w\\/]+\.cpp", s, re.I)})
    stems = sorted({re.split(r"[\\/]", c)[-1][:-4] for c in cpps})
    asserts = []
    for k, i in enumerate(ins):
        if i.mnemonic == "call" and i.op_str == hex(ASSERT_HANDLER):
            pushes = [j.op_str for j in ins[max(0, k - 6):k] if j.mnemonic == "push"]
            line = int(pushes[-3], 16) if len(pushes) >= 3 and re.fullmatch(r"0x[0-9a-f]+", pushes[-3]) else None
            # handler(expression, file, line, level): the file is the second push back; headers inlined into the
            # function (StaticVector.h, fastwire.h, ...) are listed but are not this function's source
            fva = int(pushes[-2], 16) if len(pushes) >= 2 and re.fullmatch(r"0x[0-9a-f]+", pushes[-2]) else None
            fname = None
            if fva and 0 <= fva - ctx["B"] < len(ctx["img"]):
                raw = ctx["img"][fva - ctx["B"]:fva - ctx["B"] + 260].split(b"\0", 1)[0]
                fname = raw.decode("latin-1") if raw and all(32 <= c < 127 for c in raw) else None
            in_cpp = bool(fname) and re.split(r"[\\/]", fname.lower())[-1][:-4] in stems if fname and fname.lower().endswith(".cpp") else False
            asserts.append({"call": f"{i.address:#x}", "line": line if in_cpp else None, "file": fname,
                            "header_line": None if in_cpp else line})
    rec["anchors"]["source"] += [f"own path string: {c}" for c in cpps]
    rec["anchors"]["source"] += [f"assert handler call at {x['call']}, {x['file']} line {x['line']}"
                                 for x in asserts if x["line"] is not None]
    # --- Mechanical ---
    hops, unproven = direct_hops(ctx, a)
    calls = [h for h in hops if h["kind"] == "call"]
    rec["anchors"]["mechanical"] += [f"direct {h['kind']} from {h['caller']} at {h['site']}" +
                                     (f" ({h['pushes']} pushes)" if h["kind"] == "call" else "") for h in hops[:12]]
    if len(hops) > 12: rec["anchors"]["mechanical"].append(f"... {len(hops) - 12} more proven hops")
    if not calls: rec["anchors"]["mechanical"] = []
    if cls and method and bind_ok and len(keys) == 1: rec["proposed_name"] = f"{cls}::{method}"
    # --- gates ---
    g = rec["gate_preview"]
    rets = [i for i in ins if i.mnemonic in ("ret", "retn")]
    phys = {int(i.op_str, 16) // 4 if i.op_str else 0 for i in rets}
    n = next(iter(phys)) if len(phys) == 1 else None
    def site_ok(h):
        if n is None: return False
        if n > 0 and h["pushes"] == n and h["cleanup"] == 0: return True
        if n == 0 and h["pushes"] == h["cleanup"]: return True  # cdecl (or no stack arguments)
        # refinements (2026-11-09), each a separate proof recorded in the gate details:
        consumed = n if n > 0 else h["cleanup"]
        if h["pushes"] is not None and h["pushes"] < consumed and h["cleanup"] == 0 and "_cins" in h:
            x = pushes_across_blocks(ctx, h["_cins"], h["_k"], consumed)   # argument run starts in every predecessor
            if x == consumed: h["proof"] = f"pushes across predecessor blocks: {x} on every path"; return True
        if h["pushes"] is not None and h["pushes"] > consumed and "_cins" in h and (n > 0 or h["cleanup"] == 0):
            e = h["pushes"] - consumed                          # pre-pushed slots of the next call
            if excess_to_next_call(ctx, h["_cins"], h["_k"], e):
                h["proof"] = f"{e} slot(s) pushed before this call are consumed by the next call"; return True
        return False
    reviewed_extra = [f"{x:#x}" for x in rv.get("call_sites", []) if f"{x:#x}" not in {h["site"] for h in calls}]
    declared = None
    if logs:
        p = logs[0][1][2]
        items = [] if p in ("", "void") else [x.strip() for x in p.split(",")]
        if items and all(re.fullmatch(r"(const\s+)?[\w:<>]+[\s&*]+\w+", x) for x in items): declared = param_slots(items)[0]
    ok = n is not None and bool(calls) and all(site_ok(h) for h in calls) and not reviewed_extra and \
        (declared is None or declared == (n or max(h["cleanup"] for h in calls)))
    g["1_arity"] = {"result": "PASS" if ok else "[ARITY_MISMATCH]", "rule": "call-site arity (direct calls)",
                    "physical_args_from_ret": sorted(phys), "declared_slots": declared,
                    "call_sites": [{"call": h["site"], "caller": h["caller"], "pushes": h["pushes"], "cleanup": h["cleanup"],
                                    "ok": site_ok(h), "proof": h.get("proof"), "instructions": h["instructions"]}
                                   for h in calls],
                    "reviewed_sites_not_proven": reviewed_extra, "unproven_byte_matches": unproven[:8]}
    for h in hops: h.pop("_cins", None); h.pop("_k", None)     # in-memory only; plans store the rest
    g["2_namespace"] = {"result": "PASS" if cls and len(stems) == 1 and stems[0] == norm_class(cls) else "[NAMESPACE_CONFLICT]",
                        "class": cls, "cpp_stems": stems}
    direct = [int(i.op_str, 16) for i in ins if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)]
    payload = sorted({f"{t:#x}" for t in direct if t in PAYLOAD_PRIMS}) + (["proxy send"] if send_hash(ctx, a, ins)[0] is not None else [])
    g["3_byte_sum"] = {"result": "[PAYLOAD_SUM_ERROR]" if payload else "NOT_APPLICABLE",
                       "captured": {}, "evidence": "no network payload" if not payload else "payload primitives " + ", ".join(payload)}
    nslots = len(rn.prim_vt.get(cls, [])) if cls else 0
    g["4_vtable_bounds"] = ({"result": "NOT_APPLICABLE", "slot": None, "vtable_slots": nslots} if not binds else
                            {"result": "PASS" if bind_ok and binds[0][2] < nslots else "[OOB_VTABLE]",
                             "slot": binds[0][2], "vtable_slots": nslots})
    owners = sorted(log_owners(ctx).get((lc, method), ())) if lc else []
    uniq = len(binds) <= 1 and len(stems) == 1 and owners == [a]
    g["5_uniqueness"] = {"result": "PASS" if uniq else "[COLLISION_ALERT]", "vtable_bindings": len(binds),
                         "cpp_files": len(stems), "functions_with_this_log_method": [f"{x:#x}" for x in owners]}
    rec["facts"] = {"class": cls, "log_class": lc, "rtti_classes": rtti, "slot": binds[0][2] if binds else None,
                    "cpp": cpps, "asserts": asserts, "log_strings": [s.strip() for s, _ in logs], "opcodes": [],
                    "send_site": None, "signature": None, "hops": hops}
    missing = [k for k in ("identity", "source", "mechanical") if not rec["anchors"][k]]
    fails = [k for k, v in g.items() if not gate_ok(k, v)]
    if not rec["proposed_name"]:
        why = ("log strings name several methods: " + ", ".join("::".join(k) for k in keys) if len(keys) > 1 else
               f"several RTTI classes named {lc}: {rtti}" if len(rtti) > 1 else
               "vtable binding does not match the log string's class" if not bind_ok else "no own Class::Method log string")
        rec.update(status="[UNRESOLVED]", reason=why)
    elif missing:
        rec.update(status="[UNRESOLVED]", reason="missing anchors: " + ", ".join(missing))
    else:
        rec["reason"] = ("all three anchors present; gate preview: " +
                         ("all pass (3/4 may be NOT_APPLICABLE)" if not fails else "failing " + ", ".join(fails)) +
                         "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


# ---- SOP Section 5 provenance comment --------------------------------------------------------------------------------
def gold_comment(rec, snapshot, plan_name, plan_sha, stamp, script):
    if rec["kind"] == "dispatcher": return gold_comment_dispatcher(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "override": return gold_comment_override(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "ctordtor": return gold_comment_ctordtor(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "ddtor": return gold_comment_ddtor(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "cvtable": return gold_comment_cvtable(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "simscreen": return gold_comment_simscreen(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "uihandler": return gold_comment_uihandler(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "handler": return gold_comment_handler(rec, snapshot, plan_name, plan_sha, stamp, script)
    if rec["kind"] == "callgraph": return gold_comment_callgraph(rec, snapshot, plan_name, plan_sha, stamp, script)
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]
    bar = "=" * 80
    a1 = g["1_arity"]
    if a1["rule"] == "Anchor 1 parameter list":
        arity = f"arity PASS ({a1['anchor1_params']} listed, ret {4 * a1['physical_args_from_ret'][0]})"
    else:
        s0 = a1["call_sites"][0]
        arity = f"arity PASS ({s0['pushes']} push at {s0['call']}, ret {4 * a1['physical_args_from_ret'][0]})"
    cap = g["3_byte_sum"]["captured"]
    if rec["kind"] == "proxy":
        sig = f["signature"]
        params = [p.strip() for p in sig[sig.index("(") + 1:-1].split(",") if p.strip()]
        head = [f"[Client Outgoing Proxy] {rec['proposed_name']}("] + [f"    {p}{',' if n < len(params) - 1 else ''}"
                                                                      for n, p in enumerate(params)] + [")"]
        dispatch = [f"  - Method Id:      {f['opcodes'][0] if f['opcodes'] else '-'} (pushed with the send; unique in the class)",
                    f"  - Transmits via:  the proxy's vtable slot 0 (+0x00) at {f['send_site']}"]
        unit = "client calls"
    else:
        site = a1["call_sites"][0] if "call_sites" in a1 else {}
        head = [f"[Inbound PassBlob Reader] {rec['proposed_name']}(",
                "    1 argument: the message stream (call-site arity; type not anchored)", ")"]
        dispatch = [f"  - Opcode:         PassBlob {', '.join(f['opcodes'])} (hash of the class name)",
                    f"  - Called by:      {site.get('caller')} (own string 'n3infoitemremote::Construct. RECEIVED IIR: ') "
                    f"through vtable slot {f['slot']} (+{4 * f['slot']:#x}) at {site.get('call')}"]
        unit = "captured messages"
    asserts = "; ".join(f"line {x['line']} ({x['line']:#x}) via 0x004643f0 at {int(x['call'], 16):#010x}"
                        for x in f["asserts"] if x["line"] is not None) or "-"
    lines = [bar, *head, bar, "PHYSICAL PROVENANCE:",
             f"  - Source File:    {', '.join(f['cpp'])}",
             f"  - Assert Trigger: {asserts}",
             f"  - Class Identity: _RTTICompleteObjectLocator -> {f['class']} (vtable slot {f['slot']})",
             *[f"  - Log String:     \"{s[:90]}\"" for s in f["log_strings"][:2]],
             "", "INTEGRITY METADATA:",
             "  - ICF Status:     VERIFIED UNIQUE (one vtable binding, one source file, unique "
             + ("method id in the class)" if rec["kind"] == "proxy" else "opcode)"),
             "  - DTM Injection:  NOT PERFORMED (Phase 6 data types pending)",
             f"  - DB Baseline:    snapshot {snapshot}",
             f"  - Gates:          {arity}; namespace PASS; "
             + (f"byte sum PASS ({cap.get('exact')}/{cap.get('total')} {unit} exact)"
                if g["3_byte_sum"].get("form", "capture") == "capture" else "byte sum PASS (static form, Rev 1.26)")
             + f"; vtable bounds PASS (slot {g['4_vtable_bounds']['slot']} < {g['4_vtable_bounds']['vtable_slots']}); "
             "uniqueness PASS",
             *([] if g["3_byte_sum"].get("form", "capture") == "capture" else [
                 "", "CAPTURES:", "  - Gate 3: PASS (static form, Rev 1.26); the method is not in any capture",
                 f"  - Expected (parameter types): {' '.join(g['3_byte_sum']['static']['expected']) or '(nothing written)'}",
                 f"  - Observed (writer calls):    {' '.join(g['3_byte_sum']['static']['observed']) or '(nothing written)'}",
                 *[f"  - Writer read (no capture covers it; Rev 1.27): {x}" for x in g["3_byte_sum"]["static"].get("writer_reads", [])],
                 "  - Limits: binary consistent with itself, not wire-proven; rejection shown by construction only;",
                 "    short sequences carry little information; linear code order (see SOP Rev 1.26)"]),
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}",
             "", "WIRE PAYLOAD (Big-Endian, in order):", *[f"  {n}. {x}" for n, x in enumerate(rv["wire_payload"], 1)],
             "", "DISPATCH MECHANICS:", *dispatch, bar]
    return "\n".join(lines)


def gold_comment_callgraph(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]
    bar = "=" * 80
    a1, phys = g["1_arity"], g["1_arity"]["physical_args_from_ret"][0]
    cs = a1["call_sites"]
    nargs = phys or cs[0]["cleanup"]
    conv = f"ret {4 * phys}" if phys else ("caller cleanup add esp, " + f"{4 * nargs}" if nargs else "plain ret")
    asserts = "; ".join(f"line {x['line']} ({x['line']:#x}) via 0x004643f0 at {int(x['call'], 16):#010x}"
                        for x in f["asserts"] if x["line"] is not None) or "-"
    ident = (f"_RTTICompleteObjectLocator -> {f['class']} (vtable slot {f['slot']})" if f["slot"] is not None else
             f"own log string class {f['log_class']}" + (f" = RTTI class {f['class']} (no vtable binding for this function)"
                                                        if f["rtti_classes"] else " (no RTTI class of that name)"))
    g3, g4 = g["3_byte_sum"], g["4_vtable_bounds"]
    gates = (f"arity PASS ({len(cs)} direct call site(s), each {nargs} stack argument(s); {conv}); namespace PASS; "
             f"byte sum {g3['result']} ({g3['evidence']}); vtable bounds {g4['result']}"
             + (f" (slot {g4['slot']} < {g4['vtable_slots']})" if g4["result"] == "PASS" else "") + "; uniqueness PASS")
    lines = [bar, f"[Call-Graph Anchored] {rec['proposed_name']}(",
             f"    {nargs} stack argument(s) (call-site arity; types not anchored)", ")", bar, "PHYSICAL PROVENANCE:",
             f"  - Source File:    {', '.join(f['cpp'])}",
             f"  - Assert Trigger: {asserts}",
             f"  - Class Identity: {ident}",
             *[f"  - Log String:     \"{s[:90]}\"" for s in f["log_strings"][:2]],
             "", "INTEGRITY METADATA:",
             "  - ICF Status:     VERIFIED UNIQUE (at most one vtable binding, one source file, log string owned by this "
             "function alone)",
             "  - DTM Injection:  NOT PERFORMED (Phase 6 data types pending)",
             f"  - DB Baseline:    snapshot {snapshot}",
             f"  - Gates:          {gates}",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}",
             "", "WIRE PAYLOAD:", *([f"  {n}. {x}" for n, x in enumerate(rv["wire_payload"], 1)] or ["  none (no network payload)"]),
             "", "CALL-GRAPH MECHANICS (direct hops proven at instruction level):",
             *[f"  - {h['kind']} at {int(h['site'], 16):#010x} in {int(h['caller'], 16):#010x}"
               + (f" ({h['pushes']} pushes)" if h["kind"] == "call" else "") for h in f["hops"][:6]],
             *([f"  - ... {len(f['hops']) - 6} more"] if len(f["hops"]) > 6 else []), bar]
    return "\n".join(lines)


# ---- RPC dispatcher kind (SOP Rev 1.16, decided by the user on 2026-11-11) -------------------------------------------
DISPATCH_RE = re.compile(r"^(\w+Dispatch_t)::Dispatch(\w+)\(\) not possible, stream bad after \\?'(\w+)\\?'")   # quotes may be stored escaped


def _dispatch_index(ctx):
    """(class, method) -> functions whose own strings name that dispatcher (Gate 5); built once per context."""
    if "_dispatch_idx" not in ctx:
        ix = collections.defaultdict(set)
        for f, ss in ctx["own"].items():
            for s in ss:
                m = DISPATCH_RE.match(s)
                if m: ix[(m.group(1), m.group(2))].add(f)
        ctx["_dispatch_idx"] = ix
        ctx["_rpc_cat"] = json.load(open(P("protocol", "rpc_catalog.json"), encoding="utf-8"))
    return ctx["_dispatch_idx"]


def _router_case(router, a):
    """The switch case (or == test) under which the router's decompiled code calls FUN_<a>; None if not found."""
    p = P("decomp_raw", "functions", f"{router:#x}.c")
    if not os.path.exists(p): return None
    lines = open(p, encoding="utf-8", errors="replace").read().split("not original source", 1)[-1].splitlines()
    for n, ln in enumerate(lines):
        if f"FUN_{a:08x}(" in ln:
            for back in range(n, max(-1, n - 8), -1):
                m = re.search(r"case (0x[0-9a-f]+|\d+):", lines[back]) or re.search(r"== (0x[0-9a-f]+|\d+)\)", lines[back])
                if m: return int(m.group(1), 0)
            return None
    return None


def evaluate_dispatcher(ctx, a, rv, rec, ins, binds):
    rn, own = ctx["rn"], ctx["own"]
    ix = _dispatch_index(ctx); cat = ctx["_rpc_cat"]
    pairs = sorted({(m.group(1), m.group(2)) for s in own[a] for m in [DISPATCH_RE.match(s)] if m})
    fields = [m.group(3) for s in own[a] for m in [DISPATCH_RE.match(s)] if m]
    g = rec["gate_preview"]; why = []
    if len(pairs) != 1:
        rec.update(status="[UNRESOLVED]", reason=f"own strings name {len(pairs)} dispatchers"); return rec
    cls, method = pairs[0]
    rec["anchors"]["identity"].append(f"own log string: {cls}::Dispatch{method}() not possible, stream bad after '...'")
    # Source (a): the router is the only direct caller
    hops, _ = direct_hops(ctx, a)
    calls = [h for h in hops if h["kind"] == "call"]
    router = int(calls[0]["caller"], 16) if len(hops) == 1 and len(calls) == 1 else None
    r_own = own.get(router, []) if router else []
    router_ok = router is not None and any(s.startswith(f"{cls}::DispatchMethod") for s in r_own)
    case = _router_case(router, a) if router_ok else None
    # Source (b): the router is reached from vtable slot 3 of the class's RTTI vtable
    if "_vt_classes" not in ctx:                         # every class with an RTTI vtable binding (full namespace path)
        ctx["_vt_classes"] = {c for binds in rn.vt_slots.values() for c, _, _ in binds}
    full = sorted({c for c in ctx["_vt_classes"] if c.split("::")[-1] == cls})
    cpath = full[0] if len(full) == 1 else None
    reach = None
    if router_ok and cpath:
        cands = [router] + [int(h["caller"], 16) for h in direct_hops(ctx, router)[0]]
        # slot 3 of an RTTI vtable of the class; for these classes it is the vtable at offset 0x1c (the rpc::Dispatcher_t
        # base sub-object), so any offset is accepted and recorded
        hit = [(f, o) for f in cands for c, o, s in rn.vt_slots.get(f, ()) if c == cpath and s == 3]
        reach = f"{hit[0][0]:#x} (vtable offset {hit[0][1]:#x})" if hit else None
    # Source (c): the interface's method-name table maps the case value to the same method
    base = cls[:-len("Dispatch_t")]
    tab = {int(k, 0): v for k, v in cat["method_tables"].get(base, {}).items() if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", k)}
    tab_ok = case is not None and tab.get(case) == method
    if router_ok: rec["anchors"]["source"].append(f"router {router:#x} ('{cls}::DispatchMethod') is the only caller, at {calls[0]['site']}" +
                                                 (f", case {case:#x}" if case is not None else ""))
    if reach: rec["anchors"]["source"].append(f"router reached from vtable slot 3 of {cpath} (function {reach})")
    if tab_ok: rec["anchors"]["source"].append(f"method-name table of {base}: {case:#x} -> {method}")
    if not (router_ok and case is not None and reach and tab_ok):
        rec["anchors"]["source"] = []                     # Rev 1.16: all three records must agree
        why.append("Source: " + ("no single router caller" if not router_ok else "no case value" if case is None else
                                 "router not reached from slot 3 of the RTTI vtable" if not reach else "name table disagrees"))
    # Mechanical: case value = method id; stream reads in code order; captures
    direct = [int(i.op_str, 16) for i in ins if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)]
    rd = collections.Counter(READERS[t] for t in direct if t in READERS)
    key = f"{base}.{method}"; cv = ctx["cap_rpc_s2c"].get(key, {})
    if case is not None: rec["anchors"]["mechanical"].append(f"case value {case:#x} = the method id of {key}")
    if rd: rec["anchors"]["mechanical"].append("stream reads: " + ", ".join(f"{k} x{v}" for k, v in sorted(rd.items())))
    if cv.get("total"): rec["anchors"]["mechanical"].append(f"captures: {cv.get('exact')} of {cv['total']} frames decode byte-exactly")
    if cpath: rec["proposed_name"] = f"{cpath}::Dispatch{method}"
    # gates
    rets = [i for i in ins if i.mnemonic in ("ret", "retn")]
    phys = {int(i.op_str, 16) // 4 if i.op_str else 0 for i in rets}
    pushes = calls[0].get("pushes") if calls else None; cleanup = calls[0].get("cleanup") if calls else None
    ok1 = len(phys) == 1 and pushes is not None and (phys == {pushes} or (phys == {0} and cleanup == pushes))
    g["1_arity"] = {"result": "PASS" if ok1 else "[ARITY_MISMATCH]", "rule": "call-site arity (the router's one call)",
                    "physical_args_from_ret": sorted(phys), "pushes": pushes, "cleanup": cleanup,
                    "call_sites": [{"call": calls[0]["site"], "caller": calls[0]["caller"], "pushes": pushes}] if calls else []}
    ok2 = cpath is not None and not binds and router_ok and bool(reach)
    g["2_namespace"] = {"result": "PASS" if ok2 else "[NAMESPACE_CONFLICT]", "class": cpath,
                        "dispatcher_vtable_bindings": len(binds)}
    g["3_byte_sum"] = {"result": "PASS" if cv.get("total") and cv.get("exact") == cv.get("total") else "[PAYLOAD_SUM_ERROR]",
                       "captured": cv, "evidence": key}
    g["4_vtable_bounds"] = {"result": "NOT_APPLICABLE", "evidence": "a dispatcher is not vtable-bound"}
    others = sorted(ix.get((cls, method), set()) - {a})
    g["5_uniqueness"] = {"result": "PASS" if not others and len(ix.get((cls, method), set())) == 1 else "[COLLISION_ALERT]",
                         "functions_naming_this_dispatcher": [f"{x:#x}" for x in sorted(ix.get((cls, method), set()))]}
    rec["facts"] = {"class": cpath, "method": method, "router": f"{router:#x}" if router else None, "case": case,
                    "slot3_function": reach, "name_table": base, "fields": fields, "reads": dict(rd), "capture_key": key,
                    "call_site": calls[0]["site"] if calls else None}
    missing = [k for k in ("identity", "source", "mechanical") if not rec["anchors"][k]]
    fails = [k for k, v in g.items() if not gate_ok(k, v)]
    if not rec["proposed_name"]:
        rec.update(status="[UNRESOLVED]", reason="no single RTTI class path for " + cls)
    elif missing:
        rec.update(status="[UNRESOLVED]", reason="missing anchors: " + ", ".join(missing) + ("; " + "; ".join(why) if why else ""))
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gold_comment_dispatcher(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]
    bar = "=" * 80; cap = g["3_byte_sum"]["captured"]; a1 = g["1_arity"]
    lines = [bar, f"[RPC Dispatcher] {rec['proposed_name']}", bar, "RPC FRAMEWORK:",
             f"  - Log String:     \"{f['class'].split('::')[-1]}::Dispatch{f['method']}() not possible, stream bad after '...'\"",
             f"  - Router:         {f['router']} ('{f['class'].split('::')[-1]}::DispatchMethod'), only caller, call at {f['call_site']}, case {f['case']:#x}",
             f"  - Class Identity: _RTTICompleteObjectLocator -> {f['class']}; router reached from vtable slot 3 ({f['slot3_function']})",
             f"  - Name Table:     {f['name_table']}: {f['case']:#x} -> {f['method']}",
             "", "WIRE LAYOUT (reads in code order; field names from the 'stream bad after' strings):",
             *[f"  {n}. {x}" for n, x in enumerate(rv["wire_payload"], 1)],
             f"  Fields named by the dispatcher: {', '.join(f['fields'])}",
             "", "CAPTURES:", f"  - {cap.get('exact')} of {cap.get('total')} frames of {f['capture_key']} decode exactly (dispatched by source endpoint)",
             "", "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             f"  - Gates:          arity PASS ({a1['pushes']} pushed by the router, ret {4 * a1['physical_args_from_ret'][0]}); namespace PASS; "
             f"byte sum PASS; vtable bounds NOT_APPLICABLE; uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             f"  - Evidence Kind:  RPC dispatcher evidence (SOP Rev 1.16)",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)

# ---- override kind (SOP Rev 1.17, decided by the user on 2026-11-11) -------------------------------------------------
RESET_LOGS = ("override_reset_log_", "name_removal_log_", "library_withdrawal_log_")


def _formal_names(ctx):
    """address -> committed formal name (any evidence kind), from the COMMIT logs; built once per context."""
    if "_formal" not in ctx:
        # every COMMIT log in time order (the UTC stamp in the file name): PROMOTED sets a name, QUARANTINED (library or,
        # since SOP Rev 1.35, game-evidence fold quarantines) removes it, so a later restore re-establishes it
        # RESET of the two committers that take a name back (RESET_LOGS) removes it too
        names = {}
        logs = glob.glob(os.path.join(LEDGER, "*_log_*_COMMIT.json"))
        stamp_of = lambda p: re.search(r"_log_(\d{8}T\d{6}Z)_COMMIT\.json$", p).group(1)
        for p in sorted(logs, key=lambda p: (stamp_of(p), p)):
            for e in json.load(open(p, encoding="utf-8")).get("entries", []):
                if not e.get("function_entry"): continue
                r = str(e.get("result", "")).upper()
                if r == "PROMOTED":
                    names[int(e["function_entry"], 16)] = e.get("proposed_name") or e.get("name")
                    log = os.path.basename(p)
                    ctx.setdefault("_formal_from", {})[int(e["function_entry"], 16)] = (
                        e.get("kind") or log.split("_log_")[0], log)
                elif ((r == "QUARANTINED" and os.path.basename(p).startswith(
                        ("library_quarantine_log_", "fold_quarantine_log_")))
                        or (r == "RESET" and os.path.basename(p).startswith(RESET_LOGS))):
                    names.pop(int(e["function_entry"], 16), None)
        ctx["_formal"] = names
    return ctx["_formal"]


def _primary_bases(ctx):
    """class -> {base: mdisp} from each class's own RTTI base class descriptors (read from the exe; rtti_names keeps
    only the base names). Displacement 0 = the primary base chain (Rev 1.17 Anchor 2)."""
    if "_pbases" in ctx: return ctx["_pbases"]
    rn = ctx["rn"]; out = {}
    for off in range(rn.r0, rn.r1 - 4, 4):
        col = rn.u(off)
        if col is None or not (rn.r0 <= col < rn.r1) or rn.u(col) != 0 or rn.u(col + 4) != 0: continue
        td, chd = rn.u(col + 12), rn.u(col + 16)
        if td is None or chd is None: continue
        try:
            m = rn.td_name(td)
        except Exception:
            continue
        if not m: continue
        cls = rn.demangle(m)
        if cls in out: continue
        d = {}
        try:
            n, bca = rn.u(chd + 8), rn.u(chd + 12)
            if n and n < 200 and bca:
                for i in range(n):
                    bcd = rn.u(bca + 4 * i); bm = rn.td_name(rn.u(bcd))
                    if bm:
                        md = rn.u(bcd + 8)
                        md = md - (1 << 32) if md is not None and md >= 1 << 31 else md
                        # pdisp other than -1: a virtual base, its place is not mdisp alone
                        if rn.u(bcd + 12) != 0xFFFFFFFF: md = None
                        d.setdefault(rn.demangle(bm), md)
        except Exception:
            pass
        out[cls] = d
    ctx["_pbases"] = out
    return out


def _override_source(ctx, f):
    """(D, k, [(B, base function, method)]) when f is a single-class primary-vtable entry with a formally named base
    method at the same slot in a displacement-0 base; else None."""
    rn = ctx["rn"]; names = _formal_names(ctx); pb = _primary_bases(ctx)
    binds = sorted(set(rn.vt_slots.get(f, ())))
    classes = {b[0] for b in binds}
    if len(classes) != 1: return None
    prim = [b for b in binds if b[1] == 0]
    if len(prim) != 1: return None
    D, _, k = prim[0]
    hits = []
    for B, md in pb.get(D, {}).items():
        if B == D or md != 0: continue
        bv = rn.prim_vt.get(B, [])
        if k >= len(bv): continue
        g = bv[k]; nm = names.get(g)
        if g == f or not nm or "::" not in nm: continue
        if nm.rsplit("::", 1)[0] != B: continue                    # a member of B (excludes _purecall and folded names)
        hits.append((B, g, nm.rsplit("::", 1)[1]))
    return (D, k, hits) if hits else None


def override_validation(ctx):
    """Rev 1.17 standing validation: (agree, differ, examples) over pairs where both sides carry formal names."""
    if "_ovval" in ctx: return ctx["_ovval"]
    rn = ctx["rn"]; names = _formal_names(ctx); pb = _primary_bases(ctx)
    agree = differ = 0; ex = []
    for f, nm in names.items():
        if not nm or "::" not in nm: continue
        binds = {b for b in rn.vt_slots.get(f, ()) if b[1] == 0}
        for D, _, k in binds:
            for B, md in pb.get(D, {}).items():
                if B == D or md != 0: continue
                bv = rn.prim_vt.get(B, [])
                if k >= len(bv) or bv[k] == f: continue
                bn = names.get(bv[k])
                if not bn or "::" not in bn or bn.rsplit("::", 1)[0] != B: continue
                if bn.rsplit("::", 1)[1] == nm.rsplit("::", 1)[1]: agree += 1
                else:
                    differ += 1
                    if len(ex) < 10: ex.append((f"{f:#x}", nm, bn))
    ctx["_ovval"] = (agree, differ, ex)
    return ctx["_ovval"]


def _ret_pop(ctx, f):
    rets = [i for i in instructions(ctx, f) if i.mnemonic in ("ret", "retn")]
    return {int(i.op_str, 16) if i.op_str else 0 for i in rets}


DDTOR_FORMS = ("`scalar_deleting_destructor'", "`vector_deleting_destructor'")


def override_ddtor_refused(methods):
    """r434 B, r436 N, r443 b: Override gives no deleting-destructor name at any slot."""
    return any(m in DDTOR_FORMS for m in methods)


def evaluate_override(ctx, a, rv, rec, src):
    D, k, hits = src
    rn = ctx["rn"]; names = _formal_names(ctx)
    methods = sorted({h[2] for h in hits})
    if override_ddtor_refused(methods):
        why = ("slot 0 is Rev 1.19's (SOP lines 1273, 1343): a deleting-destructor base name "
               "gives no Override row (r434 B, r436 N)" if k == 0 else
               f"slot {k}: Override gives no deleting-destructor name at any slot (r443 b)")
        rec.update(status="[UNRESOLVED]", proposed_name=None, reason=why)
        return rec
    agree, differ, vex = override_validation(ctx)
    B, g, M = sorted(hits, key=lambda h: len(_primary_bases(ctx).get(h[0], {})), reverse=True)[0]   # nearest base
    rec["proposed_name"] = f"{D}::{M}" if len(methods) == 1 else None
    rec["anchors"]["identity"].append(f"base method {names[g]} at {g:#x} (slot {k} of {B}'s primary vtable)")
    rec["anchors"]["source"].append(f"RTTI hierarchy of {D}: {B} at displacement 0; slot {k} < {len(rn.prim_vt.get(B, []))} slots of {B}")
    rec["anchors"]["mechanical"].append(f"slot {k} of {D}'s primary vtable holds {a:#x}, not {B}'s {g:#x}; bound in {D} only")
    g_ = rec["gate_preview"]
    pf, pg = _ret_pop(ctx, a), _ret_pop(ctx, g)
    g_["1_arity"] = {"result": "PASS" if pf and pf == pg and len(pf) == 1 else "[ARITY_MISMATCH]",
                     "rule": "same stack-argument bytes as the overridden method", "override_ret": sorted(pf), "base_ret": sorted(pg)}
    g_["2_namespace"] = {"result": "PASS", "class": D, "vtable_bindings": [list(b) for b in sorted(set(rn.vt_slots.get(a, ())))]}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "no network payload"}
    g_["4_vtable_bounds"] = {"result": "PASS" if k < len(rn.prim_vt.get(D, [])) and k < len(rn.prim_vt.get(B, [])) else "[OOB_VTABLE]",
                             "slot": k, "vtable_slots": len(rn.prim_vt.get(D, [])), "base_vtable_slots": len(rn.prim_vt.get(B, []))}
    same = [x for x, n in names.items() if n == rec["proposed_name"] and x != a]
    overload = sorted({x for x, n in names.items() if n and n.rsplit("::", 1)[0] == B and n.rsplit("::", 1)[-1] == M} - {g})
    g_["5_uniqueness"] = {"result": "PASS" if rec["proposed_name"] and not same and not overload else "[COLLISION_ALERT]",
                          "same_name_elsewhere": [f"{x:#x}" for x in same], "base_overloads_of_M": [f"{x:#x}" for x in overload]}
    rec["facts"] = {"class": D, "slot": k, "base": B, "base_function": f"{g:#x}", "base_name": names[g], "method": M,
                    "all_base_hits": [(h[0], f"{h[1]:#x}", h[2]) for h in hits], "validation": {"agree": agree, "differ": differ,
                    "examples": vex}, "override_ret": sorted(pf), "base_ret": sorted(pg)}
    fails = [kk for kk, v in g_.items() if not gate_ok(kk, v)]
    if differ:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed: {differ} named pair(s) differ (Rev 1.17 stops every plan)")
    elif len(methods) != 1:
        rec.update(status="[UNRESOLVED]", reason="bases name slot %d differently: %s" % (k, methods))
    elif _CD_PLACEHOLDER.search(D.replace("`", "")):                       # SOP rule 3: no placeholder names
        rec.update(status="[UNRESOLVED]", reason=f"class name {D} is a stand-in of the RTTI table (template or anonymous); no placeholder names")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


# ---- SOP Rev 1.18: constructor and destructor evidence ---------------------------------------------------------------
_CD_STORE = re.compile(r"^dword ptr \[(e\w\w)\], (0x[0-9a-f]+)$")
# RTTI-table stand-ins for templates / anonymous names
_CD_PLACEHOLDER = re.compile(r"_T[0-9a-f]{4}(?:[0-9a-f]{4})?\b|\banon_T|`")


def _ctordtor(ctx):
    """Rev 1.18 analysis over all functions (cached): {'pred': {f: (kind, D)}, 'info': {f: (stores, rets)},
    'slot0': {f: {classes}}, 'first': {X: {D}}, 'chain_bad': {f}, 'vt': {vtable va: class}}."""
    if "_cd" in ctx: return ctx["_cd"]
    rn = ctx["rn"]; u = rn.u
    vt = {}
    for off in range(rn.r0, rn.r1 - 4, 4):                     # primary vtables from the Complete Object Locators
        col = u(off)
        if col is None or not (rn.r0 <= col < rn.r1) or u(col) != 0: continue
        try: m = rn.td_name(u(col + 12))
        except Exception: continue
        if not m or u(col + 4) != 0: continue
        vt.setdefault(off + 4, rn.demangle(m))
    info = {}
    for f in ctx["body"]:
        this, seq, eax_src, rets, slots, where = {"ecx"}, [], None, [], set(), []
        for i in sorted(instructions(ctx, f), key=lambda i: i.address):
            op = i.op_str
            if i.mnemonic == "mov":
                m = _CD_STORE.match(op)
                if m and int(m.group(2), 16) in vt and m.group(1) in this:
                    seq.append(vt[int(m.group(2), 16)]); where.append(f"{i.address:#x}"); continue
                sm = re.match(r"^dword ptr \[(e[bs]p [-+] 0x[0-9a-f]+)\], (e\w\w)$", op)
                if sm:
                    (slots.add if sm.group(2) in this else slots.discard)(sm.group(1)); continue
                lm = re.match(r"^eax, dword ptr \[(e[bs]p [-+] 0x[0-9a-f]+)\]$", op)
                if lm:
                    eax_src = "slot" if lm.group(1) in slots else None; continue
                mm = re.match(r"^(e\w\w), (e\w\w)$", op)
                if mm:
                    dst, src = mm.groups()
                    if dst == "eax": eax_src = src if src in this else None
                    if src in this: this.add(dst)
                    elif dst in this: this.discard(dst)
                    continue
            w = re.match(r"^(e\w\w)(,|$)", op)
            if w and i.mnemonic not in ("cmp", "test", "push") and not i.mnemonic.startswith("j"):
                if w.group(1) == "eax": eax_src = None
                if w.group(1) in this and i.mnemonic != "pop": this.discard(w.group(1))
            if i.mnemonic == "call": this -= {"ecx", "eax", "edx"}; eax_src = None
            if i.mnemonic.startswith("ret"): rets.append(eax_src is not None)
        if seq: info[f] = (seq, rets, where)
    slot0 = collections.defaultdict(set)
    for D, sl in rn.prim_vt.items():
        if sl: slot0[sl[0]].add(D)
    first = collections.defaultdict(set)
    for F, Ds in slot0.items():
        if len(Ds) != 1: continue
        X = next((int(i.op_str, 16) for i in sorted(instructions(ctx, F), key=lambda i: i.address)
                  if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)), None)
        if X: first[X].add(next(iter(Ds)))
    isbase = lambda b, d: b == d or b in rn.bases.get(d, ())
    pred, chain_bad, single_ctor = {}, set(), set()
    for f, (seq, rets, _) in info.items():                     # constructors (Anchors 1-3)
        if f in slot0 or f in first or rn.vt_slots.get(f) or not rets or not all(rets): continue
        # restriction (user, 2026-11-11, stricter than the Rev 1.18 text): a constructor needs at least two vtable
        # stores in base-to-derived order. Returning this does not separate a constructor from a scalar deleting
        # destructor (both return this); with one store the order proves nothing (code review found 0x10D4920 and
        # 0x11AB620: 'this->vtable = X; if (flags & 1) free(this); return this').
        if len(seq) < 2: single_ctor.add(f); continue
        if all(isbase(seq[i], seq[i + 1]) for i in range(len(seq) - 1)): pred[f] = ("ctor", seq[-1])
        else: chain_bad.add(f)
    tail = {}
    for X, Ds in first.items():                                # destructors (Anchors 1-3)
        if len(Ds) != 1 or X not in info or rn.vt_slots.get(X): continue
        D = next(iter(Ds)); seq, rets, _ = info[X]
        if seq[0] != D or any(rets): continue
        if not rets:                                           # Rev 1.20: no ret, last instruction a jmp out of X
            tj = _tail_jump(ctx, X)
            if tj is None: continue
            tail[X] = tj
        if all(isbase(seq[i + 1], seq[i]) for i in range(len(seq) - 1)): pred[X] = ("dtor", D)
        else: chain_bad.add(X)
    ctx["_cd"] = {"pred": pred, "info": info, "slot0": slot0, "first": first, "chain_bad": chain_bad, "vt": vt,
                  "single_store_ctor": single_ctor, "tail": {x: t for x, t in tail.items() if x in pred}}
    return ctx["_cd"]


_PTR_SIZE = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "xmmword": 16}


def _this_walk(ctx, f, stop=None):
    """Replays the Rev 1.18 `this` tracking of f (ecx at entry, register copies; a call loses ecx, eax, edx). Returns
    (this registers just before instruction `stop`, extent): extent = the highest end offset f writes through this
    (memory destination `[this + off]`), rounded up to 4."""
    this, hi = {"ecx"}, 0
    for i in sorted(instructions(ctx, f), key=lambda i: i.address):
        if stop is not None and i.address == stop: return set(this), None
        op = i.op_str
        m = re.match(r"^(byte|word|dword|qword|xmmword) ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]", op)
        if m and m.group(2) in this and i.mnemonic not in ("cmp", "test", "push"):
            hi = max(hi, (int(m.group(3), 0) if m.group(3) else 0) + _PTR_SIZE[m.group(1)])
        mm = re.match(r"^(e\w\w), (e\w\w)$", op)
        if i.mnemonic == "mov" and mm:
            dst, src = mm.groups()
            if src in this: this.add(dst)
            elif dst in this: this.discard(dst)
            continue
        w = re.match(r"^(e\w\w)(,|$)", op)
        if w and i.mnemonic not in ("cmp", "test", "push", "pop") and not i.mnemonic.startswith("j"): this.discard(w.group(1))
        if i.mnemonic == "call": this -= {"ecx", "eax", "edx"}
    return set(this), (hi + 3) // 4 * 4


def _ctor_positive(ctx):
    """SOP Rev 1.33: positive evidence that each Rev 1.18 constructor prediction F constructs a D (cached):
    {F: {'extent': n, 'evidence': [...]}} with evidence items
      ('catchable_type', CatchableType va, thrown size)      (a) F is the copyFunction of D's CatchableType;
      ('allocation', call site, allocator va, size)          (b) new-expression shape in a caller: `push size` as the
                                                                 allocator's first argument, its result moved to ecx,
                                                                 null-tested with a jump past the call, ecx unchanged
                                                                 until `call F`; size == F's extent;
      ('derived_constructor', call site, caller, class)      (c) the caller passes its own this in ecx and later stores
                                                                 the vtable of a class derived from D through it."""
    if "_ctorpos" in ctx: return ctx["_ctorpos"]
    cd = _ctordtor(ctx); rn = ctx["rn"]; u = rn.u; img, B = ctx["img"], ctx["B"]
    norm = lambda s: re.sub(r"\s+", "", s or "")
    F = {f: D for f, (k, D) in cd["pred"].items() if k == "ctor"}
    out = {f: {"extent": _this_walk(ctx, f)[1], "evidence": []} for f in F}
    data = bytes(img)
    for f, D in F.items():                                                     # (a)
        for m in re.finditer(re.escape(struct.pack("<I", f)), data):
            ct = B + m.start() - 24
            try: td = u(ct + 4); tn = rn.demangle(rn.td_name(td)) if td else None
            except Exception: tn = None
            if tn and norm(tn) == norm(D): out[f]["evidence"].append(("catchable_type", f"{ct:#x}", u(ct + 20)))
    text = [s for s in rn.pe.sections if s.Name.rstrip(b"\0") == b".text"][0]
    t0 = B + text.VirtualAddress; seg = bytes(img[text.VirtualAddress:text.VirtualAddress + text.Misc_VirtualSize])
    sites = collections.defaultdict(list)
    for i in range(len(seg) - 5):
        if seg[i] == 0xE8:
            t = t0 + i + 5 + struct.unpack_from("<i", seg, i + 1)[0]
            if t in F: sites[t].append(t0 + i)
    isbase = lambda b, d: b == d or b in rn.bases.get(d, ())
    for f, cs in sites.items():
        D = F[f]
        for c in cs:
            g = containing(ctx, c)
            if g is None: continue
            ins = sorted(instructions(ctx, g), key=lambda i: i.address)
            k = next((n for n, i in enumerate(ins) if i.address == c), None)
            if k is None: continue
            for j in range(k - 1, max(0, k - 40), -1):                         # (b) the null test guarding the call
                i = ins[j]
                if i.mnemonic == "test" and i.op_str == "ecx, ecx" and ins[j + 1].mnemonic == "je":
                    try: past = int(ins[j + 1].op_str, 16) > c
                    except ValueError: past = False
                    clobber = any(x.mnemonic == "call" or (re.match(r"^(ecx|cx|cl|ch)(,|$)", x.op_str) and
                                  x.mnemonic not in ("cmp", "test", "push")) for x in ins[j + 2:k])
                    call_n = next((n for n in range(j - 1, max(-1, j - 6), -1) if ins[n].mnemonic == "call"), None)
                    gap = ins[call_n + 1:j] if call_n is not None else []
                    moved = [x for x in gap if x.mnemonic == "mov"]
                    ok_gap = (len(moved) == 1 and moved[0].op_str == "ecx, eax" and
                              all(x.mnemonic == "add" and x.op_str.startswith("esp,") for x in gap if x.mnemonic != "mov"))
                    p = ins[call_n - 1] if call_n else None             # the allocator's first argument: the last push
                    if (past and not clobber and ok_gap and re.fullmatch(r"0x[0-9a-f]+", ins[call_n].op_str)
                            and p is not None and p.mnemonic == "push" and re.fullmatch(r"0x[0-9a-f]+|\d+", p.op_str)
                            and int(p.op_str, 0) == out[f]["extent"]):
                        out[f]["evidence"].append(("allocation", f"{c:#x}", ins[call_n].op_str, int(p.op_str, 0)))
                    break
            if g in cd["info"]:                                                # (c)
                this_at, _ = _this_walk(ctx, g, stop=c)
                if this_at is not None and "ecx" in this_at:
                    seq, rets, where = cd["info"][g]
                    for cls, at in zip(seq, where):
                        if int(at, 16) > c and cls != D and isbase(D, cls):
                            out[f]["evidence"].append(("derived_constructor", f"{c:#x}", f"{g:#x}", cls)); break
    ctx["_ctorpos"] = out
    return out


def _tail_jump(ctx, f):
    """Rev 1.20: f has no ret and its last instruction (by address) is a jmp to an address outside f; returns that
    target, else None."""
    ins = sorted(instructions(ctx, f), key=lambda i: i.address)
    if not ins or any(i.mnemonic in ("ret", "retn") for i in ins) or ins[-1].mnemonic != "jmp": return None
    try: t = int(ins[-1].op_str, 16)
    except ValueError: return None
    return None if any(i.address == t for i in ins) or ins[0].address <= t <= ins[-1].address else t


_OPERATOR_SIGN = re.compile(r"(?<!\w)operator(<<=|>>=|->\*|<=|>=|<<|>>|->|<|>)")


def _balanced(n):
    """True when every bracket of a name is closed, in order."""
    depth = 0
    for ch in n:
        depth += (ch == "<") - (ch == ">")
        if depth < 0:
            return False
    return depth == 0


def _split_last(n):
    """(scope or None, last part). The signs of an operator are no brackets: the longest
    reading that leaves the rest balanced is taken, and no split when none does. A part
    `operator_X::Y` is a conversion operator to a qualified type and stays whole."""
    whole, sign, depth, found = n, _OPERATOR_SIGN.search(n), 0, None
    if sign:
        for size in range(len(sign[1]), 0, -1):
            plain = n[:sign.start(1)] + "_" * size + n[sign.start(1) + size:]
            if _balanced(plain):
                n = plain
                break
        else:
            return None, whole
    for k in range(len(n) - 1, 0, -1):
        ch = n[k]
        if ch == ">": depth += 1
        elif ch == "<": depth -= 1
        elif depth == 0 and ch == ":" and n[k - 1] == ":":
            if found is None or n[k + 1:].startswith("operator_"):
                found = whole[:k - 1], whole[k + 1:]
    return found or (None, whole)


def short_name(cls):
    """The last part of a class path without its template arguments, or None when the path
    cannot be cut. A '::' inside the arguments or round brackets separates nothing."""
    import symbol_parts
    parts = symbol_parts.parts(cls) or [""]
    return re.sub(r"<.*$", "", parts[-1]) or None


def ctordtor_validation(ctx):
    """Rev 1.18 standing validation: committed C::C / C::~C names against the predictions, and destructor uniqueness.
    Returns {'agree', 'disagree', 'not_predicted', 'multi_dtor', 'examples'}."""
    if "_cdval" in ctx: return ctx["_cdval"]
    cd = _ctordtor(ctx); names = _formal_names(ctx); norm = lambda s: re.sub(r"\s+", "", s or "")
    v = {"agree": 0, "disagree": 0, "not_predicted": 0, "examples": []}
    for a, n in names.items():
        cls, meth = _split_last(n or "")
        if not cls: continue
        short = short_name(cls)
        if short is None:
            v.setdefault("not_cut", []).append(
                (f"{a:#x}", n, "the class cannot be cut into parts"))
            continue
        kind = "dtor" if meth.startswith("~") else "ctor" if meth == short else None
        if not kind: continue
        p = cd["pred"].get(a)
        if not p: v["not_predicted"] += 1
        elif p[0] == kind and norm(p[1]) == norm(cls): v["agree"] += 1
        else:
            v["disagree"] += 1
            if len(v["examples"]) < 10: v["examples"].append((f"{a:#x}", n, p))
    dt = collections.Counter(D for k, D in cd["pred"].values() if k == "dtor")
    v["multi_dtor"] = sorted(D for D, c in dt.items() if c > 1)
    pos = _ctor_positive(ctx)                     # Rev 1.33: committed constructor names need positive evidence too
    v["ctor_without_positive_evidence"] = sorted(f"{a:#x}" for a, n in names.items()
                                                 if a in pos and cd["pred"][a][1] and not pos[a]["evidence"])
    v["ctor_with_positive_evidence"] = sum(1 for a in names if a in pos and pos[a]["evidence"])
    ctx["_cdval"] = v
    return v


def evaluate_ctordtor(ctx, a, rv, rec, p):
    import template_ddtor
    kind, D = p
    cd = _ctordtor(ctx); rn = ctx["rn"]; names = _formal_names(ctx)
    seq, rets, where = cd["info"][a]
    short = short_name(D)
    if short is None:
        rec.update(status="[UNRESOLVED]", reason=f"the class {D} cannot be cut into parts")
        return rec
    rec["proposed_name"] = f"{D}::{short}" if kind == "ctor" else f"{D}::~{short}"
    if kind == "dtor":
        F = next(f for f, Ds in cd["slot0"].items() if Ds == {D})
        rec["anchors"]["identity"].append(f"first call of {D}'s deleting destructor {F:#x} (slot 0 of its primary vtable)")
        rec["anchors"]["source"].append(f"first vtable store is {D}'s (RTTI); later stores run down its chain: {seq}")
        tj = cd["tail"].get(a)
        rec["anchors"]["mechanical"].append((f"no ret; ends in a tail jump to {tj:#x} (Rev 1.20)" if tj is not None else
                                             f"returns this at none of its {len(rets)} ret(s)") + "; bound in no vtable")
    else:
        F = None
        rec["anchors"]["identity"].append(f"last vtable store is {D}'s (RTTI); returns this at all {len(rets)} ret(s)")
        rec["anchors"]["source"].append(f"earlier stores run up {D}'s chain (base to derived): {seq}")
        rec["anchors"]["mechanical"].append("bound in no vtable; first call of no deleting destructor; not a slot-0 function")
    import libsig
    meas = libsig.measured(ctx, a)
    pops = _ret_pop(ctx, a)
    slots_read = meas[0] if meas else None
    g_ = rec["gate_preview"]
    tj = cd["tail"].get(a)
    if tj is not None:                                    # Rev 1.20: tail-jump destructor without ret
        ok1 = not pops and slots_read == 0
    else:
        ok1 = len(pops) == 1 and slots_read is not None and slots_read * 4 <= next(iter(pops)) and (kind == "ctor" or pops == {0})
    g_["1_arity"] = {"result": "PASS" if ok1 else "[ARITY_MISMATCH]", "rets_pop": sorted(pops),
                     "stack_argument_slots_read": slots_read, "tail_jump": f"{tj:#x}" if tj is not None else None,
                     "rule": "one ret size, no argument read beyond it; a destructor pops none (Rev 1.20: a tail-jump "
                             "destructor without ret reads no stack argument)"}
    g_["2_namespace"] = {"result": "PASS" if not rn.vt_slots.get(a) else "[NAMESPACE_CONFLICT]", "class": D,
                         "vtable_bindings": [list(b) for b in sorted(set(rn.vt_slots.get(a, ())))]}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "no network payload"}
    g_["4_vtable_bounds"] = {"result": "NOT_APPLICABLE", "evidence": "constructors and destructors are not virtual"}
    same = sorted({x for x, n in names.items() if n == rec["proposed_name"] and x != a}
                  | {x for x, q in cd["pred"].items() if q == p and x != a})
    g_["5_uniqueness"] = {"result": "PASS" if not same else "[COLLISION_ALERT]", "same_name": [f"{x:#x}" for x in same]}
    val = ctordtor_validation(ctx)
    pos = _ctor_positive(ctx).get(a) if kind == "ctor" else None
    if pos is not None:
        rec["anchors"]["mechanical"].append("positive evidence that the object is a " + D + " (Rev 1.33): " +
                                            ("; ".join(str(e) for e in pos["evidence"]) or "NONE"))
    rec["facts"] = {"kind": kind, "class": D, "stores": seq, "store_sites": where, "rets_return_this": rets,
                    "deleting_destructor": f"{F:#x}" if F else None, "tail_jump": g_["1_arity"]["tail_jump"],
                    "validation": {k: val[k] for k in ("agree", "disagree", "not_predicted")},
                    "multi_dtor_classes": val["multi_dtor"],
                    "positive_evidence": pos["evidence"] if pos else None, "extent": pos["extent"] if pos else None,
                    "ctor_names_with_positive_evidence": val["ctor_with_positive_evidence"]}
    fails = [k for k, v in g_.items() if not gate_ok(k, v)]
    if val["disagree"] or val["multi_dtor"] or val["ctor_without_positive_evidence"]:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed: {val['disagree']} committed name(s) disagree, "
                   f"{len(val['multi_dtor'])} class(es) with several destructors, committed constructor names without "
                   f"positive evidence {val['ctor_without_positive_evidence']} (Rev 1.18 / 1.33 stop every plan)")
    elif template_ddtor.text_touched(ctx, D):
        rec.update(status="[UNRESOLVED]", reason=template_ddtor.CTOR_DTOR)
    elif kind == "ctor" and not pos["evidence"]:
        rec.update(status="[UNRESOLVED]", reason=f"no positive evidence that the object is a {D} and not a class whose first "
                   "member is one (Rev 1.33: CatchableType copy constructor, exact allocation size, or a derived constructor's call)")
    elif _CD_PLACEHOLDER.search(D):
        rec.update(status="[UNRESOLVED]", reason=f"class name {D} is a stand-in of the RTTI table (template or anonymous); no placeholder names")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gold_comment_ctordtor(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    lines = [bar, f"[{'Constructor' if f['kind'] == 'ctor' else 'Destructor'}] {rec['proposed_name']}", bar,
             "  (names the class this function constructs or destroys; parameter names and types are not claimed)",
             "VTABLE STORES (into this, in order):",
             *[f"  - {s}: vtable of {c}" for s, c in zip(f["store_sites"], f["stores"])],
             "INHERITANCE:",
             f"  - Stores run {'up' if f['kind'] == 'ctor' else 'down'} {f['class']}'s RTTI chain ({'base to derived' if f['kind'] == 'ctor' else 'derived to base'})",
             "KIND:",
             (f"  - Returns this at every ret ({len(f['rets_return_this'])}); bound in no vtable; called first by no deleting destructor"
              if f["kind"] == "ctor" else
              f"  - First call of {f['class']}'s deleting destructor {f['deleting_destructor']}; " +
              (f"no ret, ends in a tail jump to {f['tail_jump']} (SOP Rev 1.20)" if f.get("tail_jump")
               else f"returns this at no ret ({len(f['rets_return_this'])})")),
             *(["POSITIVE EVIDENCE (SOP Rev 1.33; the object is a " + f["class"] + ", not a class whose first member is one):",
                *[("  - CatchableType {1} names this function as {0}'s copy constructor; thrown size {2}".format(f["class"], e[1], e[2])
                   if e[0] == "catchable_type" else
                   f"  - Allocation at {e[1]}: allocator {e[2]} called with size {e[3]} = this function's extent, result "
                   "null-tested, then constructed" if e[0] == "allocation" else
                   f"  - Called at {e[1]} by {e[2]}, which then stores the vtable of derived class {e[3]} through the same this")
                  for e in f["positive_evidence"]]] if f.get("positive_evidence") else []),
             "VALIDATION (at plan time):",
             f"  - Committed constructor/destructor names: {f['validation']['agree']} agree, {f['validation']['disagree']} disagree, "
             f"{f['validation']['not_predicted']} not predicted; classes with several destructors: {len(f['multi_dtor_classes'])}",
             *(["  - Tail jump (Rev 1.20, before adoption): compiled objects 31/31 such functions are the class's ??1, "
                "0 other functions"] if f.get("tail_jump") else []),
             "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             f"  - Gates:          arity PASS (rets pop {g['1_arity']['rets_pop']}); namespace PASS; byte sum NOT_APPLICABLE; "
             "vtable bounds NOT_APPLICABLE; uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             "  - Evidence Kind:  constructor/destructor evidence (SOP Rev 1.18" + (", tail jump Rev 1.20)" if f.get("tail_jump") else ")"),
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)


# ---- SOP Rev 1.23: compiled-vtable evidence ------------------------------------------------------------------------
CVT_BUILDS = [("protobuf 2.4.0a", r"C:\Tools\libsrc\build\final\protobuf\*.obj"),
              ("generated .pb code (Rev 1.15)", r"C:\Tools\libsrc\build\pbgen\**\*.obj"),
              ("tinyxml 2.6.2", r"C:\Tools\libsrc\build\final\tinyxml\*.obj"),
              ("nvtt 2.0.8", r"C:\Tools\libsrc\build\final\nvtt\*.obj"),
              ("luabind 0.9.1", r"C:\Tools\libsrc\build\final\luabind\*.obj"),          # Rev 1.31
              ("dxut11 jun2010", r"C:\Tools\libsrc\build\final\dxut11\*.obj")]          # Rev 1.31 (D3D11 tree)


def _build_objects(lab, pat):
    """The object files of one library build; stops when there are none, or when an input of
    the build's match.json is not among them (item 376: a missing object would take its
    evidence away without a message)."""
    found = sorted(glob.glob(pat, recursive=True))
    if not found:
        raise SystemExit(f"refused: no object file of the library build {lab} ({pat})")
    have = {os.path.basename(p).lower() for p in found}
    match = os.path.join(pat.split("*")[0], "match.json")
    inputs = json.load(open(match, encoding="utf-8"))["inputs"]
    gone = [n for n in inputs if n.lower() not in have]
    if gone:
        raise SystemExit(f"refused: {len(gone)} object file(s) of the library build {lab} "
                         f"missing, the first is {gone[0]} ({pat})")
    return found


def _obj_vtables(obj):
    """{vtable symbol: [slot symbols]} for primary vtables (??_7...@@6B@) of one COFF object, from DIR32 relocations."""
    if obj[:4] == b"\0\0\xff\xff": return {}
    mach, nsec, _, psym, nsym, opt, _ = struct.unpack_from("<HHIIIHH", obj, 0)
    if mach != 0x14C: return {}
    strtab = obj[psym + nsym * 18:]
    nm = lambda raw: (strtab[struct.unpack_from("<I", raw, 4)[0]:].split(b"\0")[0] if raw[:4] == b"\0\0\0\0" else raw.rstrip(b"\0")).decode("latin-1")
    syms, i = [], 0
    while i < nsym:
        s = obj[psym + i * 18:psym + (i + 1) * 18]
        syms.append((nm(s[:8]), struct.unpack_from("<I", s, 8)[0], struct.unpack_from("<h", s, 12)[0])); syms += [None] * s[17]
        i += 1 + s[17]
    out = {}
    for k in range(nsec):
        sh = obj[20 + opt + 40 * k:20 + opt + 40 * (k + 1)]
        _, _, rsize, praw, preloc, _, nrel, _, ch = struct.unpack_from("<IIIIIIHHI", sh, 8)
        vts = [(s[1], s[0]) for s in syms if s and s[2] == k + 1 and s[0].startswith("??_7") and s[0].endswith("@@6B@")]
        if not vts: continue
        rel = {}
        for r in range(nrel):
            off, si, typ = struct.unpack_from("<IIH", obj, preloc + 10 * r)
            if typ == 6 and si < len(syms) and syms[si]: rel[off] = syms[si][0]
        for v, name in vts:
            sl, o = [], v
            while o in rel and o < rsize: sl.append(rel[o]); o += 4
            out[name] = sl
    return out


_CVT_SCALAR = re.compile(r"^(?:(?:const|volatile|unsigned|signed|enum|struct|class|union)\s+)*"
                         r"(?:bool|char|short|int|long|float|wchar_t|__int8|__int16|__int32|[\w:<>,]+\s*[*&])\s*(?:const)?\s*$"
                         r"|^enum\s+[\w:]+\s*$")


def _cvt_param_slots(full):
    """Stack slots of a __thiscall member's parameters from its demangled signature, or None when not computable
    (by-value class/struct, 64-bit or double, varargs, not __thiscall)."""
    if "__thiscall" not in full: return None
    m = re.search(r"\((.*)\)\s*(?:const)?\s*$", full)
    if not m: return None
    s = m.group(1).strip(); depth = 0; parts = []; cur = ""
    for ch in s:
        if ch in "<(": depth += 1
        elif ch in ">)": depth -= 1
        if ch == "," and depth == 0: parts.append(cur.strip()); cur = ""
        else: cur += ch
    if cur.strip(): parts.append(cur.strip())
    ret = re.sub(r"^\s*(public|protected|private):\s*", "", full.split("__thiscall")[0])
    ret = re.sub(r"\b(virtual|static)\b", "", ret).strip()
    hidden = 0 if (ret.endswith(("*", "&")) or not re.search(r"\b(class|struct|union)\b", ret)) else 1   # UDT by value: hidden return pointer
    if parts in ([], ["void"]): return hidden
    if any(p == "..." or re.search(r"\b(double|__int64)\b", p) and not p.rstrip().endswith(("*", "&")) for p in parts): return None
    return len(parts) + hidden if all(p.rstrip().endswith(("*", "&")) or _CVT_SCALAR.match(p) and not re.search(r"\b(class|struct|union)\b", p) for p in parts) else None


def _cvtable(ctx):
    """Rev 1.23 analysis (cached): {'pred': {f: info}, 'compiled': {class: (lib, obj, vtsym, [(sym, name, full)])},
    'validation': (agree, disagree, examples)}."""
    if "_cvt" in ctx: return ctx["_cvt"]
    rn = ctx["rn"]; names = _formal_names(ctx); norm = lambda s: re.sub(r"\s+", "", s or "")
    N = load_module("libnames", P("tools", "libnames.py"))
    raw = {}
    for lib, pat in CVT_BUILDS:
        for fpath in _build_objects(lib, pat):
            for vsym, sl in _obj_vtables(open(fpath, "rb").read()).items():
                raw.setdefault(vsym, (lib, os.path.basename(fpath), sl))
    dm = N.ghidra_names(sorted({s for _, _, sl in raw.values() for s in sl} | set(raw)))
    compiled = {}
    for vsym, (lib, obj, sl) in raw.items():
        cls = re.sub(r"::`vftable'$", "", dm[vsym]["name"])
        compiled.setdefault(norm(cls), (lib, obj, vsym, [(s, dm[s]["name"], dm[s].get("full") or "") for s in sl], cls))
    single = lambda f: len({b[0] for b in rn.vt_slots.get(f, ())}) == 1
    pred, agree, disagree, ex = {}, 0, 0, []
    for D, gv in rn.prim_vt.items():
        c = compiled.get(norm(D))
        if not c or len(c[3]) != len(gv): continue
        for k, f in enumerate(gv):
            sym, nm, full = c[3][k]
            cls, meth = _split_last(nm)
            if not cls or norm(cls) != norm(D) or sym.startswith("??_") or "purecall" in nm or not single(f): continue
            if f in names:
                if _split_last(names[f])[1] == meth: agree += 1
                else:
                    disagree += 1
                    if len(ex) < 10: ex.append((f"{f:#x}", names[f], nm))
                continue
            pred[f] = {"class": D, "slot": k, "symbol": sym, "name": nm, "full": full, "lib": c[0], "object": c[1],
                       "vtable_symbol": c[2], "slots": len(gv)}
    ctx["_cvt"] = {"pred": pred, "compiled": compiled, "validation": (agree, disagree, ex)}
    return ctx["_cvt"]


def _slot0_conflicts(ctx):
    """Rev 1.24: functions that both Rev 1.19 (deleting destructor) and Rev 1.23 (compiled vtable) would name. By
    construction none (Rev 1.23 gives no name for a compiler-generated helper such as ??_G/??_E); any hit stops the plan."""
    if "_s0" not in ctx:
        ctx["_s0"] = sorted(set(_cvtable(ctx)["pred"]) & set(_ddtor(ctx)["pred"]))
    return ctx["_s0"]


def _data_refs(ctx):
    """function -> number of 4-aligned 32-bit occurrences of its address in the initialized data sections (.reloc and
    executable sections excluded). Compared with its vtable bindings to find addresses stored elsewhere too (cached)."""
    if "_dataref" in ctx: return ctx["_dataref"]
    img, B, body = ctx["img"], ctx["B"], ctx["body"]; out = collections.Counter()
    for s in ctx["rn"].pe.sections:
        if s.Name.rstrip(b"\0") == b".reloc" or s.Characteristics & 0x20000000: continue
        o0 = s.VirtualAddress; n = min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData) // 4
        for (v,) in struct.iter_unpack("<I", bytes(img[o0:o0 + 4 * n])):
            if v in body: out[v] += 1
    ctx["_dataref"] = out
    return out


def evaluate_cvtable(ctx, a, rv, rec, p):
    import libsig, libgates
    rn = ctx["rn"]; names = _formal_names(ctx); cv = _cvtable(ctx)
    rec["proposed_name"] = p["name"]
    rec["anchors"]["identity"].append(f"slot {p['slot']} of {p['class']}'s primary vtable (RTTI), bound in this class only")
    rec["anchors"]["source"].append(f"compiled vtable {p['vtable_symbol']} ({p['lib']}, {p['object']}) has {p['symbol']} at slot {p['slot']}")
    rec["anchors"]["mechanical"].append(f"game and compiled vtables both have {p['slots']} slots; ret size checked against the symbol's signature")
    claims = ctx.get("_cvt_claims")
    if claims is None: claims = ctx["_cvt_claims"] = libgates.load_claims(ctx)
    meas = libsig.measured(ctx, a); pops = _ret_pop(ctx, a); want = _cvt_param_slots(p["full"])
    slots_read = meas[0] if meas else None
    ok1 = want is not None and pops == {4 * want} and slots_read is not None and slots_read <= want
    conv, _w = _sig_slots(p["full"])
    lt_ok, lt = gate1_link_time(ctx, a, slots_read, pops, None if want is None else want + (1 if conv == "thiscall" else 0))
    route = "existing rule" if ok1 else ("link-time rule only (Rev 1.33)" if lt_ok else None)
    g_ = rec["gate_preview"]
    g_["1_arity"] = {"result": "PASS" if route else "[ARITY_MISMATCH]", "pass_condition": route, "rets_pop": sorted(pops),
                     "symbol_param_slots": want, "stack_argument_slots_read": slots_read, "link_time_rule": lt,
                     "rule": "__thiscall: ret pops 4 per parameter; no argument read beyond them; or the Rev 1.33 link-time rule"}
    binds = sorted(set(rn.vt_slots.get(a, ())))
    others = sorted({c for c, o, s in binds if c != p["class"]})
    g_["2_namespace"] = {"result": "PASS" if not others else "[NAMESPACE_CONFLICT]", "class": p["class"], "other_vtable_classes": others}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "no network payload"}
    g_["4_vtable_bounds"] = {"result": "PASS" if binds == [(p["class"], 0, p["slot"])] and p["slot"] < p["slots"] else "FAIL",
                             "binding": [p["class"], 0, p["slot"]], "all_bindings": [list(b) for b in binds],
                             "primary_vtable_slots": p["slots"], "rule": "exactly one binding: slot k of D's primary vtable"}
    stored = _data_refs(ctx).get(a, 0)
    same = sorted({x for x, n in names.items() if n == p["name"] and x != a} |
                  {x for x, q in cv["pred"].items() if q["symbol"] == p["symbol"] and x != a})
    g_["5_uniqueness"] = {"result": "PASS" if not same else "[COLLISION_ALERT]", "same_name": [f"{x:#x}" for x in same]}
    agree, disagree, ex = cv["validation"]
    rec["facts"] = dict(p, validation={"agree": agree, "disagree": disagree}, rets=sorted(pops), gate1_pass_condition=route,
                        gate1_link_time=lt)
    if route and route != "existing rule": rec["review_flag"] = GATE1_LTCG_NOTE
    fails = [k for k, v in g_.items() if not gate_ok(k, v)]
    s0 = _slot0_conflicts(ctx)
    if s0:
        rec.update(status="[UNRESOLVED]", reason=f"slot 0 claimed by both Rev 1.19 and Rev 1.23 at {', '.join(f'{x:#x}' for x in s0)}: "
                   "layout mismatch signal; the plan stops for every candidate until the user decides (Rev 1.24)")
    elif len(binds) > 1:
        rec.update(status="QUARANTINED_SHARED_ICF", reason=f"bound at {len(binds)} vtable slots ({binds}): folded code; no single "
                   "name (Section 8, Rev 1.24)")
    elif disagree:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed: {disagree} named function(s) differ (Rev 1.23 stops every plan)")
    elif claims.get(a):
        rec.update(status="[UNRESOLVED]", reason="has a library byte-match claim: left to the library-match rules (Rev 1.23)")
    elif _CD_PLACEHOLDER.search(p["class"].replace("`", "")):
        rec.update(status="[UNRESOLVED]", reason=f"class name {p['class']} is a stand-in of the RTTI table; no placeholder names")
    elif stored > len(binds):
        rec.update(status="[UNRESOLVED]", reason=f"address stored {stored} times in data but bound in {len(binds)} vtable slot(s): "
                   "used elsewhere too (possible folded code); not named")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def _gate1_route_line(f):
    """The comment line stating which Gate 1 pass condition was used (SOP Rev 1.33 adoption note)."""
    if f.get("gate1_pass_condition") in (None, "existing rule"):
        return "  - Gate 1 pass condition: existing rule"
    lt = f.get("gate1_link_time") or {}
    return (f"  - Gate 1 pass condition: link-time rule only (Rev 1.33): stack slots read {lt.get('stack_slots_read')}, "
            f"live-in registers {lt.get('live_in_registers')}, signature slots with this {lt.get('signature_slots_with_this')}; "
            "reviewed with extra scrutiny (behavior matches the named function beyond arity)")


def gold_comment_cvtable(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    lines = [bar, f"[Compiled Vtable] {rec['proposed_name']}", bar,
             "VTABLE:",
             f"  - Game: slot {f['slot']} of {f['class']}'s primary vtable ({f['slots']} slots; RTTI), bound in this class only",
             f"  - Compiled: {f['vtable_symbol']} in {f['object']}, slot {f['slot']} -> {f['symbol']}",
             "BUILD:",
             f"  - {f['lib']} (byte-verified build, LIBRARY_MATCH.md)" if f["lib"] not in ("luabind 0.9.1", "dxut11 jun2010") else
             f"  - {f['lib']} (added to the Rev 1.23 build list by SOP Rev 1.31; verification in LIBRARY_MATCH.md)",
             "SIGNATURE:",
             f"  - {f['full']}",
             f"  - ret pops {f['rets']} (4 per parameter under __thiscall)",
             _gate1_route_line(f),
             "VALIDATION (at plan time):",
             f"  - Named functions at compiled slots: {f['validation']['agree']} agree, {f['validation']['disagree']} disagree",
             "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             "  - Gates:          arity PASS; namespace PASS; byte sum NOT_APPLICABLE; vtable bounds PASS; uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             "  - Evidence Kind:  compiled-vtable evidence (SOP Rev 1.23" + (", build list Rev 1.31)" if f["lib"] in ("luabind 0.9.1", "dxut11 jun2010") else ")"),
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)


# ---- SOP Rev 1.19: deleting-destructor evidence --------------------------------------------------------------------
_DD_ARG = r"(byte|dword) ptr \[(ebp \+ 8|esp \+ (0x[0-9a-f]+|\d+))\]"     # the flags argument (one stack argument)
_DD_FORM = {"scalar": "`scalar_deleting_destructor'", "vector": "`vector_deleting_destructor'"}


def _dd_flagtest(ins, v):
    """F tests flag value v: `test <flags argument>, v`, or `test <reg>, v` where reg was loaded from the flags argument
    and not written in between (a call writes eax, ecx, edx). The exact test validated before adoption (Rev 1.19)."""
    fam = lambda r: r[-2] if len(r) == 3 else r[0]
    regs = set()
    for i in ins:
        m = re.fullmatch(r"(\w+), " + _DD_ARG, i.op_str)
        if i.mnemonic == "call": regs -= {"a", "c", "d"}
        first = re.match(r"([a-d][lhx]|e[a-d]x)\b", i.op_str)
        if first and i.mnemonic not in ("test", "cmp", "push") and not (i.mnemonic in ("mov", "movzx") and m):
            regs.discard(fam(first.group(1)))
        if i.mnemonic in ("mov", "movzx") and m: regs.add(fam(m.group(1)))
        if i.mnemonic == "test":
            if re.search(_DD_ARG + rf", {v}$", i.op_str): return True
            t = re.fullmatch(rf"(\w+), {v}", i.op_str)
            if t and re.fullmatch(r"[a-d][lhx]|e[a-d]x", t.group(1)) and fam(t.group(1)) in regs: return True
    return False


def _dd_shape(ins):
    """Anchor 3: 'scalar' / 'vector' / None. Every ret is `ret 4`; tests flag value 1; vector when it also tests 2."""
    rets = [i for i in ins if i.mnemonic == "ret"]
    if not rets or any(r.op_str != "4" for r in rets) or not _dd_flagtest(ins, 1): return None
    return "vector" if _dd_flagtest(ins, 2) else "scalar"


def _ddtor(ctx):
    """Rev 1.19 analysis (cached): {'pred': {F: (form, D, X)}, 'excluded': Counter of reasons}."""
    if "_dd" in ctx: return ctx["_dd"]
    names = _formal_names(ctx); norm = lambda s: re.sub(r"\s+", "", s or "")
    cd = _ctordtor(ctx); slot0 = cd["slot0"]; rn = ctx["rn"]
    isbase = lambda b, d: b == d or b in rn.bases.get(d, ())
    pred, why = {}, collections.Counter()
    for F, Ds in slot0.items():
        if len(Ds) != 1: why["slot-0 function shared by several classes (folded)"] += 1; continue
        D = next(iter(Ds))
        ins = sorted(instructions(ctx, F), key=lambda i: i.address)
        X = next((int(i.op_str, 16) for i in ins if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)), None)
        short = short_name(D)
        if X is None or short is None or norm(names.get(X)) != norm(f"{D}::~{short}"):
            # Rev 1.20: the destructor inlined into F: F's own first store is D's, later stores down D's chain
            seq = cd["info"].get(F, ((),))[0]
            if not (seq and seq[0] == D and all(isbase(seq[i + 1], seq[i]) for i in range(len(seq) - 1))):
                why["first call is not the committed D::~D, and no inlined D destructor"] += 1; continue
            X = None
        form = _dd_shape(ins)
        if not form: why["no deleting-destructor shape"] += 1; continue
        pred[F] = (form, D, X)
    ctx["_dd"] = {"pred": pred, "excluded": why}
    return ctx["_dd"]


def ddtor_validation(ctx):
    """Rev 1.19 standing validation: committed deleting-destructor names at a primary slot 0 must have that vtable's
    class and the Anchor 3 form their name says. Returns {'agree', 'disagree', 'not_in_vtable', 'examples'}."""
    if "_ddval" in ctx: return ctx["_ddval"]
    import template_ddtor
    names = _formal_names(ctx); slot0 = _ctordtor(ctx)["slot0"]; norm = lambda s: re.sub(r"\s+", "", s or "")
    v = {"agree": 0, "disagree": 0, "not_in_vtable": 0, "examples": []}
    for a, n in names.items():
        cls, meth = _split_last(n or "")
        form = next((k for k, s in _DD_FORM.items() if meth == s), None)
        if not form: continue
        if a not in slot0: v["not_in_vtable"] += 1; continue
        got = _dd_shape(sorted(instructions(ctx, a), key=lambda i: i.address))
        own = template_ddtor.belongs(ctx, a, cls)    # Amendment V: by the path of its record
        if own is None:
            own = slot0[a] == {next((D for D in slot0[a] if norm(D) == norm(cls)), None)}
        if own and got == form: v["agree"] += 1
        else:
            v["disagree"] += 1
            if len(v["examples"]) < 10: v["examples"].append((f"{a:#x}", n, sorted(slot0[a]), got))
    ctx["_ddval"] = v
    return v


def evaluate_ddtor(ctx, a, rv, rec, p):
    import template_ddtor
    form, D, X = p
    rn = ctx["rn"]; names = _formal_names(ctx)
    ins = sorted(instructions(ctx, a), key=lambda i: i.address)
    calls = [i.op_str for i in ins if i.mnemonic == "call"]
    rec["proposed_name"] = f"{D}::{_DD_FORM[form]}"
    row = template_ddtor.row(ctx, a, form, D)    # Amendment V: a template or anonymous class
    if row:
        rec["proposed_name"] = f"{row.path}::{_DD_FORM[form]}" if row.path else None
        if row.inlined: X = None                 # clause 1: by the inlined destructor alone
    rec["anchors"]["identity"].append(f"slot 0 of {D}'s primary vtable (RTTI), used by no other class's primary vtable")
    cdi = _ctordtor(ctx)["info"]
    if X is not None:
        if not row:
            rec["anchors"]["source"].append(
                f"first direct call {X:#x} is the committed {names[X]}")
    else:
        seq, _, where = cdi[a]
        rec["anchors"]["source"].append(f"inlined destructor (Rev 1.20): own first vtable store is {D}'s; stores down its chain: {seq}")
    rec["anchors"]["mechanical"].append(f"every ret is ret 4; tests flag value 1" + ("; tests flag value 2 (vector form)" if form == "vector" else ""))
    import libsig
    meas = libsig.measured(ctx, a)
    pops = _ret_pop(ctx, a)
    slots_read = meas[0] if meas else None
    binds = sorted(set(rn.vt_slots.get(a, ())))
    g_ = rec["gate_preview"]
    ok1 = pops == {4} and slots_read is not None and slots_read <= 1
    g_["1_arity"] = {"result": "PASS" if ok1 else "[ARITY_MISMATCH]", "rets_pop": sorted(pops),
                     "stack_argument_slots_read": slots_read, "rule": "one stack argument (the flags)"}
    others = sorted({c for c, o, s in binds if c != D})
    g_["2_namespace"] = {"result": "PASS" if not others else "[NAMESPACE_CONFLICT]", "class": D,
                         "destructor_class": _split_last(names[X])[0] if X is not None else cdi[a][0][0],
                         "other_vtable_classes": others}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "no network payload"}
    nslots = len(rn.prim_vt.get(D) or ())
    g_["4_vtable_bounds"] = {"result": "PASS" if (D, 0, 0) in binds and nslots >= 1 else "FAIL",
                             "binding": [D, 0, 0], "primary_vtable_slots": nslots}
    dd = _ddtor(ctx)["pred"]
    same = sorted({x for x, n in names.items() if n == rec["proposed_name"] and x != a}
                  | {x for x, q in dd.items() if q[:2] == p[:2] and x != a})
    g_["5_uniqueness"] = {"result": "PASS" if not same else "[COLLISION_ALERT]", "same_name": [f"{x:#x}" for x in same]}
    val = ddtor_validation(ctx)
    rec["facts"] = {"form": form, "class": D, "destructor": f"{X:#x}" if X is not None else None,
                    "destructor_name": names[X] if X is not None else None,
                    "inlined_stores": list(zip(cdi[a][2], cdi[a][0])) if X is None else None, "calls": calls,
                    "rets": [f"{i.address:#x}: ret {i.op_str}" for i in ins if i.mnemonic == "ret"],
                    "validation": {k: val[k] for k in ("agree", "disagree", "not_in_vtable")},
                    "pre_adoption": "compiled objects: 368/368 ??_G, 1/1 ??_E, 0 of 19,777 others; game library matches: 9/9, 0 of 4,529"
                                    + ("" if X is not None else "; inlined destructor (Rev 1.20): 96/96 ??_G whose first "
                                       "store is the class's own are that class's; 72 starting with a base's store not taken")}
    fails = [k for k, v in g_.items() if not gate_ok(k, v)]
    s0 = _slot0_conflicts(ctx)
    if s0:
        rec.update(status="[UNRESOLVED]", reason=f"slot 0 claimed by both Rev 1.19 and Rev 1.23 at {', '.join(f'{x:#x}' for x in s0)}: "
                   "layout mismatch signal; the plan stops for every candidate until the user decides (Rev 1.24)")
    elif val["disagree"]:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed: {val['disagree']} committed deleting-destructor "
                   "name(s) disagree (Rev 1.19 stops every plan)")
    elif row:
        template_ddtor.close(ctx, a, rec, row, fails)
    elif _CD_PLACEHOLDER.search(D):
        rec.update(status="[UNRESOLVED]", reason=f"class name {D} is a stand-in of the RTTI table (template or anonymous); no placeholder names")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gold_comment_ddtor(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    lines = [bar, f"[Deleting Destructor] {rec['proposed_name']}", bar,
             "  (the compiler-generated deleting destructor of the class; not a function written by hand)",
             "VTABLE:",
             f"  - Slot 0 of {f['class']}'s primary vtable (RTTI Complete Object Locator / type descriptor); no other class's",
             *([f"  - Type descriptor {v['record']}: {v['decorated_name']} "  # clause 8
                "(template class; SOP Rev 1.47, Amendment V)"]
               if (v := f.get("amendment_v")) else []),
             "DESTRUCTOR:",
             *([f"  - First call {f['destructor']}: {f['destructor_name']} (committed formal name)"] if f["destructor"] else
               ["  - Inlined (SOP Rev 1.20); vtable stores into this, in order:"] + [f"    {s}: vtable of {c}" for s, c in f["inlined_stores"]]),
             "SHAPE:",
             *[f"  - {r}" for r in f["rets"]],
             f"  - Tests flag value 1 (free){'; tests flag value 2 (array form)' if f['form'] == 'vector' else ''}; calls: {', '.join(f['calls'])}",
             "VALIDATION:",
             f"  - Before adoption: {f['pre_adoption']}",
             f"  - At plan time: committed deleting-destructor names {f['validation']['agree']} agree, "
             f"{f['validation']['disagree']} disagree, {f['validation']['not_in_vtable']} in no vtable",
             "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             f"  - Gates:          arity PASS (rets pop {g['1_arity']['rets_pop']}); namespace PASS; byte sum NOT_APPLICABLE; "
             "vtable bounds PASS (slot 0); uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             "  - Evidence Kind:  deleting-destructor evidence (SOP Rev 1.19" + ("" if f["destructor"] else ", inlined destructor Rev 1.20") + ")",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)


def gold_comment_override(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    lines = [bar, f"[Override] {rec['proposed_name']}", bar,
             "  (names the virtual function this entry implements; parameter names and types are not claimed)",
             "INHERITANCE:",
             f"  - Class:          {f['class']} (RTTI), primary vtable slot {f['slot']}",
             f"  - Base:           {f['base']} at displacement 0 in {f['class']}'s RTTI hierarchy; slot {f['slot']} lies in its "
             f"{g['4_vtable_bounds']['base_vtable_slots']}-slot vtable",
             "BASE METHOD:",
             f"  - {f['base_name']} at {f['base_function']} (formal name, committed earlier)",
             "MECHANICAL:",
             f"  - This entry differs from the base's slot {f['slot']} entry (a real override) and is bound in {f['class']} only",
             f"  - Stack arguments: ret pops {f['override_ret']} bytes, the base method {f['base_ret']}",
             "VALIDATION (at plan time):",
             f"  - Named override pairs: {f['validation']['agree']} agree, {f['validation']['differ']} differ",
             "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             "  - Gates:          arity PASS; namespace PASS; byte sum NOT_APPLICABLE; vtable bounds PASS; uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             "  - Evidence Kind:  override evidence (SOP Rev 1.17)",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)

# ---- SOP Rev 1.28: RPC handler evidence ------------------------------------------------------------------------------
# A dispatcher (Rev 1.16) passes the decoded arguments to the client's handler through one virtual call: virtual-base
# entry +0xc of the object, then a constant offset into that subobject's vtable. The handler table is the primary vtable
# of B (the *Interface_i class); every implementing class holds a vtordisp thunk at that slot, whose jmp target is the
# handler. Measured before adoption (2026-11-11): 241 candidates; arity agrees on 257 of 284 paths, disagrees on none.
HANDLER_DS = re.compile(r"(\w+?)Dispatch_t::Dispatch(\w+)\(")
HANDLER_CALL = re.compile(r"\(\*\(int \*\)\(\*\(int \*\)\(\*(\w+) \+ (0x[0-9a-f]+)\) \+ \(int\)\1\) \+ (0x[0-9a-f]+)\)\)\s*\(")
_SRC_PATH = re.compile(r"[a-z]:[\\/][^\"]*?\.(cpp|cxx|cc|c)\b", re.I)


def _handler_argc(code, m):
    """Number of arguments in the handler call whose callee expression regex match m ends at the opening parenthesis."""
    i, depth, n, cur = m.end(), 1, 0, ""
    while i < len(code):
        ch = code[i]
        if ch == "(": depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0: break
        if ch == "," and depth == 1: n += 1; cur = ""
        else: cur += ch
        i += 1
    return n + (1 if cur.strip() else 0)


def _vtordisp(ins):
    """(target, static adjustment) for a vtordisp thunk of one of the two exact shapes, else None:
    `sub ecx, dword ptr [ecx - 4]; jmp X` or `sub ecx, dword ptr [ecx - 4]; sub ecx, imm; jmp X`."""
    if len(ins) not in (2, 3) or ins[0].mnemonic != "sub" or ins[0].op_str != "ecx, dword ptr [ecx - 4]": return None
    if ins[-1].mnemonic != "jmp" or not re.fullmatch(r"0x[0-9a-f]+", ins[-1].op_str): return None
    # the disassembler prints immediates below 10 in decimal (`sub ecx, 4`), larger ones in hex (`sub ecx, 0x178`):
    # both are accepted and parsed by their own base (fixed 2026-11-12; found by the Rev 1.30 ground-truth test)
    if len(ins) == 3 and not (ins[1].mnemonic == "sub" and re.fullmatch(r"ecx, (0x[0-9a-f]+|\d+)", ins[1].op_str)): return None
    return int(ins[-1].op_str, 16), (int(ins[1].op_str.split(", ")[1], 0) if len(ins) == 3 else 0)


def _handler(ctx):
    """Rev 1.28 analysis (cached): {'pred': {X: [path]}, 'excluded': Counter, 'paths': n}; one path per (dispatcher,
    implementing class) whose slot holds a vtordisp thunk to X."""
    if "_hnd" in ctx: return ctx["_hnd"]
    rn, own = ctx["rn"], ctx["own"]; names = _formal_names(ctx)
    vts = collections.defaultdict(dict)
    for f, occ in rn.vt_slots.items():
        for c, o, s in occ: vts[(c, o)][s] = f
    bycls = collections.defaultdict(list)
    for (c, o), d_ in vts.items(): bycls[c].append((o, len(d_)))
    paths, excluded, blocked = [], collections.Counter(), collections.defaultdict(set)
    for d in sorted(ctx["body"]):
        ms = {(m.group(1), m.group(2)) for s in own.get(d, []) for m in [HANDLER_DS.search(s)] if m}
        if len(ms) != 1: continue
        dp = P("decomp_raw", "functions", f"{d:#x}.c")
        if not os.path.exists(dp): continue
        code = open(dp, encoding="utf-8", errors="replace").read()
        calls = list(HANDLER_CALL.finditer(code))
        keys = {(m.group(2), m.group(3)) for m in calls}
        if len(keys) != 1: excluded[f"dispatcher with {len(keys)} handler-call patterns"] += 1; continue
        vb, off = (int(x, 16) for x in next(iter(keys)))
        if vb != 0xc: excluded["handler call not through virtual-base entry +0xc"] += 1; continue
        pref, M = next(iter(ms)); k = off // 4
        D = next((c for c in rn.bases if c.split("::")[-1] == pref + "Dispatch_t"), None)
        if not D: excluded["no dispatch class in the RTTI"] += 1; continue
        Bs = [b for b in rn.bases[D] if b != D and len(rn.prim_vt.get(b, [])) > k
              and len(rn.prim_vt[b]) in {n for o, n in bycls[D]}]
        if len(Bs) != 1: excluded["handler base class not unique"] += 1; continue
        B = Bs[0]; nB = len(rn.prim_vt[B])
        # the dispatcher must have its Rev 1.16 Identity and Source anchors (it need not be formally named: decision of
        # 2026-11-11). Only functions with the Rev 1.16 string are evaluated; they return at the dispatcher branch.
        if not any(DISPATCH_RE.match(s) for s in own[d]): excluded["dispatcher without the Rev 1.16 string"] += 1; continue
        r = _evaluate_kind(ctx, d, {"decomp_sha256": sha256_file(dp), "reviewed": "(screen)", "call_sites": [], "notes": "", "wire_payload": []})
        if r.get("kind") != "dispatcher" or not (r["anchors"]["identity"] and r["anchors"]["source"]):
            excluded["dispatcher lacks the Rev 1.16 Identity or Source anchor"] += 1; continue
        argc = _handler_argc(code, calls[0])
        # Rev 1.29: every class deriving from B is considered (the interface class included); a thunk shared by several
        # classes' tables at the same slot is inheritance, not folding; one bound at any other slot is excluded
        for C in sorted(rn.bases):
            if B not in rn.bases[C] or C in (B, D): continue
            tabs = [o for o, n in bycls[C] if n == nB]
            if len(tabs) != 1: excluded["implementing class without exactly one table of the handler table's length"] += 1; continue
            t = vts[(C, tabs[0])].get(k)
            if t is None: continue
            if any(s != k or len(vts[(c2, o2)]) != nB for c2, o2, s in rn.vt_slots.get(t, [])):
                excluded["thunk also bound at another slot or in another kind of table"] += 1
                vt_b = _vtordisp(instructions(ctx, t))
                if vt_b: blocked[vt_b[0]].add(C)               # this class reaches the handler too, through a folded thunk
                continue
            vt = _vtordisp(instructions(ctx, t))
            if not vt: excluded["slot function is not a vtordisp thunk"] += 1; continue
            paths.append({"dispatcher": d, "dispatcher_named": d in names, "method": M, "interface": pref, "dispatch_class": D,
                          "base": B, "base_slots": nB, "slot": k, "offset": off, "class": C, "table_offset": tabs[0],
                          "thunk": t, "adjust": vt[1], "target": vt[0], "argc": argc})
    pred = collections.defaultdict(list)
    for p_ in paths: pred[p_["target"]].append(p_)
    # standing validation (Rev 1.29): handlers that already carry a formal name must carry owner::method
    agree, disagree, ex = 0, 0, []
    for x, ps in pred.items():
        if x not in names: continue
        owner = _handler_owner(rn, sorted({p_["class"] for p_ in ps})); ms = {p_["method"] for p_ in ps}
        if owner and len(ms) == 1 and names[x] == f"{owner}::{next(iter(ms))}": agree += 1
        else:
            disagree += 1
            if len(ex) < 10: ex.append((f"{x:#x}", names[x], f"{owner}::{sorted(ms)}"))
    ctx["_hnd"] = {"pred": dict(pred), "excluded": excluded, "paths": len(paths), "validation": (agree, disagree, ex),
                   "blocked": {x: sorted(v) for x, v in blocked.items()}, "vts": vts, "bycls": bycls}
    # standing invariant (Rev 1.30): every committed handler's thunks must still land on its owner
    inv_ok, inv_fail, inv_ex = 0, 0, []
    for x, ps in pred.items():
        if x not in names: continue
        owner = _handler_owner(rn, sorted({p_["class"] for p_ in ps}))
        chk = _handler_thunk_check(ctx, x, ps, owner) if owner else {"fits": False}
        if chk["fits"] and not chk["tie_defines"]: inv_ok += 1
        else:
            inv_fail += 1
            if len(inv_ex) < 10: inv_ex.append((f"{x:#x}", names[x], chk))
    ctx["_hnd"]["invariant"] = (inv_ok, inv_fail, inv_ex)
    return ctx["_hnd"]


def _class_displacements(ctx):
    """Rev 1.30: {class: {base: (mdisp, pdisp, vdisp)}} from each class's own RTTI BaseClassDescriptors (cached)."""
    if "_cdisp" in ctx: return ctx["_cdisp"]
    rn = ctx["rn"]; u = rn.u; s32 = lambda v: v - (1 << 32) if v >= 1 << 31 else v
    rd = [s for s in rn.pe.sections if s.Name.rstrip(b"\0") == b".rdata"][0]
    r0, r1 = rn.B + rd.VirtualAddress, rn.B + rd.VirtualAddress + rd.Misc_VirtualSize
    out = {}
    for off in range(r0, r1 - 4, 4):
        col = u(off)
        if col is None or not (r0 <= col < r1) or u(col) != 0: continue
        td, chd = u(col + 12), u(col + 16)
        if td is None or chd is None: continue
        try: m = rn.td_name(td)
        except Exception: continue
        if not m: continue
        cls = rn.demangle(m)
        if cls in out: continue
        try:
            n, bca = u(chd + 8), u(chd + 12); d = {}
            for i in range(n):
                bcd = u(bca + 4 * i); bm = rn.td_name(u(bcd))
                if bm: d.setdefault(rn.demangle(bm), (s32(u(bcd + 8)), s32(u(bcd + 12)), s32(u(bcd + 16))))
            out[cls] = d
        except Exception:
            continue
    ctx["_cdisp"] = out
    return out


def _handler_thunk_check(ctx, x, paths, owner):
    """Rev 1.30: does every thunk on a path to x land where the owner expects `this` (T_C - imm == mdisp(owner in C) +
    T_owner, owner a non-virtual base, pdisp -1)? Also tries every base P of the reaching classes that derives from the
    handler base: 'others' are the other P that fit too, 'tie_defines' those of them whose own table leads to x (then
    the tie is not resolved). Validated against compiler symbols before adoption (tools/ghidra/groundtruth_vtordisp)."""
    rn = ctx["rn"]; hnd = ctx["_hnd"]; vts, bycls = hnd["vts"], hnd["bycls"]; disp = _class_displacements(ctx)
    B, nB, k = paths[0]["base"], paths[0]["base_slots"], paths[0]["slot"]

    def table(P):
        t = [o for o, n in bycls.get(P, ()) if n == nB]
        return t[0] if len(t) == 1 else None

    def fits(P):
        tP = table(P)
        return tP is not None and all(P in disp.get(p["class"], {}) and disp[p["class"]][P][1] == -1 and
                                      p["table_offset"] - p["adjust"] == disp[p["class"]][P][0] + tP for p in paths)

    def leads_to_x(P):
        e = vts.get((P, table(P)), {}).get(k)
        if e is None: return False
        if e == x: return True
        vt = _vtordisp(instructions(ctx, e))
        return bool(vt and vt[0] == x)

    owner_fits = fits(owner)
    cands = {q for p in paths for q in rn.bases.get(p["class"], ()) if q != B and B in rn.bases.get(q, ())}
    others = sorted(P for P in cands if P != owner and fits(P))
    return {"fits": owner_fits, "others": others, "tie_defines": sorted(P for P in others if leads_to_x(P)),
            "landing": sorted({(p["class"], f"{p['table_offset'] - p['adjust']:#x}") for p in paths})}


def _handler_owner(rn, classes):
    """Rev 1.29: the owner is the one class among those whose handler table reaches the handler that is a base of all
    the others (a single class owns it outright); None when no such class exists."""
    if len(classes) == 1: return classes[0]
    return next((c for c in classes if all(c in rn.bases.get(o, {o}) for o in classes)), None)


def _class_hierarchy(ctx):
    """{class: [(base name, numContainedBases)]} from each RTTI class hierarchy descriptor (BaseClassArray order, entry
    0 = the class itself), for every class that has a Complete Object Locator (cached)."""
    if "_chd" in ctx: return ctx["_chd"]
    rn = ctx["rn"]; u = rn.u
    rd = [s for s in rn.pe.sections if s.Name.rstrip(b"\0") == b".rdata"][0]
    r0, r1 = rn.B + rd.VirtualAddress, rn.B + rd.VirtualAddress + rd.Misc_VirtualSize
    out = {}
    for off in range(r0, r1 - 4, 4):
        col = u(off)
        if col is None or not (r0 <= col < r1) or u(col) != 0: continue
        td, chd = u(col + 12), u(col + 16)
        if td is None or chd is None: continue
        try: m = rn.td_name(td)
        except Exception: continue
        if not m: continue
        cls = rn.demangle(m)
        if cls in out: continue
        try:
            n, bca = u(chd + 8), u(chd + 12); lst = []
            for i in range(n):
                bcd = u(bca + 4 * i); bm = rn.td_name(u(bcd)); lst.append((rn.demangle(bm) if bm else "?", u(bcd + 4)))
            out[cls] = lst
        except Exception:
            continue
    ctx["_chd"] = out
    return out


def _hidden_intermediates(ctx, owner, B):
    """Rev 1.29: proper bases of the owner that derive from the handler base B but have no vtable of their own (no
    Complete Object Locator): a handler could be theirs, and the vtable evidence could not show it."""
    hier = _class_hierarchy(ctx).get(owner, []); out = []
    for i, (p, nsub) in enumerate(hier):
        if i == 0 or p == B: continue
        if B in {q for q, _ in hier[i + 1:i + 1 + nsub]} and p not in _class_hierarchy(ctx): out.append(p)
    return sorted(set(out))


def evaluate_handler(ctx, a, rv, rec, paths):
    rn, own = ctx["rn"], ctx["own"]; names = _formal_names(ctx); hnd = _handler(ctx)
    ms = sorted({p["method"] for p in paths}); classes = sorted({p["class"] for p in paths})
    owner = _handler_owner(rn, classes)
    M = ms[0]
    rec["proposed_name"] = f"{owner}::{M}" if owner and len(ms) == 1 else None
    for d in sorted({p["dispatcher"] for p in paths}):
        p0 = next(p for p in paths if p["dispatcher"] == d)
        rec["anchors"]["identity"].append(f"dispatcher {d:#x} own string names {p0['interface']}Dispatch_t::Dispatch{p0['method']}"
                                          + (" (dispatcher formally named)" if p0["dispatcher_named"] else " (dispatcher not formally named)"))
        rec["anchors"]["source"].append(f"dispatcher {d:#x}: Rev 1.16 Anchor 2 (router case, RTTI vtable slot 3, name table); "
                                        f"one handler call through virtual-base entry +0xc, vtable offset {p0['offset']:#x} (slot {p0['slot']})")
    for p in paths:
        rec["anchors"]["identity"].append(f"reached through the RTTI vtable of {p['class']} (handler table at object offset {p['table_offset']:#x})")
        rec["anchors"]["mechanical"].append(f"vtordisp thunk {p['thunk']:#x} in {p['class']}: ecx -= [ecx-4]"
                                            + (f"; ecx -= {p['adjust']:#x}" if p["adjust"] else "") + f"; jmp {a:#x}; "
                                            f"handler base {p['base']} ({p['base_slots']} slots), slot {p['slot']}")
    ins = instructions(ctx, a)
    rets = {int(i.op_str, 16) // 4 if i.op_str else 0 for i in ins if i.mnemonic in ("ret", "retn")}
    argcs = sorted({p["argc"] for p in paths}, key=str)
    pairs = sorted({(m.group(1), m.group(2)) for s in own.get(a, []) for m in re.finditer(r"(\w+)::(~?\w+)", s)})
    quals = sorted({q for _, q in pairs})
    rival_cls = sorted({c for c, q in pairs if q == M and owner and c != owner.split("::")[-1]})
    hidden = _hidden_intermediates(ctx, owner, paths[0]["base"]) if owner else []
    tchk = _handler_thunk_check(ctx, a, paths, owner) if owner else {"fits": False, "others": [], "tie_defines": [], "landing": []}
    # Rev 1.30: text naming the method under the interface class is not a rival when that class's own table does not
    # lead to the handler and the thunk check pins the owner (a logging convention)
    iface_cls = paths[0]["interface"] + "_t"
    if tchk["fits"] and not tchk["tie_defines"] and iface_cls in rival_cls:
        full = next((c for c in rn.bases if c.split("::")[-1] == iface_cls), None)
        tP = [o for o, n in hnd["bycls"].get(full, ()) if n == paths[0]["base_slots"]] if full else []
        e = hnd["vts"].get((full, tP[0]), {}).get(paths[0]["slot"]) if len(tP) == 1 else None
        vt = _vtordisp(instructions(ctx, e)) if e else None
        if e is not None and e != a and not (vt and vt[0] == a):
            rival_cls = [c for c in rival_cls if c != iface_cls]
            interface_text = iface_cls
        else: interface_text = None
    else: interface_text = None
    stems = sorted({re.split(r"[\\/]", m.group(0).lower())[-1].rsplit(".", 1)[0] for s in own.get(a, []) for m in [_SRC_PATH.search(s)] if m})
    g_ = rec["gate_preview"]
    g_["1_arity"] = {"result": "PASS" if rets and None not in argcs and set(argcs) == rets else "[ARITY_MISMATCH]",
                     "dispatcher_call_arguments": argcs, "rets_pop_slots": sorted(rets),
                     "rule": "the handler's returns pop exactly the stack arguments the dispatcher passes"}
    g_["2_namespace"] = {"result": "PASS" if owner and (not stems or stems == [norm_class(owner)]) else "[NAMESPACE_CONFLICT]",
                         "owner": owner, "own_source_stems": stems}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "the handler receives decoded arguments; it does not read the stream"}
    g_["4_vtable_bounds"] = {"result": "PASS" if all(p["slot"] < p["base_slots"] for p in paths) else "[OOB_VTABLE]",
                             "evidence": [f"{p['class']}: slot {p['slot']} < {p['base_slots']} (thunk {p['thunk']:#x})" for p in paths]}
    same = sorted({x for x, n in names.items() if rec["proposed_name"] and n == rec["proposed_name"] and x != a} |
                  {x for x, ps in hnd["pred"].items() if x != a and rec["proposed_name"] and
                   any(f"{q['class']}::{q['method']}" == rec["proposed_name"] for q in ps)})
    g_["5_uniqueness"] = {"result": "PASS" if not same and rec["proposed_name"] else "[COLLISION_ALERT]", "same_name": [f"{x:#x}" for x in same]}
    agree, disagree, vex = hnd["validation"]
    inv_ok, inv_fail, inv_ex = hnd["invariant"]
    rec["facts"] = {"owner": owner, "method": M, "argc": argcs, "rets": sorted(rets), "own_qualified_methods": quals,
                    "reaching_classes": classes, "validation": {"agree": agree, "disagree": disagree},
                    "thunk_check": tchk, "invariant": {"ok": inv_ok, "fail": inv_fail}, "interface_text": interface_text,
                    "paths": [{k: (f"{v:#x}" if k in ("dispatcher", "thunk", "target", "adjust", "offset", "table_offset") else v)
                               for k, v in p.items()} for p in paths]}
    fails = [k for k, v in g_.items() if not gate_ok(k, v)]
    if disagree:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed: {disagree} formally named handler(s) differ "
                   f"({vex[:3]}); Rev 1.29 stops every plan until the user decides")
    elif inv_fail:
        rec.update(status="[UNRESOLVED]", reason=f"standing invariant failed: {inv_fail} committed handler(s) whose thunks no "
                   f"longer land on their owner ({[e[:2] for e in inv_ex[:3]]}); Rev 1.30 stops every plan until the user decides")
    elif len(ms) > 1:
        rec.update(status="QUARANTINED_SHARED_ICF", reason=f"one function reached for {len(ms)} methods ({', '.join(ms)}): folded code")
    elif rn.vt_slots.get(a):
        rec.update(status="[UNRESOLVED]", reason="the handler itself is bound in a vtable (Rev 1.28 refusal)")
    elif owner is None:
        rec.update(status="[UNRESOLVED]", reason=f"owner class not determined among {classes} (no class is a base of all the others)")
    elif hnd["blocked"].get(a):
        rec.update(status="[UNRESOLVED]", reason=f"also reached from {', '.join(hnd['blocked'][a])} through a thunk bound at another "
                   "slot (folded thunk): the owner cannot be determined (Rev 1.29 refusal)")
    elif hidden:
        rec.update(status="[UNRESOLVED]", reason=f"vtable-less class(es) {', '.join(hidden)} between {owner} and the handler base: "
                   "the handler could be theirs (Rev 1.29 refusal)")
    elif not tchk["fits"]:
        rec.update(status="[UNRESOLVED]", reason=f"thunk check fails: the thunks land at {tchk['landing']}, not where {owner} "
                   "expects this (Rev 1.30 refusal)")
    elif tchk["tie_defines"]:
        rec.update(status="[UNRESOLVED]", reason=f"tie not resolved: {', '.join(tchk['tie_defines'])} also fits the thunks and its "
                   "own table leads to the handler (Rev 1.30 refusal)")
    elif quals and M not in quals:
        rec.update(status="[UNRESOLVED]", reason=f"own strings name {', '.join(quals)}, not {M} (copied log text; Rev 1.28 refusal)")
    elif rival_cls:
        rec.update(status="[UNRESOLVED]", reason=f"own strings name {', '.join(c + '::' + M for c in rival_cls)}, but the owner is "
                   f"{owner} (rival class; Rev 1.29 refusal)")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gold_comment_handler(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    ds = {}
    for p in f["paths"]: ds.setdefault(p["dispatcher"], p)
    lines = [bar, f"[RPC Handler] {rec['proposed_name']}", bar, "RPC FRAMEWORK:"]
    for d, p in ds.items():
        lines += [f"  - Dispatcher:     {d} ({p['interface']}Dispatch_t::Dispatch{p['method']}; "
                  + ("formally named" if p["dispatcher_named"] else "Rev 1.16 Identity and Source anchors") + ")",
                  f"  - Handler call:   virtual-base entry +0xc, vtable offset {p['offset']} (slot {p['slot']} of {p['base']}, {p['base_slots']} slots)"]
    lines.append("THUNKS:")
    for p in f["paths"]:
        lines.append(f"  - {p['class']}: thunk {p['thunk']} (ecx -= [ecx-4]" + (f"; ecx -= {p['adjust']}" if p["adjust"] != "0x0" else "")
                     + f"; jmp), handler table at object offset {p['table_offset']}")
    lines += ["OWNER:", f"  - {f['owner']}: of the classes whose handler table reaches it "
              f"({', '.join(c.split('::')[-1] for c in f['reaching_classes'])}), the base of all the others; no vtable-less "
              "class between it and the handler base (Rev 1.29)",
              f"  - Thunk check (Rev 1.30): every thunk lands where {f['owner'].split('::')[-1]} expects this "
              f"({', '.join(o for _, o in f['thunk_check']['landing'])})"
              + (f"; also fits: {', '.join(c.split('::')[-1] for c in f['thunk_check']['others'])}, whose own tables do "
                 "not lead to the handler" if f['thunk_check']['others'] else "; no other base class fits")]
    if f.get("interface_text"):
        lines.append(f"  - Own log text names {f['interface_text']}::{f['method']}: the interface's declaration (its own "
                     "table does not lead here; Rev 1.30)")
    lines += ["ARITY:", f"  - Dispatcher passes {f['argc']} argument(s); the handler's returns pop {f['rets']} slot(s)"]
    if f["own_qualified_methods"]: lines.append(f"  - Own log text names: {', '.join(f['own_qualified_methods'])} (agrees)")
    lines += ["VALIDATION (at plan time):",
              f"  - Formally named handlers: {f['validation']['agree']} agree, {f['validation']['disagree']} disagree",
              f"  - Committed handlers whose thunks land on their owner: {f['invariant']['ok']} of "
              f"{f['invariant']['ok'] + f['invariant']['fail']} (Rev 1.30 standing invariant)"]
    lines += ["INTEGRITY METADATA:",
              f"  - DB Baseline:    snapshot {snapshot}",
              "  - Gates:          arity PASS; namespace PASS; byte sum NOT_APPLICABLE; vtable bounds PASS; uniqueness PASS",
              f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
              "  - Evidence Kind:  RPC handler evidence (SOP Rev 1.28, owner rule Rev 1.29, thunk check Rev 1.30)",
              f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)

# ---- SOP Rev 1.31: similarity-screened library evidence ------------------------------------------------------------
# A BSim screen hit (unique top hit, significance >= 30; Ledger bsim_screen_*.json, READ_ONLY artifact) names F only
# when the Identity anchor -- the library's own assert line -- names the same compiled function. BSim is never an anchor.
SIM_SCREEN_GLOB = os.path.join(LEDGER, "bsim_screen_*.json")
SIM_ASSERT_BUILDS = [("luabind 0.9.1 (asserts on)", r"C:\Tools\libsrc\build\final\luabind_assert\*.obj", "luabind")]
SIM_WASSERT = 0x1627dc3                                   # _wassert (CRT, byte-matched)


def _sim_norm(n):
    """Compare names as SOP Rev 1.46 lines 2088 to 2090 word it: drop whitespace and the
    class/struct keywords (undname writes them, Ghidra does not), nothing else (reading r671,
    the harder one)."""
    return re.sub(r"\b(class|struct)\b|\s", "", n or "")


def _same_top(names):
    """How many of the screen's names fall together with each name. The looser rule finds
    more, so it is the harder one here."""
    counts = collections.Counter(_top_norm(n) for n in names)
    return {n: counts[_top_norm(n)] for n in names}


def _top_norm(n):
    """The looser rule, for _same_top alone: drop whitespace, underscores, quotes,
    class/struct and case; one spelling for anonymous namespaces."""
    n = re.sub(r"_anon_[0-9A-F]+|`anonymous[ _]namespace'|anonymous_namespace", "ANON",
               n or "")
    return re.sub(r"\b(class|struct)\b|[\s`'_]", "", n).lower()


def _sim_wstr(ctx, va):
    img, B = ctx["img"], ctx["B"]; o = va - B
    if not 0 <= o < len(img) - 2: return None
    r = bytes(img[o:o + 600]); k = next((i for i in range(0, len(r) - 1, 2) if r[i] == 0 and r[i + 1] == 0), len(r))
    try: return r[:k].decode("utf-16-le")
    except Exception: return None


def _sim_game_asserts(ctx):
    """{function: {(file, line)}} for every _wassert call, of any library (r668 (b)). file: the
    basename of a .cpp of SIM_ASSERT_BUILDS; else folder and name as written (r673 (b)), told
    by its backslash. A call that cannot be read gives ("(not read)", its address): no
    compiled function holds that, so the function is refused (SOP Rev 1.31, Anchor 1).
    ctx["_sim_own"]: the functions with an assert of the library's own path or an unread one."""
    img, B = ctx["img"], ctx["B"]
    text = [s for s in ctx["rn"].pe.sections if s.Name.rstrip(b"\0") == b".text"][0]
    first, size = text.VirtualAddress, text.Misc_VirtualSize
    t0, seg = B + first, bytes(img[first:first + size])
    out = collections.defaultdict(set)
    for i in range(len(seg) - 4):
        if seg[i] != 0xE8:
            continue
        c = t0 + i
        if c + 5 + struct.unpack_from("<i", seg, i + 1)[0] != SIM_WASSERT:
            continue
        fn = containing(ctx, c)
        if fn is None:
            continue
        ins = sorted(instructions(ctx, fn), key=lambda j: j.address)
        if not any(j.address == c for j in ins):
            continue                                       # bytes inside another instruction
        read = _sim_assert_args(ctx, [j for j in ins if j.address < c])
        if read is None:
            out[fn].add(("(not read)", c))
            ctx.setdefault("_sim_own", set()).add(fn)
            continue
        f, line = read
        own = any(tag in f.lower() for _, _, tag in SIM_ASSERT_BUILDS) \
            or f.lower().startswith("src\\")
        if own:
            ctx.setdefault("_sim_own", set()).add(fn)
        if own and f.lower().endswith(".cpp"):
            out[fn].add((f.split("\\")[-1].lower(), line))
        else:
            out[fn].add((_sim_file(f), line))
    return out


def _sim_file(path):
    """The folder a file lies in and its name, sign for sign (r673 (b)); always with a
    backslash, so that it is never taken for a .cpp of the library itself."""
    return "\\".join(("\\" + path.replace("/", "\\")).split("\\")[-2:])


def _sim_object_texts(obj):
    """{symbol: wide text} of the data symbols of one COFF object (not bigobj)."""
    mach, nsec, _, psym, nsym, opt, _ = struct.unpack_from("<HHIIIHH", obj, 0)
    if mach != 0x14C:
        return {}
    names, out, k = obj[psym + 18 * nsym:], {}, 0
    while k < nsym:
        raw = obj[psym + 18 * k:psym + 18 * (k + 1)]
        k += 1 + raw[17]
        value, sec = struct.unpack_from("<Ih", raw, 8)
        if not 0 < sec <= nsec:
            continue
        if raw[:4] == b"\0\0\0\0":
            at = struct.unpack_from("<I", raw, 4)[0]
            name = names[at:names.index(b"\0", at)]
        else:
            name = raw[:8].rstrip(b"\0")
        size, place = struct.unpack_from("<II", obj, 20 + opt + 40 * (sec - 1) + 16)
        body = obj[place + value:place + size] if place else b""
        end = next((i for i in range(0, len(body) - 1, 2) if body[i:i + 2] == b"\0\0"), 0)
        if end:
            out[name.decode("latin-1")] = body[:end].decode("utf-16-le", "replace")
    return out


def _sim_assert_args(ctx, before):
    """(file, line) from the last three pushes of `before`, the instructions ahead of the
    call; None when they are not two constants and a push in one straight run."""
    at = [k for k, j in enumerate(before) if j.mnemonic == "push"][-3:]
    if len(at) != 3 or any(j.mnemonic[0] == "j" or j.mnemonic in ("call", "ret")
                           for j in before[at[0]:]):
        return None
    line, name = (before[k].op_str for k in at[:2])
    if not (re.fullmatch(r"0x[0-9a-f]+|\d+", line) and re.fullmatch(r"0x[0-9a-f]+", name)):
        return None
    f = _sim_wstr(ctx, int(name, 16))
    return (f.replace("/", "\\"), int(line, 0)) if f else None


def _sim_stock_asserts():
    """{(object basename, line): {mangled symbol of the function holding a _wassert call with that line}} from the
    asserts-on builds; plus {mangled: (build label, object)}. The same functions also under
    (folder and file of the assert, line); an assert whose file is not read has no such entry."""
    import capstone
    coff_sections = load_module("libmatch", P("tools", "libmatch.py")).coff_sections     # by path: no sys.path change
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    held, where = collections.defaultdict(set), {}
    for lab, pat, _tag in SIM_ASSERT_BUILDS:
        for p in _build_objects(lab, pat):
            ob = os.path.basename(p).lower()
            data = open(p, "rb").read()
            texts = _sim_object_texts(data)
            for s in coff_sections(data, ob)[1]:
                first = next((n for _, n, _ in s["syms"] if n.startswith("?")), None)
                if not first: continue
                where.setdefault(first, (lab, ob))
                rel = {off: t for off, t, _ in s["relocs"]}
                for i in md.disasm(s["data"], 0):
                    if i.mnemonic == "call" and rel.get(i.address + 1, "").endswith("_wassert"):
                        pu = [j for j in md.disasm(s["data"][max(0, i.address - 24):i.address], max(0, i.address - 24))
                              if j.mnemonic == "push"][-3:]
                        if len(pu) != 3 or not re.fullmatch(r"0x[0-9a-f]+|\d+", pu[0].op_str):
                            continue
                        line = int(pu[0].op_str, 0)
                        held[(ob, line)].add(first)
                        name = rel.get(pu[1].address + 1, "").removeprefix(f"{ob}:")
                        if texts.get(name):
                            held[(_sim_file(texts[name]), line)].add(first)
    return held, where


def _sig_slots(full):
    """(convention, parameter stack slots) from a demangled declaration; slots None when not computable."""
    if "__thiscall" in full: return "thiscall", _cvt_param_slots(full)
    if "__cdecl" in full:
        k = _cvt_param_slots(full.replace("__cdecl", "__thiscall"))
        return "cdecl", k
    return None, None


def _simscreen(ctx):
    """Rev 1.31 analysis (cached): {'pred': {f: info}, 'screen': (file, sha), 'validation': (agree, disagree, ex)}."""
    if "_sim" in ctx: return ctx["_sim"]
    files = sorted(glob.glob(SIM_SCREEN_GLOB))
    if not files:
        ctx["_sim"] = {"pred": {}, "screen": None, "validation": (0, 0, [])}; return ctx["_sim"]
    sf = files[-1]; scr = json.load(open(sf, encoding="utf-8"))["candidates"]
    names = _formal_names(ctx); N = load_module("libnames", P("tools", "libnames.py"))
    gA = _sim_game_asserts(ctx); held, where = _sim_stock_asserts()
    dm = N.ghidra_names(sorted({m for v in held.values() for m in v}))
    def holders(fl):
        f, line = fl
        if _sim_own_cpp(f): return held.get((f.replace(".cpp", ".obj"), line), set())
        return held.get((f, line), set())                 # folder, file and line (r668 (b))
    def identity(a):
        """the mangled symbol every library assert of a belongs to, with at least one .cpp assert held by it alone"""
        fl = gA.get(a, set())
        if not fl: return None, "no library assert"
        hs = [holders(x) for x in fl]
        common = set.intersection(*hs) if hs else set()
        single = [h for x, h in zip(fl, hs) if _sim_own_cpp(x[0]) and len(h) == 1]
        if len(common) == 1 and single and next(iter(single[0])) in common: return next(iter(common)), None
        if not single: return None, "no .cpp assert of the library held by one function alone"
        sym = next(iter(single[0]))
        bad = sorted(x for x, h in zip(fl, hs) if sym not in h)
        refused[a] = f"not held by {sym}: " + ", ".join(
            f"unread call at {line:#x}" if f == "(not read)" else f"{f} line {line}"
            for f, line in bad)
        return None, refused[a]
    pred, refused = {}, {}
    topn = _same_top([c["bsim_name"] for c in scr])
    for c in scr:
        a = int(c["function_entry"], 16)
        sym, why = identity(a)
        if not sym: continue
        nm = dm.get(sym, {}).get("name") or sym
        pred[a] = {"screen_name": c["bsim_name"], "reference": c["reference"], "significance": c["significance"],
                   "symbol": sym, "name": nm, "full": dm.get(sym, {}).get("full") or "", "build": where.get(sym, ("?", "?"))[0],
                   "object": where.get(sym, ("?", "?"))[1], "asserts": sorted(gA[a]), "agree": _sim_norm(nm) == _sim_norm(c["bsim_name"]),
                   "same_top": topn[c["bsim_name"]]}
    agree, disagree, ex = 0, 0, []                         # standing validation: named functions holding library asserts
    for a in gA:
        if a not in names: continue
        sym, why = identity(a)
        if not sym: continue
        if _sim_norm(dm.get(sym, {}).get("name") or sym) == _sim_norm(names[a]): agree += 1
        else:
            disagree += 1
            if len(ex) < 10: ex.append((f"{a:#x}", names[a], dm.get(sym, {}).get("name")))
    screened = {int(c["function_entry"], 16) for c in scr}
    ctx["_sim"] = {"pred": pred, "screen": (os.path.basename(sf), sha256_file(sf)), "validation": (agree, disagree, ex),
                   "refused": {a: why for a, why in refused.items() if a in screened},
                   "game_assert_functions": len(ctx.get("_sim_own", ()))}
    return ctx["_sim"]


def _sim_own_cpp(f):
    """An entry of _sim_game_asserts that is a .cpp of the library itself."""
    return f.endswith(".cpp") and "\\" not in f


def _sim_gate4(binds):
    """Gate 4 of this evidence kind."""
    return {"result": "NOT_APPLICABLE" if not binds else "FAIL",
            "all_bindings": [list(b) for b in binds],
            "rule": "a vtable-bound function is left to compiled-vtable evidence (Rev 1.23)"}


def _left_to_kind(ctx, a, rec):
    """A function whose standing name another kind gave: the reason says so first (SOP Rev
    1.46 line 2104). Text alone; nothing else in the record changes."""
    kind, log = ctx.get("_formal_from", {}).get(a, (None, None)) \
        if a in _formal_names(ctx) else (None, None)
    if kind and kind != "simscreen":
        rec["reason"] = (f"named by {kind} ({log}); left to that kind, SOP line 2104; what "
                         "follows speaks of similarity-screened evidence alone; "
                         + rec["reason"])
    return rec


def refuse_simscreen(ctx, a, rec, why):
    """Anchor 1 fails (why). Gate 4 is tested by itself and told as well (r668, answer 4)."""
    gate = _sim_gate4(sorted(set(ctx["rn"].vt_slots.get(a, ()))))
    rec["gate_preview"]["4_vtable_bounds"] = gate
    reason = f"Anchor 1 (Identity, assert line) fails: {why}"
    if gate["result"] == "FAIL":
        reason += f"; Gate 4 fails: {gate['rule']}"
    rec.update(status="[UNRESOLVED]", reason=reason)
    return rec


def evaluate_simscreen(ctx, a, rv, rec, p):
    import libsig, libgates
    rn = ctx["rn"]; names = _formal_names(ctx); sim = _simscreen(ctx)
    rec["proposed_name"] = p["name"]
    rec["anchors"]["identity"].append(f"library assert line(s) {p['asserts']} held by {p['symbol']} in {p['object']} ({p['build']})")
    rec["anchors"]["source"].append(f"compiled symbol {p['symbol']} of {p['build']} ({p['object']})")
    rec["anchors"]["mechanical"].append("ret size checked against the symbol's signature")
    claims = ctx.get("_cvt_claims")
    if claims is None: claims = ctx["_cvt_claims"] = libgates.load_claims(ctx)
    conv, want = _sig_slots(p["full"]); meas = libsig.measured(ctx, a); pops = _ret_pop(ctx, a)
    slots_read = meas[0] if meas else None
    if conv == "thiscall": ok1 = want is not None and pops == {4 * want} and slots_read is not None and slots_read <= want
    elif conv == "cdecl": ok1 = want is not None and pops == {0} and slots_read is not None and slots_read <= want
    else: ok1 = False
    lt_ok, lt = gate1_link_time(ctx, a, slots_read, pops, None if want is None else want + (1 if conv == "thiscall" else 0))
    route = "existing rule" if ok1 else ("link-time rule only (Rev 1.33)" if lt_ok else None)
    g_ = rec["gate_preview"]
    g_["1_arity"] = {"result": "PASS" if route else "[ARITY_MISMATCH]", "pass_condition": route, "convention": conv,
                     "rets_pop": sorted(pops), "symbol_param_slots": want, "stack_argument_slots_read": slots_read,
                     "link_time_rule": lt, "rule": "__thiscall: ret pops 4 per parameter; __cdecl: ret 0; no argument read "
                     "beyond the parameters; or the Rev 1.33 link-time rule"}
    binds = sorted(set(rn.vt_slots.get(a, ())))
    cls = p["name"].rsplit("::", 1)[0] if "::" in p["name"] else ""
    others = sorted({c for c, o, s in binds if _sim_norm(c) != _sim_norm(cls)})
    g_["2_namespace"] = {"result": "PASS" if not others else "[NAMESPACE_CONFLICT]", "namespace": cls, "other_vtable_classes": others}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "no network payload"}
    g_["4_vtable_bounds"] = _sim_gate4(binds)
    same = sorted({x for x, n in names.items() if n == p["name"] and x != a} |
                  {x for x, q in sim["pred"].items() if q["symbol"] == p["symbol"] and x != a})
    g_["5_uniqueness"] = {"result": "PASS" if not same else "[COLLISION_ALERT]", "same_name": [f"{x:#x}" for x in same]}
    agree, disagree, ex = sim["validation"]
    rec["facts"] = dict(p, validation={"agree": agree, "disagree": disagree}, rets=sorted(pops), screen=sim["screen"],
                        game_assert_functions=sim["game_assert_functions"], gate1_pass_condition=route, gate1_link_time=lt)
    if route and route != "existing rule": rec["review_flag"] = GATE1_LTCG_NOTE
    fails = [k for k, v in g_.items() if not gate_ok(k, v)]
    if disagree:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed: {disagree} named function(s) differ ({ex[:3]}); "
                   "Rev 1.31 stops every plan until the user decides")
    elif claims.get(a):
        rec.update(status="[UNRESOLVED]", reason="has a library byte-match claim: left to the library-match rules (Rev 1.31)")
    elif len(binds) > 1:
        rec.update(status="QUARANTINED_SHARED_ICF", reason=f"bound at {len(binds)} vtable slots: folded code (Rev 1.31)")
    elif not p["agree"]:
        rec.update(status="[UNRESOLVED]", reason=f"BSim screen names {p['screen_name']}, the assert line names {p['name']}: no agreement")
    elif "deleting_destructor" in p["name"] or "deleting destructor" in p["name"]:
        rec.update(status="[UNRESOLVED]", reason="deleting destructors are named by Rev 1.19 only")
    elif p["same_top"] > 1 and any(q["symbol"] == p["symbol"] for x, q in sim["pred"].items() if x != a):
        rec.update(status="[COLLISION_ALERT]", reason=f"{p['screen_name']} is the top hit of {p['same_top']} functions, not separated by the assert lines")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gold_comment_simscreen(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    lines = [bar, f"[Similarity + Anchor] {rec['proposed_name']}", bar,
             "SCREEN (candidate selection only; never an anchor):",
             f"  - BSim unique top hit {f['screen_name']} from {f['reference']}, significance {f['significance']} "
             f"(screen {f['screen'][0]}, sha256 {f['screen'][1][:16]}...)",
             "IDENTITY:",
             f"  - Library assert line(s) in this function: {', '.join(f'{x[0]}:{x[1]}' for x in f['asserts'])}",
             f"  - Held by {f['symbol']} in {f['object']} ({f['build']}), and by no other compiled function",
             "SOURCE:",
             f"  - {f['build']}, {f['object']}: {f['symbol']} (recorded in tools/libbuild.ps1 and LIBRARY_MATCH.md)",
             "SIGNATURE:",
             f"  - {f['full']}",
             f"  - ret pops {f['rets']}",
             _gate1_route_line(f),
             "VALIDATION (at plan time):",
             f"  - Named functions holding a library assert: {f['validation']['agree']} agree, {f['validation']['disagree']} disagree "
             f"(of {f['game_assert_functions']} game functions with library asserts)",
             "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             "  - Gates:          arity PASS; namespace PASS; byte sum NOT_APPLICABLE; vtable bounds NOT_APPLICABLE; uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             "  - Evidence Kind:  similarity-screened library evidence (SOP Rev 1.31)",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)

# ---- UI-handler registration evidence (SOP Rev 1.32; Gate 1 from the function-object signature, Rev 1.34) ------------
# Source = the ActionScriptClassDecl<asc::X> registration that stores the handler (tools/scan_as_bindings.py, output kept
# locally because it holds game names). Identity = the registration's method-name string + the UI script's declaration
# of M (as_native_map.json from the intrinsic declarations). Gate 1 (Rev 1.34) = the Scaleform function object the
# register helper builds: SFMethodObjectN<asc::X, asc::X, R, A1..AN> (thiscall) or SFStaticFunctionObjectN<...> (cdecl).
AS_BINDINGS = os.path.join(ROOT, "next_batch", "as_bindings.json")
AS_MAP = P("as_native_map.json")
UI_SHARED_PATH_MIN = 10            # a .cpp path carried by more than 10 functions is a shared inlined helper (Rev 1.32)
UI_HELPER_SKIP = 0x4022B0          # the string constructor the scanner also skips
COOKIE_CHECK = 0x1106184           # __security_check_cookie: preserves every register but ecx
_FO_RE = re.compile(r"^\.\?AV\?\$(SFStaticFunctionObject|SFMethodObject)(\d)@")
_PRIM = {"X": ("void", 0), "_N": ("bool", 1), "D": ("char", 1), "C": ("signed char", 1), "E": ("unsigned char", 1),
         "F": ("short", 1), "G": ("unsigned short", 1), "H": ("int", 1), "I": ("unsigned int", 1), "J": ("long", 1),
         "K": ("unsigned long", 1), "M": ("float", 1), "N": ("double", 2), "_J": ("__int64", 2),
         "_K": ("unsigned __int64", 2), "_W": ("wchar_t", 1)}


class _MsvcTemplate:
    """Minimal reader of the MSVC-mangled template arguments of a type descriptor name: (spelling, stack slots); slots
    None for a class or struct passed by value (no anchored size)."""
    def __init__(s, raw): s.t, s.i, s.names = raw, 0, []

    def name(s):
        parts = []
        while s.t[s.i] != "@":
            c = s.t[s.i]
            if c.isdigit(): parts.append(s.names[int(c)]); s.i += 1; continue
            if s.t.startswith("?$", s.i):
                s.i += 2; j = s.t.index("@", s.i); nm = s.t[s.i:j]; s.i = j + 1
                save = s.names; s.names = [nm]; args = []
                while s.t[s.i] != "@": args.append(s.typ())
                s.i += 1; s.names = save
                full = f"{nm}<{','.join(x[0] for x in args)}>"
                if len(s.names) < 10: s.names.append(full)
                parts.append(full); continue
            j = s.t.index("@", s.i); frag = s.t[s.i:j]; s.i = j + 1
            if len(s.names) < 10: s.names.append(frag)
            parts.append(frag)
        s.i += 1
        return "::".join(reversed(parts))

    def typ(s):
        t = s.t
        for k in ("_N", "_J", "_K", "_W"):
            if t.startswith(k, s.i): s.i += 2; return _PRIM[k]
        if t.startswith("$$CB", s.i): s.i += 4; return s.typ()            # const-qualified by-value type
        c = t[s.i]
        if c in _PRIM: s.i += 1; return _PRIM[c]
        if c in "VU": s.i += 1; return (s.name(), None)
        if t.startswith("W4", s.i): s.i += 2; return ("enum " + s.name(), 1)
        if c in "PA" and t[s.i + 1] in "ABCD":                 # pointer / reference; B = const, C = volatile, D = both
            cv = {"A": "", "B": " const", "C": " volatile", "D": " const volatile"}[t[s.i + 1]]
            s.i += 2; inner = s.typ(); return (inner[0] + cv + (" &" if c == "A" else " *"), 1)
        raise ValueError(f"unhandled mangled type at {t[s.i:s.i + 24]!r}")


def ui_parse_template(td):
    """'.?AV?$SFMethodObject1@VASDynel@asc@@V12@VPoint@@H@@' -> (template, [(spelling, slots), ...])."""
    p = _MsvcTemplate(td[4:])
    j = p.t.index("@", 2); tmpl = p.t[2:j]; p.i = j + 1; p.names = [tmpl]
    args = []
    while p.t[p.i] != "@": args.append(p.typ())
    return tmpl, args


def _ui_decl_count(sig):
    s = sig.split(")")[0].strip("(").strip()
    return 0 if not s else len(s.split(","))


def ui_hidden_return_proven(ctx, h):
    """Rev 1.34: EAX holds the first stack argument at every ret (forward must-dataflow of 'registers holding [ebp + 8]'
    over the control flow, EBP frame only; copies between registers followed, stack spills not; a call clears eax, ecx,
    edx, the cookie check only ecx; `lea r, [r]` is a no-op)."""
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    img, B = ctx["img"], ctx["B"]
    ins = sorted((i for s, e in ctx["body"].get(h, []) for i in md.disasm(bytes(img[s - B:e - B + 1]), s)),
                 key=lambda i: i.address)
    if len(ins) < 2 or (ins[0].mnemonic, ins[0].op_str) != ("push", "ebp") or ins[1].op_str != "ebp, esp": return False
    regs = ("eax", "ebx", "ecx", "edx", "esi", "edi"); at = {i.address: k for k, i in enumerate(ins)}

    def succ(k):
        i = ins[k]; t = int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
        nx = [k + 1] if k + 1 < len(ins) else []
        if i.mnemonic in ("ret", "retn"): return []
        if i.mnemonic == "jmp": return [at[t]] if t in at else []
        if i.mnemonic.startswith("j"): return ([at[t]] if t in at else []) + nx
        return nx

    def step(i, holds):
        ops = [o.strip() for o in i.op_str.split(",")]
        if i.mnemonic == "lea" and len(ops) == 2 and ops[1] == f"[{ops[0]}]": return holds
        if i.mnemonic == "call":
            t = int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
            return holds - ({"ecx"} if t == COOKIE_CHECK else {"eax", "ecx", "edx"})
        if i.mnemonic == "mov" and len(ops) == 2 and ops[0] in regs:
            if ops[1] == "dword ptr [ebp + 8]": return holds | {ops[0]}
            if ops[1] in regs: return (holds | {ops[0]}) if ops[1] in holds else (holds - {ops[0]})
        try: _, w = i.regs_access()
        except Exception: return set()
        wr = {i.reg_name(x) for x in w}
        return holds - {r for r in regs if r in wr or r[1:] in wr or r[1] + "l" in wr or r[1] + "h" in wr}
    IN = [None] * len(ins); IN[0] = set(); work = [0]
    while work:
        k = work.pop(); out = step(ins[k], IN[k])
        for s in succ(k):
            new = out if IN[s] is None else IN[s] & out
            if IN[s] is None or new != IN[s]: IN[s] = new; work.append(s)
    rets = [k for k, i in enumerate(ins) if i.mnemonic in ("ret", "retn") and IN[k] is not None]
    return bool(rets) and all("eax" in IN[k] for k in rets)


def no_stack_argument_read(ctx, a):
    """True when the code of a proves that it reads no stack argument: esp and ebp are named
    by `add/sub esp, constant` alone, an add takes off no more than the arguments pushed for
    the latest call, no jump leaves a, and every pop stands in a run of pops before a ret, no
    longer than the registers saved at the start."""
    ins = sorted(instructions(ctx, a), key=lambda i: i.address)
    at = {i.address for i in ins}
    targets = {int(i.op_str, 16) for i in ins
               if i.mnemonic[0] == "j" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)}
    saved, still, run, pushed, owed = 0, True, 0, 0, 0
    for i in ins:
        moves = i.mnemonic in ("add", "sub") and re.fullmatch(r"esp, (0x[0-9a-f]+|\d+)", i.op_str)
        if i.mnemonic in ("enter", "leave", "pushal", "popal", "pushfd", "popfd", "pushf", "popf"):
            return False
        if i.address in targets or i.mnemonic[0] == "j" or i.mnemonic == "pop":
            pushed = owed = 0
        if moves and i.mnemonic == "add":
            if int(moves[1], 0) > 4 * owed:
                return False
            owed = 0
        if re.search(r"\b(e?sp|e?bp)\b", i.op_str) and not moves:
            return False
        if i.mnemonic[0] == "j" and not (
                re.fullmatch(r"0x[0-9a-f]+", i.op_str) and int(i.op_str, 16) in at):
            return False
        if run and not (i.mnemonic in ("pop", "ret") or moves):
            return False
        still = still and i.mnemonic != "call" and i.mnemonic[0] != "j"
        keeps = still and i.mnemonic == "push" and i.op_str in _SUBREGS
        saved += keeps
        pushed += i.mnemonic == "push" and not keeps
        if i.mnemonic == "call":
            pushed, owed = 0, pushed
        run = run + 1 if i.mnemonic == "pop" else 0 if i.mnemonic == "ret" else run
        if run > saved:
            return False
    return bool(ins) and not run


def _ui_existing_rule(ctx, a, meth, T, pops, sread):
    """Rev 1.34 Gate 1 without the link-time rule; sread None: the stack was not measured."""
    if not meth:
        return pops == {0} and sread == T
    if pops != {4 * T}:
        return False
    return sread <= T if sread is not None else no_stack_argument_read(ctx, a)


def _ui_vtable_tds(ctx):
    """vtable address -> mangled RTTI type descriptor name, for every complete object locator in .rdata (cached)."""
    if "_ui_vt" in ctx: return ctx["_ui_vt"]
    rn = ctx["rn"]; u = rn.u; out = {}
    for off in range(rn.r0, rn.r1 - 4, 4):
        col = u(off)
        if col is None or not (rn.r0 <= col < rn.r1) or u(col) != 0: continue
        td = u(col + 12)
        try: m = rn.td_name(td) if td else None
        except Exception: m = None
        if m: out[off + 4] = m
    ctx["_ui_vt"] = out
    return out


def _ui_function_object(ctx, helper):
    """Rev 1.34: the numbered function-object vtables stored by the register helper or its callees (to depth 3; the
    first depth where any such store occurs). Returns a set of (vtable, type descriptor name)."""
    fo = {v: m for v, m in _ui_vtable_tds(ctx).items() if _FO_RE.match(m)}
    seen, frontier = {helper}, [helper]
    for _ in range(4):
        hits = set()
        for f in frontier:
            for i in instructions(ctx, f) if f in ctx["body"] else []:
                if i.mnemonic == "mov" and i.op_str.startswith("dword ptr ["):
                    x = i.op_str.split(", ")[-1]
                    if re.fullmatch(r"0x[0-9a-f]+", x) and int(x, 16) in fo: hits.add((int(x, 16), fo[int(x, 16)]))
        if hits: return hits
        nxt = []
        for f in frontier:
            for i in instructions(ctx, f) if f in ctx["body"] else []:
                if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
                    c = int(i.op_str, 16)
                    if c not in seen and c != UI_HELPER_SKIP: seen.add(c); nxt.append(c)
        frontier = nxt
    return set()


def _uihandler(ctx):
    """Rev 1.32 + Rev 1.34 analysis (cached): {'pred': {handler: info}, 'refused': {handler: reason}, 'validation':
    {...}, 'inputs': {...}}. Refusal order: Rev 1.32's, then Rev 1.34's."""
    if "_ui" in ctx: return ctx["_ui"]
    if not os.path.exists(AS_BINDINGS) or not os.path.exists(AS_MAP):
        ctx["_ui"] = {"pred": {}, "refused": {}, "validation": {}, "inputs": {}}; return ctx["_ui"]
    rn, own = ctx["rn"], ctx["own"]; names = _formal_names(ctx); img, B = ctx["img"], ctx["B"]
    d = json.load(open(AS_BINDINGS, encoding="utf-8"))
    amap = json.load(open(AS_MAP, encoding="utf-8"))
    decls = collections.defaultdict(list)                  # (AS class, method) -> [method record]
    for c in amap["classes"]:
        for m in c["methods"]: decls[(c["as_class"], m["name"])].append(m)
    by = collections.defaultdict(list)
    for b in d["bindings"]:
        if b["handler"]: by[int(b["handler"], 16)].append(b)
    cls_of = lambda bs: {c for b in bs for c in (b["cpp_class"] if isinstance(b["cpp_class"], list) else [b["cpp_class"]]) if c}
    dref = _data_refs(ctx)
    tds = {B + m.start() - 8: m.group(0)[:-1].decode("latin-1") for m in re.finditer(rb"\.\?A[VU][^\x00]{1,200}?@@\x00", img)}
    td_names = set(tds.values())

    def td_refs(f):
        return {tds[int(x, 16)] for i in instructions(ctx, f) for x in re.findall(r"0x[0-9a-f]{6,8}", i.op_str) if int(x, 16) in tds}
    name_count = collections.Counter((next(iter(cls_of(bs))), next(iter({b["name"] for b in bs})))
                                     for bs in by.values() if len(cls_of(bs)) == 1 and len({b["name"] for b in bs}) == 1)
    pown = collections.Counter(s for f_, ss_ in own.items() for s in set(ss_) if re.search(r"\.cpp$", s, re.I))
    stem = lambda s: os.path.splitext(os.path.basename(s.replace("\\\\", "\\").replace("/", "\\")))[0]
    pred, refused = {}, {}
    for h, bs in sorted(by.items()):
        cs, ns = cls_of(bs), {b["name"] for b in bs}
        # --- Rev 1.32 refusals, in order ---
        if len(cs) != 1 or len(ns) != 1: refused[h] = "not registered by exactly one class under one name"; continue
        X, M = next(iter(cs)), next(iter(ns))
        if rn.vt_slots.get(h): refused[h] = "bound in a vtable"; continue
        if dref.get(h, 0) > 1: refused[h] = "address stored in data more than once (possible folded code)"; continue
        if name_count[(X, M)] > 1: refused[h] = f"another handler of asc::{X} is registered as {M}"; continue
        ss = own.get(h, [])
        logcls = {m.group(1) for s in ss for m in re.finditer(r"\b(AS\w+)::", s)}
        ascpp = {stem(s) for s in ss if re.search(r"\\AS\w+\.cpp$|^AS\w+\.cpp$", s.replace("\\\\", "\\"), re.I)}
        if (logcls and X not in logcls) or (ascpp and X not in ascpp):
            refused[h] = f"own text or AS*.cpp path names another class ({sorted(logcls | ascpp)[:3]})"; continue
        logm = {(m.group(1), m.group(2)) for s in ss for m in re.finditer(r"\b(AS\w+)::(~?\w+)", s)}
        if any(c == X and m != M for c, m in logm):
            refused[h] = f"own log text names another method of asc::{X}"; continue
        rival = {s for s in ss if re.search(r"\.cpp$", s, re.I) and pown[s] <= UI_SHARED_PATH_MIN and stem(s).lower() != X.lower()}
        if rival: refused[h] = f"own .cpp path of another name ({sorted(rival)[:2]})"; continue
        if h in names and names[h] != f"asc::{X}::{M}": refused[h] = f"named by another evidence kind ({names[h]})"; continue
        decl_td = f".?AV?$ActionScriptClassDecl@V{X}@asc@@@@"
        if decl_td not in td_names: refused[h] = f"no RTTI type descriptor {decl_td}"; continue
        # --- Rev 1.34 refusals, in order ---
        helpers = {int(b["register_helper"], 16) for b in bs if b["register_helper"]}
        if len(helpers) != 1: refused[h] = "no register helper at the binding site (Rev 1.34 refusal 1)"; continue
        helper = next(iter(helpers))
        fos = _ui_function_object(ctx, helper)
        if len(fos) != 1: refused[h] = f"{len(fos)} function-object templates found (Rev 1.34 refusal 1)"; continue
        vt, td = next(iter(fos))
        try: tmpl, args = ui_parse_template(td)
        except ValueError as e: refused[h] = f"template not readable: {e}"; continue
        meth = tmpl.startswith("SFMethodObject"); n = int(tmpl[-1])
        ret, params = args[2], args[3:]
        if len(params) != n: refused[h] = f"template arity {n} but {len(params)} arguments read"; continue
        regs = {c for b in bs for c in b["as_class"]}
        mine = [(c, m) for c in sorted(regs) for m in decls.get((c, M), [])]
        if not mine:                                         # the XBase intrinsic only when the registered class declares no M
            mine = [(c, m) for c in sorted({r + "Base" for r in regs}) for m in decls.get((c, M), [])]
        info = {"X": X, "M": M, "sites": sorted(b["site"] for b in bs), "registration_functions": sorted({b["function"] for b in bs}),
                "patterns": sorted({b["pattern"] for b in bs}), "as_classes": sorted(regs), "decl_td": decl_td,
                "helper": f"{helper:#x}", "fo_vtable": f"{vt:#x}", "template": td, "template_kind": "method" if meth else "static",
                "template_class": args[0][0] if meth else None, "n": n, "ret": list(ret), "params": [list(p) for p in params]}
        if len(mine) != 1: refused[h] = f"{len(mine)} UI declarations of {M} in the registering class (no Identity; Rev 1.34 refusal 3)"; continue
        dc, dm = mine[0]
        info.update(decl_class=dc, decl_signature=dm["as_signature"], decl_static=dm["static"],
                    decl_count=_ui_decl_count(dm["as_signature"]))
        info["varargs"] = bool(params) and "SFVarArgs" in params[-1][0]
        # refusal 2 (class) and 4 (kind) are checked by the standing validation, which stops the plan
        if not (info["decl_count"] == n or (info["varargs"] and info["decl_count"] == n - 1)):
            refused[h] = f"template has {n} parameters, the declaration {info['decl_count']} (Rev 1.34 refusal 5)"; continue
        refs = td_refs(h) if h in ctx["body"] else set()
        for i in instructions(ctx, h) if h in ctx["body"] else []:
            if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str) and int(i.op_str, 16) in ctx["body"]:
                refs |= td_refs(int(i.op_str, 16))
        info["clues"] = [k for k, ok in (("own log text", X in logcls), ("own AS*.cpp path", X in ascpp),
                                         ("RTTI type of asc::" + X, any(f"{X}@asc@@" in t for t in refs))) if ok]
        pred[h] = info
    kind_bad = [f"{h:#x}" for h, p in pred.items() if (p["template_kind"] == "static") != bool(p["decl_static"])]
    meth = [p for p in pred.values() if p["template_kind"] == "method"]
    cls_bad = [f"{h:#x}" for h, p in pred.items() if p["template_kind"] == "method" and p["template_class"] != f"asc::{p['X']}"]
    val = {"kind_agree": len(pred) - len(kind_bad), "kind_disagree": kind_bad, "class_agree": len(meth) - len(cls_bad),
           "class_disagree": cls_bad, "candidates": len(pred), "classes": len({p["X"] for p in pred.values()}),
           "corroborated": sum(1 for p in pred.values() if p["clues"])}
    ctx["_ui"] = {"pred": pred, "refused": refused, "validation": val,
                  "inputs": {"as_bindings.json": sha256_file(AS_BINDINGS), "as_native_map.json": sha256_file(AS_MAP)}}
    return ctx["_ui"]


def _other_kind_claims(ctx, a):
    """Evidence kinds other than Rev 1.32 that would name function a (Rev 1.32 refusal: 'a function another kind names')."""
    out = []
    if proxy_string(ctx, a): out.append("proxy")
    if any("::ReadSubClass(" in s for s in ctx["own"][a]): out.append("reader")
    if any(DISPATCH_RE.match(s) for s in ctx["own"][a]): out.append("dispatcher")
    for k, fn in (("cvtable", _cvtable), ("ddtor", _ddtor), ("handler", _handler), ("ctordtor", _ctordtor), ("simscreen", _simscreen)):
        if fn(ctx)["pred"].get(a): out.append(k)
    if _override_source(ctx, a): out.append("override")
    return out


def evaluate_uihandler(ctx, a, rv, rec, p):
    import libsig
    ui = _uihandler(ctx); val = ui["validation"]; names = _formal_names(ctx)
    X, M = p["X"], p["M"]
    rec["proposed_name"] = f"asc::{X}::{M}"
    rec["anchors"]["identity"].append(f"registration method-name string '{M}' bound to this handler at {', '.join(p['sites'])}; "
                                      f"UI declaration {p['decl_class']}.{M}{p['decl_signature']}" + (" (static)" if p["decl_static"] else ""))
    rec["anchors"]["source"].append(f"registered by ActionScriptClassDecl<asc::{X}> only (RTTI {p['decl_td']}; registration "
                                    f"function(s) {', '.join(p['registration_functions'])})")
    rec["anchors"]["mechanical"].append(f"handler address stored by the registration code (pattern {'/'.join(p['patterns'])}); "
                                        f"function object {p['template']} built by register helper {p['helper']}")
    params = p["params"]; ret = p["ret"]
    unknown = [x[0] for x in params if x[1] is None]
    hidden = ret[1] is None and ret[0] != "void"
    meas = libsig.measured(ctx, a) if a in ctx["body"] else None
    pops = _ret_pop(ctx, a) if a in ctx["body"] else set()
    sread = meas[0] if meas else None
    T = None if unknown else sum(x[1] for x in params) + (1 if hidden else 0)
    hidden_ok = ui_hidden_return_proven(ctx, a) if hidden else None
    meth = p["template_kind"] == "method"
    route, lt = None, None
    if T is not None and (not hidden or hidden_ok):
        ok1 = _ui_existing_rule(ctx, a, meth, T, pops, sread)
        lt_ok, lt = gate1_link_time(ctx, a, sread, pops, T + (1 if meth else 0))
        route = "existing rule" if ok1 else ("link-time rule only (Rev 1.33)" if lt_ok else None)
    why = None if route else ("by-value class parameter(s) without an anchored size: " + ", ".join(unknown) if unknown
                              else "hidden return pointer not proven in EAX at every ret" if hidden and not hidden_ok
                              else f"code does not match T={T}")
    g_ = rec["gate_preview"]
    g_["1_arity"] = {"result": "PASS" if route else "[ARITY_MISMATCH]", "pass_condition": route,
                     "convention": "thiscall" if meth else "cdecl", "template_param_slots": T, "hidden_return": hidden,
                     "hidden_return_proven": hidden_ok, "rets_pop": sorted(pops), "stack_argument_slots_read": sread,
                     "link_time_rule": lt, "failure": why,
                     "rule": "Rev 1.34: instance method every ret pops 4 x T and no read beyond T; static method plain ret and "
                             "slots read == T; or the Rev 1.33 link-time rule"}
    g_["2_namespace"] = {"result": "PASS", "namespace": f"asc::{X}", "other_vtable_classes": []}
    g_["3_byte_sum"] = {"result": "NOT_APPLICABLE", "evidence": "no network payload"}
    g_["4_vtable_bounds"] = {"result": "NOT_APPLICABLE", "evidence": "not virtual (bound in no vtable)"}
    same = sorted({x for x, n in names.items() if n == rec["proposed_name"] and x != a} |
                  {x for x, q in ui["pred"].items() if (q["X"], q["M"]) == (X, M) and x != a})
    g_["5_uniqueness"] = {"result": "PASS" if not same else "[COLLISION_ALERT]", "same_name": [f"{x:#x}" for x in same]}
    rec["facts"] = dict(p, T=T, rets=sorted(pops), slots_read=sread, hidden_return_proven=hidden_ok,
                        gate1_pass_condition=route, gate1_link_time=lt, validation=val, inputs=ui["inputs"])
    if route and route != "existing rule": rec["review_flag"] = GATE1_LTCG_NOTE
    fails = [k for k, v in g_.items() if not gate_ok(k, v)]
    if val["kind_disagree"] or val["class_disagree"]:
        rec.update(status="[UNRESOLVED]", reason=f"standing validation failed (template kind disagrees: {val['kind_disagree'][:3]}; "
                   f"template class disagrees: {val['class_disagree'][:3]}); Rev 1.34 stops every plan until the user decides")
    else:
        rec["reason"] = ("all three anchors present; gate preview: " + ("all five pass" if not fails else "failing " + ", ".join(fails))
                         + "; the committer must re-run the gates (Phase 7) and needs a user COMMIT")
    return rec


def gold_comment_uihandler(rec, snapshot, plan_name, plan_sha, stamp, script):
    f, g, rv = rec["facts"], rec["gate_preview"], rec["review"]; bar = "=" * 80
    v = f["validation"]; a1 = g["1_arity"]
    plist = ", ".join(x[0] for x in f["params"]) or "none"
    if f["template_kind"] == "method":
        code = f"every ret pops {f['rets'][0] if f['rets'] else '?'} = 4 x T (thiscall, this in ECX); stack slots read {f['slots_read']}"
    else:
        code = f"plain ret (cdecl); stack slots read {f['slots_read']} = T"
    lines = [bar, f"[UI Handler] {rec['proposed_name']}", bar,
             "BINDING:",
             f"  - Registration object: ActionScriptClassDecl<asc::{f['X']}> (RTTI {f['decl_td']})",
             f"  - Method-name string '{f['M']}', handler address stored at {', '.join(f['sites'])} "
             f"(registration function {', '.join(f['registration_functions'])})",
             f"  - UI script declaration: {f['decl_class']}.{f['M']}{f['decl_signature']}" + (" (static)" if f["decl_static"] else ""),
             "WHAT THE NAME CLAIMS:",
             f"  - The native handler that ActionScriptClassDecl<asc::{f['X']}> registers for the ActionScript method {f['M']};",
             "    the binding, not a claim that Funcom's source declared a C++ member function of this name.",
             "SIGNATURE (Rev 1.34):",
             f"  - Function object {f['template']} (vtable {f['fo_vtable']}), built by register helper {f['helper']}",
             f"  - {'Instance method of ' + f['template_class'] if f['template_kind'] == 'method' else 'Static method'}; "
             f"returns {f['ret'][0]}; parameters: {plist}" + (" (variable arguments)" if f["varargs"] else ""),
             f"  - T = {f['T']} stack slot(s)" + ("; hidden return pointer proven in EAX at every ret" if a1["hidden_return"] else ""),
             f"  - Code: {code}",
             _gate1_route_line(f),
             "CLUES (independent, at plan time):",
             "  - " + (", ".join(f["clues"]) + " agree" if f["clues"] else "none (the name rests on the registration structure)"),
             "VALIDATION (at plan time):",
             f"  - Template kind equals the declaration's static flag: {v['kind_agree']} of {v['candidates']}; "
             f"instance templates naming asc::X: {v['class_agree']}, disagreeing {len(v['class_disagree'])}",
             "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             "  - Gates:          arity PASS; namespace PASS; byte sum NOT_APPLICABLE; vtable bounds NOT_APPLICABLE; uniqueness PASS",
             f"  - Code Review:    {rv['reviewed']}; decompiled file sha256 {rv['decomp_sha256'][:16]}...",
             "  - Evidence Kind:  UI-handler registration evidence (SOP Rev 1.32; Gate 1 from the function-object signature, Rev 1.34)",
             f"  - Inputs:         as_bindings.json sha256 {f['inputs']['as_bindings.json'][:16]}..., as_native_map.json sha256 "
             f"{f['inputs']['as_native_map.json'][:16]}...",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)