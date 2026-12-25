"""Project census: one status report for the whole TSW analysis.

A word before the numbers: this project is the work of an amateur reverse engineer who is learning as they go. It is
a hobby effort, not a professional or finished one. The counts this script reports describe how far the analysis has
come; they are not a promise of a working client, a server, or any release. Please do not get your hopes up.

Named and described functions are not the same thing. A named function has a formal name: it passed the project's
naming rules (three independent anchors, every review gate, and the maintainer's explicit approval of that one name).
A described function has a description of what its code does, in our own words: a behaviour
note or a place on a page in systems/. Many functions are both. A description is not a name and
not evidence for one: it says what the code does, not what its authors called it.

Usage (main venv):  python -I tools/census.py [--quick] [--ghidra] [--readme]
                    [--captures DIR] [--out FILE]
  --quick     skip decoding the captures (sections 2, 5 and the sidecar check use no capture data)
  --ghidra    exact name counts from the Ghidra project (needs tools/.venv313; close the Ghidra GUI first)
  --readme    put the figures into README.md and the public copy's README
              (census_readme.py); commits nothing; with --quick the message figures stay
  --captures  capture folder (default: D:/Projects/TSW Decomp/work/captures)
  --out       also write the report to FILE
Extracted PassBlobs are cached in tools/.census_cache/ (refreshed when a capture changes).
"""
import os, sys, re, json, glob, struct, zlib, subprocess, collections, datetime

TOOLS = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(TOOLS)
P = lambda *a: os.path.join(PROJ, *a)
sys.path.insert(0, TOOLS)
args = sys.argv[1:]
QUICK, GHIDRA, README = "--quick" in args, "--ghidra" in args, "--readme" in args
CAPS = args[args.index("--captures") + 1] if "--captures" in args else r"D:\Projects\TSW Decomp\work\captures"
OUT = args[args.index("--out") + 1] if "--out" in args else None
FUNCOM = (0x401000, 0x10a0e20)
lines = []
def say(s=""): lines.append(s); print(s)
def pct(a, b): return f"{100.0 * a / b:.1f}%" if b else "-"
def tsv_rows(name):
    p = P("tools", "ghidra", name)
    if not os.path.exists(p): return []
    return [l.rstrip("\n").split("\t", 3) for l in open(p, encoding="utf-8") if l.strip() and not l.startswith("#")]

say(f"TSW analysis census - {datetime.datetime.now():%Y-%m-%d %H:%M}")
say("=" * 72)
say("A word before the numbers: this project is the work of an amateur reverse engineer who is learning as they go.")
say("It is a hobby effort, not a professional or finished one. The counts below describe how far the analysis has")
say("come; they are not a promise of a working client, a server, or any release. Please do not get your hopes up.")
say("")
say("Named and described functions are not the same thing. A named function has a formal name: it passed the")
say("project's naming rules (three independent anchors, every review gate, and the maintainer's explicit approval of")
say("that one name). A described function has a description of what its code does, in our own")
say("words: a behaviour note or a place on a page in systems/. Many functions are both. A")
say("description is not a name and not evidence for one: it says what the code does, not what")
say("its authors called it.")
say("=" * 72)

# ---- 1. code naming ---------------------------------------------------------------------------------------------
say("\n1. CODE NAMING")
idx = json.load(open(P("decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
st = collections.Counter(f["status"] for f in idx)
funcs = [f for f in idx if f["status"] != "external"]
say(f"   functions: {len(idx):,} (decompiled {st['written']:,}, failed {st['failed']}, external imports {st['external']})")
tags = {}
if os.path.exists(P("library_tags.json")):
    for t in json.load(open(P("library_tags.json"), encoding="utf-8")):
        tags[int(t["addr"], 16)] = t.get("label") or "unknown"
def area(a):
    lab = tags.get(a, "")
    if lab.startswith("Funcom"): return "Funcom"
    if lab and not lab.startswith("unknown"): return "library"
    return "Funcom" if FUNCOM[0] <= a < FUNCOM[1] else "other"
cand = {}
for name, kind in (("as_names.tsv", "UI (ActionScript) bindings"), ("net_names.tsv", "networking/data"),
                   ("as_impl_names.tsv", "UI implementations"), ("debug_names.tsv", "debug-string names"),
                   ("rtti_names.tsv", "RTTI class methods"), ("ctor_names.tsv", "constructors/destructors"),
                   ("source_names.tsv", "source-file context")):
    for r in tsv_rows(name): cand.setdefault(int(r[0], 16), kind)
by_kind = collections.Counter(cand.values())
stat_labels = len(tsv_rows("stat_labels.tsv"))
areas = collections.Counter(); named_area = collections.Counter(); auto_named = 0
for f in funcs:
    a = int(f["address"], 16); ar = area(a); areas[ar] += 1
    if not f["name"].startswith("FUN_") and a not in cand: named_area[ar] += 1; auto_named += 1
say("   naming rule: three anchors (Identity, Source, Mechanical), code read, gates passed, user COMMIT (NAMING.md)")
say(f"   candidate names in the name lists (NOT applied; SOP statuses in the planner): {len(cand):,}  "
    f"({', '.join(f'{k} {v:,}' for k, v in by_kind.most_common())}); stat object labels {stat_labels:,}")
say(f"   named automatically (library matching, imports, exception handlers): {auto_named:,}")
for ar in ("Funcom", "library", "other"):
    if areas[ar]:
        say(f"   {ar:8s} code: {areas[ar]:6,} functions, {named_area[ar]:6,} named automatically ({pct(named_area[ar], areas[ar])})")
sys.path.insert(0, P("tools", "ghidra"))
import sop_gates  # noqa: E402

known = {int(f["address"], 16) for f in funcs}
formal = set(sop_gates._formal_names({}))  # not context(): it loads rtti_names.py
noted = {int(r[0], 16) for r in (line.split("\t") for line in open(
    P("BEHAVIOR_NOTES.tsv"), encoding="utf-8")) if r[0].startswith("0x")}
paged = set()
for page in glob.glob(P("systems", "*.md")):
    with open(page, encoding="utf-8") as handle:
        found = re.findall(r"`(0x[0-9a-f]{6,8})`", handle.read())
    paged |= {int(a, 16) for a in found} & known
described = noted | paged
say(f"   named functions (formal names in the COMMIT logs): {len(formal):,}")
say(f"   described functions: {len(described):,} ({len(noted):,} with a behaviour note, "
    f"{len(paged):,} on the systems pages)")
say(f"   named and described: {len(formal & described):,}; described only: "
    f"{len(described - formal):,}; named or described: {len(formal | described):,}")
if GHIDRA:
    env = dict(os.environ, JAVA_HOME=os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "temurin25-jdk", "current"))
    r = subprocess.run([P("tools", ".venv313", "Scripts", "python.exe"), "-I", P("tools", "ghidra", "census_ghidra.py")],
                       capture_output=True, text=True, env=env)
    js = next((l for l in r.stdout.splitlines() if l.startswith("{")), None)
    if js:
        g = json.loads(js)
        say(f"   formal names (USER_DEFINED in the Ghidra project): {g['by_source'].get('USER_DEFINED', 0):,}")
        say(f"   Ghidra project: {g['total']:,} functions by name source: " + ", ".join(f"{k} {v:,}" for k, v in g["by_source"].items()))
        say(f"   Ghidra project: user-named by top namespace: " + ", ".join(f"{k} {v}" for k, v in sorted(g["user_namespaces"].items(), key=lambda x: -x[1])[:8]))
        say(f"   Ghidra project: default-named functions in the Funcom range: {g['funcom_range_default']:,}")
    else:
        say(f"   Ghidra project: query failed (is the Ghidra GUI open?) {r.stderr.strip()[-200:]}")

# ---- 2. protocol decoding ---------------------------------------------------------------------------------------
say("\n2. PROTOCOL DECODING (PassBlob game messages)")
import tsw_decoders as T
rc = None  # RPC call counts; stays None with --quick
names = json.load(open(P("protocol", "passblob_names.json")))["names"]
pb = T._proto_setup()
proto_classes = {c for c in {v[0]["name"] for v in names.values() if v} if pb and pb["msgs"].get(pb["norm"](c))}
pb_names = {v[0]["name"] for v in names.values() if v and re.search(r"IIR(_[tc])?$", v[0]["name"])}
say(f"   PassBlob message classes known by name: {len(pb_names):,}; with a hand-written decoder: {len(T.DECODERS)}; "
    f"decodable through recovered protobuf schemas: {len(proto_classes - set(T.DECODERS))}")
cache = os.path.join(TOOLS, ".census_cache"); os.makedirs(cache, exist_ok=True)
caps = sorted(glob.glob(os.path.join(CAPS, "**", "*.pcapng"), recursive=True)) if os.path.isdir(CAPS) else []
seen_classes = collections.Counter(); keys = set(); field_keys = collections.defaultdict(set)
PLACEHOLDER = re.compile(r"^(u\d*|u16|unk\w*|head2?|tail\w*|values|block|[a-d]|b\d|flag\d?|misc\d?|list\d|rest|words|"
                         r"(map|list|pairs|items)_[0-9a-f]+|t_\w+|s\d|p\d|pb\d|p8)$")
total = collections.Counter(); per_cap = []
if QUICK:
    say("   (skipped: --quick)")
else:
    for cap in caps:
        key = re.sub(r"[^A-Za-z0-9]+", "_", os.path.relpath(cap, CAPS))[:120]
        jl = os.path.join(cache, key + ".jsonl")
        if not os.path.exists(jl) or os.path.getmtime(jl) < os.path.getmtime(cap):
            subprocess.run([sys.executable, "-I", os.path.join(TOOLS, "passblobs.py"), cap, "--out", jl], capture_output=True)
        c = collections.Counter()
        if os.path.exists(jl):
            for line in open(jl):
                a = bytes.fromhex(json.loads(line)["args_hex"])
                if len(a) < 17: continue
                keys.add(f"{len(a)}:{zlib.crc32(a):08x}:{zlib.adler32(a):08x}")
                head, f, status = T.decode_passblob(a)
                cls = head["class"] or f"0x{head['opcode']:08x}"
                seen_classes[cls] += 1
                k = "exact" if status == "exact" else status.split()[0]
                c[k] += 1; c["total"] += 1
                if isinstance(f, dict):
                    for fk in f: field_keys[cls].add(fk)
        total.update(c); per_cap.append((os.path.relpath(cap, CAPS), c))
    for name, c in per_cap:
        if c["total"]:
            say(f"   {name[:58]:58s} {c['total']:6,} msgs, exact {pct(c['exact'], c['total']):>6}, "
                f"mismatch {c['mismatch']}, error {c['error']}, unhandled {c['unhandled']}")
        else:
            say(f"   {name[:58]:58s} no PassBlobs (login-only or no game traffic)")
    say(f"   TOTAL: {total['total']:,} messages, exact {total['exact']:,} ({pct(total['exact'], total['total'])}), "
        f"mismatches {total['mismatch']}, errors {total['error']}, unhandled {total['unhandled']}")
    import rpc_args                                    # direct RPC calls (everything that is not a PassBlob)
    rc = collections.Counter(); rmethods = collections.defaultdict(collections.Counter)
    for cap in caps:
        for d, name, args, fields, st in rpc_args.iter_rpc(cap):
            k = st.split(" (")[0]; rc[k] += 1; rc["total"] += 1; rmethods[name][k] += 1
    bad = [f"{n} ({sum(c.values())})" for n, c in sorted(rmethods.items(), key=lambda kv: -sum(kv[1].values()))
           if c["exact"] < sum(c.values())]
    say(f"   RPC calls (non-PassBlob): {rc['total']:,}, exact {rc['exact']:,} ({pct(rc['exact'], rc['total'])}), "
        f"mismatch {rc['mismatch']}, unhandled {rc['unhandled']}; methods seen {len(rmethods)}"
        + (f"; not exact: {', '.join(bad[:6])}" if bad else ""))
    decodable = set(T.DECODERS) | proto_classes
    say(f"   classes seen in captures: {len(seen_classes)}; decodable classes never seen (untested): "
        f"{len(decodable - set(seen_classes))}")

# ---- 3. reference data -------------------------------------------------------------------------------------------
say("\n3. REFERENCE DATA")
cat = json.load(open(P("protocol", "rpc_catalog.json")))
def cnt(x):
    if isinstance(x, dict): return sum(cnt(v) if isinstance(v, (list, dict)) else (0 if str(k).startswith("_") else 1) for k, v in x.items())
    return len(x)
nmeth = lambda side: sum(len(m) for m in cat.get(side, {}).values())   # interface -> {method: info}
say(f"   RPC catalog: client->server {nmeth('client_to_server'):,} methods in {len(cat.get('client_to_server', {}))} interfaces, "
    f"server->client {nmeth('server_to_client'):,} in {len(cat.get('server_to_client', {}))}")
say(f"   protobuf schema files: {len(glob.glob(P('protocol', 'proto', '*.proto')))}")
for label, path in (("stat names", ("protocol", "stat_names.json")), ("game-action schemas", ("protocol", "gameaction_schemas.json")),
                    ("move task types", ("protocol", "movetask_types.json")), ("BCC command classes", ("protocol", "bcc_commands.json"))):
    p = P(*path)
    say(f"   {label}: {len(json.load(open(p))):,}" if os.path.exists(p) else f"   {label}: missing")
ldb = P("protocol", "ldb", "ldb_en.tsv")
say(f"   game text (LDB) extract: {'present' if os.path.exists(ldb) else 'missing'}; categories used by the decoders: "
    f"{len([n for n in dir(T) if n.startswith('LDB_')])}")

# ---- 4. login and transport --------------------------------------------------------------------------------------
say("\n4. LOGIN AND TRANSPORT")
lf = open(P("protocol", "LOGIN_FLOW.md"), encoding="utf-8").read() if os.path.exists(P("protocol", "LOGIN_FLOW.md")) else ""
for stage, pat in (("framing/compression (PROTOCOL.md)", None), ("Universe Manager + answer crypto", r"Building the answer"),
                   ("Territory Manager", r"## Territory Manager stage"), ("game server", r"## Game server stage"),
                   ("chat", r"## Chat"), ("logout/save", r"## Logout")):
    ok = os.path.exists(P("protocol", "PROTOCOL.md")) if pat is None else bool(re.search(pat, lf))
    say(f"   {'[x]' if ok else '[ ]'} {stage}")
m = re.search(r"## Remaining unknowns(.*?)(\n## |\Z)", lf, re.S)
if m: say(f"   remaining login unknowns: {len(re.findall(r'^- ', m.group(1), re.M))}")

# ---- 5. field meaning -------------------------------------------------------------------------------------------
say("\n5. FIELD MEANING (top-level decoded fields)")
if field_keys:
    allk = [(c, k) for c, ks in field_keys.items() for k in ks]
    ph = [(c, k) for c, k in allk if PLACEHOLDER.match(k)]
    say(f"   distinct fields: {len(allk)}; with placeholder names: {len(ph)} ({pct(len(ph), len(allk))})")
    worst = collections.Counter(c for c, _ in ph).most_common(6)
    say("   most placeholders: " + ", ".join(f"{c} ({n})" for c, n in worst))
else:
    say("   (needs decoded captures; run without --quick)")

# ---- 6. captures and the Wireshark sidecar ----------------------------------------------------------------------
say("\n6. CAPTURES AND WIRESHARK")
say(f"   capture folder: {CAPS} ({len(caps)} captures)")
side = os.path.join(os.environ.get("USERPROFILE", ""), "scoop", "persist", "wireshark", "Data", "plugins", "tsw_decoded.lua")
if os.path.exists(side):
    skeys = set(re.findall(r'^\["(\d+:[0-9a-f]{8}:[0-9a-f]{8})"\]', open(side, encoding="ascii", errors="replace").read(), re.M))
    newest = max((os.path.getmtime(c) for c in caps), default=0)
    stale = os.path.getmtime(side) < newest
    cov = f"covers {len(keys & skeys):,}/{len(keys):,} distinct messages in the captures" if keys else f"{len(skeys):,} entries"
    say(f"   decoded-view sidecar: {cov}; {'OLDER than the newest capture - re-run decoded_sidecar.py' if stale else 'up to date'}")
else:
    say("   decoded-view sidecar: not installed (tools/wireshark/decoded_sidecar.py)")

# ---- 7. repo and backups ----------------------------------------------------------------------------------------
say("\n7. REPO AND BACKUPS")
git = lambda *a: subprocess.run(["git", "-C", PROJ, *a], capture_output=True, text=True).stdout.strip()
say(f"   last commit: {git('log', '-1', '--format=%h %ad %s', '--date=short')}")
say(f"   commits: {git('rev-list', '--count', 'HEAD')}; uncommitted files: {len([l for l in git('status', '--porcelain').splitlines() if l])}")
for b in sorted(glob.glob(os.path.join(os.path.dirname(PROJ), "ghidra_project_backup_*"))):
    say(f"   Ghidra backup: {os.path.basename(b)} ({datetime.datetime.fromtimestamp(os.path.getmtime(b)):%Y-%m-%d %H:%M})")

# ---- 8. open items ----------------------------------------------------------------------------------------------
say("\n8. OPEN ITEMS (OPEN_ITEMS.md)")
if os.path.exists(P("OPEN_ITEMS.md")):
    section = None
    for l in open(P("OPEN_ITEMS.md"), encoding="utf-8"):
        if l.startswith("## "): section = l[3:].strip(); say(f"   {section}:")
        elif l.startswith("- ") and section: say(f"     - {l[2:].strip()[:110]}")
else:
    say("   OPEN_ITEMS.md missing")

# ---- 9. the README figures -----------------------------------------------------------
if README:
    from pathlib import Path

    import census_readme as R
    say("\n9. README")
    public = Path(PROJ).parent / "public_copy" / "tsw-client-analysis" / "README.md"
    try:
        figures = R.Figures(
            day=f"{datetime.date.today():%Y-%m-%d}",
            messages=None if rc is None else (total["exact"], total["total"]),
            calls=None if rc is None else (rc["exact"], rc["total"]),
            methods=nmeth("client_to_server") + nmeth("server_to_client"),
            schemas=len(glob.glob(P("protocol", "proto", "*.proto"))),
            candidates=len(cand), stat_labels=stat_labels,
            stat_names=len(json.loads(
                Path(P("protocol", "stat_names.json")).read_text(encoding="utf-8"))),
            kinds=R.name_kinds())
        readmes = [Path(P("README.md")), *([public] if public.is_file() else [])]
        for row in R.update(readmes, figures):
            say(f"   README {row}")
    except R.RefusedError as error:
        sys.exit(f"[STOP] README not updated: {error}")

if OUT:
    open(OUT, "w", encoding="utf-8").write("\n".join(lines) + "\n")
