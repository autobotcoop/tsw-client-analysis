"""Build tsw_decoded.lua: decoded PassBlob contents for the Wireshark dissector.

The dissector computes (length, CRC-32) of each PassBlob argument buffer (u32 len, opcode, target, flag, body) and
looks it up here, so the sidecar is independent of frame numbers and can hold several captures at once.

Usage (main venv):
  python make_decoded_sidecar.py CAPTURE_OR_JSONL [...] [--out PATH]
Inputs: .pcapng/.pcap captures (PassBlobs are extracted with tools/passblobs.py) or passblobs .jsonl files.
Default output: the installed Wireshark plugins folder (next to tsw_dissector.lua).
The output contains decoded game data from your captures (names, stats): keep it local, never commit it.
"""
import os, sys, json, struct, zlib, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS)
import tsw_decoders as T
import rpc_args

PLUGINS = os.path.join(os.environ.get("USERPROFILE", ""), "scoop", "persist", "wireshark", "Data", "plugins")
MAX_LIST, MAX_STR, MAX_DEPTH, MAX_NODES = 40, 160, 7, 4000

def lua_str(s):
    out = []
    for ch in str(s).encode("utf-8", "replace"):
        if ch in (34, 92): out.append("\\" + chr(ch))
        elif 32 <= ch < 127: out.append(chr(ch))
        else: out.append("\\%03d" % ch)
    return '"' + "".join(out) + '"'

def scalar(v):
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, float): return f"{v:.4g}"
    if isinstance(v, int): return f"{v}" + (f" (0x{v:x})" if v > 9 else "")
    if v is None: return "-"
    s = str(v)
    return s if len(s) <= MAX_STR else s[:MAX_STR] + f"... ({len(s)} chars)"

class Budget:
    def __init__(self): self.n = 0

def node(label, value, depth, budget):
    """Returns (label, children) where children is a list of nodes."""
    budget.n += 1
    if budget.n > MAX_NODES:
        return (f"{label}: (truncated)", [])
    if isinstance(value, dict):
        if depth >= MAX_DEPTH: return (f"{label}: {{{len(value)} fields}}", [])
        kids = [node(str(k), v, depth + 1, budget) for k, v in value.items()]
        return (f"{label}", kids)
    if isinstance(value, (list, tuple)):
        if value and all(not isinstance(x, (dict, list, tuple)) for x in value) and len(value) <= 12:
            return (f"{label}: [{', '.join(scalar(x) for x in value)}]", [])
        if depth >= MAX_DEPTH: return (f"{label}: [{len(value)} items]", [])
        kids = [node(f"[{i}]", x, depth + 1, budget) for i, x in enumerate(value[:MAX_LIST])]
        if len(value) > MAX_LIST: kids.append((f"... {len(value) - MAX_LIST} more", []))
        return (f"{label} ({len(value)} items)", kids)
    return (f"{label}: {scalar(value)}", [])

def summary(f, status):
    """Short highlights for the Info column (the class name is already shown there)."""
    parts = []
    if isinstance(f, dict):
        for k in ("quest_name", "task_name", "goal_text", "spell_name", "playfield_name", "animation"):
            if f.get(k): parts.append(f"{k.split('_')[0]}={str(f[k])[:60]}")
        if f.get("stat_names") and len(f["stat_names"]) <= 3:
            parts.append("stats=" + ",".join(str(v) for v in f["stat_names"].values()))
        elif f.get("stat_names"): parts.append(f"{len(f['stat_names'])} named stats")
        if "tokens" in f: parts.append(f"{len(f['tokens'])} tokens")
        if "feat_names" in f: parts.append(f"{len(f['feat_names'])} feats")
    if status != "exact": parts.append(f"[{status}]")
    return " ".join(parts)

def rpc_summary(f, status):
    """Info-column highlights for a decoded RPC call: game-text names, else the first few scalar fields."""
    parts = []
    if isinstance(f, dict):
        if f.get("names"):
            parts.append(", ".join(str(v)[:40] for v in list(f["names"].values())[:3]))
        else:
            for k, v in f.items():
                if isinstance(v, (int, float, str)) and len(parts) < 3:
                    parts.append(f"{k}={str(v)[:30]}")
    if status != "exact": parts.append(f"[{status}]")
    return " ".join(parts)

def to_lua(n, out):
    label, kids = n
    if not kids:
        out.append("{" + lua_str(label) + "}")
    else:
        out.append("{" + lua_str(label) + ",{")
        for i, k in enumerate(kids):
            if i: out.append(",")
            to_lua(k, out)
        out.append("}}")

def jsonl_for(path):
    if path.lower().endswith(".jsonl"): return path, False
    tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False); tmp.close()
    subprocess.run([sys.executable, "-I", os.path.join(TOOLS, "passblobs.py"), path, "--out", tmp.name],
                   check=True, capture_output=True)
    return tmp.name, True

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else os.path.join(PLUGINS, "tsw_decoded.lua")
    if "--out" in sys.argv: args.remove(out)
    entries, stats = {}, {"messages": 0, "exact": 0, "other": 0, "rpc": 0, "rpc_exact": 0, "rpc_other": 0}
    for p in args:
        jl, temp = jsonl_for(p)
        try:
            for line in open(jl):
                a = bytes.fromhex(json.loads(line)["args_hex"])
                if len(a) < 17: continue
                key = f"{len(a)}:{zlib.crc32(a) & 0xffffffff:08x}"
                stats["messages"] += 1
                if key in entries: continue
                head, f, status = T.decode_passblob(a)
                stats["exact" if status == "exact" else "other"] += 1
                b = Budget()
                tree = node("Decoded fields", f if f is not None else {}, 0, b)
                entries[key] = (head["class"], summary(f, status), tree)
        finally:
            if temp: os.unlink(jl)
        if not p.lower().endswith(".jsonl"):           # direct RPC calls (non-PassBlob), keyed "rpc:<len>:<crc>"
            for d, name, args, fields, status in rpc_args.iter_rpc(p):
                if not name or not args: continue
                key = f"rpc:{len(args)}:{zlib.crc32(args) & 0xffffffff:08x}"
                stats["rpc"] += 1
                if key in entries: continue
                stats["rpc_exact" if status == "exact" else "rpc_other"] += 1
                entries[key] = (name, rpc_summary(fields, status), node("Decoded fields", fields or {}, 0, Budget()))
    buf = ["-- generated by tools/wireshark/make_decoded_sidecar.py; decoded data from local captures (do not commit)\n",
           "return {\n"]
    for key, (cls, s, tree) in entries.items():
        parts = []
        to_lua(tree, parts)
        buf.append(f'[{lua_str(key)}]={{c={lua_str(cls)},s={lua_str(s)},t={"".join(parts)}}},\n')
    buf.append("}\n")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="ascii") as fh:
        fh.write("".join(buf))
    print(f"{stats['messages']} PassBlobs (distinct decoded exactly: {stats['exact']}, other: {stats['other']}); "
          f"{stats['rpc']} RPC calls (distinct exact: {stats['rpc_exact']}, other: {stats['rpc_other']}); {len(entries)} entries")
    print(f"wrote {out} ({os.path.getsize(out) / 1e6:.1f} MB)")

if __name__ == "__main__":
    main()
