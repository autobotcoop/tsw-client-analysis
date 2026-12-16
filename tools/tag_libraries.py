"""Tag every function in TheSecretWorldDX11.exe as Funcom code or a third-party library.

Evidence per function (from decomp_raw pseudocode + decompile-index names):
  path    source-file strings (assert/log). Weight 10.
  string  library-specific string literals (Lua/zlib/curl/TinyXML messages). Weight 6.
  ns      library C++ namespaces referenced (vftables, calls). Weight 2 per distinct symbol.
  name    Ghidra-assigned function name (FID/RTTI). Weight 8.
Funcom generated protobuf code (*.pb.cc) counts as Funcom.
Then gap filling: an unlabelled run of functions between two anchors with the
same label gets that label (libraries are linked as contiguous blocks). Runs
between different labels stay "unknown".

Writes:
  library_tags.json   per-function label + evidence + how it was decided
  LIBRARY_MAP.md      summary table + merged address regions
Usage: python -I tag_libraries.py
"""
import os, re, json, collections
from concurrent.futures import ProcessPoolExecutor

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
INDEX = os.path.join(PROJ, "decomp_raw", "decompile-index.json")
AS_MAP = os.path.join(PROJ, "as_native_map.json")

# --- path rules: first match wins (checked on lowercased path) -------------
PATH_RULES = [
    (r"\.pb\.cc$", "Funcom"),                              # generated protobuf messages
    (r"google[\\/]protobuf", "protobuf"),
    (r"boost", "Boost"),
    (r"luabind", "luabind"),
    (r"externallibraries[^\\/]*[\\/]lua|[\\/]lua[\\/]", "Lua"),
    (r"fmod|foreverb|[\\/]sfx[\\/]", "FMOD"),
    (r"physx|repx|apex", "PhysX"),
    (r"tbb", "TBB"),
    (r"disasm-lib|mhook", "mhook/disasm"),
    (r"ssluse\.c|curl", "libcurl"),
    (r"[\\/]rsa[\\/]|mpuint", "RSA (mpuint)"),
    (r"tinyxml", "TinyXML"),
    (r"zlib|deflate\.c|inflate\.c", "zlib"),
    (r"umbra|dpvs", "Umbra"),
    (r"nvcore|nvtt|nvimage|nvmath|floatimage\.cpp|inputoptions\.cpp|normalmap\.cpp|quantize\.cpp", "NVIDIA Texture Tools (alg_nv)"),
    (r"libpng|png[a-z]*\.c$", "libpng"),
    (r"xdelta", "xdelta3"),
    (r"scaleform[\\/](kernel|render|gfx|sound|video)|[\\/]src[\\/](kernel|render|gfx)[\\/]", "Scaleform"),
    (r"f:\\dd\\vctools|crt_bld", "MSVC runtime"),
    (r"^e:\\dev-env|^[a-z0-9_.]+\.(cpp|c|h|inl)$|^[a-z0-9_]+\\", "Funcom"),  # Funcom tree, relative paths, bare names
]

# --- library-specific strings (substring match inside a literal) ----------
STRING_RULES = {
    "Lua": ["attempt to %s a %s value", "bad argument #%d", "_LOADED", "'for' initial value must be a number",
            "chunk has too many syntax levels", "unfinished string", "malformed number", "table index is nil",
            "invalid key to 'next'", "C stack overflow", "attempt to compare", "error in error handling",
            "'__index' chain too long", "unexpected symbol", "function arguments expected", "_PROMPT",
            "no calling environment", "invalid option '%%%c' to 'format'", "base out of range"],
    "zlib": ["incorrect header check", "invalid stored block lengths", "invalid distance too far back",
             "invalid code lengths set", "invalid literal/lengths set", "incompatible version",
             "unknown compression method", "invalid block type", "need dictionary", "too many length or distance symbols"],
    "libcurl": ["Curl_", "libcurl", "CURLOPT", "Couldn't resolve host", "Couldn't connect to server",
                "SSL certificate problem", "Failed writing body"],
    "TinyXML": ["TinyXML", "Error reading Attributes.", "Error parsing Element.", "Error parsing Declaration.",
                "Error reading end tag."],
    "Scaleform": ["Scaleform", "GFx ", "GFxPlayer"],
    "FMOD": ["FMOD ", "fmod_", ".fev", ".fsb"],
    "Umbra": ["Umbra"],
    "CRI Middleware": ["CRI ", "criMv", "CriMv", "CriSj", "CRICRS_", "CriSjUni", "@UTF1", "@UTF2"],
    "NVAPI": ["nvapi"],
    "libpng": ["libpng", "PNG unsigned integer", "MNG features", "pCAL chunk", "cHRM", "Not enough image data",
               "Extra compressed data", "chromaticity"],
    "xdelta3": ["getblk", "source window length", "xdelta", "source file too short"],
    "amBX": ["amBX", "<ambx>"],
}

# --- namespaces in referenced symbols -------------------------------------
NS_RULES = [
    ("google::protobuf::", "protobuf"), ("Scaleform::", "Scaleform"), ("physx::", "PhysX"),
    ("Px", None),  # placeholder, not used
    ("FMOD::", "FMOD"), ("boost::", "Boost"), ("luabind::", "luabind"), ("tbb::", "TBB"),
    ("Umbra::", "Umbra"), ("DPVS::", "Umbra"), ("Awesomium::", "Awesomium (import)"),
    ("alg_nv::", "NVIDIA Texture Tools (alg_nv)"), ("alg_nvtt::", "NVIDIA Texture Tools (alg_nv)"),
    ("amBX_", "amBX"), ("Cri", "CRI Middleware"),
]
SYM = re.compile(r"\b((?:[A-Za-z_]\w*::)+[A-Za-z_~`'][\w`']*)")
LIT = re.compile(r'"((?:[^"\\\n]|\\.){2,300})"')
SRC = re.compile(r'\.(?:cpp|cc|c|h|hpp|inl|cxx)$', re.I)

CRT_NAME = re.compile(r"^(_|__|operator_|std::|type_info|UnDecorator|DName|pDName|DNameStatus|pcharNode|pairNode|"
                      r"__ExceptionPtr|_LocaleUpdate|_HeapManager|Catch@|Unwind@|DelayLoad_|FID_conflict:)")
# Evidence kinds that label a function but must not drive gap filling: library
# namespaces show up in Funcom wrapper code, and std:: templates / CRT helpers are
# COMDAT-folded next to whichever object used them.
WEAK_LABELS_FOR_FILL = {"MSVC runtime"}

def classify_path(p):
    q = p.lower()
    for pat, lab in PATH_RULES:
        if re.search(pat, q):
            return lab
    return None

def work(fname):
    with open(os.path.join(FUNCS, fname), encoding="utf-8", errors="replace") as f:
        txt = f.read()
    body = txt.split("// pseudocode: provider-specific; not original source", 1)[-1]
    strong = collections.Counter(); weak = collections.Counter(); notes = []
    for lit in set(LIT.findall(body)):
        if SRC.search(lit):
            lab = classify_path(lit)
            if lab:
                strong[lab] += 10; notes.append(f"path:{lit}")
            continue
        for lab, subs in STRING_RULES.items():
            if any(s in lit for s in subs):
                strong[lab] += 6; notes.append(f"str:{lit[:60]}")
                break
    for sym in set(SYM.findall(body)):
        for prefix, lab in NS_RULES:
            if lab and sym.startswith(prefix):
                weak[lab] += 2; notes.append(f"ns:{sym[:70]}")
                break
    return fname[:-2], dict(strong), dict(weak), notes[:6]

def main():
    idx = json.load(open(INDEX, encoding="utf-8"))["functions"]
    funcs = []
    for f in idx:
        if not f["address"].startswith("0x"):
            continue
        rs = (f.get("body") or {}).get("ranges") or []
        size = sum(int(r["end"], 16) - int(r["start"], 16) + 1 for r in rs)
        funcs.append({"addr": int(f["address"], 16), "name": f["name"], "status": f["status"], "size": size})
    funcs.sort(key=lambda x: x["addr"])

    files = [f for f in os.listdir(FUNCS) if f.endswith(".c")]
    ev_by = {}
    with ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2)) as ex:
        for addr, strong, weak, notes in ex.map(work, files, chunksize=500):
            ev_by[int(addr, 16)] = (strong, weak, notes)

    # AS handlers are Funcom code by construction
    as_handlers = set()
    if os.path.exists(AS_MAP):
        for c in json.load(open(AS_MAP))["classes"]:
            for m in c["methods"]:
                if m["handler"]:
                    as_handlers.add(int(m["handler"], 16))

    for fn in funcs:
        strong, weak, notes = ev_by.get(fn["addr"], ({}, {}, []))
        strong, weak = collections.Counter(strong), collections.Counter(weak)
        n = fn["name"]
        if not re.match(r"^(thunk_)?FUN_[0-9a-f]+$", n):
            for prefix, lab in NS_RULES:
                if lab and n.startswith(prefix):
                    strong[lab] += 8; notes = notes + [f"name:{n[:60]}"]; break
            else:
                if CRT_NAME.match(n) and not n.startswith(("Catch@", "Unwind@")):
                    strong["MSVC runtime"] += 8; notes = notes + [f"name:{n[:60]}"]
        if fn["addr"] in as_handlers:
            strong["Funcom"] += 100; notes = notes + ["AS native handler"]  # Funcom by construction
        fn["evidence"] = {"strong": dict(strong), "weak": dict(weak)}; fn["notes"] = notes
        fn["strong"] = strong.most_common(1)[0][0] if strong else None
        fn["weak"] = weak.most_common(1)[0][0] if weak else None
        fn["label"] = fn["how"] = None

    # Funcom's own code is one block at the start of .text; libraries follow it.
    # Find its end: the last point where a sliding window of strong anchors is
    # still mostly Funcom. Inside the block, library labels come from header-only
    # template code (Boost, luabind, TBB, Scaleform inlines) compiled into Funcom
    # objects: they label themselves but must not drive gap filling.
    strong_anchors = [(f["addr"], f["strong"]) for f in funcs if f["strong"] and f["strong"] != "MSVC runtime"]
    # Funcom anchors vastly outnumber library anchors, so look for the FIRST place
    # where the next 50 strong anchors are less than 25% Funcom.
    W = 50
    funcom_end = strong_anchors[-1][0]
    for i in range(len(strong_anchors) - W):
        win = strong_anchors[i:i + W]
        if sum(1 for _, l in win if l == "Funcom") < W // 4:
            prev_funcom = [a for a, l in strong_anchors[:i + 1] if l == "Funcom"]
            funcom_end = prev_funcom[-1] if prev_funcom else strong_anchors[i][0]
            break
    print(f"Funcom block ends near {funcom_end:#x}")

    def fill(label_fn, anchor_ok, how_direct, how_fill):
        """Label functions with label_fn(f); fill runs between equal anchors.
        anchor_ok(f) decides whether a labelled function may drive filling."""
        idxs = []
        for i, f in enumerate(funcs):
            if f["label"] is None:
                lab = label_fn(f)
                if lab:
                    f["label"], f["how"] = lab, how_direct
            if f["label"] is not None and anchor_ok(f):
                idxs.append(i)
        for a, b in zip(idxs, idxs[1:]):
            if b - a > 1 and funcs[a]["label"] == funcs[b]["label"]:
                for i in range(a + 1, b):
                    if funcs[i]["label"] is None:
                        funcs[i]["label"], funcs[i]["how"] = funcs[a]["label"], how_fill

    def in_funcom_block(f):
        return f["addr"] <= funcom_end

    # Stage 1: strong evidence except CRT/std names. Inside the Funcom block only
    # Funcom anchors drive the fill.
    fill(lambda f: f["strong"] if f["strong"] not in WEAK_LABELS_FOR_FILL else None,
         lambda f: f["label"] == "Funcom" or not in_funcom_block(f),
         "direct", "filled")
    # Stage 2: remaining functions use CRT names, then namespace hints, and fill again
    # (still never letting library hints fill inside the Funcom block).
    fill(lambda f: f["strong"] or f["weak"],
         lambda f: f["label"] == "Funcom" or not in_funcom_block(f),
         "direct (weak)", "filled (weak)")
    # Anything left sits between two different labels.
    labelled = [i for i, f in enumerate(funcs) if f["label"]]
    prev = None
    nxt_iter = iter(labelled)
    nxt = next(nxt_iter, None)
    for i, f in enumerate(funcs):
        if f["label"]:
            prev = f["label"]
            if nxt is not None and i >= nxt:
                nxt = next(nxt_iter, None)
            continue
        while nxt is not None and nxt < i:
            nxt = next(nxt_iter, None)
        f["label"] = f"unknown ({prev} | {funcs[nxt]['label'] if nxt is not None else 'end'})"
        f["how"] = "gap"

    # summary
    tot_n = len(funcs); tot_b = sum(f["size"] for f in funcs)
    agg = collections.defaultdict(lambda: [0, 0, 0])
    for f in funcs:
        key = f["label"] if not f["label"].startswith("unknown") else "unknown"
        agg[key][0] += 1; agg[key][1] += f["size"]; agg[key][2] += f["how"] == "direct"
    # merged regions (consecutive functions with same label)
    regions = []
    for f in funcs:
        if regions and regions[-1]["label"] == f["label"]:
            r = regions[-1]; r["end"] = f["addr"] + max(f["size"], 1) - 1; r["n"] += 1; r["bytes"] += f["size"]
        else:
            regions.append({"label": f["label"], "start": f["addr"], "end": f["addr"] + max(f["size"], 1) - 1,
                            "n": 1, "bytes": f["size"]})

    json.dump([{k: (hex(v) if k == "addr" else v) for k, v in f.items()} for f in funcs],
              open(os.path.join(PROJ, "library_tags.json"), "w"), indent=0)

    L = ["# Library map: Funcom code vs third-party code\n",
         "Generated by `tools/tag_libraries.py` from source-path strings, library-specific strings, "
         "library namespaces and Ghidra-assigned names in `decomp_raw`, then gap-filled between "
         "same-label anchors (libraries link as contiguous blocks). Sizes are function body bytes.\n",
         "| Label | Functions | % of functions | Code bytes | % of code | Directly evidenced |",
         "|---|---|---|---|---|---|"]
    for k, (n, b, d) in sorted(agg.items(), key=lambda kv: -kv[1][1]):
        L.append(f"| {k} | {n:,} | {100*n/tot_n:.1f}% | {b:,} | {100*b/tot_b:.1f}% | {d:,} |")
    L.append(f"| **Total** | {tot_n:,} | | {tot_b:,} | | |\n")
    L.append("## Regions of 20+ functions\n")
    L.append("| Start | End | Label | Functions | Bytes |\n|---|---|---|---|---|")
    for r in regions:
        if r["n"] >= 20:
            L.append(f"| `{r['start']:#x}` | `{r['end']:#x}` | {r['label']} | {r['n']:,} | {r['bytes']:,} |")
    open(os.path.join(PROJ, "LIBRARY_MAP.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")

    for k, (n, b, d) in sorted(agg.items(), key=lambda kv: -kv[1][1]):
        print(f"{k:22} fns {n:6} ({100*n/tot_n:5.1f}%)  bytes {b:9} ({100*b/tot_b:5.1f}%)  direct {d}")
    print("regions:", len(regions))

if __name__ == "__main__":
    main()
