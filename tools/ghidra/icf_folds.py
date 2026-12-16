"""Folding review, batch 1 (READ_ONLY): check the committed library names against the linker's own fold maps.

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\icf_folds.py

Inputs: the /VERBOSE:ICF logs written by tools/libicf.ps1 (C:\\Tools\\libsrc\\build\\icf\\<build>\\icf.log; every build
linked with the VC++ 2010 linker, /OPT:NOREF /OPT:ICF, control fold present), the library-name COMMIT logs (symbol and
library label of each committed name), the current formal names (sop_gates._formal_names: COMMIT logs minus
quarantines) and the byte matcher's placements (each build's match.json: which game address each compiled symbol was
placed at).

For every committed library name (address A, compiled symbol s) still current, every log that contains s's library
build (its own build, the combined link of all merged builds, the Rev 1.31 reference build of the same library) is
searched for a fold group containing s. Result per name:
  NO_FOLD           s is in no fold group of any applicable log.
  SAME_SYMBOL       s is folded only with copies of the same compiled symbol (e.g. a static function of one name in
                    two objects); one name fits the one body.
  FOLDED            s is folded with at least one different compiled symbol t, and no t was placed by the byte matcher
                    at another game address. Under SOP Section 8 (rule kept 2026-11-12: a proven fold is quarantined,
                    no context exception) this is a quarantine ground for plan_library_quarantine.py.
  GAME_SEPARATE     every different symbol t of the fold group was placed at another game address: the game kept the
                    bodies apart (counter-evidence to the fold in the game); reported, no ground.
Writes C:\\TSW_Analysis\\Ledger\\icf_fold_report_<UTC>.json (local: contains generated-code symbols of Funcom's .proto
files) and prints counts. No Ghidra access.
"""
import os, re, sys, json, glob, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

SCRIPT = "tools/ghidra/icf_folds.py"
ICF = r"C:\Tools\libsrc\build\icf"
B = r"C:\Tools\libsrc\build"
# build label (tools/libicf.ps1) -> match.json
BUILD_MATCH = {
    "msvc_crt_2010sp1": B + r"\final\msvc_crt\match.json", "zlib_1.2.5": B + r"\final\zlib\match.json",
    "libjpeg_6b": B + r"\final\jpeg\match.json", "lua_5.1.4": B + r"\final\lua\match.json",
    "curl_7.19.7": B + r"\final\curl\match.json", "protobuf_2.4.0a": B + r"\final\protobuf\match.json",
    "protobuf_generated_2.4.0a": B + r"\pbgen\match.json", "expat_2.0.1": B + r"\final\expat\match.json",
    "tinyxml_2.6.2": B + r"\final\tinyxml\match.json", "nvtt_2.0.8": B + r"\final\nvtt\match.json",
    "dxut_jun2010": B + r"\final\dxut\match.json", "luabind_0.9.1": B + r"\final\luabind\match.json",
    "libjpeg_6b_scaleform": B + r"\vc8_jpeg_O2_Ob1_GS\match.json", "libpng_1.2.32": B + r"\vc8_png_plain_O2_GS-\match.json",
    "dxut11_jun2010": B + r"\final\dxut11\match.json", "luabind_0.9.1_assert": B + r"\final\luabind_assert\match.json",
}
# committed library label (libgates.LIBS) -> its build
LABEL_BUILD = {k: k for k in BUILD_MATCH}
LABEL_BUILD.update({"protobuf_2.4.0a_headers": "protobuf_generated_2.4.0a", "tinyxml_2.6.2_headers": "tinyxml_2.6.2",
                    "nvtt_2.0.8_headers": "nvtt_2.0.8", "luabind_0.9.1_headers": "luabind_0.9.1"})
REFERENCE = {"dxut_jun2010": "dxut11_jun2010", "luabind_0.9.1": "luabind_0.9.1_assert"}
COMBINED = {"msvc_crt_2010sp1", "zlib_1.2.5", "libjpeg_6b", "lua_5.1.4", "curl_7.19.7", "protobuf_2.4.0a",
            "protobuf_generated_2.4.0a", "expat_2.0.1", "tinyxml_2.6.2", "nvtt_2.0.8", "dxut_jun2010", "luabind_0.9.1",
            "libpng_1.2.32"}
def applicable_logs(b):
    """The ICF logs whose link contains build b: its own, the combined links (with and without the reference builds
    swapped in) and the reference build of the same library."""
    return [b] + (["combined", "combined_ref"] if b in COMBINED else []) + ([REFERENCE[b]] if b in REFERENCE else [])


SYM = re.compile(r'^\s+(?:"(?P<und>.*)" \((?P<dec>\S+)\)|(?P<plain>\S+)) from (?P<org>.+?)\s*$')


def parse_log(path):
    """[[(decorated symbol, origin), ...] per fold group, selected symbol first]."""
    groups, cur, mode = [], None, None
    for ln in open(path, encoding="utf-8", errors="replace"):
        s = ln.rstrip("\n")
        if s.strip() == "Selected symbol:":
            cur = []; groups.append(cur); mode = "sel"; continue
        if s.strip() == "Replaced symbol(s):":
            mode = "rep"; continue
        if cur is not None and mode:
            m = SYM.match(s)
            if m: cur.append((m.group("dec") or m.group("plain"), m.group("org"))); continue
            if not s.strip(): mode = None
    return [g for g in groups if len(g) >= 2]


def main():
    status = {}
    for d in sorted(glob.glob(os.path.join(ICF, "*", "link.txt"))):
        t = open(d, encoding="ascii").read(); lab = os.path.basename(os.path.dirname(d))
        status[lab] = t.strip()
        if "status=ok" not in t: sys.exit(f"build {lab} not ok in its ICF link: {t.strip()} - rerun tools/libicf.ps1")
    logs = {lab: parse_log(os.path.join(ICF, lab, "icf.log")) for lab in status}
    index = {lab: {} for lab in logs}          # build -> symbol -> [group index]
    for lab, gs in logs.items():
        for i, g in enumerate(gs):
            for sym, _ in g: index[lab].setdefault(sym, []).append(i)
    place = {}                                 # compiled symbol -> {game address}
    for lab, mj in BUILD_MATCH.items():
        for q in json.load(open(mj, encoding="utf-8"))["patterns"]:
            if q["status"] in ("unique", "multiple") and q["va"] is not None:
                va = q["va"] if isinstance(q["va"], int) else int(str(q["va"]), 16)
                for n in q["names"]: place.setdefault(n, set()).add(va)
    ctx = S.context(); formal = S._formal_names(ctx)
    committed = {}
    for p in sorted(glob.glob(os.path.join(S.LEDGER, "library_name_log_*_COMMIT.json"))):
        for e in json.load(open(p, encoding="utf-8")).get("entries", []):
            if e.get("result") == "PROMOTED":
                committed[int(e["function_entry"], 16)] = (e.get("proposed_name"), e.get("library"), e.get("symbol"), os.path.basename(p))
    rows, counts = [], {}
    for va, (name, lib, sym, src) in sorted(committed.items()):
        if formal.get(va) != name: continue   # quarantined or renamed since
        b = LABEL_BUILD.get(lib)
        if b is None: sys.exit(f"{va:#x}: library label {lib} has no ICF build mapping")
        applicable = applicable_logs(b)
        hits = []
        for lab in applicable:
            for gi in index.get(lab, {}).get(sym, []):
                g = logs[lab][gi]
                hits.append({"log": lab, "group": [[s, o] for s, o in g]})
        others = sorted({s for h in hits for s, _ in h["group"] if s != sym})
        elsewhere = {t: sorted(f"{a:#x}" for a in place.get(t, ()) if a != va) for t in others}
        at_same = {t: va in place.get(t, ()) for t in others}
        if not hits: res = "NO_FOLD"
        elif not others: res = "SAME_SYMBOL"
        elif all(elsewhere[t] and not at_same[t] for t in others): res = "GAME_SEPARATE"
        else: res = "FOLDED"
        counts[res] = counts.get(res, 0) + 1
        if res != "NO_FOLD":
            rows.append({"function_entry": f"{va:#x}", "name": name, "library": lib, "symbol": sym, "committed_by": src,
                         "result": res, "other_symbols": others, "other_placed_elsewhere": elsewhere,
                         "other_placed_here": at_same, "logs": sorted({h["log"] for h in hits}), "groups": hits})
    out = os.path.join(S.LEDGER, f"icf_fold_report_{S.utc_stamp()}.json")
    rep = {"artifact_type": "icf_fold_report", "script_name": SCRIPT, "run_mode": "READ_ONLY",
           "program_sha256": S.LOCKED_SHA256, "generated_utc": S.utc_stamp(), "icf_builds": status,
           "icf_log_sha256": {lab: hashlib.sha256(open(os.path.join(ICF, lab, "icf.log"), "rb").read()).hexdigest() for lab in status},
           "fold_groups": {lab: len(g) for lab, g in logs.items()}, "counts": counts, "records": rows}
    json.dump(rep, open(out, "w", encoding="utf-8"), indent=1)
    print("fold groups per log:", ", ".join(f"{k} {v}" for k, v in sorted(rep["fold_groups"].items())))
    print("committed library names checked:", sum(counts.values()), counts)
    by = {}
    for r in rows: by.setdefault((r["result"], r["library"]), 0); by[(r["result"], r["library"])] += 1
    for (res, lib), n in sorted(by.items()): print(f"  {res:14} {lib:28} {n}")
    print("report:", out)


if __name__ == "__main__":
    main()
