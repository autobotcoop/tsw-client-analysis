"""Differential verification: compile reconstructed C++ and compare each function with the exe (read-only).

  tools\\.venv\\Scripts\\python.exe -I tools\\compare_compile.py src\\Main.cpp [src\\Input.cpp ...]
      [--fn "Name=0xADDR" ...] [--flags "/O2 /Oy-"] [--show NAME]

Function mapping: a comment `// 0x<address>` on the line(s) right before a function definition maps that function to
the exe address (the convention used in src/); `--fn Name=0xADDR` adds or overrides a mapping (Name = the undecorated
name the compiler prints next to PROC, e.g. `WindowsPlatform_c::Run`).
Compiler: the portable VC++ 2010 SP1 in C:\\Tools\\vc2010 with the game-code flags from BUILD_FLAGS.md
(`/c /O2 /Oy- /GS /arch:SSE2 /EHa /MT`, no /GL so that a listing is produced); machine code comes from the /FAc listing.

Per function:
  exact       the bytes are identical
  normalized  identical after normalization: call/jmp targets, absolute addresses and immediates that are addresses
              (object files carry 0 + a relocation, the exe the linked value) become placeholders
  similarity  difflib ratio over the normalized instruction sequences (1.0 = same instructions in the same order)
  logic       the same ratio after also abstracting stack-slot operands ([ebp - x] / [esp + y] -> [<stack>]) and
              dropping frame setup/teardown and esp adjustments: how close the logic is when the frame layout differs
              (e.g. an LTCG-aligned frame); always reported next to, never instead of, the strict values
LTCG (inlining across files, custom register conventions) and simplifications in the reconstruction lower the
similarity; that is expected and reported, not hidden. Writes C:\\TSW_Analysis\\Ledger\\compare_<UTC>.json.

--ltcg: instead of a listing, build a small LTCG harness and compare the LINKED code: the sources and each
--gl-support file are compiled with /GL, each --support file without /GL (globals, so LTCG cannot fold tests on them,
and stubs of functions the exe calls with a plain convention), plus a generated file of --users synthetic users of
the std stream helpers (the game calls the std::ostringstream constructor from ~3,200 sites; with few users LTCG
inlines helpers the exe calls out of line). Linked /LTCG /OPT:NOREF; functions are found through the map file by
their decorated-name prefix. The reconstructed functions must be address-taken in a --gl-support file (the
originals are, through vtables; LTCG compiles unreferenced functions differently). recon/harness/ holds the support
files. The --users count is a property of the harness, not of the reconstruction, and is reported with the results.
"""
import os, re, sys, json, difflib, argparse, subprocess, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra"))
import sop_gates as S

VS, SDK = r"C:\Tools\vc2010\VS10", r"C:\Tools\vc2010\SDK71"
FLAGS = "/O2 /Oy- /GS /arch:SSE2 /EHa /MT"
ENV = dict(os.environ, PATH=rf"{VS}\VC\bin;{VS}\Common7\IDE;" + os.environ["PATH"],
           INCLUDE=rf"{VS}\VC\include;{SDK}\Include;C:\Tools\vc2010\shim",   # shim: empty ammintrin.h (KB2519277 omits it)
           LIB=rf"{VS}\VC\lib;{SDK}\Lib")


def annotated(src):
    """{function name as written in the definition: address} from `// 0x...` comments before definitions."""
    lines = open(src, encoding="utf-8", errors="replace").read().splitlines()
    out, pending = {}, None
    for line in lines:
        m = re.match(r"\s*//\s*(0x[0-9a-fA-F]{6,8})\b", line)
        if m: pending = int(m.group(1), 16); continue
        if pending is not None:
            d = re.match(r"\s*(?:static\s+|inline\s+|virtual\s+)*[\w:<>\*&\s]+?\b([\w:~]+)\s*\([^;]*$", line)
            if d and not line.strip().startswith(("return", "if", "for", "while")):
                out[d.group(1)] = pending; pending = None
            elif line.strip() and not line.strip().startswith("//"):
                pending = None
    return out


RELOC_TEXT = re.compile(r"OFFSET|\?|__imp_|\$SG|\b_[A-Za-z]\w*\b(?!\$)|DWORD PTR ___")


def listing_functions(cod):
    """{undecorated name: (bytes, set of byte offsets of instructions that carry a relocation)} from a /FAc listing.
    Long instructions continue on a tab-indented line; an instruction whose source text names a symbol (OFFSET,
    a decorated name, __imp_, a string literal $SG) carries a relocation (its address bytes are 0 in the object)."""
    out, cur, relocs, last = {}, None, {}, 0
    for line in open(cod, encoding="latin-1"):
        m = re.match(r"(\S+)\s+PROC\b.*?;\s*(.+?)\s*(?:,\s*COMDAT)?\s*$", line)
        if m: cur = m.group(2); out[cur] = b""; relocs[cur] = set(); continue
        if cur and re.match(r"\S+\s+ENDP\b", line): cur = None; continue
        if cur:
            m = re.match(r"  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(.*)$", line)
            if m:
                last = int(m.group(1), 16); text = m.group(3)
                if RELOC_TEXT.search(text.split(";")[0]) and not re.search(r"\b(?:_this|_[a-z]\w*)\$", text):
                    relocs[cur].add(int(m.group(1), 16))
                out[cur] += bytes.fromhex(m.group(2).replace(" ", "")); continue
            m = re.match(r"\t((?:[0-9a-f]{2} ?)+)(\t.*)?$", line)
            if m:
                out[cur] += bytes.fromhex(m.group(1).replace(" ", ""))
                if m.group(2) and RELOC_TEXT.search(m.group(2).split(";")[0]):
                    relocs[cur].add(last)
    return {k: (v, relocs[k]) for k, v in out.items()}


def normalize(md, code, base, relocs=()):
    """Instruction strings with relocatable values replaced by placeholders. relocs: offsets (from the start of the
    code) of instructions that carry a relocation in an object file; their 0 address values become <abs>."""
    out = []
    for i in md.disasm(code, base):
        op = i.op_str
        if i.address - base in relocs and i.mnemonic not in ("call", "jmp"):
            op = re.sub(r"\[0\]", "[0x10000000]", op)                     # absolute memory operand
            op = re.sub(r"(\[e[a-z]{2}(?:\*\d)?) \+ 0\]", r"\1 + 0x10000000]", op)
            op = re.sub(r"(?<![\w+\-*\[])\b0$", "0x10000000", op)        # immediate 0 = address of a symbol
        if i.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", op):
            t = int(op, 16)
            op = "<target>" if i.mnemonic == "call" or not (base <= t < base + len(code)) else f"+{t - base:#x}"
        elif i.mnemonic.startswith("j") and re.fullmatch(r"0x[0-9a-f]+", op):
            op = f"+{int(op, 16) - base:#x}"                              # branch inside the function: keep offset
        op = re.sub(r"\[0x[0-9a-f]+\]", "[<abs>]", op)
        op = re.sub(r"(?<![\w+\-*])0x[0-9a-f]{5,8}\b", "<abs>", op)        # immediates that look like addresses
        op = re.sub(r"\[(e[a-z]{2}(?:\*\d)?) \+ 0x[0-9a-f]{5,8}\]", r"[\1 + <abs>]", op)
        out.append(f"{i.mnemonic} {op}".strip())
    return out


def compare(ctx, src, name, addr, have, have_base, have_relocs, show):
    """Print and return the comparison of compiled code `have` (at `have_base`) with the exe function at `addr`."""
    img, B, md = ctx["img"], ctx["B"], ctx["md"]
    rs = sorted(ctx["body"].get(addr, []))
    want = b"".join(bytes(img[s - B:e - B + 1]) for s, e in rs)
    nh, nw = normalize(md, have, have_base, have_relocs), normalize(md, want, rs[0][0] if rs else addr)
    sim = difflib.SequenceMatcher(None, nh, nw, autojunk=False).ratio()
    coarse = lambda seq: [re.sub(r"\[e[sb]p(?: [+-] [^\]]+)?\]", "[<stack>]", x) for x in seq]
    frame = {"push ebp", "mov ebp, esp", "pop ebp", "mov esp, ebp", "and esp, <abs>", "xor eax, ebp", "xor eax, esp",
             "xor ecx, ebp", "xor ecx, esp"}
    ch = [x for x in coarse(nh) if x not in frame and not x.startswith(("sub esp", "add esp"))]
    cw = [x for x in coarse(nw) if x not in frame and not x.startswith(("sub esp", "add esp"))]
    sim_logic = difflib.SequenceMatcher(None, ch, cw, autojunk=False).ratio()
    status = "exact" if have == want else "normalized" if nh == nw else f"similar {sim:.2f}"
    print(f"   {name[:40]:40s} {addr:#010x}  {status:16s} logic {sim_logic:.2f}  ({len(nh)} vs {len(nw)} instructions, {len(have)} vs {len(want)} bytes)")
    if any(s in name for s in show):
        for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, nh, nw, autojunk=False).get_opcodes():
            if op != "equal":
                print(f"      {op}: compiled {nh[i1:i2][:4]} | exe {nw[j1:j2][:4]}")
    return {"source": os.path.basename(src), "function": name, "address": f"{addr:#x}", "status": status,
            "similarity": round(sim, 3), "logic_similarity": round(sim_logic, 3), "instructions": [len(nh), len(nw)],
            "bytes": [len(have), len(want)]}


USERS_CPP = r"""// generated by tools/compare_compile.py --ltcg: synthetic users of the std stream helpers. The game calls the
// std::ostringstream constructor from ~3,200 sites; with few users LTCG inlines helpers that the exe calls out of line.
#include <sstream>
#include "harness.h"
template<int N> __declspec(noinline) void user() { std::ostringstream o; o << "x" << (unsigned)g_isink << std::endl; g_sink = o.str().c_str(); }
#define U1(n) &user<(n)>,
#define U10(n) U1((n)*10) U1((n)*10+1) U1((n)*10+2) U1((n)*10+3) U1((n)*10+4) U1((n)*10+5) U1((n)*10+6) U1((n)*10+7) U1((n)*10+8) U1((n)*10+9)
#define U100(n) U10((n)*10) U10((n)*10+1) U10((n)*10+2) U10((n)*10+3) U10((n)*10+4) U10((n)*10+5) U10((n)*10+6) U10((n)*10+7) U10((n)*10+8) U10((n)*10+9)
#define U1000(n) U100((n)*10) U100((n)*10+1) U100((n)*10+2) U100((n)*10+3) U100((n)*10+4) U100((n)*10+5) U100((n)*10+6) U100((n)*10+7) U100((n)*10+8) U100((n)*10+9)
typedef void (*U)();
U volatile users[] = { %s 0 };
int main() { users[g_isink %% %d](); return 0; }
"""


def ltcg_build(a, tmp):
    """Compile the sources and --gl-support files with /GL, the --support files without it, plus the generated users
    file; link with /LTCG. Returns (image bytes, image base, [(va, decorated name)]) of the linked harness."""
    import pefile
    harness = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "recon", "harness")
    users = os.path.join(tmp, "users.cpp")
    open(users, "w").write(USERS_CPP % (" ".join(f"U1000({k})" for k in range(a.users // 1000)), a.users // 1000 * 1000))
    gl = [os.path.abspath(s) for s in a.sources + a.gl_support] + [users]
    inc = " ".join(f'/I"{d}"' for d in sorted({os.path.dirname(s) for s in gl[:-1]} | {os.path.abspath(harness)}))
    steps = [f'cl /nologo /c {a.flags} /GL {inc} ' + " ".join(f'"{s}"' for s in gl)]
    if a.support:
        steps.append(f'cl /nologo /c {a.flags} {inc} ' + " ".join(f'"{os.path.abspath(s)}"' for s in a.support))
    objs = " ".join(os.path.splitext(os.path.basename(s))[0] + ".obj" for s in gl + a.support)
    steps.append(f"link /nologo /LTCG /OPT:NOREF /OPT:ICF /DEBUG /LARGEADDRESSAWARE /NXCOMPAT /DYNAMICBASE:NO "
                 f"/SAFESEH:NO /MAP:harness.map /OUT:harness.exe {objs}")
    for cmd in steps:
        r = subprocess.run(cmd, env=ENV, capture_output=True, text=True, shell=True, cwd=tmp)
        if r.returncode:
            errs = [l.strip()[:200] for l in r.stdout.splitlines() if " error " in l or "LNK" in l][:8]
            raise SystemExit("harness build FAILED:\n   " + "\n   ".join(errs))
    pe = pefile.PE(os.path.join(tmp, "harness.exe"))
    syms = []
    for line in open(os.path.join(tmp, "harness.map")):
        m = re.match(r"\s*0001:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{8})\s", line)
        if m: syms.append((int(m.group(2), 16), m.group(1)))
    return bytes(pe.get_memory_mapped_image()), pe.OPTIONAL_HEADER.ImageBase, sorted(syms)


def decorated_prefix(name):
    """MSVC decorated-name prefix of a (non-template, non-operator) function: A::B::f -> ?f@B@A@@."""
    parts = name.split("::")
    return "?" + "@".join(reversed(parts)) + "@@"


def main_ltcg(a, ctx):
    mapping = {}
    for src in a.sources: mapping.update({n: (src, v) for n, v in annotated(os.path.abspath(src)).items()})
    for x in a.fn:
        n, v = x.split("="); mapping[n] = (a.sources[0], int(v, 16))
    tmp = tempfile.mkdtemp(prefix="cmp_ltcg_")
    himg, hB, syms = ltcg_build(a, tmp)
    print(f"== LTCG harness: {len(a.sources)} source(s), {len(a.gl_support)} /GL support, {len(a.support)} plain support, "
          f"{a.users} synthetic stream users; {len(mapping)} mapped")
    results = []
    for name, (src, addr) in sorted(mapping.items(), key=lambda kv: kv[1][1]):
        pre = decorated_prefix(name)
        hit = [k for k, (va, d) in enumerate(syms) if d.startswith(pre)]
        if len(hit) != 1:
            print(f"   {name[:40]:40s} {addr:#010x}  {'not in the harness' if not hit else 'ambiguous in the map'}")
            results.append({"source": os.path.basename(src), "function": name, "address": f"{addr:#x}",
                            "status": "not in harness" if not hit else "ambiguous"}); continue
        va, end = syms[hit[0]][0], syms[hit[0] + 1][0] if hit[0] + 1 < len(syms) else None
        code = bytes(himg[va - hB:(end - hB) if end else va - hB + 0x4000]).rstrip(b"\xcc")
        results.append(compare(ctx, src, name, addr, code, va, (), a.show))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sources", nargs="+"); ap.add_argument("--fn", action="append", default=[])
    ap.add_argument("--flags", default=FLAGS); ap.add_argument("--show", action="append", default=[])
    ap.add_argument("--ltcg", action="store_true", help="build an LTCG harness (/GL + /LTCG) and compare the linked code")
    ap.add_argument("--gl-support", action="append", default=[], help="--ltcg: extra source compiled with /GL")
    ap.add_argument("--support", action="append", default=[], help="--ltcg: extra source compiled without /GL")
    ap.add_argument("--users", type=int, default=20000, help="--ltcg: synthetic std stream users (multiple of 1000)")
    a = ap.parse_args()
    ctx = S.context(); img, B, md = ctx["img"], ctx["B"], ctx["md"]
    if a.ltcg:
        results = main_ltcg(a, ctx)
        out = os.path.join(S.LEDGER, f"compare_{S.utc_stamp()}.json")
        json.dump({"artifact_type": "compile_compare", "mode": "ltcg_harness", "flags": a.flags + " /GL; link /LTCG",
                   "compiler": "cl 16.00.40219.01 (C:\\Tools\\vc2010\\VS10)", "gl_support": a.gl_support,
                   "support": a.support, "synthetic_stream_users": a.users, "results": results},
                  open(out, "w", encoding="utf-8"), indent=1)
        print(f"report: {out}")
        return
    results = []
    for src in a.sources:
        src = os.path.abspath(src)
        tmp = tempfile.mkdtemp(prefix="cmp_")
        cod = os.path.join(tmp, "out.cod")
        r = subprocess.run(f'cl /nologo /c {a.flags} /FAc /Fa"{cod}" /Fo"{tmp}\\out.obj" /I"{os.path.dirname(src)}" "{src}"',
                           env=ENV, capture_output=True, text=True, shell=True, cwd=tmp)
        if r.returncode:
            errs = [l for l in r.stdout.splitlines() if " error " in l][:8]
            print(f"== {os.path.basename(src)}: compile FAILED ({len([l for l in r.stdout.splitlines() if ' error ' in l])} errors)")
            for l in errs: print("   ", l.strip()[:200])
            results.append({"source": os.path.basename(src), "compiled": False, "errors": errs}); continue
        funcs = listing_functions(cod)
        mapping = annotated(src)
        for x in a.fn:
            n, v = x.split("="); mapping[n] = int(v, 16)
        print(f"== {os.path.basename(src)}: compiled; {len(funcs)} functions in the listing; {len(mapping)} mapped")
        for name, addr in sorted(mapping.items(), key=lambda kv: kv[1]):
            cands = [k for k in funcs if k == name or k.endswith("::" + name) or k.split("(")[0] == name]
            if not cands:
                print(f"   {name:40s} {addr:#010x}  not in the listing (inlined or not compiled)")
                results.append({"source": os.path.basename(src), "function": name, "address": f"{addr:#x}", "status": "not in listing"})
                continue
            have, have_relocs = funcs[cands[0]]
            results.append(compare(ctx, src, cands[0], addr, have, 0x10000000, have_relocs, a.show))
    out = os.path.join(S.LEDGER, f"compare_{S.utc_stamp()}.json")
    json.dump({"artifact_type": "compile_compare", "flags": a.flags, "compiler": "cl 16.00.40219.01 (C:\\Tools\\vc2010\\VS10)",
               "results": results}, open(out, "w", encoding="utf-8"), indent=1)
    print(f"report: {out}")


if __name__ == "__main__":
    main()
