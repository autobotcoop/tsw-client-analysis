"""Collect native-facing names from game_src Lua scripts and locate them in the exe.

Categories:
  class    X:create / Manager:getManager      (luabind classes)
  method   obj:method(...)                    (luabind methods)
  callback *_callbacks = { "Name", ... }      (C++ render callbacks by name)
  technique technique = "Name"                (D3DX effect techniques in .fx)
  condition condition = "Name"
  constant  first element of constants/pushconstants/presets rows
Writes lua_names.json and prints, per category, how many names exist in the exe
and how many code references each has.
Usage: python -I lua_names.py <out.json>
"""
import os, re, sys, json, collections
import pefile

SCRIPTS = r"C:\TSW_Analysis\ghidra_work\game_src\Data\prog\script"
EXE = r"C:\TSW_Analysis\ghidra_work\TheSecretWorldDX11.exe"

names = collections.defaultdict(set)   # category -> names
where = collections.defaultdict(set)   # name -> lua files
for fn in os.listdir(SCRIPTS):
    if not fn.endswith(".lua"):
        continue
    src = open(os.path.join(SCRIPTS, fn), encoding="latin-1").read()
    src_nc = re.sub(r"--[^\n]*", "", src)   # drop comments
    def add(cat, n):
        names[cat].add(n); where[n].add(fn)
    for m in re.finditer(r"\b([A-Z]\w+):(create|getManager)\b", src_nc):
        add("class", m.group(1))
    for m in re.finditer(r"\b\w+:([a-z]\w+)\s*\(", src_nc):
        add("method", m.group(1))
    for m in re.finditer(r"\w*_callbacks\s*=\s*\{([^}]*)\}", src_nc):
        for s in re.findall(r'"(\w+)"', m.group(1)):
            add("callback", s)
    for m in re.finditer(r'\btechnique\s*=\s*"(\w+)"', src_nc):
        add("technique", m.group(1))
    for m in re.finditer(r'\bcondition\s*=\s*"(\w+)"', src_nc):
        add("condition", m.group(1))
    for m in re.finditer(r'\b(?:constants|pushconstants|defaultconstants)\s*=\s*\{(.*?)\n\s*\}', src_nc, re.S):
        for s in re.findall(r'\{\s*"(\w+)"', m.group(1)):
            add("constant", s)

pe = pefile.PE(EXE, fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize

def locate(n):
    strs, refs = [], []
    needle = n.encode() + b"\0"
    o = img.find(needle)
    while o != -1:
        if img[o-1] == 0:
            strs.append(B + o)
        o = img.find(needle, o + 1)
    for a in strs:
        k = a.to_bytes(4, "little")
        r = img.find(k, t0, t1)
        while r != -1:
            refs.append(B + r)
            r = img.find(k, r + 1, t1)
    return strs, refs

out = {}
for cat in ["class", "method", "callback", "technique", "condition", "constant"]:
    present = 0
    for n in sorted(names[cat]):
        strs, refs = locate(n)
        out.setdefault(cat, {})[n] = {"strings": [hex(a) for a in strs], "code_refs": [hex(r) for r in refs],
                                      "lua_files": sorted(where[n])}
        present += bool(strs)
    print(f"{cat:10} names {len(names[cat]):4}  in exe {present:4}  with code refs "
          f"{sum(1 for v in out[cat].values() if v['code_refs']):4}")
json.dump(out, open(sys.argv[1], "w"), indent=1)
