"""Map the Lua post-process scripts and shader files in game_src/Data/prog onto the exe.

1. Lua classes: every call to the luaL_register-style function used for the
   Cheetah classes (found from the "RenderObjectList" registration site):
       68 <luaL_Reg*>  68 <"ClassName">  56  e8 <register>
   Each luaL_Reg table is {const char* name, lua_CFunction fn} pairs ending in {0,0}.
2. Render callbacks: static initializers of the form
       68 <fn> 68 <registry> b8 <"Name"> e8 <register_cb>
   (found from the "Color_bcg_Init_CallBack" site).
3. Shaders: technique names and constant names declared in .fx/.fxh/.psh/.vsh/...
   files, joined with what the Lua scripts use and what the exe references.
Writes lua_shader_map.json and LUA_SHADER_MAP.md in the project folder.
Usage: python -I lua_shader_map.py <lua_names.json from tools/lua_names.py>
"""
import os, re, sys, json, collections
import pefile

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROG = os.path.join(PROJ, "game_src", "Data", "prog")
SCRIPTS = os.path.join(PROG, "script")
EXE = os.path.join(PROJ, "TheSecretWorldDX11.exe")
lua_names = json.load(open(sys.argv[1]))

pe = pefile.PE(EXE, fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize

def u32(o): return int.from_bytes(img[o:o+4], "little")
def cstr(va):
    o = va - B
    if not (0 <= o < len(img)): return None
    e = img.find(b"\0", o, o + 256)
    try: return img[o:e].decode("ascii") if e > o else None
    except UnicodeDecodeError: return None
def call_target(o):  # o = offset of E8
    return B + o + 5 + int.from_bytes(img[o+1:o+5], "little", signed=True)

# ---------------- 1. Lua class tables ---------------------------------------
ref = int(lua_names["class"]["RenderObjectList"]["code_refs"][0], 16) - B   # points at name imm32
assert img[ref-1] == 0x68 and img[ref-6] == 0x68
call_o = next(o for o in range(ref + 4, ref + 12) if img[o] == 0xE8)
LUA_REGISTER = call_target(call_o)

lua_classes = {}
for o in range(t0, t1 - 16):
    if img[o] != 0x68 or img[o+5] != 0x68:
        continue
    q = next((x for x in range(o + 10, o + 13) if img[x] == 0xE8), None)
    if q is None or call_target(q) != LUA_REGISTER:
        continue
    tbl, name = u32(o + 1), cstr(u32(o + 6))
    if not name:
        continue
    methods = []
    t = tbl - B
    while 0 <= t < len(img) - 8:
        np, fp = u32(t), u32(t + 4)
        if np == 0 and fp == 0:
            break
        methods.append({"name": cstr(np), "handler": hex(fp)})
        t += 8
    lua_classes.setdefault(name, {"register_site": hex(B + o), "table": hex(tbl), "methods": methods})

# ---------------- 2. render callbacks ---------------------------------------
cref = int(lua_names["callback"]["Color_bcg_Init_CallBack"]["code_refs"][0], 16) - B  # imm32 of mov eax
assert img[cref-1] == 0xB8
CB_REGISTER = call_target(cref + 4)
CB_REGISTRY = u32(cref - 5)
callbacks = {}
for o in range(t0, t1 - 20):
    if img[o] == 0x68 and img[o+5] == 0x68 and img[o+10] == 0xB8 and img[o+15] == 0xE8:
        if call_target(o + 15) == CB_REGISTER:
            n = cstr(u32(o + 11))
            if n:
                callbacks[n] = {"handler": hex(u32(o + 1)), "registry": hex(u32(o + 6)), "site": hex(B + o)}

# ---------------- 3. shaders -------------------------------------------------
SHADER_EXT = (".fx", ".fxh", ".psh", ".vsh", ".gsh", ".hsh", ".dsh", ".inc")
techniques, constants = {}, collections.defaultdict(set)
# plain `technique10 Name` plus the PPF_Common.fxh macro form `PP_TECHNIQUE(Name, vs, ps)`
TECH = re.compile(r"\btechnique(?:10|11)?\s+(\w+)|\bPP_TECHNIQUE\w*\s*\(\s*(\w+)")
# PPF macro-declared constants: SHOW_IN_TOOLS(TARGET_EFFECT(x), FLOAT_EXPOSED, name, ...), COMPACT_FLOAT(name)
CONST_MACRO = re.compile(r"\bSHOW_IN_TOOLS\s*\(\s*\w+\s*\([^)]*\)\s*,\s*\w+\s*,\s*(\w+)|\bCOMPACT_\w+\s*\(\s*(\w+)\s*\)")
CONST = re.compile(r"^\s*(?:uniform\s+|static\s+|shared\s+|extern\s+)*(?:float|half|int|bool|uint)[1-4]?(?:x[1-4])?\s+(\w+)\s*(?:\[[^\]]*\])?\s*(?::\s*register\s*\([^)]*\))?\s*(?:=[^;]*)?;", re.M)
for dp, _, fs in os.walk(PROG):
    for fn in fs:
        if fn.lower().endswith(SHADER_EXT):
            txt = open(os.path.join(dp, fn), encoding="latin-1").read()
            rel = os.path.relpath(os.path.join(dp, fn), PROG).replace("\\", "/")
            for a, b in TECH.findall(txt):
                t = a or b
                if t and t != "_name":
                    techniques.setdefault(t, set()).add(rel)
            for c in CONST.findall(txt):
                constants[c].add(rel)
            for a, b in CONST_MACRO.findall(txt):
                constants[a or b].add(rel)

def in_exe(n):
    return bool(lua_names.get("constant", {}).get(n, {}).get("strings")) or img.find(n.encode() + b"\0") != -1

# shader file names referenced by the exe
shader_files = sorted({os.path.splitext(f)[0] for dp, _, fs in os.walk(PROG) for f in fs if f.lower().endswith(SHADER_EXT)})
files_in_exe = {}
for base in shader_files:
    for cand in (base, base + ".psh", base + ".vsh", base + ".fx"):
        o = img.find(cand.encode() + b"\0")
        if o != -1 and img[o-1] in (0, ord("/"), ord("\\")):
            files_in_exe.setdefault(base, []).append(hex(B + o))

# ---------------- 4. shader objects from shaders*.xml -----------------------
# The exe asks for shaders by ShaderObject name; files and flags come from XML.
import bisect, xml.etree.ElementTree as ET
idx = json.load(open(os.path.join(PROJ, "decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
fr = sorted((int(f["address"], 16), max(int(r["end"], 16) for r in f["body"]["ranges"]))
            for f in idx if f["address"].startswith("0x") and (f.get("body") or {}).get("ranges"))
fstarts = [a for a, _ in fr]
def containing(va):
    i = bisect.bisect_right(fstarts, va) - 1
    return hex(fr[i][0]) if i >= 0 and fr[i][0] <= va <= fr[i][1] else None

def code_refs(name):
    """Functions whose code contains an imm32 pointing at the NUL-terminated string `name`."""
    out = set()
    needle = name.encode() + b"\0"
    o = img.find(needle)
    while o != -1:
        if img[o-1] == 0:
            k = (B + o).to_bytes(4, "little")
            r = img.find(k, t0, t1)
            while r != -1:
                f = containing(B + r)
                if f: out.add(f)
                r = img.find(k, r + 1, t1)
        o = img.find(needle, o + 1)
    return sorted(out)

shader_objects = {}
for xf in ("shaders.xml", "shaders.dx11.xml", "shaders.dx9.xml"):
    root = ET.parse(os.path.join(PROG, xf)).getroot()
    for so in root.iter("ShaderObject"):
        get = lambda tag: (so.find(tag).get("Value") if so.find(tag) is not None else None)
        name = get("Name")
        if not name:
            continue
        e = shader_objects.setdefault(name, {"xml": [], "files": {}, "key_type": None, "flags": set()})
        e["xml"].append(xf)
        for st in ("VS", "HS", "DS", "GS", "PS"):
            v = get(st + "File")
            if v: e["files"][st] = v
        e["key_type"] = e["key_type"] or get("KeyType")
        for st in ("VS", "HS", "DS", "GS", "PS"):
            v = get(st + "Flags")
            if v: e["flags"].update(x.lstrip("#") for x in v.split())
all_flags = sorted({f for e in shader_objects.values() for f in e["flags"]})
flag_refs = {f: code_refs(f) for f in all_flags}
for name, e in shader_objects.items():
    e["code_refs"] = code_refs(name)
    e["key_type_refs"] = code_refs(e["key_type"]) if e["key_type"] else []
    e["flags"] = sorted(e["flags"])

# ---------------- join with script usage ------------------------------------
used_methods = set(lua_names["method"]); used_cbs = set(lua_names["callback"])
used_techs = set(lua_names["technique"]); used_consts = set(lua_names["constant"])
result = {
    "lua_register_function": hex(LUA_REGISTER), "callback_register_function": hex(CB_REGISTER),
    "callback_registry_object": hex(CB_REGISTRY),
    "lua_classes": lua_classes, "callbacks": callbacks,
    "scripts_unresolved_methods": sorted(used_methods - {m["name"] for c in lua_classes.values() for m in c["methods"]}),
    "scripts_unresolved_callbacks": sorted(used_cbs - set(callbacks)),
    "techniques": {t: {"files": sorted(f), "used_by_lua": t in used_techs} for t, f in sorted(techniques.items())},
    "scripts_techniques_not_in_shaders": sorted(used_techs - set(techniques) - set(shader_objects)),
    "constants_used_by_lua": {c: {"shader_files": sorted(constants.get(c, [])), "in_exe": in_exe(c)} for c in sorted(used_consts)},
    "shader_files_named_in_exe": files_in_exe,
    "shader_objects": shader_objects,
    "shader_flag_refs": flag_refs,
}
json.dump(result, open(os.path.join(PROJ, "lua_shader_map.json"), "w"), indent=1)

# ---------------- markdown ----------------------------------------------------
L = ["# Lua scripts and shaders ↔ native map\n",
     "Generated by `tools/lua_names.py` + `tools/lua_shader_map.py` from `game_src/Data/prog` and the exe.\n",
     f"- Lua class registration: `luaL_register`-style function `{hex(LUA_REGISTER)}`; tables are `{{name, lua_CFunction}}` pairs.",
     f"- Render callbacks: registered by static initializers calling `{hex(CB_REGISTER)}` on registry `{hex(CB_REGISTRY)}`.\n",
     f"**Lua classes:** {len(lua_classes)}, **methods:** {sum(len(c['methods']) for c in lua_classes.values())}. "
     f"**Render callbacks in exe:** {len(callbacks)}. **Techniques in shader files:** {len(techniques)}. "
     f"**Shader files named in exe:** {len(files_in_exe)} of {len(shader_files)}.\n"]
L.append("## Lua classes\n")
for cname, c in sorted(lua_classes.items()):
    L.append(f"### {cname}\nRegistered at `{c['register_site']}`, table `{c['table']}`.\n")
    L.append("| Method | Handler | Used by shipped scripts |\n|---|---|---|")
    for m in c["methods"]:
        L.append(f"| `{m['name']}` | `{m['handler']}` | {'yes' if m['name'] in used_methods else ''} |")
    L.append("")
L.append("## Render callbacks\n\n| Callback | Handler | Used by shipped scripts |\n|---|---|---|")
for n, c in sorted(callbacks.items()):
    L.append(f"| `{n}` | `{c['handler']}` | {'yes' if n in used_cbs else ''} |")
L.append(f"\nCallbacks named in scripts but absent from the exe (stale scripts): "
         + (", ".join(f"`{x}`" for x in result["scripts_unresolved_callbacks"]) or "none") + "\n")
L.append("## Techniques used by the scripts\n\n"
         "A script technique is either a D3DX `.fx` technique or a ShaderObject name from `shaders*.xml`.\n\n"
         "| Technique | Defined in |\n|---|---|")
for t in sorted(used_techs):
    where_ = [f"`{f}`" for f in sorted(techniques.get(t, []))]
    if t in shader_objects:
        where_.append("ShaderObject (" + ", ".join(f"`{v}`" for v in shader_objects[t]["files"].values()) + ")")
    L.append(f"| `{t}` | {', '.join(where_) or '**not in shipped shader files** (likely packed in RDB, or a stale script)'} |")
L.append("\n## Constants set by the scripts\n\n| Constant | Declared in | Name also in exe |\n|---|---|---|")
for c in sorted(used_consts):
    v = result["constants_used_by_lua"][c]
    L.append(f"| `{c}` | {', '.join('`'+f+'`' for f in v['shader_files']) or '—'} | {'yes' if v['in_exe'] else ''} |")
L.append("\n## Shader objects (`Data/prog/shaders*.xml`)\n")
L.append("The exe requests shaders by ShaderObject name; the XML maps each name to its HLSL files. "
         "\"Referenced by\" lists the functions whose code points at the name string.\n")
L.append("| Shader object | Files | KeyType (C++ flags struct) | Referenced by |\n|---|---|---|---|")
for name, e in sorted(shader_objects.items()):
    files = ", ".join(f"`{v}`" for v in e["files"].values())
    refs = ", ".join(f"`{r}`" for r in e["code_refs"][:6]) + (" …" if len(e["code_refs"]) > 6 else "")
    L.append(f"| `{name}` | {files} | {('`'+e['key_type']+'`') if e['key_type'] else ''} | {refs or '—'} |")
n_ref_flags = sum(1 for v in flag_refs.values() if v)
L.append(f"\n**Shader flags:** {len(all_flags)} distinct; {n_ref_flags} are named in exe code "
         "(the C++ side sets them by name). See `lua_shader_map.json` → `shader_flag_refs`.\n")
open(os.path.join(PROJ, "LUA_SHADER_MAP.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")
print(f"shader objects: {len(shader_objects)}; referenced from code: "
      f"{sum(1 for e in shader_objects.values() if e['code_refs'])}; flags {len(all_flags)}, named in code {n_ref_flags}")

print(f"lua register fn {hex(LUA_REGISTER)}; classes {len(lua_classes)}: "
      f"{ {k: len(v['methods']) for k, v in lua_classes.items()} }")
print(f"callbacks in exe: {len(callbacks)}  script callbacks unresolved: {len(result['scripts_unresolved_callbacks'])}")
print(f"script methods unresolved: {result['scripts_unresolved_methods']}")
print(f"techniques in shaders: {len(techniques)}; script techniques not in shaders: {result['scripts_techniques_not_in_shaders']}")
print(f"shader files named in exe: {len(files_in_exe)} / {len(shader_files)}")
