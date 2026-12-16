"""Export as_native_map.json to a TSV that tools/ghidra/ApplyASNames.java reads.

Columns: address <TAB> namespace (:: separated) <TAB> name <TAB> comment
Rows:
  - one per resolved AS method handler            -> AS::<Class>::<Method>
  - one per class-declaration function            -> AS::<Class>::ClassDecl
  - one per method-registration function          -> AS::<Class>::RegisterMethods
Usage: python -I export_ghidra_names.py [map.json] [out.tsv]
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(PROJ, "as_native_map.json")
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "ghidra", "as_names.tsv")

def ns_for(as_class):
    for prefix in ("com.GameInterface.", "com."):
        if as_class.startswith(prefix):
            as_class = as_class[len(prefix):]
            break
    return "AS::" + "::".join(as_class.split("."))

def clean(s):
    return s.replace("\t", " ").replace("\n", " ")

d = json.load(open(src, encoding="utf-8"))
# Addresses confirmed as method handlers by their registration. A "class decl"
# guess at the same address is wrong (e.g. GetClientTeamInfo builds a Team object
# and so contains the class-name string), so the handler wins.
handlers = {m["handler"] for c in d["classes"] for m in c["methods"] if m["status"] == "resolved"}
rows, seen_fn = [], set()
for c in d["classes"]:
    ns = ns_for(c["as_class"])
    cpp = ", ".join("asc::" + x for x in c["cpp_class"]) or "?"
    for a in c["class_decl_functions"]:
        if a in handlers:
            continue
        rows.append((a, ns, "ClassDecl",
                     f"ActionScriptClassDecl for {c['as_class']} (C++ {cpp}). AS source: game_src/Data/Gui/{c['as_file'].replace(chr(92), '/')}"))
    reg_fns = set()
    for m in c["methods"]:
        if m["status"] != "resolved":
            continue
        if "(on " in (m["pattern"] or ""):
            continue  # alias of XBase onto X: the X row already names this handler
        kind = "static " if m["static"] else ""
        rows.append((m["handler"], ns, m["name"],
                     f"Native handler for AS {kind}{c['as_class']}.{m['name']}{m['as_signature']}. "
                     f"Registered at {m['registration_site']} (pattern {m['pattern']})."))
        if m["registration_function"] and "(on " not in (m["pattern"] or ""):
            reg_fns.add(m["registration_function"])
    for rf in sorted(reg_fns):
        if rf in seen_fn:
            continue
        seen_fn.add(rf)
        rows.append((rf, ns, "RegisterMethods", f"Registers native AS methods of {c['as_class']}"))

# Lua-callable C functions and render callbacks from lua_shader_map.json (tools/lua_shader_map.py)
LUA_MAP = os.path.join(PROJ, "lua_shader_map.json")
if os.path.exists(LUA_MAP):
    lm = json.load(open(LUA_MAP, encoding="utf-8"))
    rows.append((lm["lua_register_function"], "Lua", "luaL_register",
                 "Lua 5.1 luaL_register(L, libname, luaL_Reg*): registers the standard libraries and the Cheetah classes"))
    for cname, c in lm["lua_classes"].items():
        for m in c["methods"]:
            if not m["name"]:
                continue
            rows.append((m["handler"], f"Lua::{cname}", m["name"],
                         f"lua_CFunction for Lua {cname}.{m['name']} (luaL_Reg table {c['table']}, registered at {c['register_site']})"))
    for n, cb in lm["callbacks"].items():
        rows.append((cb["handler"], "Cheetah::Callback", n,
                     f"Post-process render callback '{n}', referenced by name from Data/prog/script/*.lua; "
                     f"registered at {cb['site']} into registry {cb['registry']}"))

os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out, "w", encoding="utf-8", newline="\n") as f:
    f.write("# address\tnamespace\tname\tcomment\n")
    for r in rows:
        f.write("\t".join(clean(str(x)) for x in r) + "\n")
print(f"wrote {len(rows)} rows to {out}")
