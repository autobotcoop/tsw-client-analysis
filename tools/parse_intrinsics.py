"""Parse all `intrinsic class` declarations under game_src into JSON:
{fqcn: {"file":..., "functions":[{name,static,params,ret}], "vars":[{name,static,type}]}}"""
import os, re, json, sys

ROOT = r"C:\TSW_Analysis\ghidra_work\game_src\Data\Gui"
OUT = sys.argv[1]

CLS = re.compile(r"intrinsic\s+class\s+([\w.]+)(?:\s+extends\s+([\w.]+))?")
FN = re.compile(r"^\s*(?:public\s+|private\s+)?(static\s+)?(?:public\s+|private\s+)?function\s+(\w+)\s*\(([^)]*)\)\s*(?::\s*([\w.]+))?", re.M)
VAR = re.compile(r"^\s*(?:public\s+|private\s+)?(static\s+)?(?:public\s+|private\s+)?var\s+(\w+)\s*(?::\s*([\w.]+))?", re.M)

result = {}
for dp, _, fs in os.walk(ROOT):
    for fn in fs:
        if not fn.endswith(".as"):
            continue
        path = os.path.join(dp, fn)
        txt = open(path, encoding="utf-8", errors="replace").read()
        txt_nc = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        txt_nc = re.sub(r"//[^\n]*", "", txt_nc)
        m = CLS.search(txt_nc)
        if not m:
            continue
        result[m.group(1)] = {
            "file": os.path.relpath(path, ROOT),
            "extends": m.group(2),
            "functions": [{"name": f[1], "static": bool(f[0]), "params": f[2].strip(), "ret": f[3] or ""}
                          for f in FN.findall(txt_nc)],
            "vars": [{"name": v[1], "static": bool(v[0]), "type": v[2] or ""} for v in VAR.findall(txt_nc)],
        }

json.dump(result, open(OUT, "w"), indent=1)
nf = sum(len(c["functions"]) for c in result.values())
nv = sum(len(c["vars"]) for c in result.values())
print(f"intrinsic classes: {len(result)}  functions: {nf}  vars/signals: {nv}")
