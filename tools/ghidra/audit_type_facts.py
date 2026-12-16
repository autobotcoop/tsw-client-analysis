# @runtime PyGhidra
"""Type audit, part 1 (READ_ONLY; the project is opened read-only): export what the Ghidra project holds for the
library types and signatures applied under SOP Rev 1.12/1.13.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\audit_type_facts.py --out <facts.json>

For every library of libsig.SIGS: every data type in /SOP_Phase6/<library> (structures and unions with each member's
offset, length, bitfield flag and canonical type; typedefs with their canonical type; enums with their values; lengths
of all), and the current signature of every function an earlier library-signature COMMIT applied (canonical return
and parameter types, varargs). tools/libaudit.py checks these facts against the compiler and the source.
Canonical types: int<bits>/uint<bits>, float<bits>, void, ptr(..), arr(n,..), func(ret;params[,...]),
struct:/union: + member names (or opaque:<name>), enum; typedefs resolved.
"""
import os, sys, json, glob, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import libsig as G

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.data import (TypeDef, Pointer, Array, Structure, Union, Enum, FunctionDefinition,
                                           AbstractIntegerDataType, AbstractFloatDataType, CharDataType, VoidDataType,
                                           CategoryPath, Composite, BooleanDataType)

    def canon(dt, depth=0):
        if dt is None: return "void"
        if depth > 40: return "?deep"
        if isinstance(dt, TypeDef): return canon(dt.getBaseDataType(), depth + 1)
        if isinstance(dt, Pointer): return f"ptr({canon(dt.getDataType(), depth + 1)})"
        if isinstance(dt, Array): return f"arr({dt.getNumElements()},{canon(dt.getDataType(), depth + 1)})"
        if isinstance(dt, (Structure, Union)):
            kind = "struct" if isinstance(dt, Structure) else "union"
            if dt.isNotYetDefined() or dt.getNumComponents() == 0: return f"{kind}:opaque:{dt.getName()}"
            return f"{kind}:" + ",".join(c.getFieldName() or "?" for c in dt.getComponents())
        if isinstance(dt, Enum): return "enum"
        if isinstance(dt, FunctionDefinition):
            ps = [canon(p.getDataType(), depth + 1) for p in dt.getArguments()]
            if dt.hasVarArgs(): ps.append("...")
            return f"func({canon(dt.getReturnType(), depth + 1)};{','.join(ps)})"
        if isinstance(dt, BooleanDataType): return f"bool{8 * dt.getLength()}"
        if isinstance(dt, CharDataType): return ("int" if dt.isSigned() else "uint") + str(8 * dt.getLength())
        if dt.getClass().getSimpleName() in ("WideCharDataType", "WideChar16DataType"): return f"uint{8 * dt.getLength()}"  # MSVC: unsigned short
        if isinstance(dt, AbstractIntegerDataType): return ("int" if dt.isSigned() else "uint") + str(8 * dt.getLength())
        if isinstance(dt, AbstractFloatDataType): return f"float{8 * dt.getLength()}"
        if isinstance(dt, VoidDataType): return "void"
        return f"?{dt.getClass().getSimpleName()}:{dt.getName()}"

    proj = GhidraProject.openProject(S.LIVE, "TSW", True)
    out = {"artifact_type": "type_audit_facts", "script_name": "tools/ghidra/audit_type_facts.py", "run_mode": "READ_ONLY",
           "generated_utc": S.utc_stamp(), "libraries": {}}
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        out["program_sha256"] = (prog.getExecutableSHA256() or "").lower()
        dtm = prog.getDataTypeManager(); fm = prog.getFunctionManager(); sp = prog.getAddressFactory().getDefaultAddressSpace()
        for lib in G.SIGS:
            root = G.CATEGORY.format(lib=lib)
            types = []
            for dt in dtm.getAllDataTypes():
                cp = dt.getCategoryPath().getPath()
                if not (cp == root or cp.startswith(root + "/")): continue
                rec = {"name": dt.getName(), "category": cp, "length": dt.getLength(), "kind": dt.getClass().getSimpleName()}
                if isinstance(dt, (Structure, Union)):
                    rec["kind"] = "struct" if isinstance(dt, Structure) else "union"
                    rec["defined"] = not (dt.isNotYetDefined() or dt.getNumComponents() == 0)
                    rec["members"] = [{"name": c.getFieldName(), "offset": c.getOffset(), "length": c.getLength(),
                                       "bitfield": c.isBitFieldComponent(), "type": canon(c.getDataType())}
                                      for c in dt.getComponents()] if rec["defined"] else []
                elif isinstance(dt, TypeDef):
                    rec["kind"] = "typedef"; rec["type"] = canon(dt.getBaseDataType())
                elif isinstance(dt, Enum):
                    rec["kind"] = "enum"; rec["values"] = {n: dt.getValue(n) for n in dt.getNames()}
                elif isinstance(dt, FunctionDefinition):
                    rec["kind"] = "funcdef"; rec["type"] = canon(dt)
                else:
                    rec["type"] = canon(dt)
                types.append(rec)
            funcs = []
            for p in glob.glob(os.path.join(S.LEDGER, "lib_signature_log_*_COMMIT.json")):
                log = json.load(open(p, encoding="utf-8"))
                if log["provenance"].get("library") != lib: continue
                for e in log["entries"]:
                    if e.get("result") != "APPLIED": continue
                    f = fm.getFunctionAt(sp.getAddress(int(e["function_entry"], 16)))
                    funcs.append({"function_entry": e["function_entry"], "name": f.getName(),
                                  "return": canon(f.getReturnType()),
                                  "params": [canon(x.getDataType()) for x in f.getParameters()],
                                  "varargs": bool(f.hasVarArgs()), "calling_convention": f.getCallingConventionName(),
                                  "prototype": f.getSignature().getPrototypeString()})
            out["libraries"][lib] = {"category": root, "types": types, "functions": funcs}
        proj.close(prog)
    finally:
        proj.close()
    json.dump(out, open(a.out, "w", encoding="utf-8"), indent=1)
    print({k: (len(v["types"]), len(v["functions"])) for k, v in out["libraries"].items()})
    print("wrote", a.out)


if __name__ == "__main__":
    main()
