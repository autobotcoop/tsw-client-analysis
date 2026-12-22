"""Library-match names (READ_ONLY helper): turn a compiled library symbol into the name applied in Ghidra.

C symbols lose their compiler decoration (cdecl '_name' -> 'name', stdcall '_name@N' -> 'name', fastcall '@name@N' ->
'name'). C++ symbols are demangled with Microsoft's own undname (VC++ 2010 SP1 kit): flag 0x1000 (name only) gives the
qualified name, e.g. ?Skip@CodedInputStream@io@protobuf@google@@QAE_NH@Z -> google::protobuf::io::CodedInputStream::Skip;
flag 0 gives the full declaration (access, return type, convention, arguments), kept for the plate comment and to tell
member functions (an access specifier is present) from free functions. Spaces become '_' (Ghidra names cannot hold
spaces; Ghidra's own demangler does the same), e.g. 'std::locale::id::operator_unsigned_int'.
"""
import re, subprocess

UNDNAME = r"C:\Tools\vc2010\VS10\VC\bin\undname.exe"


def _undname(symbols, flags):
    out = {}
    for i in range(0, len(symbols), 60):
        chunk = symbols[i:i + 60]
        txt = subprocess.run([UNDNAME, flags] + chunk, capture_output=True, text=True).stdout
        for m, full in re.findall(r'Undecoration of :- "(.*?)"\s*is :- "(.*?)"', txt, re.S): out[m] = full.strip()
    return out


def c_name(sym):
    if sym.startswith("@"): return sym[1:].rsplit("@", 1)[0]
    if sym.startswith("_"):
        s = sym[1:]
        return s.rsplit("@", 1)[0] if re.search(r"@\d+$", s) else s
    return sym


def split_path(q):
    """Split a qualified name on '::' outside template brackets."""
    parts, depth, cur, i = [], 0, "", 0
    while i < len(q):
        ch = q[i]
        if ch == "<": depth += 1
        elif ch == ">": depth -= 1
        if depth == 0 and q.startswith("::", i): parts.append(cur); cur = ""; i += 2; continue
        cur += ch; i += 1
    parts.append(cur)
    return parts


def ghidra_names(symbols):
    """{symbol: dict(name=qualified name for Ghidra, full=undname declaration or None, member=bool)}"""
    cpp = [s for s in symbols if s.startswith("?")]
    short, full = _undname(cpp, "0x1000"), _undname(cpp, "0x0")
    for got in (short, full):  # item 376: a symbol without an answer never passes as a name
        silent = [s for s in cpp if s not in got]
        if silent:
            raise SystemExit(f"undname gives no answer for {len(silent)} of {len(cpp)} C++ "
                             f"symbols, the first is {silent[0]} ({UNDNAME})")
    out = {}
    for s in symbols:
        if s in short:
            out[s] = {"name": short[s].replace(" ", "_"), "full": full.get(s),
                      "member": bool(re.match(r"(public|private|protected): ", full.get(s, "")))}
        else:
            out[s] = {"name": c_name(s), "full": None, "member": False}
    return out
