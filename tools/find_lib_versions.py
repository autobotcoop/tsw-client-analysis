"""Search TheSecretWorldDX11.exe for third-party library version/copyright strings.
Prints each distinct match with its address. Read-only.
Usage: python -I find_lib_versions.py
"""
import re, pefile

EXE = r"C:\TSW_Analysis\ghidra_work\TheSecretWorldDX11.exe"
pe = pefile.PE(EXE, fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()

PATTERNS = {
    "zlib":      rb"(?:deflate|inflate) [0-9.]+ Copyright[^\x00]{0,80}|zlib[ -][0-9]\.[0-9.]+",
    "Lua":       rb"\$?Lua(?:Version|Authors)?:? ?(?:Lua )?[0-9]\.[0-9][^\x00]{0,60}|Lua [0-9]\.[0-9][^\x00]{0,60}",
    "protobuf":  rb"[^\x00]{0,40}Protocol Buffer[^\x00]{0,120}|google[/\\]protobuf[/\\][^\x00]{0,60}",
    "libpng":    rb"libpng(?: version)? [0-9.]+[^\x00]{0,40}",
    "libjpeg":   rb"(?:IJG|Independent JPEG Group)[^\x00]{0,60}|libjpeg[^\x00]{0,40}",
    "FreeType":  rb"FreeType[^\x00]{0,60}",
    "Scaleform": rb"Scaleform[^\x00]{0,60}|GFx [0-9.]+[^\x00]{0,40}",
    "FMOD":      rb"FMOD[^\x00]{0,60}",
    "Umbra":     rb"Umbra[^\x00]{0,60}",
    "PhysX":     rb"PhysX[^\x00]{0,60}|APEX[^\x00]{0,40}",
    "Bink/RAD":  rb"Bink[^\x00]{0,40}|RAD Game Tools[^\x00]{0,40}",
    "Boost":     rb"boost[/\\][^\x00]{0,60}",
    "STLport/Dinkumware": rb"Copyright \(c\) [0-9-]+ by P\.J\. Plauger[^\x00]{0,40}",
    "MSVC CRT":  rb"f:\\dd\\vctools\\crt_bld[^\x00]{0,60}",
    "Ogg/Vorbis":rb"Xiph\.Org[^\x00]{0,60}|libVorbis[^\x00]{0,40}",
    "TinyXML/expat": rb"expat_[0-9.]+|TinyXML[^\x00]{0,40}",
    "PCRE":      rb"PCRE [0-9.]+[^\x00]{0,40}",
    "SQLite":    rb"SQLite [^\x00]{0,40}|sqlite3[^\x00]{0,30}",
    "Awesomium": rb"Awesomium[^\x00]{0,60}",
}

for lib, pat in PATTERNS.items():
    seen = {}
    for m in re.finditer(pat, img):
        s = m.group(0).decode("latin-1").strip()
        if len(s) < 6:
            continue
        seen.setdefault(s, B + m.start())
    if seen:
        print(f"== {lib}: {len(seen)} distinct")
        for s, a in list(seen.items())[:8]:
            print(f"   {a:#x}  {s[:110]!r}")
