"""List networking/crypto imports of TheSecretWorldDX11.exe, resolving OpenSSL
ordinals to names using the matching DLLs shipped with the game (game_src).
For each import, also count the call sites in .text (call [IAT] / jmp [IAT] / mov reg,[IAT]).
Run with the project venv. Writes protocol/net_imports.json.
"""
import os, json, collections
import pefile

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(PROJ, "TheSecretWorldDX11.exe")
DLLDIR = os.path.join(PROJ, "game_src")

def exports_by_ordinal(dll):
    p = pefile.PE(os.path.join(DLLDIR, dll))
    p.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    return {e.ordinal: (e.name.decode() if e.name else None) for e in p.DIRECTORY_ENTRY_EXPORT.symbols}

ord_names = {"LIBEAY32.DLL": exports_by_ordinal("libeay32.dll"), "SSLEAY32.DLL": exports_by_ordinal("ssleay32.dll")}

pe = pefile.PE(EXE)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize

WANT = {"WS2_32.DLL", "WSOCK32.DLL", "LIBEAY32.DLL", "SSLEAY32.DLL", "WININET.DLL", "WINHTTP.DLL", "DNSAPI.DLL", "IPHLPAPI.DLL"}
out = collections.defaultdict(list)
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode().upper()
    if dll not in WANT:
        continue
    for imp in entry.imports:
        name = imp.name.decode() if imp.name else ord_names.get(dll, {}).get(imp.ordinal) or f"ord_{imp.ordinal}"
        iat = imp.address
        k = iat.to_bytes(4, "little")
        sites = []
        r = img.find(k, t0, t1)
        while r != -1:
            sites.append(hex(B + r - 2))
            r = img.find(k, r + 1, t1)
        out[dll].append({"name": name, "ordinal": imp.ordinal, "iat": hex(iat), "ref_sites": sites})

json.dump(out, open(os.path.join(PROJ, "protocol", "net_imports.json"), "w"), indent=1)
for dll, imps in out.items():
    print(f"== {dll}: {len(imps)} imports")
    print("   " + ", ".join(f"{i['name']}({len(i['ref_sites'])})" for i in sorted(imps, key=lambda x: x['name'])))
