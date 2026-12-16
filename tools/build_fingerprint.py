"""READ_ONLY: the link-level build fingerprint of TheSecretWorldDX11.exe (BUILD_FINGERPRINT.md): file identity, PE
header, sections, data directories, Rich header, debug entry, imports / delay imports / exports, signature.
Prints facts only; names nothing.
    tools\\.venv\\Scripts\\python.exe -I tools\\build_fingerprint.py [path to the exe]"""
import sys, hashlib, datetime
import pefile

path = sys.argv[1] if len(sys.argv) > 1 else r"game_src\TheSecretWorldDX11.exe"
data = open(path, "rb").read()
print("sha256", hashlib.sha256(data).hexdigest(), "size", len(data))
pe = pefile.PE(data=data)
fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
ts = datetime.datetime.fromtimestamp(fh.TimeDateStamp, datetime.timezone.utc)
print("timestamp", hex(fh.TimeDateStamp), ts.isoformat())
print("linker", f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}", "os", f"{oh.MajorOperatingSystemVersion}.{oh.MinorOperatingSystemVersion}",
      "subsystem", oh.Subsystem, f"{oh.MajorSubsystemVersion}.{oh.MinorSubsystemVersion}")
print("image_base", hex(oh.ImageBase), "entry_rva", hex(oh.AddressOfEntryPoint), "size_of_image", hex(oh.SizeOfImage),
      "checksum", hex(oh.CheckSum), "computed_checksum", hex(pe.generate_checksum()))
print("file_align", hex(oh.FileAlignment), "section_align", hex(oh.SectionAlignment), "stack", hex(oh.SizeOfStackReserve),
      hex(oh.SizeOfStackCommit), "heap", hex(oh.SizeOfHeapReserve), hex(oh.SizeOfHeapCommit))
print("characteristics", hex(fh.Characteristics), "dll_characteristics", hex(oh.DllCharacteristics))
for s in pe.sections:
    print("section", s.Name.rstrip(b"\0").decode(), "rva", hex(s.VirtualAddress), "vsize", hex(s.Misc_VirtualSize),
          "raw", hex(s.SizeOfRawData), "flags", hex(s.Characteristics))
for i, d in enumerate(oh.DATA_DIRECTORY):
    if d.Size: print("directory", i, d.name, hex(d.VirtualAddress), hex(d.Size))
r = pe.RICH_HEADER
if r:
    v = r.values
    for k in range(0, len(v), 2): print("rich prodid", v[k] >> 16, "build", v[k] & 0xFFFF, "count", v[k + 1])
pe.parse_data_directories()
for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
    e = d.entry
    print("debug type", d.struct.Type, "age", getattr(e, "Age", None), "guid", getattr(e, "Signature_String", None) if e else None)
imp = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
print("import_dlls", len(imp), "imported_symbols", sum(len(x.imports) for x in imp))
print("import_dll_names", ", ".join(sorted(x.dll.decode().lower() for x in imp)))
dly = getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", [])
print("delay_import_dlls", ", ".join(x.dll.decode() for x in dly), "symbols", sum(len(x.imports) for x in dly))
print("exports", len(pe.DIRECTORY_ENTRY_EXPORT.symbols) if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else 0)
sec = oh.DATA_DIRECTORY[4]
print("certificate_table", "present" if sec.Size else "absent", "file_offset", hex(sec.VirtualAddress), "size", hex(sec.Size),
      "at_end_of_file", sec.VirtualAddress + sec.Size == len(data))
