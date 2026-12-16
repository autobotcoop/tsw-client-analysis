"""Extract the localized text database (LDB) from the RDB, read-only.

Source (confirmed in the exe loader 0x55cf60): RDB type 1030002 (0xfb772). Each resource is
  u32 type(1030002), u32 id, u32 1000002, then a TDC2 table:
TDC2:  "TDC2" u32 category  u32 flags  u32 text_len  u32 count  16B md5
       text_len bytes of NUL-separated UTF-8 strings
       count x {u32 string_id, u32 unk, u32 offset, u32 length}
The same format is used by the loose game_src/Data/text/<lang>/<category>.tdbc files.

Writes protocol/ldb/ldb_<lang>.tsv  (category \t id \t text), one file per detected language.
Usage: python -I ldb_extract.py [--stats]
"""
import os, sys, struct, collections, glob, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rdb import RDB

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(PROJ, "protocol", "ldb")

def parse_tdc2(b):
    assert b[:4] == b"TDC2", b[:4]
    cat, flags, tlen, cnt = struct.unpack_from("<4I", b, 4)
    text = b[36:36 + tlen]
    base = 36 + tlen
    out = {}
    for i in range(cnt):
        sid, unk, off, ln = struct.unpack_from("<4I", b, base + 16 * i)
        out[sid] = text[off:off + ln].decode("utf-8", "replace")
    return cat, flags, out

# simple language detector on a sample of strings
DE = re.compile(r"\b(und|der|die|das|nicht|ist|mit|für|ein|eine|Sie)\b")
FR = re.compile(r"\b(et|le|la|les|des|pas|est|avec|pour|une|vous)\b")
EN = re.compile(r"\b(and|the|not|is|with|for|you|your|this|of)\b")
def lang_of(strings):
    sample = " ".join(list(strings.values())[:200])
    s = {"en": len(EN.findall(sample)), "de": len(DE.findall(sample)), "fr": len(FR.findall(sample))}
    best = max(s, key=s.get)
    return best if s[best] > 0 else "?"

def parse_tdl1(path):
    """Language index Data/text/<lang>.tdbl: header, then count x (u32 category, u32 rdb id)."""
    b = open(path, "rb").read()
    assert b[:4] == b"TDL1"
    i = 8
    code_end = b.index(b"\0", i); code = b[i:code_end].decode(); i = code_end + 1
    for _ in range(3):  # english name, native name, plural rule: u32 len (excl. NUL) + bytes + NUL
        ln = struct.unpack_from("<I", b, i)[0]; i += 4 + ln + 1
    n = struct.unpack_from("<I", b, i)[0]; i += 4
    return code, dict(struct.unpack_from("<II", b, i + 8 * k) for k in range(n))

TEXT_DIR = os.path.join(PROJ, "game_src", "Data", "text")
r = RDB()
tables = []
lang_index = {}
for p in sorted(glob.glob(os.path.join(TEXT_DIR, "*.tdbl"))):
    code, idx = parse_tdl1(p)
    lang_index[code] = idx
rid_lang = {rid: code for code, idx in lang_index.items() for rid in idx.values()}
for rid in sorted(r.by_type[1030002]):
    b = r.get(1030002, rid)
    t, i, k = struct.unpack_from("<3I", b, 0)
    cat, flags, strings = parse_tdc2(b[12:])
    tables.append((rid, cat, flags, rid_lang.get(rid, "unindexed"), strings))
# loose .tdbc files (bootstrap categories) override the RDB copy for their language
for p in glob.glob(os.path.join(TEXT_DIR, "*", "*.tdbc")):
    code = os.path.basename(os.path.dirname(p))
    cat, flags, strings = parse_tdc2(open(p, "rb").read())
    tables = [t for t in tables if not (t[3] == code and t[1] == cat)]
    tables.append((f"file:{os.path.basename(p)}", cat, flags, code, strings))
print("language indexes:", {k: len(v) for k, v in lang_index.items()})

by_cat = collections.defaultdict(list)
for rid, cat, flags, lang, s in tables:
    by_cat[cat].append((lang, rid, len(s)))
print(f"tables: {len(tables)}, distinct categories: {len(by_cat)}, flags: {collections.Counter(t[2] for t in tables)}")
print("languages:", collections.Counter(t[3] for t in tables))
print("tables per category:", collections.Counter(len(v) for v in by_cat.values()))
for c in (50001, 50300, 50303, 50304, 51200, 50000, 50018):
    print(f"  category {c}: {by_cat.get(c)}")

if "--stats" not in sys.argv:
    os.makedirs(OUT, exist_ok=True)
    files = {}
    n = collections.Counter()
    for rid, cat, flags, lang, strings in tables:
        if lang == "unindexed":
            continue  # tables not referenced by any language index (older/alternate copies)
        fh = files.get(lang) or files.setdefault(lang, open(os.path.join(OUT, f"ldb_{lang}.tsv"), "w", encoding="utf-8", newline="\n"))
        for sid, txt in sorted(strings.items()):
            fh.write(f"{cat}\t{sid}\t{txt.replace(chr(9), ' ').replace(chr(13), '').replace(chr(10), '\\n')}\n")
            n[lang] += 1
    for fh in files.values():
        fh.close()
    print("strings written:", dict(n))
