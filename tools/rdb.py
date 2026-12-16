"""Read-only access to the TSW RDB (le.idx + NN.rdbdata).

le.idx v7:  "IBDR" u32 ver, 16B hash, u32 count, count x (u32 type, u32 id),
            count x (u8 file, u8 flags, u16 pad, u32 offset, u32 size, 16B md5)
Resource bytes = NN.rdbdata[offset : offset+size] (offset points past the 16-byte record header).
Usage as a module: from rdb import RDB; r = RDB(); r.get(type, id)
CLI: python -I rdb.py --peek TYPE [N]     show first bytes of N resources of a type
"""
import os, sys, struct, collections

ROOT = r"C:\Program Files (x86)\Funcom\The Secret World\RDB"

class RDB:
    def __init__(self, root=ROOT):
        self.root = root
        d = open(os.path.join(root, "le.idx"), "rb").read()
        assert d[:4] == b"IBDR"
        n = struct.unpack_from("<I", d, 24)[0]
        ko, lo = 28, 28 + 8 * n
        self.entries = {}
        self.by_type = collections.defaultdict(list)
        for i in range(n):
            t, rid = struct.unpack_from("<II", d, ko + 8 * i)
            f, flags, _, off, size = struct.unpack_from("<BBHII", d, lo + 28 * i)
            self.entries[(t, rid)] = (f, off, size, flags)
            self.by_type[t].append(rid)
        self._fh = {}

    def filenames(self):
        """Parse the Filenames resource (type 1000010, id 1): {(type, id): original file name}."""
        b = self.get(1000010, 1)
        nblocks = struct.unpack_from("<I", b, 12)[0]
        i, out = 16, {}
        for _ in range(nblocks):
            t, n = struct.unpack_from("<II", b, i); i += 8
            for _ in range(n):
                rid, ln = struct.unpack_from("<II", b, i); i += 8
                out[(t, rid)] = b[i:i + ln].split(b"\0", 1)[0].decode("utf-8", "replace"); i += ln
        return out

    def get(self, t, rid):
        f, off, size, _ = self.entries[(t, rid)]
        fh = self._fh.get(f)
        if fh is None:
            fh = self._fh[f] = open(os.path.join(self.root, f"{f:02d}.rdbdata"), "rb")
        fh.seek(off)
        return fh.read(size)

if __name__ == "__main__":
    r = RDB()
    if "--peek" in sys.argv:
        t = int(sys.argv[sys.argv.index("--peek") + 1]); n = int(sys.argv[-1]) if sys.argv[-1].isdigit() and sys.argv[-1] != str(t) else 3
        ids = sorted(r.by_type[t])
        print(f"type {t}: {len(ids)} resources, ids {ids[:3]}…{ids[-3:]}")
        for rid in ids[:n]:
            b = r.get(t, rid)
            print(f"  id {rid} ({len(b)}B): {b[:40].hex(' ')} | {''.join(chr(c) if 32 <= c < 127 else '.' for c in b[:60])}")
