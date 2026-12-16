"""Extract the preference archives the Territory Manager sends at login (and the client saves at logout).

  python -I tools/login_prefs.py CAPTURE [--out DIR]

PlayerInterface.SendSubscriptionSettings (account), SendCharacterSettings and SendCharacterPreview (per character)
carry an IOBuffer: "IOz1", u32 LE uncompressed size, zlib stream. Inflated, it is a small file archive:
repeated (u32 LE name length, name, u32 LE size, bytes). Observed files:
  account:   hotkeys.xml, Prefs_2.xml, PrefsVersion.txt
  character: Chat\\Windows_0.xml, Prefs_2.xml, PrefsVersion.txt
  preview:   preview.bin (character-select appearance; summarized below)
The files are written to DIR (default: tools/.login_prefs/<capture name>/, gitignored). They are YOUR settings:
keep them local.
"""
import os, sys, struct, zlib, re
HERE = os.path.dirname(os.path.abspath(__file__)); PROJ = os.path.dirname(HERE)
args = [a for a in sys.argv[1:] if not a.startswith("--")]
cap = args[0]
OUT = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else os.path.join(
    HERE, ".login_prefs", re.sub(r"[^A-Za-z0-9]+", "_", os.path.basename(cap)))
src = open(os.path.join(HERE, "decode_capture.py"), encoding="utf-8").read().split("for (cl, cp, sv, sp), dirs in conns.items():")[0]
sys.argv = [sys.argv[0], cap, "--stats"]
ns = {"__file__": os.path.join(HERE, "decode_capture.py"), "__name__": "dc"}
exec(compile(src, "decode_capture.py", "exec"), ns)

KINDS = {0x15f7af22: ("account", 0), 0x233605b9: ("character", 8), 0x206b6ee5: ("preview", 8)}   # (folder, id32 prefix)
def unarchive(blob):
    if blob[:4] != b"IOz1": raise ValueError("not an IOz1 buffer")
    data = zlib.decompress(blob[8:])
    o, files = 0, []
    while o < len(data):
        n = struct.unpack_from("<I", data, o)[0]; o += 4
        name = data[o:o + n].decode("latin1"); o += n
        sz = struct.unpack_from("<I", data, o)[0]; o += 4
        files.append((name, data[o:o + sz])); o += sz
    return files

def preview_summary(pv):
    """preview.bin: u8 version, u32 body template (RDB 'XML - Monsters'), u32 n, n x 88-byte item-visual entries
    [RDB ref (1010030 'XML - Mesh Index', id), u32, 4x4 float matrix, u32 item template (Item Data), u32 wear slot,
    u32], u32 (0 in the sample), u32 m, m x (u32 'Looks Package' (1010226) id, u32 parameter). Checked to consume the
    file exactly."""
    o = 0
    ver = pv[o]; o += 1
    body, n = struct.unpack_from("<II", pv, o); o += 8
    items = []
    for _ in range(n):
        t, mid = struct.unpack_from("<II", pv, o); tmpl, slot = struct.unpack_from("<II", pv, o + 76)
        items.append({"mesh_ref": (t, mid), "item_template": tmpl, "wear_slot": slot}); o += 88
    o += 4                                                    # u32, 0 in the sample
    m = struct.unpack_from("<I", pv, o)[0]; o += 4
    looks = [struct.unpack_from("<II", pv, o + 8 * i) for i in range(m)]; o += 8 * m
    return {"version": ver, "body_template": body, "items": items, "looks": looks, "parsed": o, "size": len(pv)}

found = 0
for key, dirs in ns["conns"].items():
    buf, _ = ns["stream_bytes"](dirs["S->C"])
    for ctrl, payload, ok in ns["frames"](buf):
        if ctrl: continue
        try: rl = struct.unpack_from(">I", payload, 0)[0]; route = dict(ns["pb"](payload[4:4 + rl]))
        except Exception: continue
        kind = KINDS.get(route.get(4))
        if not kind: continue
        a = payload[4 + rl:]; o = kind[1]
        blob = a[o + 4:o + 4 + struct.unpack_from(">I", a, o)[0]]
        for name, data in unarchive(blob):
            path = os.path.join(OUT, kind[0], name.replace("\\", os.sep))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "wb").write(data); found += 1
            print(f"{kind[0]:9s} {name:30s} {len(data):7d} bytes")
            if name == "preview.bin":
                s = preview_summary(data)
                print(f"          preview: version {s['version']}, body template {s['body_template']}, "
                      f"{len(s['items'])} item visuals, {len(s['looks'])} looks packages, parsed {s['parsed']}/{s['size']}")
print(f"{found} files -> {OUT}" if found else "no preference archives in this capture")
