"""Extract PassBlob payloads (GameInterface.PassBlob S->C / GameAgent.SignalPassBlob C->S) from a capture.

Reuses decode_capture.py's stream/frame logic. Writes one JSON line per blob to stdout or --out:
  {"dir", "time", "frame_index", "args_hex"}
Usage: passblobs.py <capture> [--out file.jsonl] [--show N]
"""
import sys, os, json, struct, importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("dc", os.path.join(HERE, "decode_capture.py"))

cap = sys.argv[1]
outp = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
SHOW = int(sys.argv[sys.argv.index("--show") + 1]) if "--show" in sys.argv else 0

# import decode_capture as a module without running its main loop: exec only the defs
src = open(os.path.join(HERE, "decode_capture.py"), encoding="utf-8").read()
src = src.split("for (cl, cp, sv, sp), dirs in conns.items():")[0]
sys.argv = [sys.argv[0], cap, "--stats"]
ns = {"__file__": os.path.join(HERE, "decode_capture.py"), "__name__": "decode_capture"}
exec(compile(src, "decode_capture.py", "exec"), ns)

PB = {("S->C", 0xb171ce13, 0), ("C->S", 0x6c67c147, 2)}
out = open(outp, "w") if outp else None
n = shown = 0
for key, dirs in ns["conns"].items():
    for d in ("C->S", "S->C"):
        buf, marks = ns["stream_bytes"](dirs[d])
        for idx, (ctrl, payload, ok) in enumerate(ns["frames"](buf)):
            if ctrl or not ok:
                continue
            rl = struct.unpack_from(">I", payload, 0)[0]
            route = dict(ns["pb"](payload[4:4 + rl]))
            dest = ns["eid"](route.get(1))
            if (d, dest[0], route.get(4)) in PB:
                args = payload[4 + rl:]
                rec = {"dir": d, "frame_index": idx, "args_hex": args.hex()}
                n += 1
                if out: out.write(json.dumps(rec) + "\n")
                if shown < SHOW:
                    shown += 1
                    print(d, len(args), args[:40].hex())
print(f"{n} PassBlobs", file=sys.stderr)
