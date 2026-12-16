"""READ_ONLY: the export part of A-5 at step (10) (cases A5e and A5f of HISTORY.md line 1103 (vii); the reviewer's control
"A-5 export fields generated from designated export only", ruling file 53bf7e42 line 93; HISTORY.md line 1102 (ii)). Run after
the designated export and before the draw. Given the export and the freeze record, each by path with its SHA-256, and the
earlier-files list (r137_earlier_files.json) by path with its SHA-256:
  A5f  before any record is read: the test of EF4 and EF6 (imported from r137_earlier_files.py): an export whose name holds a
       listed stem, or whose SHA-256 is a listed one under any name -> STOP;
  A5e  each file has the SHA-256 given; the export's meta (<export>.meta.json beside it) holds a `freeze_record` with the
       SHA-256 of the freeze record given (the mark of the designated export, FR1 / FR4) and, Opus's addition on the harder
       side (`opus-derived`), an `export_sha256` equal to the export's -> else STOP; for each entry of the freeze record's bar
       list: whether the export holds a record and the record's `lead`, `unresolved` and `class`; a barred function without a
       record -> STOP with exit code 1, back to Fable. Reads no other export and nothing of the stored result of
       addA5_failclosed.py.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_a5_export.py --export <jsonl> <sha> --freeze-record <rec> <sha>
        --list tools\\ghidra\\r137_earlier_files.json <sha> [--out-dir C:\\TSW_Analysis\\Ledger]
Writes <out-dir>\\r137_a5_export_<UTC>.json (also on a STOP, with the stop); exit 1 on a STOP."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r137_earlier_files as EF
SOURCE = "designated post-freeze export"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class A5Stop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] A-5 export part: {msg}"); self.msg = msg


def screen(export_path, lst):
    """A5f: EF4 / EF6 on the export given, before any record is read."""
    h = EF.named(os.path.basename(export_path), lst)
    if h: raise A5Stop(f"the export's name names an earlier file: {h[0]} (A5f)")
    x = sha(export_path)
    if x in EF.full_hashes(lst): raise A5Stop("the export is a byte copy of an earlier file (A5f)")
    return x


def form(export_path, export_sha, fr_path, fr_sha, lst):
    x = screen(export_path, lst)
    if x != str(export_sha).lower(): raise A5Stop("the export does not have the SHA-256 given (A5e)")
    if sha(fr_path) != str(fr_sha).lower(): raise A5Stop("the freeze record does not have the SHA-256 given (A5e)")
    mp = export_path[:-len(".jsonl")] + ".meta.json" if export_path.endswith(".jsonl") else export_path + ".meta.json"
    if not os.path.isfile(mp): raise A5Stop("the export has no meta file (A5e)")
    meta = json.load(open(mp, encoding="utf-8"))
    if (meta.get("freeze_record") or {}).get("sha256") != str(fr_sha).lower(): raise A5Stop("the export's meta holds no freeze_record with the SHA-256 of the freeze record given (A5e)")
    if meta.get("export_sha256") != x: raise A5Stop("the export's meta names another export SHA-256 (A5e, opus-derived)")
    fr = json.load(open(fr_path, encoding="utf-8"))
    bar = [int(e["entry"], 16) for e in (fr.get("bar_list") or {}).get("entries", [])]
    if not bar: raise A5Stop("the freeze record's bar list holds no entries (A5e)")
    want, got = set(bar), {}
    with open(export_path, encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            r = json.loads(line); fn = r.get("function")
            if isinstance(fn, str) and fn.lower().startswith("0x") and int(fn, 16) in want:
                got[int(fn, 16)] = {"lead": r.get("lead"), "unresolved": r.get("unresolved"), "class": r.get("class")}
    rows = [dict({"entry": f"{e:#x}", "record": e in got}, **got.get(e, {"lead": None, "unresolved": None, "class": None})) for e in bar]
    missing = [r["entry"] for r in rows if not r["record"]]
    return {"artifact": "r137_a5_export", "source": SOURCE, "export": {"file": os.path.basename(export_path), "sha256": x},
            "export_meta": {"file": os.path.basename(mp), "sha256": sha(mp)}, "freeze_record": {"file": os.path.basename(fr_path), "sha256": str(fr_sha).lower()},
            "rows": rows, "missing": missing, "stop": f"a barred function without a record: {missing} (A5e), back to Fable" if missing else None}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--export", nargs=2, required=True); ap.add_argument("--freeze-record", nargs=2, required=True)
    ap.add_argument("--list", nargs=2, required=True); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args()
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"artifact": "r137_a5_export", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "list": {"file": a.list[0], "sha256": a.list[1].lower()}}
    try:
        lst = EF.load_list(a.list[0], a.list[1]); out.update(form(a.export[0], a.export[1], a.freeze_record[0], a.freeze_record[1], lst), utc=utc)
    except (A5Stop, EF.EarlierStop) as e:
        out["stop"] = e.msg
    p = os.path.join(a.out_dir, f"r137_a5_export_{utc}.json"); json.dump(out, open(p, "x", encoding="utf-8"), indent=1)
    print(f"rows {len(out.get('rows', []))}; stop: {out.get('stop')}"); print(p, sha(p)[:8]); sys.exit(1 if out.get("stop") else 0)


if __name__ == "__main__":
    main()
