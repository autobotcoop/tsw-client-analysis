"""READ_ONLY: the freeze record of cast (c16) as the pipeline reads it (cast (c22), cases FR1-FR6 of
tools/ghidra/bar_expected.json, HISTORY.md line 1002 (vi); step 7b). The writer of the record is FR7, built at step (9);
this module fixes the keys the readers use (the names are Opus's, `opus-derived`; FR7 writes them):
    {"artifact": "r137_freeze_record",
     "bar_list": {"file": <appendix file name>, "sha256": <its SHA-256>, ...},
     "function_list": {"file": <function list file name>, "file_sha256": <its file SHA-256>, ...}, ...}
    fr, ref = load(path, required_sha256)       the file must have that SHA-256 and the keys above; ref = {file, sha256}
    check(fr, bar_sha256, function_list_file_sha256, bar_list_sha256_arg)
        FR2: a --bar-list-sha256 given beside the freeze record with another value -> STOP; FR1 / FR4: the bar list
        (as the loader read it) and the function list file must have the hashes the record names -> STOP.
Every STOP is a SystemExit raised before anything is computed or written by the caller."""
import os, json, hashlib

ARTIFACT = "r137_freeze_record"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class FreezeStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] freeze record: {msg}"); self.msg = msg


def load(path, required_sha256):
    if not path: raise FreezeStop("no freeze record given")
    if not required_sha256: raise FreezeStop("--freeze-record without --freeze-record-sha256 (FR1)")
    h = sha(path)
    if h != required_sha256.lower(): raise FreezeStop(f"{os.path.basename(path)} is {h}, not the given {required_sha256} (FR1)")
    d = json.load(open(path, encoding="utf-8"))
    if d.get("artifact") != ARTIFACT: raise FreezeStop(f"{os.path.basename(path)} is not a freeze record (artifact {d.get('artifact')!r})")
    b, f = d.get("bar_list") or {}, d.get("function_list") or {}
    if not b.get("sha256") or not f.get("file_sha256"): raise FreezeStop("the record names no bar-list SHA-256 or no function-list file SHA-256")
    return d, {"file": os.path.basename(path), "sha256": h}


def check(fr, bar_sha256, function_list_file_sha256, bar_list_sha256_arg=None):
    want_b, want_f = fr["bar_list"]["sha256"], fr["function_list"]["file_sha256"]
    if bar_list_sha256_arg and bar_list_sha256_arg.lower() != want_b: raise FreezeStop(f"--bar-list-sha256 {bar_list_sha256_arg} differs from the record's {want_b} (FR2)")
    if bar_sha256 is not None and bar_sha256 != want_b: raise FreezeStop(f"the bar list is {bar_sha256}, the record names {want_b} (FR1)")
    if function_list_file_sha256 != want_f: raise FreezeStop(f"the function list file is {function_list_file_sha256}, the record names {want_f} (FR1)")
    return True
