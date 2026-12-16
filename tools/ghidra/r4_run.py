"""READ_ONLY helper of the R4 measurement copies (step (5) parts 5f-5i of HISTORY.md line 970's NEXT): runs a pinned
original measurement script with only its input constants replaced, so that its per-element rows are the pre-change
script's rows on the same input (M4 by construction), and returns the script's namespace for the figure layer.

    ns = r4_run.run_original(path, pin8, [(old, new), ...], argv=[...])
      - the file's SHA-256 must start with pin8 (the original as inventoried in step5a_inventory.json 2147d5f7);
      - each `old` text must occur exactly once and is replaced by `new` (input paths and the rows-file path only);
      - the replaced source is compiled and executed in a fresh namespace with sys.argv set to argv;
      - returned: the namespace and a record {"original", "original_sha256", "replacements"} for the result's inputs.
      - RUN4 (step 7b, HISTORY.md line 1002 (vi)): a SystemExit or an exception raised in the original, also inside a
        thread the original starts (threading.Thread is replaced for the run), ends the call with a FigureError holding
        the original's message, so the copy exits non-zero before it writes any result file.
    r4_run.common_args(ap) adds --function-list, --bar-list, --dependents, --dependents-sha256, --out-dir.
    r4_run.prepare(a) loads the bar list (M1, through r4_figures.load_bar) and the dependents record (M7c)."""
import os, sys, json, hashlib, argparse, threading
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r4_figures as R
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
_RealThread = threading.Thread


def run_original(path, pin8, replacements, argv):
    h = sha(path)
    if not h.startswith(pin8): raise R.FigureError(f"{os.path.basename(path)} is {h[:8]}, not the pinned original {pin8} (M4)")
    src = open(path, encoding="utf-8").read()
    for old, new in replacements:
        n = src.count(old)
        if n != 1: raise R.FigureError(f"{os.path.basename(path)}: input text found {n} times (must be once): {old[:80]!r}")
        src = src.replace(old, new)
    ns = {"__name__": "__main__", "__file__": path}
    old_argv = sys.argv; sys.argv = [path] + list(argv)
    errors = []
    class _Thread(_RealThread):                     # RUN4: a stop or an error inside a thread the original starts is kept
        def run(self):
            try: super().run()
            except BaseException as e: errors.append(e)
    threading.Thread = _Thread
    try: exec(compile(src, path, "exec"), ns)
    finally: sys.argv = old_argv; threading.Thread = _RealThread
    if errors:                                      # RUN4: the copy ends with the original's message, non-zero, no result
        e = errors[0]
        msg = str(e) if isinstance(e, SystemExit) else f"{type(e).__name__}: {e}"
        raise R.FigureError(f"{os.path.basename(path)} stopped inside its thread (RUN4): {msg}")
    return ns, {"original": os.path.basename(path), "original_sha256": h, "replacements": [[o, n] for o, n in replacements]}


def common_args(ap):
    ap.add_argument("--function-list", required=True); ap.add_argument("--bar-list")
    ap.add_argument("--dependents"); ap.add_argument("--dependents-sha256")
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions")


def prepare(a, need_dependents=True):
    """(function-list json, bodies, formal names, bar, dependents set or None, function-list hashes)."""
    import r137_dependents as DEP
    fl = json.load(open(a.function_list, encoding="utf-8"))
    proj = {int(x["entry"], 16): x for x in fl["functions"] if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x.get("body")}
    bar = R.load_bar(a.bar_list, a.function_list, formal)
    flc, flf = DEP.function_list_sha256(body), sha(a.function_list)
    deps = R.load_dependents(a.dependents, a.dependents_sha256, flc, flf, bar.sha256) if need_dependents else None
    return fl, body, formal, bar, deps, {"function_list": os.path.basename(a.function_list), "function_list_sha256": flc,
                                          "function_list_file_sha256": flf, "bar_list_sha256": bar.sha256,
                                          "dependents_sha256": sha(a.dependents) if a.dependents else None}


def write_result(out_dir, name, utc, result):
    R.check_figures(result)
    p = os.path.join(out_dir, f"{name}_{utc}.json")
    if os.path.exists(p): raise R.FigureError(f"{p} exists")
    json.dump(result, open(p, "w", encoding="utf-8"), indent=1)
    return p
