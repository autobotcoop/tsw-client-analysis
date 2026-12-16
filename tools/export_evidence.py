"""Export the project's evidence as one deterministic bundle (READ_ONLY; no Ghidra needed).

  tools\\.venv\\Scripts\\python.exe -I tools\\export_evidence.py

Writes C:\\TSW_Analysis\\Ledger\\evidence_bundle_<UTC>\\ (local only: it quotes strings from the binary, so it never
goes to git):

  formal_names.json    every function promoted by a saved COMMIT run: name, address, kind, the commit that applied
                       it (log, plan and plan SHA-256, snapshot), the recorded code review (decompiled file SHA-256),
                       and anchors + Phase 7 gates RE-EVALUATED NOW by tools/ghidra/sop_gates.py
  commits.json         every *_COMMIT log in the Ledger: provenance, counts, and integrity checks made now (plan
                       file present with the recorded SHA-256; snapshot folder present with the recorded file count
                       and byte size)
  verification.json    capture verification counts (PassBlob classes and client RPC methods that decode exactly;
                       counts only, no capture content) and the function-creation summary
  environment.json     exe SHA-256, git HEAD and working-tree state, tool versions
  artifacts/           copies of the commit logs, their plans, reviews.tsv, the capture count files and the latest
                       struct plan
  manifest.json        every file above with size and SHA-256 (sorted); the bundle digest is the SHA-256 of
                       manifest.json
JSON is written with sorted keys and stable ordering, so the same inputs give the same bytes.
"""
import os, sys, json, glob, shutil, hashlib, platform, subprocess, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra"))
import sop_gates as S

SCRIPT = "tools/export_evidence.py"


def dump(path, obj):
    open(path, "w", encoding="utf-8", newline="\n").write(json.dumps(obj, indent=1, sort_keys=True) + "\n")


def git(*args):
    try: return subprocess.run(["git", *args], cwd=S.PROJ, capture_output=True, text=True).stdout.strip()
    except Exception as e: return f"unavailable: {e}"


def main():
    stamp = S.utc_stamp()
    out = os.path.join(S.LEDGER, f"evidence_bundle_{stamp}")
    art = os.path.join(out, "artifacts")
    os.makedirs(art)
    copied = {}

    def copy(src):
        if not src or not os.path.exists(src): return None
        name = os.path.basename(src)
        if name not in copied: shutil.copy2(src, os.path.join(art, name)); copied[name] = src
        return f"artifacts/{name}"

    # ---- commits ----
    commits = []
    for path in sorted(glob.glob(os.path.join(S.LEDGER, "*_COMMIT.json"))):
        lg = json.load(open(path, encoding="utf-8"))
        pv = lg.get("provenance", {})
        plan, snap = pv.get("plan"), pv.get("snapshot") or ""
        snap_dir = snap if os.path.isabs(snap) else os.path.join(S.ROOT, snap)
        plan_ok = bool(plan and os.path.exists(plan) and S.sha256_file(plan) == pv.get("plan_sha256"))
        rec_sig = pv.get("snapshot_signature_files_bytes")
        snap_ok = bool(os.path.isdir(snap_dir) and rec_sig and list(S.tree_signature(snap_dir)) == list(rec_sig))
        commits.append({"log": copy(path), "log_sha256": S.sha256_file(path), "artifact_type": lg.get("artifact_type"),
                        "script": pv.get("script_name"), "generated_utc": pv.get("generated_utc"),
                        "program_sha256": pv.get("program_sha256"), "plan": copy(plan), "plan_sha256": pv.get("plan_sha256"),
                        "snapshot": os.path.basename(snap_dir), "snapshot_signature": rec_sig,
                        "count_verification": lg.get("count_verification"),
                        "checks_now": {"plan_present_with_recorded_sha256": plan_ok,
                                       "snapshot_present_with_recorded_signature": snap_ok}})

    # ---- formal names (from saved promotion commits), re-evaluated now ----
    ctx = S.context()
    reviews = S.read_reviews()
    formal = {}
    for c in commits:
        if c["artifact_type"] != "promotion_log" or not (c["count_verification"] or {}).get("saved"): continue
        lg = json.load(open(os.path.join(out, c["log"]), encoding="utf-8"))
        for e in lg.get("entries", []):
            if e.get("result") == "PROMOTED":
                formal[int(e["function_entry"], 16)] = {"name": e["proposed_name"], "kind": e.get("kind"),
                                                        "commit_log": c["log"], "committed_utc": c["generated_utc"],
                                                        "plan": c["plan"], "plan_sha256": c["plan_sha256"],
                                                        "snapshot": c["snapshot"]}
    names, status = [], collections.Counter()
    for a in sorted(formal):
        f, rv = formal[a], reviews.get(a)
        rec = S.evaluate(ctx, a, rv) if rv else None
        passes = bool(rec and S.all_gates_pass(rec) and rec["proposed_name"] == f["name"])
        status["gates pass now" if passes else "gates do NOT pass now"] += 1
        names.append({"address": f"{a:#010x}", **f,
                      "review": ({k: rv[k] for k in ("reviewed", "decomp_sha256", "call_sites", "wire_payload", "notes")}
                                 | {"call_sites": [f"{x:#x}" for x in rv["call_sites"]]}) if rv else None,
                      "evaluated_now": {"status": rec["status"], "proposed_name": rec["proposed_name"],
                                        "anchors": rec["anchors"],
                                        "gates": {k: v["result"] for k, v in rec["gate_preview"].items()},
                                        "all_gates_pass": passes} if rec else None})

    # ---- verification counts ----
    cap_c = json.load(open(S.CAP_CLASSES, encoding="utf-8-sig")) if os.path.exists(S.CAP_CLASSES) else {}
    cap_r = json.load(open(S.CAP_RPC, encoding="utf-8-sig")) if os.path.exists(S.CAP_RPC) else {}
    tot = lambda d: (sum(v.get("exact", 0) for v in d.values()), sum(v.get("total", 0) for v in d.values()))
    fc = [c for c in commits if c["artifact_type"] == "function_creation_log"]
    verification = {
        "capture_decoding": {"passblob_messages_exact_of_total": list(tot(cap_c.get("classes", {}))),
                             "passblob_classes": len(cap_c.get("classes", {})),
                             "client_rpc_calls_exact_of_total": list(tot(cap_r.get("methods", {}))),
                             "client_rpc_methods": len(cap_r.get("methods", {})), "captures": cap_r.get("captures"),
                             "note": "counts only; written by sop_gates.refresh_capture_counts"},
        "function_creation": [{"log": c["log"], "counts": c["count_verification"]} for c in fc],
        "formal_names": dict(status)}
    copy(S.CAP_CLASSES); copy(S.CAP_RPC); copy(S.REVIEWS_TSV)
    sp = sorted(glob.glob(os.path.join(S.LEDGER, "struct_plan_*.json")))
    verification["latest_struct_plan"] = copy(sp[-1]) if sp else None

    env = {"exe": "TheSecretWorldDX11.exe", "exe_sha256": ctx["sha"], "locked_sha256": S.LOCKED_SHA256,
           "git_head": git("rev-parse", "HEAD"), "git_worktree_changes": git("status", "--porcelain").splitlines(),
           "python": platform.python_version(), "ghidra_install": os.path.realpath(os.path.join(
               os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")),
           "script": SCRIPT, "generated_utc": stamp}

    dump(os.path.join(out, "commits.json"), commits)
    dump(os.path.join(out, "formal_names.json"), names)
    dump(os.path.join(out, "verification.json"), verification)
    dump(os.path.join(out, "environment.json"), env)
    files = []
    for d, _, fs in os.walk(out):
        for fn in fs:
            p = os.path.join(d, fn)
            files.append({"path": os.path.relpath(p, out).replace("\\", "/"), "bytes": os.path.getsize(p),
                          "sha256": S.sha256_file(p)})
    files.sort(key=lambda x: x["path"])
    dump(os.path.join(out, "manifest.json"), {"artifact_type": "evidence_bundle", "script": SCRIPT,
                                             "exe_sha256": ctx["sha"], "files": files})
    digest = S.sha256_file(os.path.join(out, "manifest.json"))
    print(f"bundle: {out}")
    print(f"files {len(files)}, bytes {sum(f['bytes'] for f in files):,}; bundle digest (manifest SHA-256) {digest}")
    print(f"commits {len(commits)}: " + ", ".join(f"{c['artifact_type']} {c['generated_utc']} plan_ok={c['checks_now']['plan_present_with_recorded_sha256']} "
                                                f"snap_ok={c['checks_now']['snapshot_present_with_recorded_signature']}" for c in commits))
    print(f"formal names {len(names)}: {dict(status)}")
    print("capture decoding:", verification["capture_decoding"])


if __name__ == "__main__":
    main()
