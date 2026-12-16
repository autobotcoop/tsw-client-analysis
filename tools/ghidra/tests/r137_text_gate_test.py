"""Fixture check of tools/ghidra/r137_text_gate.py: cases TG1, TG2, TG4, TG5 of tools/ghidra/bar_expected.json (table of HISTORY.md
line 1146 (xi)) and TG1', TG3', TG5', TG7, TG8 (table of HISTORY.md line 1151 (viii); TG3 superseded by TG3'), taken through the lookup
of IDL1 (tests/case_lookup.py T_1146, T_1151). Synthetic files only (layout opus-derived): a fixture project folder, a Ledger folder
with COMMIT logs and plans, a decomp root (index, functions, functions_before_refresh), a string index, refresh results as
tools/ghidra/decompile_repaired.py leaves them (the flow result with the four record keys of DR11, the body results without them, as
R2e1 and R2e2 were formed), a scope file, a function list, an R4b comparison and a merged result of the measurement. The world:
two body refreshes (F1, F2), one flow refresh (callers C1, C2 and the plan's proof.function P) whose plan also holds a site left
unchanged in NA, which the scope file marks as not applicable. Each sub-case builds its world afresh. One row per case id (the
sub-cases in its detail); sub-cases marked (opus-derived) are Opus's own. No game file, no project opened.
Mode freeze after the ruling on r107-r109 (TG4', TG12-TG19 of HISTORY.md line 1203 (ix), T_1203; TG4 superseded by TG4'): every world
also holds the disposition world (part A refreshed by the kind list, B kept, C repaired, D completed, E two rows not completed, the
class, the four ruling files); merged() writes the merged result with its rows file, the table, the marking, the population and the
characterization from w.fz, whose `edit` lists change each before it is written (layout opus-derived).
Writes C:\\TSW_Analysis\\Ledger\\text_gate_fixture_<UTC>.json unless --no-ledger.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_text_gate_test.py [--gate <copy>] [--no-ledger]"""
import os, io, sys, copy, json, shutil, hashlib, argparse, datetime, tempfile, contextlib, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
import case_lookup as CL
from commit_noreturn_fix import tree_hash
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
MARK = "// pseudocode: provider-specific; not original source"
SECRET = "TG5_SECRET_LITERAL"
F1, F2, C1, C2, P, OTHER, NA = "0x1000", "0x2000", "0x5000", "0x6000", "0x7000", "0x3000", "0x8000"
R_BODY, R_RESET, R_FLAG = "body ranges changed by the body repair", "call-site flow override reset", "non-returning flow flag cleared"
NAV = {"targeted_refresh": "not applicable", "reason": "no body or flow change in this round; barred pending repair", "full_store_freshness_measurement": "required"}
BLOCK = {"all": True, "flag_clear": True, "entries_and_bodies_equal": True, "other_flags_equal": True}
# the disposition world of mode freeze (TG4', TG12-TG19)
B1, D1, E1, E2, K1, K2, M1 = "0x4a00", "0x4b00", "0x4c00", "0x4d00", "0x4e00", "0x4f00", "0x4f80"
D_LIT = "TG14_SECRET_LITERAL"
ST_E, ST_HOST, MARK_WORD, PROVISIONAL = "NO_STORED_TEXT_AND_NOT_REDECOMPILED", "HOST_INTERRUPTED_NO_ATTEMPT_RESULT", "ATTEMPT_INVALID_CONFIGURATION", "NOT_DECOMPILED_AT_FREEZE"
CONF = "c0" * 32
FS = sha(os.path.join(GH, "r137_text_freshness.py")); PS = sha(os.path.join(GH, "r137_text_population.py"))
REQ_KEYS = ("current_project_index_string_index_hashes", "refresh_index_repair_controls_equal", "part_b_comment_only_literal_differences_accepted_and_recorded",
            "part_d_conforming_attempt_completed", "part_e_final_status_outcome_rows", "substantive_drift_characterization_current",
            "r108_disposition_pinned_by_hash", "invalid_configuration_attempts_historical_only")


def r4_text(line51="**r108: (b).**"):
    L = ["x"] * 120; L[14] = "**r107: (a).**"; L[50] = line51; L[106] = "**r109: (a).**"; return "\n".join(L) + "\n"


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


def wj(p, obj): os.makedirs(os.path.dirname(p), exist_ok=True); json.dump(obj, open(p, "w", encoding="utf-8"), indent=1); return p
def wt(p, t): os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w", encoding="utf-8", newline="\n").write(t); return p


def text(head, body):
    return "\n".join([f"// {head}", "// name: fx", MARK, "", ""]) + body


class World:
    """the store as decompile_repaired.py leaves it after two body refreshes (F1, F2) and one flow refresh (C1, C2, P)"""
    REFRESHED = (F1, F2, C1, C2, P)

    def __init__(self, base):
        self.t = tempfile.mkdtemp(prefix="tg_", dir=base)
        T = self.t; self.extra = []
        self.proj = os.path.join(T, "proj"); wt(os.path.join(self.proj, "fx.gpr"), "fixture project\n")
        self.ledger = os.path.join(T, "ledger"); self.root = os.path.join(T, "decomp"); self.out = os.path.join(T, "out")
        os.makedirs(self.ledger); os.makedirs(self.out)
        self.ranges = {F1: [["0x1000", "0x100f"], ["0x1020", "0x102f"]], F2: [["0x2000", "0x200f"], ["0x2030", "0x203f"]],
                       C1: [["0x5000", "0x501f"]], C2: [["0x6000", "0x601f"]], P: [["0x7000", "0x700f"]], OTHER: [["0x3000", "0x300f"]]}
        lits = {F1: SECRET, F2: None, C1: "caller literal", C2: None, P: None, OTHER: "other literal"}
        call = {a: ('g("' + lits[a] + '");') if lits[a] else "" for a in self.ranges}
        old_t = {a: text("tools/ghidra/export_decomp.py", "void f_" + a + "(void) { " + call[a] + " }\n") for a in self.ranges}
        new_t = {a: text("tools/ghidra/decompile_repaired.py", "void f_" + a + "(void) { " + call[a] + " h(); }\n") for a in self.ranges}
        fdir = os.path.join(self.root, "functions"); bdir = os.path.join(self.root, "functions_before_refresh")
        self.old_sha, self.new_sha = {}, {}
        for a in self.ranges:
            if a == OTHER: wt(os.path.join(fdir, f"{a}.c"), old_t[a]); continue
            ob = old_t[a].encode(); self.old_sha[a] = hashlib.sha256(ob).hexdigest()
            wt(os.path.join(bdir, f"{a}_{self.old_sha[a][:8]}.c"), old_t[a]); wt(os.path.join(fdir, f"{a}.c"), new_t[a])
            self.new_sha[a] = sha(os.path.join(fdir, f"{a}.c"))
        strings = {}
        for a, l in lits.items():
            if l: strings.setdefault(l, []).append(a)
        self.sidx = wj(os.path.join(T, "strings_index.json"), {"labels": {}, "strings": strings})
        common = {"run_mode": "COMMIT", "saved": True, "failure": None, "checks_inside_checkpoint": dict(BLOCK), "reopen_verification": dict(BLOCK),
                  "test_hook": None, "fixture_project": self.proj, "program_sha256": "fx"}
        self.pairs, self.log_of, self.lim_of = [], {}, {}
        for n, a in enumerate((F1, F2)):
            pl = wj(os.path.join(self.ledger, f"body_repair_plan_20261116T00000{n}Z.json"), {"function": a, "old_body": [self.ranges[a][0]]})
            lg = wj(os.path.join(self.ledger, f"body_repair_log_20261116T00000{n + 1}Z_COMMIT.json"),
                    dict(common, artifact_type="body_repair_log", script_name="tools/ghidra/commit_body_repair.py", plan=pl, plan_sha256=sha(pl),
                         function=a, add_ranges=[self.ranges[a][1]]))
            self.pairs.append([lg, self.result(lg, "body", [a], f"20261117T00000{n + 1}Z")]); self.log_of[a] = (lg, "body")
        pl = wj(os.path.join(self.ledger, "noreturn_fix_plan_20261116T000009Z.json"),
                {"call_sites": [{"call": "00005005", "caller": "00005000", "plan": "reset"}, {"call": "00006006", "caller": "00006000", "plan": "reset"},
                                {"call": "00006106", "caller": "00006000", "plan": "reset"}, {"call": "00008008", "caller": "00008000", "plan": "left_unchanged"}],
                 "proof": {"function": P}})
        lg = wj(os.path.join(self.ledger, "noreturn_fix_log_20261116T000003Z_COMMIT.json"),
                dict(common, artifact_type="noreturn_fix_log", script_name="tools/ghidra/commit_noreturn_fix.py", plan=pl, plan_sha256=sha(pl),
                     action="CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES", reset_sites=["00005005", "00006006", "00006106"], left_unchanged_sites=["0x8008"]))
        self.pairs.append([lg, self.result(lg, "flow", [C1, C2, P], "20261117T000003Z")])
        for a in (C1, C2, P): self.log_of[a] = (lg, "flow")
        # logs the scan passes over (TG1'): older than the round's stamp, READ_ONLY, of another fixture project
        wj(os.path.join(self.ledger, "lib_signature_log_20261110T160000Z_COMMIT.json"), dict(common, artifact_type="lib_signature_log"))
        wj(os.path.join(self.ledger, "body_repair_log_20261116T000007Z_COMMIT.json"), dict(common, artifact_type="body_repair_log", run_mode="READ_ONLY"))
        wj(os.path.join(self.ledger, "body_repair_log_20261116T000008Z_COMMIT.json"), dict(common, artifact_type="body_repair_log", fixture_project=os.path.join(T, "elsewhere")))
        wj(os.path.join(self.ledger, "body_repair_log_20261116T000009Z_READ_ONLY.json"), dict(common, artifact_type="body_repair_log"))
        self.write_index()
        self.scope = wj(os.path.join(T, "scope.json"), {"artifact": "r137_r99_scope", "ruling": {"file": "fx.txt", "sha256": "0" * 64},
                                                        "flow_refresh": [{"address": C1, "reasons": [R_RESET]}, {"address": C2, "reasons": [R_RESET]},
                                                                         {"address": P, "reasons": [R_FLAG]}],
                                                        "not_applicable": [dict({"address": NA}, **NAV)]})
        self.build_fz()
        self.fl = wj(os.path.join(T, "fl.json"), {"exe_sha256": "fx", "functions": [{"entry": a, "source": "DEFAULT", "external": False, "body": rs} for a, rs in sorted(self.ranges.items())]})
        self.cmp = wj(os.path.join(T, "cmp.json"), {"artifact": "step9_fl_compare", "stop": None, "new": {"file": "fl.json", "sha256": sha(self.fl)},
                                                   "added_ranges": {F1: self.ranges[F1][1], F2: self.ranges[F2][1]}})
        self.merged()

    def limitation(self, lg, kind):
        return [f"refreshed by tools/ghidra/decompile_repaired.py from the COMMIT log {os.path.basename(lg)} (SHA-256 {sha(lg)}, kind {kind})"]

    def write_index(self):
        ents = []
        for a, rs in self.ranges.items():
            e = {"address": a, "name": "fx", "status": "written", "relative_path": f"functions/{a}.c", "sha256": sha(os.path.join(self.root, "functions", f"{a}.c")),
                 "body": {"available": True, "ranges": [{"start": lo, "end": hi} for lo, hi in rs], "non_contiguous": len(rs) > 1}}
            if a in self.log_of: e["limitations"] = self.limitation(*self.log_of[a])
            elif a in self.lim_of: e["limitations"] = self.lim_of[a]
            ents.append(e)
        ents += [dict(e) for e in self.extra]
        ents.append({"address": "0x9990", "name": "ext", "status": "external"})
        self.index = wj(os.path.join(self.root, "decompile-index.json"), {"functions": ents})

    def result(self, lg, kind, fns, utc, old=None, new=None):
        fs = []
        for a in fns:
            f = {"address": a, "body_ranges": self.ranges[a], "index_ranges_before": [self.ranges[a][0]], "old_sha256": (old or self.old_sha)[a],
                 "new_sha256": (new or self.new_sha)[a], "backup": f"{a}_{(old or self.old_sha)[a][:8]}.c",
                 "literal_counts": {"old_file": 0, "string_index": 0, "new_text": 0},
                 "literals_equal": {"old_file_vs_string_index": True, "new_text_vs_old_file": True}, "text_unchanged": False}
            if kind == "flow":
                f.update(refresh_reasons=[R_FLAG] if a == P else [R_RESET], body_range_changed=False, flow_metadata_changed=True,
                         index_ranges_updated=len(self.ranges[a]) > 1)
            fs.append(f)
        return wj(os.path.join(self.t, "results", f"decompile_repaired_{utc}.json"),
                  {"artifact": "decompile_repaired", "utc": utc, "log": lg, "log_sha256": sha(lg), "kind": kind, "fixture_project": self.proj, "functions": fs,
                   "verdict": "written and verified", "read_back": {"files_match_entries": True, "entry_ranges_are_project": True, "other_entries_equal": True,
                                                                     "other_files_equal": True}, "project_unchanged": True})

    CONTROLS = REFRESHED + ("0x4000", "0x4100")          # the round and part A (L1, L2)

    def build_fz(self):
        """the disposition world of mode freeze: part A (L1, L2) and C (R1) by add_list, B (B1), D (D1), E (E1 ended by itself, E2 stopped by
        the wrapper), the class (K1, K2), one row of comments and identifiers (M1), the four ruling files; merged() writes the rest"""
        T = self.t; fdir = os.path.join(self.root, "functions"); rd = os.path.join(T, "rulings")
        R = [wt(os.path.join(rd, f"fx_R{i}.txt"), f"fixture ruling R{i}\n") for i in (1, 2, 3)] + [wt(os.path.join(rd, "fx_R4.txt"), r4_text())]
        wt(os.path.join(fdir, f"{B1}.c"), text("tools/ghidra/export_decomp.py", "void f(void) { /* b */ }\n"))
        wt(os.path.join(fdir, f"{D1}.c"), text("tools/ghidra/export_decomp.py", 'void f(void) { g("' + D_LIT + '"); }\n'))
        s = json.load(open(self.sidx, encoding="utf-8")); s["strings"][D_LIT] = [D1]; wj(self.sidx, s)
        self.extra = [{"address": a, "name": "fx", "status": "written", "relative_path": f"functions/{a}.c", "sha256": sha(os.path.join(fdir, f"{a}.c"))} for a in (B1, D1)] \
            + [{"address": a, "name": "fx", "status": "failed"} for a in (E1, E2)]
        lst, res, rep = add_list(self, parts={"B": [B1], "D": [D1], "E": [E1, E2]},
                                 rulings=[{"file": os.path.basename(R[0]), "sha256": sha(R[0])}, {"file": os.path.basename(R[1]), "sha256": sha(R[1])}])
        at = lambda **k: dict({"completed": False, "decompiler_started": True, "decompiler_completed": False, "host_interruption": False, "memory_wrapper_interruption": False,
                               "configuration_sha256": CONF, "deadline_reached": False, "memory_limit_bytes": 1000}, **k)
        self.fz = {"lst": lst, "res": res, "rep": rep, "R": R, "att": os.path.join(T, "att"),
                   "rows": [{"address": B1, "class": "comment_only", "literal_change": "comments_only", "code_literals_equal": True},
                            {"address": D1, "class": "not_decompiled"},
                            {"address": K1, "class": "other", "literal_change": "none", "code_literals_equal": True},
                            {"address": K2, "class": "other", "literal_change": "none", "code_literals_equal": True},
                            {"address": M1, "class": "other", "literal_change": "none", "code_literals_equal": True}],
                   "table_rows": [{"address": D1, "part": "D", "status": "written", "class": "identifier_only", "body_equal": True, "literals_equal": True,
                                   "code_literals_equal": True, "literal_counts": {"stored": 1, "string_index": 1, "new": 1}, "attempt_outcome": None,
                                   "attempt": at(completed=True, decompiler_completed=True, seconds=96.5, peak_memory_bytes=100)},
                                  {"address": E1, "part": "E", "status": ST_E, "string_items": "none", "attempt_outcome": None,
                                   "attempt": at(seconds=85.5, peak_memory_bytes=500, message_present=True, message_sha256="e1" * 32, message_bytes=61)},
                                  {"address": E2, "part": "E", "status": ST_E, "string_items": "none", "attempt_outcome": "MEMORY_LIMIT_EXCEEDED",
                                   "attempt": at(memory_wrapper_interruption=True, seconds=382.0, peak_memory_bytes=990, message_present=None)}],
                   "attempt_files": [{"file": "attempt_0x4b00_new.json", "sha256": "d1" * 32, "address": D1}, {"file": "attempt_0x4c00_new.json", "sha256": "e2" * 32, "address": E1}],
                   "mark_rows": [{"file": "attempt_0x4c00_old.json", "sha256": "f1" * 32, "address": E1, "part": "E", "attempt_status": MARK_WORD,
                                  "script_status_provisional": PROVISIONAL, "final_freeze_disposition": False}],
                   "edit": {"merged": [], "table": [], "mark": [], "pop": [], "charz": []}}

    def merged(self, **kw):
        fz = self.fz
        rp = wt(os.path.join(self.t, "merged.rows.jsonl"), "".join(json.dumps(r) + "\n" for r in fz["rows"]))
        m = {"artifact": "r137_text_freshness_merge", "script_sha256": FS, "verdict": "complete", "controls_all_equal": True,
             "controls": [{"address": a, "equal": True} for a in self.CONTROLS], "index_sha256": sha(self.index), "strings_index_sha256": sha(self.sidx),
             "project_content_hash": tree_hash(self.proj),
             "disposition_required": [{"address": B1, "reasons": ["literals_equal false"]}, {"address": D1, "reasons": ["not decompiled within the deadline"]}],
             "counts": {"other": 3, "text_equal": 5, "other_comment_and_identifier": 1, "other_rest": 2},
             "gap": {"index_entries_without_function": {"now": 0, "gap_file": 0, "equal": True}, "functions_without_entry": {"now": 0, "gap_file": 0, "equal": True}},
             "targeted_refresh_not_applicable": [dict({"address": NA}, **NAV, row={"class": "text_equal", "function_exists": True, "body_equal": True,
                                                                                   "literals_equal": True, "literal_change": "none"})],
             "rows_file": {"file": os.path.basename(rp), "sha256": sha(rp)}}
        m.update(kw)
        for fn in fz["edit"]["merged"]: fn(m)
        self.mp = wj(os.path.join(self.t, "merged.json"), m); self.write_fz(m); return self.mp

    def write_fz(self, m):
        """the table, the marking, the population and the characterization, consistent with the merged result m and the store as it is now"""
        fz = self.fz; R = fz["R"]; T = self.t
        mk = {"artifact": "r137_text_freshness_attempts_invalid", "script_sha256": FS, "verdict": "complete", "ruling": {"file": os.path.basename(R[2]), "sha256": sha(R[2]), "lines": [23, 51]},
              "rows": copy.deepcopy(fz["mark_rows"]), "count": len(fz["mark_rows"])}
        for fn in fz["edit"]["mark"]: fn(mk)
        mkp = wj(os.path.join(fz["att"], "attempts_invalid.json"), mk)
        lst = {"file": os.path.basename(fz["lst"]), "sha256": sha(fz["lst"])}
        t = {"artifact": "r137_text_freshness_attempts", "script_sha256": FS, "verdict": "complete", "list": dict(lst), "attempts": copy.deepcopy(fz["attempt_files"]),
             "pins": {"index_sha256": m.get("index_sha256"), "index_sha256_after": m.get("index_sha256"), "strings_index_sha256": m.get("strings_index_sha256"),
                      "strings_index_sha256_after": m.get("strings_index_sha256"), "project_content_hash_before": m.get("project_content_hash"),
                      "project_content_hash_after": m.get("project_content_hash")},
             "configuration_sha256": CONF, "invalid_configuration_runs": {"file": os.path.basename(mkp), "sha256": sha(mkp), "rows": copy.deepcopy(fz["mark_rows"])},
             "rows": copy.deepcopy(fz["table_rows"])}
        for fn in fz["edit"]["table"]: fn(t)
        self.tp = wj(os.path.join(fz["att"], "attempts.json"), t)
        now = {"index_sha256": sha(self.index), "strings_index_sha256": sha(self.sidx), "project_content_hash": tree_hash(self.proj)}
        pop = {"artifact": "r137_text_population", "script_sha256": PS, "verdict": "complete",
               "inputs": {"second": {"file": "merged.json", "sha256": sha(self.mp)}, "list": dict(lst), "attempts": {"file": "attempts.json", "sha256": sha(self.tp)}},
               "transitions": {"unexpected": 0}, "unexpected": [], "stale_text_metadata": {"comment_only": 2, "identifier_only": 1, "other_comment_and_identifier": 1},
               "stale_text_metadata_total": 4, "substantive_class": {"count": 2, "addresses": [K1, K2]}}
        for fn in fz["edit"]["pop"]: fn(pop)
        self.pp = wj(os.path.join(T, "population.json"), pop)
        ch = {"artifact": "r137_text_characterization_merge", "script_sha256": FS, "verdict": "complete",
              "pins": {"population": {"file": "population.json", "sha256": sha(self.pp), "count": 2}, "index_sha256": now["index_sha256"], "index_sha256_after": now["index_sha256"],
                       "strings_index_sha256": now["strings_index_sha256"], "strings_index_sha256_after": now["strings_index_sha256"],
                       "project_content_hash_before": now["project_content_hash"], "project_content_hash_after": now["project_content_hash"]},
              "population": 2, "functions_per_kind": {"statement_count": 1, "other": 2, "operator_punctuation": 2, "number": 0, "type_cast": 0},
              "primary_kinds": {"statement_count": 1, "other": 1, "operator_punctuation": 0, "number": 0, "type_cast": 0}, "class_changed": 0, "not_decompiled": 0, "not_aligned": 0}
        for fn in fz["edit"]["charz"]: fn(ch)
        self.cp = wj(os.path.join(T, "characterization.json"), ch)

    def edit(self, p, fn):
        d = json.load(open(p, encoding="utf-8")); fn(d); wj(p, d)

    def relog(self, i):
        """after an edit of pair i's log: its result names the log's new SHA-256"""
        self.edit(self.pairs[i][1], lambda d: d.update(log_sha256=sha(self.pairs[i][0])))

    def argv(self, mode="refresh", pairs=None, scope=True, scope_sha=None):
        v = [mode]
        for lg, rs in (pairs if pairs is not None else self.pairs): v += ["--pair", lg, sha(lg), rs, sha(rs)]
        if scope: v += ["--flow-scope", self.scope, scope_sha or sha(self.scope)]
        if mode == "freeze":
            fz = self.fz
            v += ["--function-list", self.fl, sha(self.fl), "--fl-compare", self.cmp, sha(self.cmp), "--freshness", self.mp, sha(self.mp),
                  "--list-pair", fz["lst"], sha(fz["lst"]), fz["res"], sha(fz["res"]), "--repair", fz["lst"], sha(fz["lst"]), fz["rep"], sha(fz["rep"]),
                  "--attempts", self.tp, sha(self.tp), "--population", self.pp, sha(self.pp), "--characterization", self.cp, sha(self.cp), "--rulings"]
            for p_ in fz["R"]: v += [p_, sha(p_)]
        return v +["--project-dir", self.proj, "--decomp-root", self.root, "--strings-index", self.sidx, "--ledger-dir", self.ledger, "--out-dir", self.out]


# ---- TG10 and TG7s (HISTORY.md line 1168 (x); line 1164 (CASE TABLE)) ---------------------------------------------------------
L1, L2, R1 = "0x4000", "0x4100", "0x4800"
R_LIST = "string-literal set differs in the code (r100 A)"
TG7S_ALLOWED = ("check_log", "Refused", "literals")


def tg7s_scan(src):
    """TG7s: a scan of the syntax tree of the gate: of the module decompile_repaired the gate uses the names of TG7S_ALLOWED alone and
    imports no name from it -> the list of what fails ([] = holds)"""
    import ast
    tree = ast.parse(src); fails, aliases = [], set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "decompile_repaired": fails.append("a name imported from decompile_repaired")
        if isinstance(n, ast.Import):
            for al in n.names:
                if al.name == "decompile_repaired": aliases.add(al.asname or al.name)
    if not aliases: fails.append("decompile_repaired is not imported as a module")
    used, values = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in aliases: used.add(n.attr); values.add(id(n.value))
    if any(isinstance(n, ast.Name) and n.id in aliases and id(n) not in values for n in ast.walk(tree)): fails.append("the module used other than by one of its names")
    extra = sorted(used - set(TG7S_ALLOWED))
    if extra: fails.append("names used beyond the three: " + ", ".join(extra))
    return fails


def add_list(w, parts=None, rulings=None):
    """the world of TG10: part A (L1, L2) refreshed by the kind list, part C (R1) repaired; -> (list, list result, repair result).
    parts: the addresses of B, D and E (TG13-TG15); rulings: R1 and R2 of the disposition file (TG12); both opus-derived plumbing"""
    T = w.t; fdir = os.path.join(w.root, "functions"); bdir = os.path.join(w.root, "functions_before_refresh")
    rulings = rulings or [{"file": "fx_ruling_1.txt", "sha256": "a" * 64}, {"file": "fx_ruling_2.txt", "sha256": "b" * 64}]
    pa = {k: {"addresses": [{"address": x} for x in (parts or {}).get(k, [])]} for k in ("B", "D", "E")}
    lst = wj(os.path.join(T, "disposition.json"), {"artifact": "r137_r100_disposition", "rulings": rulings,
                                                  "parts": {"A": {"action": "refresh", "addresses": [{"address": L1}, {"address": L2}]}, "B": pa["B"],
                                                            "C": {"action": "repair string index", "addresses": [{"address": R1}]}, "D": pa["D"], "E": pa["E"]}})
    ls = sha(lst)
    lim = [f"refreshed by tools/ghidra/decompile_repaired.py from the list {os.path.basename(lst)} (SHA-256 {ls}, kind list) under the ruling {rulings[0]['file']} (SHA-256 {rulings[0]['sha256']})"]
    sets, fns = {}, []
    for ad, old_l, new_l in ((L1, ["lose lit"], ["gain lit"]), (L2, [], [])):
        w.ranges[ad] = [[ad, hex(int(ad, 16) + 0xf)]]
        ot = text("tools/ghidra/export_decomp.py", "void f(void) { " + "".join(f'g("{x}"); ' for x in old_l) + "}\n")
        nt = text("tools/ghidra/decompile_repaired.py", "void f(void) { " + "".join(f'g("{x}"); ' for x in new_l) + "h(); }\n")
        os_ = hashlib.sha256(ot.encode()).hexdigest(); wt(os.path.join(bdir, f"{ad}_{os_[:8]}.c"), ot); wt(os.path.join(fdir, f"{ad}.c"), nt)
        ns = sha(os.path.join(fdir, f"{ad}.c"))
        sets[ad] = {"stored": old_l, "new": new_l, "string_index_old": old_l, "string_index_new": new_l, "stored_code": old_l, "new_code": new_l}
        rel = lambda o, n: (lambda a_, r_: {"relation": "UNCHANGED" if not a_ and not r_ else "ADDED" if not r_ else "REMOVED" if not a_ else "REPLACED",
                                             "added": a_, "removed": r_, "same_count": len(o) == len(n)})(len(set(n) - set(o)), len(set(o) - set(n)))
        fns.append({"address": ad, "body_ranges": w.ranges[ad], "index_ranges_before": w.ranges[ad], "old_sha256": os_, "new_file_sha256": ns, "backup": f"{ad}_{os_[:8]}.c",
                    "set_sha256": {k: hashlib.sha256("\n".join(sorted(sets[ad][k])).encode()).hexdigest() for k in ("stored", "new", "string_index_old", "string_index_new")},
                    "relation": rel(old_l, new_l), "code_set_relation": rel(old_l, new_l), "refresh_reasons": [R_LIST], "body_range_changed": False,
                    "flow_metadata_changed": False, "index_ranges_updated": False})
        w.lim_of[ad] = lim
    w.ranges[R1] = [[R1, "0x480f"]]; wt(os.path.join(fdir, f"{R1}.c"), text("tools/ghidra/export_decomp.py", 'void f(void) { g("rep lit"); }\n'))
    sp = wj(os.path.join(w.root, "refresh_literal_sets", "decompile_repaired_20261118T000001Z.sets.json"), {"functions": sets})
    rdir = os.path.join(T, "results")
    reh = wj(os.path.join(rdir, "decompile_repaired_20261118T000000Z.json"), {"artifact": "decompile_repaired", "kind": "list", "mode": "rehearsal", "verdict": "rehearsal held"})
    res = wj(os.path.join(rdir, "decompile_repaired_20261118T000001Z.json"),
             {"artifact": "decompile_repaired", "utc": "20261118T000001Z", "kind": "list", "mode": "write", "list": {"file": lst, "sha256": ls}, "fixture_project": w.proj,
              "verdict": "written and verified", "project_unchanged": True, "rehearsal": {"file": os.path.basename(reh), "sha256": sha(reh)},
              "read_back": {k: True for k in ("files_match_entries", "entry_ranges_are_project", "other_entries_equal", "string_index_matches_files", "other_addresses_equal",
                                              "labels_equal", "store_manifest", "other_files_equal")},
              "sets_file": {"file": sp, "sha256": sha(sp)}, "functions": fns})
    s = json.load(open(w.sidx, encoding="utf-8")); s["strings"]["gain lit"] = [L1]; s["strings"]["rep lit"] = [R1]; wj(w.sidx, s)
    w.write_index()
    rep = wj(os.path.join(rdir, "r137_string_index_repair_20261118T000002Z.json"), {"artifact": "r137_string_index_repair", "verdict": "repaired and verified", "list": {"sha256": ls},
                                                                                   "rows": [{"address": R1, "file_sha256_after": sha(os.path.join(fdir, f"{R1}.c"))}]})
    return lst, res, rep


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--gate", default=os.path.join(GH, "r137_text_gate.py")); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    G = load("text_gate_ut", a.gate)
    base = tempfile.mkdtemp(prefix="text_gate_fx_")
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:1200]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:240] if ok else " | ".join(x for x in str(d).split(" | ") if x.startswith("!!")))
    exp = CL.load(os.path.join(GH, "bar_expected.json"))
    try:
        CL.lookup(exp, CL.T_1146, ["TG1", "TG2", "TG5"]); CL.lookup(exp, CL.T_1151, ["TG1'", "TG3'", "TG5'", "TG7", "TG8"])
        CL.lookup(exp, CL.T_1168, ["TG10", "TG11"]); CL.lookup(exp, CL.T_1164_TG7S, ["TG7s"])
        CL.lookup(exp, CL.T_1203, ["TG4'"] + [f"TG{i}" for i in range(12, 20)])
        for old, new in (("TG3", "TG3'"), ("TG4", "TG4'")):
            c_ = [c for c in exp["cases"] if c.get("id") == old]
            if len(c_) != 1 or c_[0].get("superseded_by") != [new]: raise LookupError(f"{old} is not marked superseded by {new}")
        case("expected-ids", True, "TG1, TG2, TG5; TG1', TG3', TG5', TG7, TG8; TG10, TG11; TG7s; TG4', TG12-TG19; TG3 and TG4 superseded")
    except LookupError as e: case("expected-ids", False, str(e))
    n = [0]
    def run_argv(v, utc=None):
        n[0] += 1; buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try: rc, p = G.gate(v, utc or f"20990101T{n[0]:06d}Z")
            except SystemExit as e: rc, p = (e.code if isinstance(e.code, int) else 9), None
        rec = json.load(open(p, encoding="utf-8")) if p and os.path.isfile(p) else None
        return rc, rec, buf.getvalue(), p
    def run(w, mode="refresh", pairs=None, utc=None, scope=True, scope_sha=None): return run_argv(w.argv(mode, pairs, scope, scope_sha), utc)
    def sub(label, fn, want_rc, tag, check=None):
        """one sub-case: build a world, change it, run; the result must have the exit code and name its case (tag: a str or a tuple)"""
        try:
            w = World(base); r = fn(w); rc, rec, con, _ = r if isinstance(r, tuple) and len(r) == 4 else run(w)
            why = (rec or {}).get("reason") or ""
            tags = tag if isinstance(tag, tuple) else (tag,)
            ok = rc == want_rc and (want_rc == 0 or any(t in why for t in tags)) and (check is None or check(rec))
            return ok, f"{label}: rc {rc} {why[:110]}"
        except BaseException as e: return False, f"{label}: crashed {e!r}"
    def group(cid, subs):
        res = [sub(*s) for s in subs]; case(cid, all(o for o, _ in res), " | ".join(("" if o else "!! ") + d for o, d in res))
    def drop_pair(i): return lambda w: run(w, pairs=[p for k, p in enumerate(w.pairs) if k != i])
    FZ = lambda change: (lambda w: (change(w), w.merged(), run(w, "freeze"))[2])
    # TG1 and TG1'
    def other_log(w): wj(os.path.join(w.ledger, "body_repair_log_20261116T000005Z_COMMIT.json"), json.load(open(w.pairs[0][0], encoding="utf-8")))
    def committer(w): wj(os.path.join(w.ledger, "promotion_log_20261116T000006Z_COMMIT.json"), {"artifact_type": "promotion_log", "run_mode": "COMMIT", "saved": True, "fixture_project": w.proj})
    def swap(w): return run(w, pairs=[[w.pairs[0][0], w.pairs[1][1]], w.pairs[1], w.pairs[2]])
    def badsha(w): v = w.argv(); v[3] = "0" * 64; return run_argv(v)
    def twice(w): return run(w, pairs=[w.pairs[0], [w.pairs[0][0], w.pairs[1][1]], w.pairs[2]])
    def saved_false(w): w.edit(w.pairs[0][0], lambda d: d.update(saved=False)); w.relog(0)
    group("TG1", [("two body pairs and a flow pair hold; older, READ_ONLY, foreign-project logs passed over", lambda w: None, 0, ""),
                  ("result with another verdict", lambda w: w.edit(w.pairs[0][1], lambda d: d.update(verdict="FAILURE after the write")), 3, "(TG1)"),
                  ("project_unchanged false", lambda w: w.edit(w.pairs[0][1], lambda d: d.update(project_unchanged=False)), 3, "(TG1)"),
                  ("one key of read_back false", lambda w: w.edit(w.pairs[1][1], lambda d: d["read_back"].update(other_entries_equal=False)), 3, "(TG1)"),
                  ("one key of literals_equal false", lambda w: w.edit(w.pairs[2][1], lambda d: d["functions"][1]["literals_equal"].update(new_text_vs_old_file=False)), 3, "(TG1)"),
                  ("a result of another log", swap, 3, "(TG1)"),
                  ("a further COMMIT log of a body repair with no pair", other_log, 3, "(TG1')"),
                  ("a COMMIT log of another committer", committer, 3, "(TG1')"),
                  ("a pair left out: its log in the folder has no pair", drop_pair(1), 3, "(TG1')"),
                  ("refused: a file with another SHA-256", badsha, 2, "(TG1)"),
                  ("refused: a log in two pairs", twice, 2, "(TG1)"),
                  ("(opus-derived) a log that is not a saved COMMIT log (saved false)", saved_false, 3, "(TG1)")])
    group("TG1'", [("a COMMIT log later than the stamp that holds neither run_mode nor saved",
                    lambda w: wj(os.path.join(w.ledger, "promotion_log_20261116T000006Z_COMMIT.json"), {"artifact_type": "promotion_log", "entries": [], "fixture_project": w.proj}), 3, "(TG1')"),
                   ("a name without a stamp", lambda w: wj(os.path.join(w.ledger, "body_repair_log_COMMIT.json"), {}), 3, "(TG1')"),
                   ("a file that is not JSON", lambda w: wt(os.path.join(w.ledger, "body_repair_log_20261116T000006Z_COMMIT.json"), "not json {"), 3, "(TG1')")])
    # TG2
    def chain(w, ok):
        f = os.path.join(w.root, "functions", f"{F1}.c"); prev = w.new_sha[F1]
        bdir = os.path.join(w.root, "functions_before_refresh"); shutil.copyfile(f, os.path.join(bdir, f"{F1}_{prev[:8]}.c"))
        open(f, "a", encoding="utf-8", newline="\n").write("/* second */\n"); new2 = sha(f)
        lg = wj(os.path.join(w.ledger, "body_repair_log_20261116T000004Z_COMMIT.json"), dict(json.load(open(w.pairs[0][0], encoding="utf-8")), generated_utc="second commit"))
        w.edit(w.index, lambda d: [e.update(sha256=new2, limitations=w.limitation(lg, "body")) for e in d["functions"] if e["address"] == F1])
        old = dict(w.old_sha, **{F1: prev if ok else w.old_sha[F1]}); new = dict(w.new_sha, **{F1: new2})
        rs = w.result(lg, "body", [F1], "20261117T000009Z", old=old, new=new)
        return run(w, pairs=w.pairs + [[lg, rs]])
    def lit_unlisted(w):
        f = os.path.join(w.root, "functions", f"{F2}.c"); open(f, "a", encoding="utf-8", newline="\n").write('x = "unlisted";\n'); s = sha(f)
        w.edit(w.index, lambda d: [e.update(sha256=s) for e in d["functions"] if e["address"] == F2])
        w.edit(w.pairs[1][1], lambda d: d["functions"][0].update(new_sha256=s))
    def not_tool(w):
        p = os.path.join(w.root, "functions", f"{C2}.c"); wt(p, open(p, encoding="utf-8").read().replace("decompile_repaired.py", "export_decomp.py", 1))
        w.edit(w.index, lambda d: [e.update(sha256=sha(p)) for e in d["functions"] if e["address"] == C2])
        w.edit(w.pairs[2][1], lambda d: d["functions"][1].update(new_sha256=sha(p)))
    def together(w):
        p = os.path.join(w.root, "functions", f"{F1}.c"); open(p, "a", encoding="utf-8", newline="\n").write("/* later */\n")
        w.edit(w.index, lambda d: [e.update(sha256=sha(p)) for e in d["functions"] if e["address"] == F1])
    group("TG2", [("the store as the tool leaves it", lambda w: None, 0, ""),
                  ("the file changed after the refresh", lambda w: open(os.path.join(w.root, "functions", f"{F1}.c"), "a").write("//x\n"), 3, "(TG2)"),
                  ("the entry's sha256 of another text", lambda w: w.edit(w.index, lambda d: [e.update(sha256="0" * 64) for e in d["functions"] if e["address"] == F2]), 3, "(TG2)"),
                  ("the entry's ranges changed", lambda w: w.edit(w.index, lambda d: [e["body"]["ranges"].pop() for e in d["functions"] if e["address"] == F1]), 3, "(TG2)"),
                  ("the backup missing", lambda w: os.remove(os.path.join(w.root, "functions_before_refresh", f"{C1}_{w.old_sha[C1][:8]}.c")), 3, "(TG2)"),
                  ("the backup with other content", lambda w: open(os.path.join(w.root, "functions_before_refresh", f"{F2}_{w.old_sha[F2][:8]}.c"), "a").write("x"), 3, "(TG2)"),
                  ("a literal in the file that the string index does not list", lit_unlisted, 3, "(TG2)"),
                  ("two results for one function that do not chain", lambda w: chain(w, False), 3, "(TG2)"),
                  ("(opus-derived) the file and its entry changed together after the refresh", together, 3, "(TG2)"),
                  ("(opus-derived) two results for one function that chain", lambda w: chain(w, True), 0, ""),
                  ("(opus-derived) a file not written by the refresh tool", not_tool, 3, "(TG2)")])
    # TG3' (mode freeze)
    group("TG3'", [("all hold", FZ(lambda w: None), 0, ""),
                   ("a function that differs in the comparison and has no body pair", FZ(lambda w: w.edit(w.cmp, lambda d: d["added_ranges"].update({"0x9000": ["0x9000", "0x9001"]}))), 3, "(TG3')"),
                   ("a body pair whose function does not differ", FZ(lambda w: w.edit(w.cmp, lambda d: d["added_ranges"].pop(F2))), 3, "(TG3')"),
                   ("an entry of a body pair whose ranges are not the list's",
                    FZ(lambda w: (w.edit(w.fl, lambda d: [x.update(body=x["body"][:1]) for x in d["functions"] if x["entry"] == F1]), w.edit(w.cmp, lambda d: d["new"].update(sha256=sha(w.fl))))), 3, "(TG3')"),
                   ("an entry of a flow pair whose ranges are not the list's",
                    FZ(lambda w: (w.edit(w.fl, lambda d: [x.update(body=[["0x5000", "0x5010"]]) for x in d["functions"] if x["entry"] == C1]), w.edit(w.cmp, lambda d: d["new"].update(sha256=sha(w.fl))))), 3, "(TG3')"),
                   ("a comparison of another function list", FZ(lambda w: w.edit(w.cmp, lambda d: d["new"].update(sha256="0" * 64))), 3, "(TG3')")])
    # TG7
    def flag_false(w): w.edit(w.pairs[2][0], lambda d: d["reopen_verification"].update(flag_clear=False)); w.relog(2)
    def one_more(w):
        def add(d): d["functions"].append(dict(d["functions"][0], address=OTHER))
        w.edit(w.pairs[2][1], add)
    group("TG7", [("all hold (refresh)", lambda w: None, 0, ""), ("(opus-derived) all hold (freeze)", FZ(lambda w: None), 0, ""),
                  ("a flow result that lacks one caller", lambda w: w.edit(w.pairs[2][1], lambda d: d["functions"].pop(1)), 3, "(TG7)"),
                  ("a flow result that lacks the plan's proof.function", lambda w: w.edit(w.pairs[2][1], lambda d: d["functions"].pop(2)), 3, "(TG7)"),
                  ("a flow result with one function more", one_more, 3, "(TG7)"),
                  ("a scope file that lacks an address the log changes", lambda w: w.edit(w.scope, lambda d: d["flow_refresh"].pop(1)), 3, "(TG7)"),
                  ("a scope file with an address the log does not change", lambda w: w.edit(w.scope, lambda d: d["flow_refresh"].append({"address": "0x9000", "reasons": [R_RESET]})), 3, "(TG7)"),
                  ("a scope reason that is not the part's", lambda w: w.edit(w.scope, lambda d: d["flow_refresh"][0].update(reasons=[R_FLAG])), 3, "(TG7)"),
                  ("flag_clear false in one block", flag_false, 3, "(TG7)"),
                  ("mode freeze with body pairs alone (a world without the flow commit)", lambda w: (os.remove(w.pairs[2][0]), w.merged(), run(w, "freeze", pairs=w.pairs[:2]))[2], 3, "(TG7)"),
                  ("(opus-derived) the log changes C2, and neither the result nor the scope holds it",
                   lambda w: (w.edit(w.pairs[2][1], lambda d: d["functions"].pop(1)), w.edit(w.scope, lambda d: d["flow_refresh"].pop(1))), 3, "(TG7)"),
                  ("(opus-derived) other_flags_equal false in one block", lambda w: (w.edit(w.pairs[2][0], lambda d: d["checks_inside_checkpoint"].update(other_flags_equal=False)), w.relog(2)), 3, "(TG7)")])
    # TG8
    def na_row(rec):
        r = (rec or {}).get("not_refreshed") or []
        return len(r) == 1 and r[0]["address"] == NA and all(r[0][k] == v for k, v in NAV.items()) and r[0]["sites_left_unchanged"] == 1 \
            and r[0]["on_bar_list"] == "held by the freeze writer (FR14)" and r[0]["row"] == {"class": "text_equal", "body_equal": True, "literals_equal": True, "literal_change": "none"} \
            and rec["flow_scope"]["sha256"] and rec["completeness"]["flow"]["held"] is True
    def names_na(w):
        def add(d): d["functions"].append(dict(d["functions"][0], address=NA))
        w.edit(w.pairs[2][1], add)
    group("TG8", [("all hold -> pass with the row (freeze)", FZ(lambda w: None), 0, "", na_row),
                  ("a result that names the address", names_na, 3, "(TG8)"),
                  ("the address as the caller of a reset site", lambda w: w.edit(w.scope, lambda d: d["not_applicable"][0].update(address=C2)), 3, "(TG8)"),
                  ("the address among the functions that differ (freeze)", FZ(lambda w: w.edit(w.cmp, lambda d: d["added_ranges"].update({NA: ["0x8000", "0x8001"]}))), 3, "(TG8)"),
                  ("a merged result without its row (freeze)", lambda w: (w.merged(targeted_refresh_not_applicable=[]), run(w, "freeze"))[1], 3, "(TG8)"),
                  ("refused: another SHA-256", lambda w: run(w, scope_sha="0" * 64), 2, "(TG8)"),
                  ("refused: a flow pair without --flow-scope", lambda w: run(w, scope=False), 2, "(TG8)"),
                  ("refused: --flow-scope with body pairs alone in mode refresh", lambda w: run(w, pairs=w.pairs[:2]), 2, "(TG8)"),
                  ("refused: mode freeze without it", lambda w: (w.merged(), run(w, "freeze", scope=False))[1], 2, "(TG8)")])
    # TG4' (mode freeze; HISTORY.md line 1203 (ix), supersedes TG4 in its last rule)
    def m4(**kw): return lambda w: (w.merged(**kw), run(w, "freeze"))[1]
    def proj_changed(w): w.merged(); wt(os.path.join(w.proj, "later.txt"), "x"); return run(w, "freeze")
    def passes(w):
        w.merged(); rc, rec, con, p = run(w, "freeze")
        td = ((rec or {}).get("freeze") or {}).get("text_disposition") or {}
        ok = rec["verdict"] == "freeze may be written" and list(td.get("requirements", {})) == list(REQ_KEYS) and all(v is True for v in td["requirements"].values())
        return (rc if ok else 98), rec, con, p
    ctl_all = lambda **eq: [{"address": a_, "equal": eq.get(a_, True)} for a_ in World.CONTROLS]
    def freeze_argv_without(w, flag, n):
        w.merged(); v = w.argv("freeze"); i = v.index(flag); return run_argv(v[:i] + v[i + 1 + n:])
    def repair_other_list(w):
        w.merged(); v = w.argv("freeze"); i = v.index("--repair")
        cp = os.path.join(w.t, "disposition_copy.json"); shutil.copyfile(w.fz["lst"], cp); open(cp, "a").write(" ")
        v[i + 1:i + 3] = [cp, sha(cp)]; return run_argv(v)
    def c_unlisted_fz(w): s = json.load(open(w.sidx, encoding="utf-8")); s["strings"].pop("rep lit"); wj(w.sidx, s)
    group("TG4'", [("all hold, with two addresses in the list (one of B, the one of D) and a class `other` above zero -> freeze may be written", passes, 0, ""),
                   ("a control missing", m4(controls=[c for c in ctl_all() if c["address"] != C2]), 3, "(TG4')"),
                   ("a control not equal", m4(controls=ctl_all(**{C2: False})), 3, "(TG4')"),
                   ("the index changed after the measurement", m4(index_sha256="1" * 64), 3, "(TG4')"),
                   ("a file of the project folder changed after the measurement", proj_changed, 3, "(TG4')"),
                   ("a merged result with another verdict", m4(verdict="control failed"), 3, "(TG4')"),
                   ("(opus-derived) controls_all_equal false", m4(controls_all_equal=False), 3, "(TG4')"),
                   ("(opus-derived) the string index changed after the measurement", m4(strings_index_sha256="2" * 64), 3, "(TG4')"),
                   ("a function of the list pair that is no control", m4(controls=[c for c in ctl_all() if c["address"] != L1]), 3, "(TG4')"),
                   ("a repaired target whose listed set is no longer its file's", FZ(c_unlisted_fz), 3, "(TG10)"),
                   ("refused: mode freeze without --attempts", lambda w: freeze_argv_without(w, "--attempts", 2), 2, "(TG4')"),
                   ("refused: mode freeze without --list-pair", lambda w: freeze_argv_without(w, "--list-pair", 4), 2, "(TG4')"),
                   ("refused: another SHA-256 of the population", lambda w: (w.merged(), (lambda v: run_argv(v[:v.index("--population") + 2] + ["0" * 64] + v[v.index("--population") + 3:]))(w.argv("freeze")))[1], 2, "(TG17)"),
                   ("(opus-derived) refused: a --repair of another disposition file", repair_other_list, 2, "(TG4')"),
                   ("(opus-derived) refused: --attempts in mode refresh", lambda w: (w.merged(), run_argv(w.argv() + ["--attempts", w.tp, sha(w.tp)]))[1], 2, "(TG4')")])
    # TG5
    def store_lines_sha(w):
        return hashlib.sha256((("\n".join(sorted(f"{os.path.relpath(os.path.join(dp, f), w.root).replace(os.sep, '/')} {sha(os.path.join(dp, f))}"
                                                 for dp, _, fs in os.walk(os.path.join(w.root, 'functions')) for f in fs))) + "\n").encode()).hexdigest()
    def tg5():
        w = World(base); w.merged(); rc, rec, con, p = run(w, "freeze", utc="20990102T000000Z")
        fields = rc == 0 and rec["mode"] == "freeze" and rec["script_sha256"] == sha(a.gate) and len(rec["pairs"]) == 3 \
            and all(set(x) == {"log", "kind", "result"} and x["log"]["sha256"] and x["result"]["sha256"] for x in rec["pairs"]) \
            and [x["kind"] for x in rec["pairs"]] == ["body", "body", "flow"] \
            and {r["address"] for r in rec["functions"]} == set(World.CONTROLS) and all(set(r) >= {"address", "backup", "prior_sha256", "new_sha256", "ranges"} for r in rec["functions"]) \
            and rec["store"] == {"index_sha256": sha(w.index), "strings_index_sha256": sha(w.sidx), "store_files_sha256": store_lines_sha(w)} \
            and rec["freeze"]["function_list"]["file_sha256"] == sha(w.fl) and rec["freeze"]["fl_compare"]["sha256"] == sha(w.cmp) \
            and rec["freeze"]["freshness"]["sha256"] == sha(w.mp) and rec["freeze"]["freshness"]["counts"] == json.load(open(w.mp, encoding="utf-8"))["counts"] \
            and set(rec["freeze"]["freshness"]["gap"]) == {"index_entries_without_function", "functions_without_entry"} and rec["verdict"] == "freeze may be written"
        before = sha(p); rc2, _, con2, _ = run(w, "freeze", utc="20990102T000000Z")
        exists = rc2 == 2 and sha(p) == before and "exists" in con2
        raw = open(p, encoding="utf-8").read()
        noleak = SECRET not in raw and SECRET not in con and "caller literal" not in raw and '"name"' not in raw and "void f_" not in raw \
            and D_LIT not in raw and D_LIT not in con
        case("TG5", fields and exists and noleak, f"every field {fields}; an existing record of the same name refused, file unchanged {exists}; no literal, name or pseudocode in record or console {noleak}")
    try: tg5()
    except BaseException as e: case("TG5", False, f"crashed {e!r}")
    # TG5'
    def fields5(mode):
        def chk(rec):
            fr = {r["address"]: r for r in rec["functions"] if r["address"] in World.REFRESHED}          # the list pair's rows (mode freeze) are TG10's
            want = {F1: ("body", [R_BODY], True, False, True), F2: ("body", [R_BODY], True, False, True), C1: ("flow", [R_RESET], False, True, False),
                    C2: ("flow", [R_RESET], False, True, False), P: ("flow", [R_FLAG], False, True, False)}
            got = {k: (v["kind"], v["refresh_reasons"], v["body_range_changed"], v["flow_metadata_changed"], v["index_ranges_updated"]) for k, v in fr.items()}
            sup = all(v["supersession"]["entry_names_log"] is True and v["supersession"]["kept_file"] == v["backup"] and v["supersession"]["log"]["sha256"] for v in fr.values())
            ctl = all(list(v["controls"]) == ["post_commit_text_from_project", "index_entry_matches_text_hash", "index_ranges_match_final_function_list",
                                              "prior_file_retained_with_supersession_link", "literal_set_equals_prior_or_stop"] for v in fr.values())
            if mode == "freeze": vals = all(all(x is True for x in v["controls"].values()) for v in fr.values())
            else: vals = all(v["controls"]["post_commit_text_from_project"] == "at the refresh; at the freeze by TG4" and v["controls"]["index_ranges_match_final_function_list"] == "not checked in mode refresh"
                             and v["controls"]["index_entry_matches_text_hash"] is True for v in fr.values())
            body = rec["completeness"]["body"] == "not checked in mode refresh" if mode == "refresh" else rec["completeness"]["body"]["held"] is True
            return got == want and sup and ctl and vals and body
        return chk
    group("TG5'", [("a pass in mode refresh -> every field", lambda w: None, 0, "", fields5("refresh")),
                   ("a pass in mode freeze -> every field", FZ(lambda w: None), 0, "", fields5("freeze")),
                   ("a flow result with flow_metadata_changed false", lambda w: w.edit(w.pairs[2][1], lambda d: d["functions"][0].update(flow_metadata_changed=False)), 3, "(TG5')"),
                   ("a flow result without refresh_reasons", lambda w: w.edit(w.pairs[2][1], lambda d: d["functions"][0].pop("refresh_reasons")), 3, "(TG5')"),
                   ("an entry whose limitations names another log", lambda w: w.edit(w.index, lambda d: [e.update(limitations=["refreshed from the COMMIT log other.json (SHA-256 " + "1" * 64 + ")"]) for e in d["functions"] if e["address"] == C1]), 3, "(TG5')"),
                   ("a body result without the four keys -> pass (the world's body results hold none of them)",
                    lambda w: None if not any(k in f for p_ in w.pairs[:2] for f in json.load(open(p_[1], encoding="utf-8"))["functions"] for k in G.REC_KEYS) else 1 / 0,
                    0, "", lambda rec: rec["verdict"] == "refresh held"),
                   ("(opus-derived) a body result whose own key differs from the gate's", lambda w: w.edit(w.pairs[0][1], lambda d: d["functions"][0].update(body_range_changed=False)), 3, "(TG5')"),
                   ("(opus-derived) index_ranges_updated of a flow result not the gate's", lambda w: w.edit(w.pairs[2][1], lambda d: d["functions"][0].update(index_ranges_updated=True)), 3, "(TG5')")])
    # TG10 (mode refresh): the list pair and the repair
    def lrun(w, lst, res, rep, mode="refresh", lsha=None):
        v = w.argv(mode) + ["--list-pair", lst, sha(lst), res, lsha or sha(res), "--repair", lst, sha(lst), rep, sha(rep)]
        return run_argv(v)
    def tg10(change=None, mode="refresh", lsha=None):
        def fn(w):
            lst, res, rep = w.fz["lst"], w.fz["res"], w.fz["rep"]           # the world holds the list of add_list since TG4' (line 1203)
            if change: change(w, lst, res, rep)
            return lrun(w, lst, res, rep, mode, lsha)
        return fn
    def list_rows(rec):
        fr = {r["address"]: r for r in rec["functions"]}
        rows = [fr.get(L1), fr.get(L2)]
        ok = all(r and r["kind"] == "list" and (r["refresh_reasons"], r["body_range_changed"], r["flow_metadata_changed"], r["index_ranges_updated"]) == ([R_LIST], False, False, False)
                 and r["supersession"].get("entry_names_list") is True and r["supersession"]["list"]["sha256"]
                 and list(r["controls"]) == ["post_commit_text_from_project", "index_entry_matches_text_hash", "index_ranges_match_final_function_list",
                                             "prior_file_retained_with_supersession_link", "literal_sets_recorded_old_and_new"] for r in rows)
        return ok and len(rec["list_pairs"]) == 1 and rec["list_pairs"][0]["sets_file"]["sha256"] and rec["repair"]["targets"] == 1 and rec["repair"]["held"] is True \
            and rec["verdict"] == "refresh held" and len(rec["functions"]) == 7 and "lose lit" not in json.dumps(rec) and "gain lit" not in json.dumps(rec)
    def ed(path_of, fn): return lambda w, lst, res, rep: w.edit(path_of(w, lst, res, rep), fn)
    def other_list_entry(w, lst, res, rep):
        w.edit(w.index, lambda d: [e.update(limitations=[e["limitations"][0].replace(sha(lst), "1" * 64)]) for e in d["functions"] if e["address"] == L1])
    def c_unlisted(w, lst, res, rep):
        s = json.load(open(w.sidx, encoding="utf-8")); s["strings"].pop("rep lit"); wj(w.sidx, s)
    def c_changed(w, lst, res, rep): open(os.path.join(w.root, "functions", f"{R1}.c"), "a", encoding="utf-8", newline="\n").write("/* after */\n")
    def more(d): d["functions"].append(dict(d["functions"][1], address="0x4200"))
    group("TG10", [("both hold -> pass", tg10(), 0, "", list_rows),
                   ("refused: another SHA-256", tg10(lsha="0" * 64), 2, "(TG10)"),
                   ("a list result that lacks one address of A", tg10(ed(lambda w, l, r, p: r, lambda d: d["functions"].pop(1))), 3, "(TG10)"),
                   ("a list result with an address more", tg10(ed(lambda w, l, r, p: r, more)), 3, "(TG10)"),
                   ("the sets file changed", tg10(lambda w, l, r, p: open(json.load(open(r, encoding="utf-8"))["sets_file"]["file"], "a").write(" ")), 3, "(TG10)"),
                   ("a relation in the result that is not the sets'", tg10(ed(lambda w, l, r, p: r, lambda d: d["functions"][0]["relation"].update(relation="ADDED"))), 3, "(TG10)"),
                   ("an entry that names another list", tg10(other_list_entry), 3, "(TG10)"),
                   ("a target of C whose listed set is not its file's", tg10(c_unlisted), 3, "(TG10)"),
                   ("a stored file of C changed after the repair", tg10(c_changed), 3, "(TG10)"),
                   ("(opus-derived) the rehearsal missing", tg10(lambda w, l, r, p: os.remove(os.path.join(os.path.dirname(r), "decompile_repaired_20261118T000000Z.json"))), 3, "(TG10)")])
    # (the sub-case "(opus-derived) refused in mode freeze" of line 1178 is withdrawn: TG4' of line 1203 takes the refusal out)
    # TG12-TG19 (mode freeze; HISTORY.md line 1203 (ix))
    def ed_fz(kind, fn): return lambda w: w.fz["edit"][kind].append(fn)
    def trow(i, **kw): return lambda w: w.fz["table_rows"][i].update(kw)
    def tatt(i, **kw): return lambda w: w.fz["table_rows"][i]["attempt"].update(kw)
    def tdisp(rec): return ((rec or {}).get("freeze") or {}).get("text_disposition") or {}
    def req_false(key): return lambda rec: tdisp(rec).get("requirements", {}).get(key) is False and rec["verdict"] != "freeze may be written"
    P_ = lambda chk: FZ(lambda w: None)             # a pass in mode freeze; the record's check is the sub-case's
    def r4_changed(w):
        w.merged(); v = w.argv("freeze"); open(w.fz["R"][3], "a").write("x"); return run_argv(v)
    def r4_line51(w): wt(w.fz["R"][3], r4_text("**r108: (a).**"))
    def tg12_rec(rec):
        td = tdisp(rec)
        return [x["id"] for x in td["rulings"]] == ["R1", "R2", "R3", "R4"] and all(len(x["sha256"]) == 64 for x in td["rulings"]) \
            and td["r108_disposition"]["option"] == "(b)" and td["r108_disposition"]["line"] == 51 and td["r108_disposition"]["file"] == "fx_R4.txt"
    group("TG12", [("held", P_(None), 0, "", tg12_rec),
                   ("R4 changed in one byte -> refused", r4_changed, 2, "(TG12)"),
                   ("a file whose line 51 holds another option", FZ(r4_line51), 3, "(TG12)", req_false("r108_disposition_pinned_by_hash")),
                   ("a marking that names another R3", FZ(ed_fz("mark", lambda d: d["ruling"].update(sha256="9" * 64))), 3, "(TG12)")])
    def tg13_rec(rec):
        b = tdisp(rec)["part_b"]
        return b["count"] == 1 and b["addresses"] == [B1] and b["addresses_sha256"] == hashlib.sha256(B1.encode()).hexdigest() and b["disposition"] == "keep and report" \
            and b["ruling"]["id"] == "R1" and b["ruling"]["lines"] == [51, 67] and b["accepted_and_recorded"] is True
    group("TG13", [("held", P_(None), 0, "", tg13_rec),
                   ("an address of B missing from the list", m4(disposition_required=[{"address": D1, "reasons": ["x"]}]), 3, "(TG13)"),
                   ("an address in the list that is of neither part", m4(disposition_required=[{"address": a_, "reasons": ["x"]} for a_ in (B1, D1, OTHER)]), 3, "(TG13)"),
                   ("a row of B with literal_change code", FZ(lambda w: w.fz["rows"][0].update(literal_change="code")), 3, "(TG13)")])
    def tg14_rec(rec):
        d = tdisp(rec)["final_rows"][0]
        return d["function_entry"] == D1 and d["part"] == "D" and "status" not in d and d["attempt_outcome"] == "CONFORMING_REDECOMPILE_COMPLETED" \
            and d["measurement_60s_result"] == "NOT_FORMED_WITHIN_MEASUREMENT_DEADLINE" and d["text_drift_class"] == "IDENTIFIERS_ONLY" \
            and d["body_ranges_equal"] is True and d["literal_set_equal"] is True and d["string_items"] == "retained" \
            and d["evidence"] == {"seconds": 96.5, "peak_memory_bytes": 100, "memory_limit_bytes": 1000, "literal_counts": {"stored": 1, "string_index": 1, "new": 1}, "configuration_sha256": CONF}
    def d_fewer(w): s = json.load(open(w.sidx, encoding="utf-8")); s["strings"].pop(D_LIT); wj(w.sidx, s)
    group("TG14", [("held -> the row", P_(None), 0, "", tg14_rec),
                   ("completed false", FZ(tatt(0, completed=False)), 3, "(TG14)"),
                   ("body_equal false", FZ(trow(0, body_equal=False)), 3, "(TG14)"),
                   ("literals_equal false", FZ(trow(0, literals_equal=False)), 3, "(TG14)"),
                   ("the string index listing one item fewer than the file", FZ(d_fewer), 3, "(TG14)"),
                   ("the stored file changed", FZ(lambda w: open(os.path.join(w.root, "functions", f"{D1}.c"), "a").write("/* x */\n")), 3, "(TG14)"),
                   ("the class comment_only", FZ(trow(0, **{"class": "comment_only"})), 3, "(TG14)")])
    def tg15_rec(rec):
        r = tdisp(rec)["final_rows"][1:]
        a_ = r[0] == {"function_entry": E1, "part": "E", "status": ST_E, "attempt_outcome": "DECOMPILER_DID_NOT_COMPLETE", "string_items": "none", "retry_permitted": False,
                      "evidence": {"seconds": 85.5, "peak_memory_bytes": 500, "deadline_reached": False, "message_present": True, "message_sha256": "e1" * 32, "message_bytes": 61}}
        b_ = r[1] == {"function_entry": E2, "part": "E", "status": ST_E, "attempt_outcome": "MEMORY_LIMIT_EXCEEDED", "string_items": "none", "retry_permitted": False,
                      "configured_memory_limit_bytes": 1000, "observed_peak_memory_bytes": 990, "elapsed_seconds": 382.0, "deadline_reached": False, "host_interrupted": False}
        return len(r) == 2 and a_ and b_ and tdisp(rec)["host_interrupted_rows"] == [] and tdisp(rec)["host_interrupted_statement"] == f"no row has the status {ST_HOST}"
    def e_lit(w): s = json.load(open(w.sidx, encoding="utf-8")); s["strings"]["e lit"] = [E1]; wj(w.sidx, s)
    group("TG15", [("one row that ended by itself and one stopped by the wrapper -> the two rows", P_(None), 0, "", tg15_rec),
                   ("an address of E without a row", FZ(lambda w: w.fz["table_rows"].pop(2)), 3, "(TG15)"),
                   ("a row with the status of R3 159", FZ(trow(1, status=ST_HOST)), 3, "(TG15)"),
                   ("a row of E that completed", FZ(tatt(1, completed=True)), 3, "(TG15)"),
                   ("a stored file present for an address of E", FZ(lambda w: wt(os.path.join(w.root, "functions", f"{E1}.c"), "x\n")), 3, "(TG15)"),
                   ("a string-index item for an address of E", FZ(e_lit), 3, "(TG15)"),
                   ("a row that ended by itself with decompiler_started false", FZ(tatt(1, decompiler_started=False)), 3, "(TG15)"),
                   ("(opus-derived) a row that ended by itself with host_interruption true", FZ(tatt(1, host_interruption=True)), 3, "(TG15)"),
                   ("(opus-derived) a wrapper row with host_interruption true", FZ(tatt(2, host_interruption=True)), 3, "(TG15)")])
    def tg16_rec(rec):
        iv = tdisp(rec)["invalid_configuration_attempts"]; raw = json.dumps(rec)
        return iv["count"] == 1 and iv["marking"]["file"] == "attempts_invalid.json" and len(iv["marking"]["sha256"]) == 64 and iv["role"] == "historical only" \
            and PROVISIONAL not in raw and MARK_WORD not in raw
    group("TG16", [("held; the record of a pass holds no provisional status word", P_(None), 0, "", tg16_rec),
                   ("a marking row with final_freeze_disposition true", FZ(lambda w: w.fz["mark_rows"][0].update(final_freeze_disposition=True)), 3, "(TG16)"),
                   ("a table formed from a marked result", FZ(lambda w: w.fz["attempt_files"].append({"file": "attempt_0x4c00_old.json", "sha256": "f1" * 32, "address": E1})), 3, "(TG16)")])
    def tg17_rec(rec):
        td = tdisp(rec); s_, d_ = td["stale_text_metadata"], td["substantive_drift"]
        return s_ == {"comments_only": 2, "identifiers_only": 1, "comments_and_identifiers_only": 1, "total": 4} \
            and d_ == {"count": 2, "primary_kinds": {"statement_count": 1, "other": 1, "operator_punctuation": 0, "number": 0, "type_cast": 0},
                       "functions_per_kind": {"statement_count": 1, "other": 2, "operator_punctuation": 2, "number": 0, "type_cast": 0}, "not_aligned": 0,
                       "code_literal_sets_equal": True, "refreshed": False, "stored_text_class": "SUBSTANTIVE_DRIFT"}
    group("TG17", [("held", P_(None), 0, "", tg17_rec),
                   ("a population of another merged result", FZ(ed_fz("pop", lambda d: d["inputs"]["second"].update(sha256="0" * 64))), 3, "(TG17)"),
                   ("a characterization of another population", FZ(ed_fz("charz", lambda d: d["pins"]["population"].update(sha256="0" * 64))), 3, "(TG17)"),
                   ("one changed", FZ(ed_fz("charz", lambda d: d.update(class_changed=1))), 3, "(TG17)"),
                   ("one not decompiled", FZ(ed_fz("charz", lambda d: d.update(not_decompiled=1))), 3, "(TG17)"),
                   ("a count other that is not the sum", m4(counts={"other": 4, "text_equal": 5}), 3, "(TG17)"),
                   ("a row of the class with code_literals_equal false", FZ(lambda w: w.fz["rows"][2].update(code_literals_equal=False)), 3, "(TG17)"),
                   ("a characterization with other hashes than now's", FZ(ed_fz("charz", lambda d: d["pins"].update(index_sha256="0" * 64))), 3, "(TG17)"),
                   ("(opus-derived) a metadata total that is not the sum", FZ(ed_fz("pop", lambda d: d.update(stale_text_metadata_total=5))), 3, "(TG17)"),
                   ("(opus-derived) primary kinds that do not add up", FZ(ed_fz("charz", lambda d: d["primary_kinds"].update(number=1))), 3, "(TG17)")])
    # TG13-x, TG13-y1 - TG13-y3 (HISTORY.md line 1253 (iii); in this test alone): one row put before the fixture's own rows of the rows file
    def pre_row(row): return FZ(lambda w: w.fz["rows"].insert(0, row))
    def stop_rec(rec): return (rec or {}).get("verdict") == "STOP" and req_false("part_b_comment_only_literal_differences_accepted_and_recorded")(rec)
    group("TG13-x", [("an external row EXTERNAL:0x1 before the fixture's rows -> freeze may be written, part_b and the class as held",
                      pre_row({"address": "EXTERNAL:0x1", "status": "external"}), 0, "",
                      lambda rec: rec["verdict"] == "freeze may be written" and tg13_rec(rec) and tg17_rec(rec))])
    group("TG13-y1", [("a row EXTERNAL:0x2 of status written -> STOP (TG13), the record written", pre_row({"address": "EXTERNAL:0x2", "status": "written"}), 3, "(TG13)", stop_rec)])
    group("TG13-y2", [("a row EXTERNAL:zz of status external -> STOP (TG13), the record written", pre_row({"address": "EXTERNAL:zz", "status": "external"}), 3, "(TG13)", stop_rec)])
    group("TG13-y3", [("a row of status external without an address -> STOP (TG13), the record written", pre_row({"status": "external"}), 3, "(TG13)", stop_rec)])
    def script_changed(w):
        cp = os.path.join(w.t, "freshness_copy.py"); shutil.copyfile(G.FRESHNESS_SCRIPT, cp); open(cp, "a").write("#"); old = G.FRESHNESS_SCRIPT
        G.FRESHNESS_SCRIPT = cp
        try: w.merged(); return run(w, "freeze")
        finally: G.FRESHNESS_SCRIPT = old
    group("TG18", [("held", P_(None), 0, ""), ("the measurement script changed in one byte", script_changed, 3, "(TG18)")])
    def tg19_rec(rec):
        td = tdisp(rec); raw = json.dumps(rec)
        keys = {"requirements", "rulings", "r108_disposition", "part_b", "final_rows", "host_interrupted_rows", "stale_text_metadata", "substantive_drift",
                "invalid_configuration_attempts", "inputs"}
        inp = td.get("inputs") or {}
        return keys <= set(td) and all(td[k] is not None for k in keys) and list(td["requirements"]) == list(REQ_KEYS) and all(v is True for v in td["requirements"].values()) \
            and [r["function_entry"] for r in td["final_rows"]] == [D1, E1, E2] \
            and set(inp) == {"merged_result", "table", "marking", "population", "characterization", "disposition_file", "list_result", "repair_result"} \
            and all(x and x.get("file") and len(x.get("sha256", "")) == 64 for x in inp.values()) \
            and SECRET not in raw and D_LIT not in raw and '"name"' not in raw and "void f" not in raw
    group("TG19", [("a pass -> every field", P_(None), 0, "", tg19_rec),
                   ("a STOP -> the requirement that failed is false and the verdict is not freeze may be written",
                    m4(disposition_required=[{"address": D1, "reasons": ["x"]}]), 3, "(TG13)", req_false("part_b_comment_only_literal_differences_accepted_and_recorded")),
                   ("(opus-derived) a STOP of TG15 -> its requirement false", FZ(tatt(1, completed=True)), 3, "(TG15)", req_false("part_e_final_status_outcome_rows"))])
    # TG7s: the scan of the gate's syntax tree
    try:
        src = open(a.gate, encoding="utf-8").read(); on_gate = tg7s_scan(src)
        line = '        C, F, L = flow_sets(p["lg"], p["plan"], os.path.basename(p["log"]))\n'
        cp = src.replace(line, line + '        _from_tool = DR.functions_of("flow", p["lg"], p["plan"])\n') if src.count(line) == 1 else None
        on_copy = tg7s_scan(cp) if cp else ["the copy could not be formed"]
        case("TG7s", on_gate == [] and bool(on_copy) and cp is not None, f"the gate: failing {on_gate}; a copy whose flow set is taken from a function of the tool: {on_copy}")
    except BaseException as e: case("TG7s", False, f"crashed {e!r}")
    shutil.rmtree(base, ignore_errors=True)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "gate_sha256": sha(a.gate), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"text_gate_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
