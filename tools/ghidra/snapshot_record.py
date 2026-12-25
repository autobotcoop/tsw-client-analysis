r"""Shared snapshot-record check for the committers (Rev 1.40 Phase 2 step 4, Snapshot record,
items 1-4; HISTORY.md 2232, 2234, 2237, item 341).

Runtime:
    Python: >=3.13
    Environments: analysis or pyghidra (standard library only)
    Compatibility: No Ghidra module is loaded; git must be on PATH.

`check_record` is the refusal the reset committer makes before the first mutation
(commit_override_reset.check_record), called as a function: the record
`snapshot_records/<snapshot name>.txt` must stand at git HEAD of the repository, clean in git's
status, in the exact form, with no outcome entry, verification_result PASS, and agree with the
run identifier, the snapshot, the project, the baseline, the plan file's name and SHA-256 and
the committer's path and file. It reads no plan file. It returns what the COMMIT log carries
and the record's program_name. `check_name` compares that name with the name read from the
opened program. `settled` gives the log entries of a run that was not
saved another result, and `Saving` carries out the save itself. A refusal prints its ground
and exits with code 2, as the committers' own.
Holds no project or Ledger folder.
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile

FIELDS = ("record_format", "run_id", "snapshot_name", "snapshot_created_utc", "project_folder",
          "program_name", "baseline_sha256", "verification_method", "project_files",
          "project_bytes", "snapshot_files", "snapshot_bytes", "verification_result",
          "plan_file", "plan_sha256", "committer", "committer_sha256")
OUTCOME = ("event", "run_id", "event_utc", "mutation", "commit_log", "commit_log_sha256")
SHA = re.compile(r"[0-9a-f]{64}")
UTC = re.compile(r"\d{8}T\d{6}Z")
RUN_ID = re.compile(r"[A-Za-z0-9_-]+")


def fail(message: str) -> None:
    print(message)
    sys.exit(2)


def git(repo: str, *args: str) -> tuple[int, bytes]:
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=False)
    return done.returncode, done.stdout


def sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def tree_signature(path: str) -> tuple[int, int]:
    """File count and byte total of a folder, lock files left out."""
    files = total = 0
    for folder, _, names in os.walk(path):
        for name in names:
            if ".lock" in name.lower():
                continue
            files += 1
            total += os.path.getsize(os.path.join(folder, name))
    return files, total


def tree_digest(path: str) -> str:
    """SHA-256 over the relative path and the content of every file of a folder. Left out is
    what the copy of a project leaves out: names that end in .lock or .lock~."""
    lines = []
    for folder, _, names in os.walk(path):
        for name in names:
            if name.lower().endswith((".lock", ".lock~")):
                continue
            file = os.path.join(folder, name)
            relative = os.path.relpath(file, path).replace("\\", "/")
            with open(file, "rb") as handle:
                content = hashlib.file_digest(handle, "sha256").hexdigest()
            lines.append(f"{relative}\0{content}\n")
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()


def parse_record(raw: bytes) -> dict:
    """The 17 fields, or a refusal for a record not in the form."""
    if raw.startswith(b"\xef\xbb\xbf"):
        fail("refused: the snapshot record is not in the form (a byte order mark)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("refused: the snapshot record is not in the form (not UTF-8)")
    lines = text.split("\n")
    if lines[-1] != "" or any(": " not in line for line in lines[:-1]):
        fail("refused: the snapshot record is not in the form (a line without '<field>: ')")
    pairs = [tuple(line.split(": ", 1)) for line in lines[:-1]]
    names = [name for name, _ in pairs[:len(FIELDS)]]
    if tuple(names) != FIELDS:
        fail(f"refused: the snapshot record is not in the form (fields {names} differ from "
             "the schema: missing, twice, unknown or out of order)")
    fields = dict(pairs[:len(FIELDS)])
    rest = pairs[len(FIELDS):]
    if fields["record_format"] != "1":
        fail(f"refused: the snapshot record is not in the form (record_format "
             f"{fields['record_format']})")
    if rest and tuple(n for n, _ in rest) == OUTCOME and rest[0][1] == "outcome":
        fail("refused: the snapshot record already holds an outcome entry; a new attempt "
             "needs a new snapshot and a new record")
    if rest:
        fail(f"refused: the snapshot record is not in the form (lines after the 17 fields: "
             f"{[n for n, _ in rest]})")
    return fields


def check_record(run_id: str | None, repo: str, snapshot: str, project: str,
                 baseline_sha256: str, plan_file: str, plan_sha256: str, committer: str,
                 committer_file: str) -> dict:
    """The snapshot-record refusal; returns what the COMMIT log carries and program_name.

    committer: the committer's path under the repository root ("tools/ghidra/<file>.py");
    committer_file: the file whose SHA-256 the record must name. plan_file: only its base
    name is compared; the file is not read.
    """
    if not run_id:
        fail("refused: --commit needs --run-id (the snapshot record's run identifier)")
    code, _ = git(repo, "rev-parse", "--show-toplevel")
    if code != 0:
        fail(f"refused: --repo {repo} is no git repository")
    name = os.path.basename(os.path.normpath(snapshot))
    rel = f"snapshot_records/{name}.txt"
    code, raw = git(repo, "show", f"HEAD:{rel}")
    if code != 0:
        fail(f"refused: the snapshot record {rel} is absent from HEAD "
             "(missing or uncommitted)")
    code, status = git(repo, "status", "--porcelain", "--", rel)
    if code != 0 or status.strip():
        fail(f"refused: the snapshot record {rel} differs from HEAD (changed, not committed)")
    fields = parse_record(raw)
    proj, snap = tree_signature(project), tree_signature(snapshot)
    want = {"run_id": run_id, "snapshot_name": name,
            "project_folder": os.path.normcase(os.path.abspath(project)),
            "baseline_sha256": baseline_sha256.lower(),
            "project_files": str(proj[0]), "project_bytes": str(proj[1]),
            "snapshot_files": str(snap[0]), "snapshot_bytes": str(snap[1]),
            "plan_file": os.path.basename(plan_file), "plan_sha256": plan_sha256.lower(),
            "committer": committer, "committer_sha256": sha256_file(committer_file)}
    got = dict(fields, project_folder=os.path.normcase(fields["project_folder"]))
    for field, value in want.items():
        if got[field] != value:
            fail(f"refused: the snapshot record's field {field} does not agree "
                 f"({got[field]!r}, expected {value!r})")
    if fields["verification_result"] != "PASS":
        fail(f"refused: the snapshot record's verification_result is "
             f"{fields['verification_result']!r}, not PASS")
    if not (RUN_ID.fullmatch(fields["run_id"])
            and UTC.fullmatch(fields["snapshot_created_utc"])
            and all(SHA.fullmatch(fields[n]) for n in ("baseline_sha256", "plan_sha256",
                                                       "committer_sha256"))):
        fail("refused: the snapshot record is not in the form (run_id, time or SHA-256)")
    if tree_digest(project) != tree_digest(snapshot):
        fail("refused: the snapshot's content differs from the project's")
    return {"run_id": run_id, "snapshot_record": rel,
            "snapshot_record_sha256": hashlib.sha256(raw).hexdigest(),
            "program_name": fields["program_name"]}


def log_fields(record: dict) -> dict:
    """What a COMMIT log carries of the record check: run_id, the record's path and SHA-256."""
    return {key: value for key, value in record.items() if key != "program_name"}


def settled(mode: str, saved: object, entries: list[dict], words: tuple[str, ...]
            ) -> list[dict]:
    """The entries as the log of a run may state them (item 433). The readers of the COMMIT
    logs take an entry's result and do not look at `saved`: in a COMMIT run that was not saved
    each of the committer's final words becomes ROLLED_BACK, the word kept beside it."""
    if mode not in ("COMMIT", "READ_ONLY"):
        fail(f"refused: unknown run mode {mode}")
    if mode == "READ_ONLY" or saved is True:
        return entries
    return [{**entry, "result": "ROLLED_BACK", "result_before_rollback": entry["result"]}
            if entry.get("result") in words else entry for entry in entries]


def check_name(record_name: str, program_name: str) -> None:
    """The record's program_name against the name read from the opened program."""
    if record_name != program_name:
        fail(f"refused: the snapshot record's field program_name does not agree "
             f"({record_name!r}, the opened program {program_name!r})")


class Saving:
    """The save of one committer run, and what its log may say of it (item 434, PC8)."""

    def __init__(self, project: str, logs: str) -> None:
        """Refuse, before the project is opened, a log folder that cannot be written."""
        self.project, self.done, self.failure, self.unchanged = str(project), False, None, None
        try:
            os.makedirs(logs, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=logs):
                pass
        except OSError as error:
            fail(f"refused: the log folder {logs} cannot be written ({error}); "
                 "nothing changed")
        self.before = tree_digest(self.project)

    def save(self, project: object, program: object) -> None:
        """Save; a save that raises is kept for the log. `done` is then None: not known."""
        try:
            project.save(program)
            self.done = True
        except Exception as error:  # noqa: BLE001 - told in the log
            self.done, self.failure = None, f"the save failed: {type(error).__name__}: {error}"

    def close(self) -> bool | None:
        """After the project is closed: whether its files are as before (None: not read).
        A save that failed and changed no file is a run that was not saved."""
        try:
            self.unchanged = tree_digest(self.project) == self.before
        except Exception as error:  # noqa: BLE001 - told in the log
            self.add(f"the project could not be read after the run: {type(error).__name__}: "
                     f"{error}")
        if self.done is None and self.unchanged:
            self.done = False
        return self.unchanged

    def add(self, problem: str) -> None:
        """Keep one more problem that came after the changes."""
        self.failure = f"{self.failure}; {problem}" if self.failure else problem

    def count(self, mode: str, number: int) -> int:
        """The number of changes a log or a console line may state."""
        return number if mode == "READ_ONLY" or self.done is True else 0

    def settled(self, mode: str, entries: list[dict], words: tuple[str, ...]) -> list[dict]:
        """The entries as the log may state them. After a save that failed and changed the
        files a final word becomes SAVE_FAILED, the word kept beside it; else `settled`."""
        if self.done is not None or mode == "READ_ONLY":
            return settled(mode, self.done, entries, words)
        return [{**entry, "result": "SAVE_FAILED",
                 "result_before_failed_save": entry["result"]}
                if entry.get("result") in words else entry for entry in entries]

    def told(self) -> dict:
        """The failure as a field, for a log that has none of its own."""
        return {"failure": self.failure} if self.failure else {}

    def state(self, snapshot: str, unsaved: str = "rolled back, not saved") -> str:
        """The outcome in words."""
        if self.done is None:
            return ("THE SAVE FAILED and the project files are not as before: put back the "
                    f"snapshot {snapshot}")
        return "saved" if self.done else unsaved
