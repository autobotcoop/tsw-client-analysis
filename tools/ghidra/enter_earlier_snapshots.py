r"""Entry tool for the snapshots taken before Rev 1.40 (item 341; HISTORY.md 2232 part (3)).

Runtime:
    Python: >=3.13
    Environments: analysis or pyghidra (standard library only)
    Compatibility: no Ghidra call; never opens a Ghidra project.

Reads the committer logs `*_log_*_COMMIT.json` and `*_log_*_READ_ONLY.json` standing directly
in the Ledger folder and the folder names under the root; writes only new files under the
records folder (`snapshot_records`), never runs git: Opus commits the files as a sub-step.
SOP-REV-001 Rev 1.40 lines 754-763, "Earlier snapshots".

Per snapshot name (the last part of the log's `provenance.snapshot`, else its top `snapshot`):
    present    a record file `<records>\<name>.txt` stands already (either format): not written
    entry      exactly one COMMIT log names it, with any number of READ_ONLY logs: entered
               from that COMMIT log alone (HISTORY.md 2249 part (2)); or no COMMIT log and
               exactly one READ_ONLY log that agrees with itself: entered from it with
               `verification evidence unavailable` and no figure (r448, r449; HISTORY.md
               2260, 2261)
    undecided  two or more READ_ONLY logs and no COMMIT log, a READ_ONLY log alone whose
               figures disagree with themselves, two or more COMMIT logs, a log whose
               figures disagree with themselves, another log whose pair differs from the
               COMMIT log's (A), or
               another log with a pair where the COMMIT log has none (B): not entered
Entry fields in this order: record_format (1-earlier), snapshot_name, source_file,
source_sha256, evidence, then snapshot_files and snapshot_bytes only where the log holds the
pair `snapshot_signature_files_bytes`, then state (kept where the folder `<root>\<name>`
stands today, else deleted). Evidence: `contemporaneously verified` where the log holds the
pair, else `verification evidence unavailable`. No figure is counted from a folder.

The table TABLE (r451, r452, r454; HISTORY.md 2256, 2264 part (2), 2267): for a folder of the
table that stands under the root with `TSW.gpr` and that no log names, one line without a tab
after the log rows: `table-folder <name>; entry; <source_file>; <source_sha256>; verification
evidence unavailable; kept` where no record file stands (written in write mode with no figure),
else `table-folder <name>; present`. A name of the table with no such folder, or one that a
log names, has no line. The tool runs no git; the values are those the probes (S545) and
(S547) print.

Usage (-I):
    enter_earlier_snapshots.py list  [--ledger <folder>] [--root <folder>] [--records <folder>]
    enter_earlier_snapshots.py write [--ledger <folder>] [--root <folder>] [--records <folder>]
"""
import argparse
import glob
import hashlib
import json
import os

LEDGER = r"C:\TSW_Analysis\Ledger"
ROOT = r"C:\TSW_Analysis"
RECORDS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "snapshot_records")
PAIR = "snapshot_signature_files_bytes"
VERIFIED = "contemporaneously verified"
UNAVAILABLE = "verification evidence unavailable"
TABLE = {
    "ghidra_project_backup_20261108": (
        "git:dfff671353efdc4983c8d82d042f036f84bc6716:CLAUDE.md",
        "1b45546ff9c3523034fcd807c495b9c30442596fc1d70d7833a3b2dcf019ece3"),
    "ghidra_project_backup_20261115T213046Z": (
        "git:b017443ed56e9b10792bf811158252df4d462c89:CLAUDE.md",
        "57cfc055ad2f4326216ad33d227a11a853bb3d496b13ea2d22acae0152feca12"),
}


def sha256_file(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def is_pair(value) -> bool:
    return (isinstance(value, list) and len(value) == 2
            and all(isinstance(x, int) and not isinstance(x, bool) for x in value))


def read_log(path: str) -> dict | None:
    """The log's snapshot name and figures, or None where it names no snapshot."""
    with open(path, encoding="utf-8-sig") as handle:
        try:
            data = json.load(handle)
        except ValueError:
            return None
    if not isinstance(data, dict):
        return None
    prov = data.get("provenance") if isinstance(data.get("provenance"), dict) else {}
    snap = prov.get("snapshot") or data.get("snapshot")
    if not isinstance(snap, str) or not snap:
        return None
    pairs = [v for v in (prov.get(PAIR), data.get(PAIR)) if v is not None]
    figures, clash = None, False
    if pairs:
        clash = not all(is_pair(v) for v in pairs) or any(v != pairs[0] for v in pairs)
        figures = None if clash else pairs[0]
    return {"path": path, "mode": "COMMIT" if path.endswith("_COMMIT.json") else "READ_ONLY",
            "name": os.path.basename(os.path.normpath(snap)), "figures": figures,
            "clash": clash}


def gather(ledger: str) -> tuple[dict, list]:
    named, unread = {}, []
    paths = sorted(glob.glob(os.path.join(ledger, "*_log_*_COMMIT.json"))
                   + glob.glob(os.path.join(ledger, "*_log_*_READ_ONLY.json")))
    for path in paths:
        log = read_log(path)
        if log is None:
            unread.append(os.path.basename(path))
            continue
        named.setdefault(log["name"], []).append(log)
    return named, unread


def decide(name: str, logs: list, root: str, records: str) -> dict:
    row = {"name": name, "logs": len(logs), "status": "undecided", "source": "",
           "source_sha256": "", "evidence": "", "figures": None, "state": ""}
    row["state"] = "kept" if os.path.isdir(os.path.join(root, name)) else "deleted"
    if os.path.exists(os.path.join(records, f"{name}.txt")):
        row["status"] = "present"
        return row
    commits = [log for log in logs if log["mode"] == "COMMIT"]
    if not commits:  # one READ_ONLY log alone: r448, r449 Option 2 (HISTORY.md 2260, 2261)
        if len(logs) != 1 or logs[0]["clash"]:
            return row
        alone = logs[0]
        row.update(status="entry", source=os.path.basename(alone["path"]),
                   source_sha256=sha256_file(alone["path"]), figures=None,
                   evidence=UNAVAILABLE)
        return row
    if len(commits) != 1 or commits[0]["clash"]:
        return row
    source = commits[0]
    others = [log for log in logs if log is not source]
    if any(log["clash"] or (log["figures"] is not None and log["figures"] != source["figures"])
           for log in others):
        return row  # HISTORY.md 2249 (2) (A), and (B) where the COMMIT log shows no pair
    row.update(status="entry", source=os.path.basename(source["path"]),
               source_sha256=sha256_file(source["path"]), figures=source["figures"],
               evidence=VERIFIED if source["figures"] is not None else UNAVAILABLE)
    return row


def entry_text(row: dict) -> str:
    fields = [("record_format", "1-earlier"), ("snapshot_name", row["name"]),
              ("source_file", row["source"]), ("source_sha256", row["source_sha256"]),
              ("evidence", row["evidence"])]
    if row["figures"] is not None:
        fields += [("snapshot_files", str(row["figures"][0])),
                   ("snapshot_bytes", str(row["figures"][1]))]
    fields.append(("state", row["state"]))
    return "".join(f"{key}: {value}\n" for key, value in fields)


def table_rows(root: str, named: dict, records: str) -> list:
    """Rows of the table's folders that stand with `TSW.gpr` and that no log names."""
    rows = []
    for name in sorted(TABLE):
        if name in named or not os.path.isfile(os.path.join(root, name, "TSW.gpr")):
            continue
        value, digest = TABLE[name]
        row = {"name": name, "logs": 0, "status": "present", "source": "",
               "source_sha256": "", "evidence": "", "figures": None, "state": "kept"}
        if not os.path.exists(os.path.join(records, f"{name}.txt")):
            row.update(status="entry", source=value, source_sha256=digest,
                       evidence=UNAVAILABLE)
        rows.append(row)
    return rows


def unnamed_folders(root: str, named: dict) -> list:
    return sorted(os.path.basename(p) for p in glob.glob(os.path.join(root, "*"))
                  if os.path.isfile(os.path.join(p, "TSW.gpr"))
                  and os.path.basename(p) not in named)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("list", "write"))
    parser.add_argument("--ledger", default=LEDGER)
    parser.add_argument("--root", default=ROOT)
    parser.add_argument("--records", default=RECORDS)
    args = parser.parse_args()
    named, unread = gather(args.ledger)
    rows = [decide(name, named[name], args.root, args.records) for name in sorted(named)]
    table = table_rows(args.root, named, args.records)
    print("snapshot\tlogs\tstatus\tsource\tsource_sha256\tfigures\tevidence\tstate")
    for row in rows:
        figures = "-" if row["figures"] is None else f"{row['figures'][0]} {row['figures'][1]}"
        print(f"{row['name']}\t{row['logs']}\t{row['status']}\t{row['source'] or '-'}\t"
              f"{row['source_sha256'][:8] or '-'}\t{figures}\t{row['evidence'] or '-'}\t"
              f"{row['state']}")
    counts = {s: sum(r["status"] == s for r in rows)
              for s in ("entry", "present", "undecided")}
    print(f"rows {len(rows)}; distinct snapshot names {len(named)}; {counts}")
    print(f"logs naming no snapshot or unreadable {len(unread)}")
    entries = sum(row["status"] == "entry" for row in table)
    print(f"table folders {len(table)}; entry {entries}; present {len(table) - entries}")
    for row in table:
        if row["status"] == "entry":
            print(f"table-folder {row['name']}; entry; {row['source']}; "
                  f"{row['source_sha256']}; {row['evidence']}; {row['state']}")
        else:
            print(f"table-folder {row['name']}; present")
    shown = {row["name"] for row in table}
    print(f"folders holding TSW.gpr named by no log (listed, not entered): "
          f"{[folder for folder in unnamed_folders(args.root, named) if folder not in shown]}")
    if args.mode == "list":
        print("list mode: no file written")
        return
    os.makedirs(args.records, exist_ok=True)
    for row in rows + table:
        if row["status"] != "entry":
            continue
        path = os.path.join(args.records, f"{row['name']}.txt")
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(entry_text(row))
        print(f"written {path} sha256 {sha256_file(path)}")


if __name__ == "__main__":
    main()
