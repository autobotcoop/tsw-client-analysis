# Rebuilding the local artifacts

This repo holds the tools, decoders, documentation, records and candidate name lists. Funcom's own material is **not** in it: the game files, the decompiled code, the UI scripts, the game text, the Ghidra project and captures. Everything below rebuilds those locally from **your own copy of the game**. Paths are relative to the repo root; commands are for Windows PowerShell.

This file covers the rebuild steps only. How the project is run, where everything outside the repo lives, the backup and how to take the project over are in `HANDOVER.md` (not in this copy).

**What a rebuild does not give you.** A fresh import (step 3) produces Ghidra's own analysis only. The formal names committed under the SOP and the functions created after the first analysis exist in the working Ghidra project, its snapshots and the backup (`HANDOVER.md`, sections 2 and 3); the plans and COMMIT logs that produced them are in `C:\TSW_Analysis\Ledger`. If the working project or a snapshot is available, restore it instead of importing again.

**Fixed location.** The SOP tools write to and read from absolute paths (`C:\TSW_Analysis\Ledger`, `C:\TSW_Analysis\next_batch`, the snapshots in `C:\TSW_Analysis`). Put the repo at `C:\TSW_Analysis\ghidra_work` and keep the other folders beside it as `HANDOVER.md` lists them.

## What you need

| Item | Notes |
|---|---|
| The Secret World client | `TheSecretWorldDX11.exe`, build branch_tsw_v1.15 (2017-02-09). SHA-256 `03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d`. Other builds will differ in addresses. |
| Ghidra 12.x | Used: 12.2 (project and pyghidra). A second copy, 12.1.4, is kept for the REA tool, which needs that version (`HANDOVER.md`, section 5). Ghidra needs a JDK 21+ (used: Temurin 25.0.5). |
| Python 3.15 and 3.13 | Used: 3.15.2 for the tools; 3.13.17 for pyghidra (JPype has no 3.15 wheel) and for angr. |
| Wireshark / tshark 4.x | Used: 4.6.9. For the dissector. Captures are not in the repo; record your own. |
| FFDec (JPEXS) | Optional: only to export the Flash UI scripts. Used: 26.4.0. |

## 1. Game files

1. Copy `TheSecretWorldDX11.exe` from your install to the repo root and check its SHA-256 (`Get-FileHash TheSecretWorldDX11.exe`).
2. Copy the whole game folder to `game_src/`. Work from the copy, never the install. The tools read the shipped UI sources (`Data/Gui`), Lua scripts and `Data/text` from there.
3. `tools/rdb.py` reads the resource database from `ROOT` (default: the standard install path, `...\The Secret World\RDB`). Edit `ROOT` if yours is elsewhere. Access is read-only.

## 2. Python environments

Three environments are needed; each is ignored by git.

```
python -m venv tools\.venv
tools\.venv\Scripts\python.exe -m pip install -r tools\requirements.txt

<path to python3.13> -m venv tools\.venv313
tools\.venv313\Scripts\python.exe -m pip install --no-index --find-links <ghidra>\Ghidra\Features\PyGhidra\pypkg\dist pyghidra
tools\.venv313\Scripts\python.exe -m pip install protobuf==7.36.2 pefile==2024.8.26 capstone==5.0.9

<path to python3.13> -m venv tools\.venv_angr
tools\.venv_angr\Scripts\python.exe -m pip install angr==10.0.6
```

| Environment | Python | For | Holds (as measured) |
|---|---|---|---|
| `tools\.venv` | 3.15.2 | analysis tools, decoders, suites, record checks | the pins of `tools\requirements.txt` (Capstone 5.0.9) |
| `tools\.venv313` | 3.13.17 | every script that opens the Ghidra project (pyghidra) | pyghidra 3.2.0, JPype1 1.5.2 from Ghidra 12.2's bundled wheels; protobuf, pefile, capstone |
| `tools\.venv_angr` | 3.13.17 | angr (symbolic execution, static only) | angr 10.0.6 |

- Keep the Capstone version of `tools\.venv` as pinned: the summary tool and the gates decode with it, and their validated results were produced with it. angr has its own environment for that reason.
- angr is not an evidence kind of the SOP (`CLAUDE.md`, "Working rules"): it names nothing and passes no gate.
- Run scripts with `-I` (isolated mode): `tools\` contains a `ghidra\` folder that would otherwise shadow Ghidra's Java package in pyghidra. For angr: `tools\.venv_angr\Scripts\python.exe -I -W ignore <script>`.
- Scripts that open the Ghidra project need `JAVA_HOME` (the JDK) and `GHIDRA_INSTALL_DIR` (Ghidra 12.2) set (on the working machine both are user variables), and the Ghidra GUI closed.
- Two more environments exist on the working machine and are not needed for a rebuild: `tools\.venv_frida` (frida 17.26.3) and `tools\.venv_lief` (lief 1.0.0). Frida touches the live client and is never used without the owner's explicit go-ahead (`CLAUDE.md`).

## 3. Ghidra project (`ghidra_project/`)

```
$env:GHIDRA_HEADLESS_MAXMEM = "12G"
<ghidra>\support\analyzeHeadless.bat ghidra_project TSW -import TheSecretWorldDX11.exe
```

This imports and auto-analyzes the exe (Function ID databases included; a long run). **Do not apply the name lists.**
They are candidates only: a function gets a formal name only through the three-anchor process in
[`NAMING.md`](NAMING.md) (read-only planner, approved committer, fresh snapshot, `COMMIT`). The old bulk-apply
scripts (`ApplyASNames.java`, `tools/ghidra_apply_names.py`) are retired; `tools/ghidra_apply_names.py` refuses to run.

Take a snapshot before any committer runs, with the Ghidra GUI closed:

```
tools\.venv\Scripts\python.exe -I tools\ghidra\make_snapshot.py
```

It is a file copy (it does not open the project through Ghidra): it copies `ghidra_project` to `C:\TSW_Analysis\ghidra_project_backup_<UTC>` and verifies the copy. Which snapshots are kept is a rule in `CLAUDE.md` ("Ghidra project snapshots").

The candidate lists in `tools/ghidra/` can be regenerated (main venv, after step 5 for the string-based ones). Current counts: `tools/project_census.py`.

| Candidate list | Content | Regenerate with |
|---|---|---|
| `as_names.tsv` | UI native handlers, class setup, registration | see `tools/ghidra/README.md` |
| `net_names.tsv` | networking/data functions (hand-traced, reader and command tables) | `tools/ghidra/build_net_names.py` |
| `as_impl_names.tsv` | single callees of UI handlers | `tools/ghidra/as_callee_names.py` |
| `debug_names.tsv` | functions with their own debug-string prefix (`Class::Method(`), assert expressions excluded | `tools/ghidra/debug_string_names.py` (needs `strings_index.json`, step 5) |
| `rtti_names.tsv` | virtual functions by RTTI class (placeholder form `Class::vf<slot>`) | `tools/ghidra/rtti_names.py` |
| `ctor_names.tsv` | constructor/destructor candidates from the order of their vtable stores and call evidence | `tools/ghidra/ctor_dtor_names.py` |
| `source_names.tsv` | functions with their own `.cpp` path string (placeholder form `Src::<file>::f_<addr>`) | `tools/ghidra/source_file_names.py` |
| `stat_labels.tsv` | stat objects (data labels) | `tools/stat_names.py` |
| `corrections.tsv` | corrections to earlier candidates | hand-written |

`tools/ghidra/plan_name_removal.py` (read-only) reports which functions in a project carry candidate names and
their SOP status.

## 4. Decompiled code (`decomp_raw/`, `decomp_named/`)

```
tools\.venv313\Scripts\python.exe -I tools\ghidra\export_decompile.py
```

This writes `decomp_raw/functions/0x<addr>.c` and `decomp_raw/decompile-index.json` (a full run takes hours; `--limit 40` makes a quick test). The code uses the project's names (Ghidra defaults plus any formal names). The original export was made with the REA tool's `decompile_all`; the layout is the same. Stopping a pyghidra job can leave `decompile.exe` running: check for it and end it.

`decomp_named/` is an optional reading aid: a copy with the **candidate** names substituted at call sites. These are not formal names (see `NAMING.md`); never copy them back into the project.

```
tools\.venv\Scripts\python.exe -I tools\make_named_copy.py
```

## 5. Analysis indexes (used by the search tools and the census)

```
tools\.venv\Scripts\python.exe -I tools\tag_libraries.py        # library_tags.json: Funcom code vs libraries
tools\.venv\Scripts\python.exe -I tools\build_string_index.py   # strings_index.json: string literal -> functions (tools/strq.py)
```

## 6. Game text (`protocol/ldb/`)

```
tools\.venv\Scripts\python.exe -I tools\ldb_extract.py
```

This writes `protocol/ldb/ldb_<lang>.tsv`. The decoders use it for quest, ability, item, playfield and lore names; without it they still decode, just without names.

## 7. UI scripts (`swf_as/`, optional)

Export ActionScript from every `.swf` in `game_src` with FFDec's command-line tool:

```
Get-ChildItem game_src -Recurse -Filter *.swf | ForEach-Object {
    $rel = $_.FullName.Substring((Resolve-Path game_src).Path.Length + 1) -replace '\.swf$', ''
    & <ffdec>\ffdec-cli.exe -export script (Join-Path swf_as $rel) $_.FullName
}
```

## 8. Captures, decoding and Wireshark

1. Record captures with Wireshark while playing. They contain your login and character data: keep them out of the repo and out of any cloud folder.
2. On the working machine the captures are in `D:\Projects\TSW Decomp\work\captures` (moved there on 2026-11-16 from a folder under `D:\Documents`). The seven files that named the old folder as their default (`tools/census.py`, `tools/ghidra/sop_gates.py`, `tools/ghidra/capture_plan.py`, `CAPTURE_PLAN.md`, and three files outside the repo) were changed to the new folder on 2026-11-16 by `C:\TSW_Analysis\next_batch\captures_path_update.py`; if your captures are elsewhere, pass the folder explicitly.
3. Decode and check them: `tools\.venv\Scripts\python.exe -I tools\project_census.py --captures <capture folder>` (per-capture decoding results are in section 2 of its report).
4. Wireshark: copy `tools/wireshark/tsw_dissector.lua` and `tsw_catalog.lua` into your Wireshark plugins folder, then build the decoded view with `tools\.venv\Scripts\python.exe -I tools\wireshark\make_decoded_sidecar.py <captures...>`. Details and rollback: `tools/wireshark/README.md`. Optional personal entity names go in `tsw_local_entities.lua` in the plugins folder.

## 9. Description export (`C:\TSW_Analysis\descriptions`)

The description layer of the SOP (facts about unnamed functions, never names) is exported outside the repo root, to `C:\TSW_Analysis\descriptions`; `.gitignore` also blocks a `/descriptions/` folder inside the repo. The exporter is `tools/ghidra/describe_functions.py` (see `tools/ghidra/README.md`). During the Rev 1.37 validation it is run only as a step of the plan in `OPEN_ITEMS.md`, not on its own.

## Checking the result

`tools\.venv\Scripts\python.exe -I tools\project_census.py --ghidra` prints the overall status: formal and candidate names, decoding results per capture, reference data, login stages, field naming, sidecar coverage and open items.

`tools\.venv\Scripts\python.exe -I tools\ghidra\tests\run_suites.py` runs the regression suites of the summary tool and its verifier; `--skip-local` leaves out the suites that need the local game-derived artifacts.

The versions and paths above were measured on 2026-11-16 (`HANDOVER.md`, "Where the facts in this file come from").
