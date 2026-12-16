# Ghidra scripts and name lists for TheSecretWorldDX11.exe

Function names follow the three-anchor rule in [`NAMING.md`](../../NAMING.md). The name lists here are
**candidate lists**: none of them is applied to the Ghidra project.

## Candidate lists

| List | Candidates from | Generator |
|---|---|---|
| `as_names.tsv` | UI (ActionScript) native handler registration | `tools/export_ghidra_names.py` (see below) |
| `net_names.tsv` | hand tracing, PassBlob reader tables, move-task and combat-command tables | `build_net_names.py` |
| `as_impl_names.tsv` | the single callee of a UI handler | `as_callee_names.py` |
| `debug_names.tsv` | the function's own log-string prefix (`Class::Method(`), assert expressions excluded | `debug_string_names.py` |
| `rtti_names.tsv` | MSVC RTTI vtable membership (placeholder form `Class::vf<slot>`) | `rtti_names.py` |
| `ctor_names.tsv` | the order of a function's vtable stores, plus call evidence | `ctor_dtor_names.py` |
| `source_names.tsv` | the function's own `.cpp` path string, inside the file's address cluster (placeholder form `f_<addr>`) | `source_file_names.py` |
| `corrections.tsv` | corrections to earlier candidates (folded empty functions; three assert-only debug names) | hand-written |
| `stat_labels.tsv` | stat objects (data labels, not functions) | `tools/stat_names.py` |
| `capture_classes.json` | PassBlob classes that decode byte-exactly in the local captures (counts only) | `review_packet.py --refresh-captures` |
| `capture_rpc_methods.json` | client-to-server RPC methods that decode byte-exactly in the local captures (counts only) | `review_packet.py --refresh-captures` |
| `reviews.tsv` | code reviews (SOP: decompiled code read), one row per function, with the decompiled file's SHA-256 | `review_packet.py --record` |

## SOP scripts

| Script | Mode | What it does |
|---|---|---|
| `sop_gates.py` | library | Shared evidence, anchors, the five Phase 7 gates (PassBlob readers and outgoing proxies), review ledger, snapshot/plan checks, SOP Section 5 comment |
| `capture_readiness.py` | read-only | For each proxy blocked only by Gate 3: does the layout `tools/rpc_args.py` decodes match the proxy's own writes (so a capture will decode exactly)? Report in the Ledger |
| `review_packet.py` | read-only (writes `reviews.tsv` with `--record`) | Review packets for candidates, review recording (with the decompiled file's SHA-256), candidate screens (`--screen proxy`, `reader` or `callgraph`), capture-count refresh |
| `make_snapshot.py` | copy only | Verified snapshot of `ghidra_project` for a committer's `--snapshot` |
| `plan_promotion.py` | READ_ONLY planner | Promotion plan for every reviewed function (or `--only`): anchors, proposed name, gate preview |
| `commit_promotion.py` | committer (dry run unless `--commit`) | Re-runs all gates at commit time, applies the formal names with the provenance comment; needs plan SHA-256, program SHA-256 and a verified snapshot |
| `plan_name_removal.py` | READ_ONLY planner | Lists every function in the project carrying a name from the lists, with its SOP status, anchors and the action `RESET_TO_DEFAULT`; writes a plan to `C:\TSW_Analysis\Ledger\` |
| `commit_name_removal.py` | committer (dry run unless `--commit`) | Resets the names in an approved plan; needs the plan SHA-256, the program SHA-256 and a verified snapshot; logs before/after |
| `plan_function_creation.py` | READ_ONLY planner | Functions Ghidra missed: gap code in `.text` referenced by data pointers (incl. initializer and vtable tables), `push`/`mov` immediates or calls/jumps, decoded by control flow inside its gap, with precision checks against data misread as code; plan to `C:\TSW_Analysis\Ledger\` |
| `commit_function_creation.py` | committer (rehearsal unless `--commit`) | Creates the planned functions with default names (disassembly restricted to each gap); the rehearsal runs everything and rolls back to a GhidraProject checkpoint; needs plan SHA-256, program SHA-256 and a verified snapshot |
| `decompile_created.py` | read-only on the project | Decompiles the functions from a creation log into `decomp_raw` and appends them to the decompile index |
| `retry_decompile.py` | read-only | Re-decompiles given functions with a long deadline |
| `census_ghidra.py` | read-only | Name-source counts for `tools/census.py --ghidra` |

## Regression suites (`tests/`)

The callee-summary tool (`desc_flow.py`, `describe_functions.py`) and the independent verifier (`r137_verify.py`) are
checked by hand-derived suites: hand-assembled bytes (tool) or hand-built instruction records (verifier), every
expectation derived from the SOP text or a reviewer's ruling, never from either implementation. Run them all with

    tools\.venv\Scripts\python.exe -I tools\ghidra\tests\run_suites.py [--skip-local]

`run_suites.py` holds the canonical list: a suite in the folder that is not listed, or a listed suite that is missing,
stops the run. The result goes to `C:\TSW_Analysis\Ledger\suites_<UTC>.json`. `vfake.py` is a test-side shim for the
verifier suites whose records carry no bytes (it supplies the instruction class from mnemonic and flow type; the
verifier itself is unchanged).

| Suite | Side | Covers |
|---|---|---|
| `r2a_test.py` | tool | position rules on the summary path (cleanup, preservation) |
| `r2a_test2.py` | tool | ebp-relative slot values read back after esp changes; D7 controls 1-4 |
| `r2a_test3.py` | tool | leaving a stack region: bounded alignment, exact restore, kept / dropped slots |
| `r2a_test4.py` | tool | D8 slots left below ESP (six required cases) |
| `r2a_test5.py` | tool | D9 direction of an exact ESP restoration (seven controls) |
| `r2c_test.py` | tool | this-at-entry: zeroing idiom, read-modify-write, negative `this` displacements |
| `r2e_test.py` | tool | Unknown-ESP epoch, position token, incoming argument positions |
| `r3b_test.py` | verifier | stack-position rules of the verifier tracker |
| `r3c_test.py` | verifier | leaving a stack region, slots below ESP |
| `r3c2_test.py` | verifier | rulings on the four R3c readings |
| `r3c2_tool_test.py` | tool | rulings on the four R3c readings |
| `r3e2a_test.py` | verifier | summary cycles and proven-non-return pruning |
| `r3e2b_test.py` | tool | summary cycles, reachable edges, proven-non-return pruning |
| `r3e2b_vtest.py` | verifier | whole-function refusals look at reached instructions only |
| `r3f2a4_test.py` | both | cause wordings, merge event, segment-register push / pop |
| `m14_entry_test.py` | tool | analysis starts at the declared entry, not the lowest body address |
| `entrystruct_test.py` | tool | declared-entry start of the structural facts; `describe_functions` shape |
| `extentry_test.py` | tool | `EXTERNAL_NON_ENTRY_ENTRYPOINT`, catch-continuation records |
| `oob_test.py` | tool | out-of-body direct-transfer sources (start-list export, fail-closed loading) |
| `gap_test.py` | tool | body-range gaps: no synthetic fall-through, `UNRESOLVED_FALLTHROUGH_GAP` |
| `b2a_vtest.py` | verifier | external non-entry entrypoint rule and body-range gap rule |
| `b2b_ttest.py` | tool | rulings B2B-1 to B2B-5: structure / shape, B2B-2 detail |
| `b2b_vtest.py` | verifier | structural path: declared entry and body-range gaps |
| `pret_test.py` | tool | prefixed near returns; unclassified control transfers |
| `loop_test.py` | tool | `loop` / `loope` / `loopne` target edges in the summary block graph |
| `s3a_test.py` | tool | callee summary from the approved step 3 text, S3.3 - S3.10 |
| `s3a2_test.py` | tool | S3.11: `and esp, -2^k`, prefixes and 66 widths of stack forms, switch test |
| `s3b_vtest.py` | verifier | verifier callee summary from the approved step 3 text, S3.3 - S3.10 |
| `itemA_entry_test.py` | tool | **local only:** export entry point on game function 0x1657880; reads local game-derived artifacts (function list, start list, dump) that are not in the repo; `--skip-local` leaves it out |
| `r137_select2_test.py` | validation | `r137_validation.py` check 3 selection key `r137-select-2`: pipeline hash and rank against hand-computed values, stops on metadata / disk / input-file mismatch; fails on purpose after any change to `desc_flow.py` or `describe_functions.py` |
| `r137_strata_test.py` | validation | `r137_strata.py` check 3 membership predicates, part 1 (record strata incl. Q2 and the negative-`this` parent, event strata of Q1 and Q3-Q6, Q8 on the tool's own replay): byte-encoded positive and negative cases, expected by hand from the DRAFT membership paragraph |
| `r137_d10_test.py` | validation | `r137_d10.py` check 3 D10 entry scan (Q7), offline branches: stops on a dump cut or an unclassified flow type, gap run ends, undescribable records, record address comparison (r16) |
| `r137_select3_test.py` | validation | `r137_validation.py` check 3 (5c-1c) selection: TABLE = the DRAFT name table (parsed, DRAFT SHA-256 asserted), sub-stratum and shortfall rules with readings r8 / r9 / r10 on synthetic populations, register under the same rule |
| `record_check_test.py` | validation | LOCAL: `record_check.py` (mechanical batch-record check: file + hash claims, git-history hashes, Ledger counts, scratch sentences) on real files and the Ledger |
| `r137_membership_test.py` | validation | `r137_validation.py` (5c-1c) part 2: `membership()` joins `r137_strata`, `r137_d10`, `r137_negthis`; every undecided case a stop; `dump_checks()`; reading lists |
| `r137_negthis_test.py` | validation | `r137_negthis.py` check 3 negative-`this` controls (Q9), offline branches: stops (memory operand, flow type, jump vs flow, fact without offsets), CAP / MANY collapse, r26 flag reset, offset wrap |

Fixture checks (two sides, each builds a new Ghidra project from a fixture exe; run separately):

| Builder / checker | Fixture |
|---|---|
| `boundary_fixture_build.py` / `boundary_fixture_check.py` | hand-assembled: Ghidra body-boundary rule cases |
| `xfer_fixture_build.py` / `xfer_fixture_check.py` | hand-assembled: control-transfer classification, incl. the three S3.12 FWAIT forms |
| `s3c_fixture_build.py`, `s3c13_fixture_build.py`, `s3c14_fixture_build.py` / `s3c_fixture_check.py` | hand-assembled: step 3c position cases (A), amendment 13 (B), amendment 14 stack-pointer escape cases (C) |
| `catch_fixture_build.py`, `catch_fixture2_build.py` / `catch_fixture_check.py` | compiled with VC++ 2010 SP1 from `catch_fixture/catch_fixture.cpp` (/EHsc) and `catch_fixture2.cpp` (/EHa): C++ catch continuations |
| `catch_order_fixture_build.py` / `catch_fixture_check.py --expected catch_order_fixture_expected.json` | hand-assembled PE (no compiler; hand-written FuncInfo / try-block map / handler arrays and relocations): catch-continuation ORDER, the handler_address tiebreak (ruling B-H4, P3), tool and verifier; H4-3 makes the verifier's sort key observable |
| `d10_fixture_build.py` / `d10_fixture_check.py` | hand-assembled, one side (the validation script's own scan on Ghidra's decoding, `r137_d10_dump.py`): D10 entry-scan cases for readings r17-r21, expected `d10_fixture_expected.json` |
| `negthis_fixture_build.py` / `negthis_fixture_check.py` | hand-assembled, one side (the validation script's own analysis on Ghidra's decoding, `r137_negthis_dump.py`): negative-`this` control cases for readings r22-r28, expected `negthis_fixture_expected.json` |

## Retired scripts (do not run)

`ApplyASNames.java` and `tools/ghidra_apply_names.py` applied the lists in bulk without the three-anchor gates.
They are kept for the record only; `ghidra_apply_names.py` refuses to run. Note that `ApplyASNames.java` also
created functions where Ghidra only had a label; those functions remain in the project (with default names).

## Regenerating `as_names.tsv`

```
python -I tools\parse_intrinsics.py <scratch>\intrinsics.json
python -I tools\scan_as_bindings.py <scratch>\as_bindings.json
python -I tools\build_map.py <scratch> C:\TSW_Analysis\ghidra_work
python -I tools\export_ghidra_names.py
```
