"""READ_ONLY: r137_validation.py selection key r137-select-2 (DRAFT check 3; ruling 2026-11-15 on the step 5c paper, Q3).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_select2_test.py

Expected values are hand-computed outside Python (PowerShell, .NET SHA256 over the UTF-8 text), not by the script:
  check value for desc_flow.py 3231368f... / describe_functions.py 7252d7c8... = 78388cca... (the value Fable's
  s5c15_text.py printed when the DRAFT text was written); ranks of three entries under it; a synthetic pipeline.
The check-value case reads the two files on disk: it fails on purpose after any change to either file (a new
pipeline hash means a new export and a new draw)."""
import os, sys, json, tempfile, hashlib
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.dirname(HERE))
import r137_validation as V

# opus-derived 2026-11-15 (Fable's NEXT (3) of "Supplement-3 paper RULED"): redone for the current files, computed in
# PowerShell (.NET SHA256 over the UTF-8 text; the same method reproduces the former 78388cca from 3231368f / 7252d7c8).
# Former values: DF 3231368f..., EX 7252d7c8..., PIPE 78388cca...; ranks 29612c91..., e6eb4b35..., a830fc47...
# step (7b), 2026-11-16, opus-derived: redone after the FR change of describe_functions.py (the user's word on (c22)); the
# same PowerShell method reproduces 774b0407 from 58fbc5d9 / 0217330a. Former values: EX 0217330a..., PIPE 774b0407...;
# ranks 6e793761..., 0a0a0af9..., 44b34357...
DF = "58fbc5d9355cc940e828b83f9356d11d277e9557ff54ee172e59226ef2247f52"
EX = "c122910858f03741a0f0d8b2011e3e2d429814a203ba91bf55b5e729df1d5c4d"
PIPE = "dac7216ab3ad32d6a414a4fa44b3b4ad0e26d083123949d163b910764da8d47b"
PIPE0 = "e9da2f8ae951d4f9e8f95da05d6736e5aa284dda749bb5f39b72e5abef999691"      # desc_flow 0*64, exporter f*64
RANKS = [(PIPE, "this", 0x401000, "45d9e5de6629cb912dc0af40407ec5a678e8620ef31e8b93ac99581fd50757cb"),
         (PIPE, "register:eax", 0xE52CA0, "a07ca97c9a70cd1c26f311e21174110b2e0e7582fc977851c818fe71c8af2e51"),
         (PIPE, "tail_indirect", 0x1657880, "e420d9c8096184ea818ad3995e6312dc74ccdef0e96280701665df52e5956bf2"),
         (PIPE0, "merge", 0xABCD, "8d0d3c722a0183d373b33c863dc4f414f8d28b643a8a32d04e66484d8eb1353e")]
ok = n = 0


def check(name, cond):
    global ok, n
    n += 1; ok += bool(cond)
    print(("OK   " if cond else "FAIL ") + name)


def stops(fn, *a):
    try: fn(*a)
    except SystemExit as e: return str(e).startswith("[STOP]")
    except ValueError: return True
    return False


sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
check("rule version is r137-select-2", V.RULE == "r137-select-2")
check("pipeline hash of the current hashes = hand value dac7216a", V.pipeline_sha(DF, EX) == PIPE)
check("pipeline hash of a synthetic pair = hand value e9da2f8a", V.pipeline_sha("0" * 64, "f" * 64) == PIPE0)
check("pipeline text order matters (swapped hashes differ)", V.pipeline_sha(EX, DF) != PIPE)
for p, st, f, r in RANKS:
    check(f"rank {st} {f:08X} = hand value {r[:8]}", V.rank(p, st, f) == r)
check("rank: entry padded to 8 uppercase digits (0xabcd -> 0000ABCD)", V.rank(PIPE0, "merge", 0xabcd) == RANKS[3][3])
check("rank refuses an uppercase pipeline hash", stops(V.rank, PIPE.upper(), "this", 0x401000))
check("rank refuses an entry beyond 32 bits", stops(V.rank, PIPE, "this", 0x100000000))
check("rank refuses a negative entry", stops(V.rank, PIPE, "this", -1))
check("pipeline refuses an uppercase file hash", stops(V.pipeline_sha, DF.upper(), EX))
pool = [0x401000, 0xE52CA0, 0x1657880, 0xABCD]
srt = sorted(pool, key=lambda f: (V.rank(PIPE, "this", f), f))
check("sort by rank text = sort by rank as a number", srt == sorted(pool, key=lambda f: (int(V.rank(PIPE, "this", f), 16), f)))

# key from the export metadata (reading r7), against the files on disk
gh = os.path.dirname(HERE)
disk_df, disk_ex = sha(os.path.join(gh, "desc_flow.py")), sha(os.path.join(gh, "describe_functions.py"))
check("files on disk are the hashes of the check value", (disk_df, disk_ex) == (DF, EX))
meta = {"tool_sha256": disk_ex, "export_sha256": "1" * 64, "runtime": {"desc_flow_sha256": disk_df, "exporter_sha256": disk_ex}}
k = V.key_fields(meta)
check("key from metadata: pipeline = dac7216a", k["selection_pipeline_sha256"] == PIPE)
check("key fields named per DRAFT check 4 / validation record",
      set(k) == {"selection_rule_version", "summary_tool_sha256", "exporter_sha256", "selection_pipeline_sha256",
                 "export_sha256", "tool_sha256", "tool_sha256_is_alias_of"})
check("summary_tool_sha256 = desc_flow.py, exporter_sha256 = describe_functions.py",
      (k["summary_tool_sha256"], k["exporter_sha256"]) == (disk_df, disk_ex))
check("tool_sha256 is only the alias of summary_tool_sha256", k["tool_sha256"] == k["summary_tool_sha256"] and k["tool_sha256_is_alias_of"] == "summary_tool_sha256")
check("export_sha256 carried from the metadata", k["export_sha256"] == "1" * 64)
bad = lambda **kw: dict(meta, runtime=dict(meta["runtime"], **kw))
check("stop: desc_flow hash differs from disk", stops(V.key_fields, bad(desc_flow_sha256="0" * 64)))
check("stop: exporter hash differs from disk", stops(V.key_fields, dict(bad(exporter_sha256="0" * 64), tool_sha256="0" * 64)))
check("stop: uppercase hash in metadata", stops(V.key_fields, bad(desc_flow_sha256=disk_df.upper())))
check("stop: desc_flow hash missing", stops(V.key_fields, {"tool_sha256": disk_ex, "runtime": {"exporter_sha256": disk_ex}}))
check("stop: no runtime block", stops(V.key_fields, {"tool_sha256": disk_ex}))
check("stop: metadata tool_sha256 is not the exporter hash (r6)", stops(V.key_fields, dict(meta, tool_sha256=disk_df)))

# input files against the metadata
with tempfile.TemporaryDirectory() as d:
    ps = []
    for nm, body in (("e.jsonl", b"{}\n"), ("fl.json", b"[1]"), ("oob.json", b"[2]")):
        p = os.path.join(d, nm); open(p, "wb").write(body); ps.append(p)
    m = {"export_sha256": sha(ps[0]), "runtime": {"function_list_file_sha256": sha(ps[1]), "oob_starts_file_sha256": sha(ps[2])}}
    check("inputs matching the metadata pass", not stops(V.check_inputs, m, *ps))
    check("stop: export file differs", stops(V.check_inputs, dict(m, export_sha256="0" * 64), *ps))
    check("stop: function list differs", stops(V.check_inputs, m, ps[0], ps[2], ps[2]))
    check("stop: out-of-body starts differ", stops(V.check_inputs, m, ps[0], ps[1], ps[1]))
print(f"{ok}/{n} OK")
sys.exit(0 if ok == n else 1)
