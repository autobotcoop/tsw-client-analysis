# TSW Wireshark dissector (updated copy)

`tsw_dissector.lua` is a copy of the user's own dissector (originally in `%USERPROFILE%\scoop\persist\wireshark\Data\plugins`) with these changes:

1. **Method names.** It loads `tsw_catalog.lua` (868 RPC methods from the exe analysis) and shows `tsw.rpc.interface` and `tsw.rpc.method_name`. The Info column shows the method name for non-PassBlob frames, e.g. `UniverseAgent.InitiateAuthentication(...)` or `GameCharInterface.Pong(...)`.
2. **Endpoint fields corrected.** RPC header field 1 is the **target** endpoint and field 2 the **caller** (the original had them swapped). The login capture confirms this: the client's `InitiateAuthentication` is addressed to the Universe endpoint in field 1.
3. **Control opcodes corrected:** 0 = enable compression, 1 = ping, 2 = pong. This is confirmed in the client (`0x896d10`) and by the traffic, where ping/pong runs in both directions.
4. `tsw.rpc.method` is now the plain method ID. IDs are per interface, so the old fixed labels (0/2/141) were misleading.

Everything else, including the PassBlob/BCC/LDB decoding and the data files, is unchanged.

## Install

The original plugin has not been modified. To switch:
1. Back up `...\Data\plugins\tsw_dissector.lua`.
2. Copy `tsw_dissector.lua` and `tsw_catalog.lua` from this folder into the plugins folder. They must sit side by side.
3. Restart Wireshark.

Regenerate the catalog after the analysis changes: `python -I tools\wireshark\make_catalog_lua.py`.

### Installed (2026-11-08)

- `tsw_dissector.lua` and `tsw_catalog.lua` from this folder were installed into `%USERPROFILE%\scoop\persist\wireshark\Data\plugins`.
- The previous dissector was kept there as `tsw_dissector.lua.before-catalog-20261108.bak`.
- Verified with tshark (normal config): both plugins load, and the login capture shows the four Universe method names.

**Roll back:** in the plugins folder, delete `tsw_dissector.lua` and `tsw_catalog.lua`, then rename the `.bak` file back to `tsw_dissector.lua`.

**Update later:** regenerate the catalog, then copy both files into the plugins folder again.

## Tested

Tested with tshark using an isolated config folder containing only these files plus the original data files:
- Login capture: all four frames show their Universe method names.
- Savage Coast quest capture: RPC frames show method names, and PassBlob/BCC frames keep the original decoding.

## Decoded message contents (sidecar), added 2026-11-08

The dissector can show the full decoded contents of each PassBlob and, since 2026-11-09, of each direct RPC call (arguments decoded by `tools/rpc_args.py`; for example `LearnSpell(i_nSpellID) | Sharp Blades`) (all fields, plus names for quests, tasks, goals, spells, playfields, feats, items, stats and tokens) and a short summary in the Info column, e.g. `| quest=... task=...` or `| spell=...`.

The decoding is done by the Python decoders (`tools/tsw_decoders.py`), not in Lua:

1. Run `python tools/wireshark/decoded_sidecar.py <capture.pcapng> [more captures...]` with the main venv. It writes `tsw_decoded.lua` into the Wireshark plugins folder (`%USERPROFILE%\scoop\persist\wireshark\Data\plugins`). Use `--out PATH` to write somewhere else.
2. Restart Wireshark (or use Analyze → Reload Lua Plugins). Each PassBlob that is in the sidecar gets a `Decoded: <class> - <summary>` subtree.

Notes:
- Entries are keyed by the message's length, CRC-32 and Adler-32, not by frame number. A `tsw_decoded.lua` made before 2026-12-23 has shorter keys and shows nothing with this dissector: make it again. One sidecar can therefore cover several captures, and filtered or re-saved captures still match. Re-run the tool with **all** captures you want covered, because each run replaces the file.
- PassBlobs that are not in the sidecar (for example a capture you have not processed yet, or a live capture) show the original decoding only.
- Long lists are cut at 40 items, strings at 160 characters and nesting at 7 levels, so the file stays manageable (all 8 current captures: about 15 MB).
- The sidecar contains decoded data from your captures (character names, stats, inventory). Keep it local; `.gitignore` excludes it if it is written inside the repo.

## Framing and expert-info fixes, 2026-11-19 (not yet installed)

- Info column: control opcodes 1 and 2 show `Ping` and `Pong` (as the field's value table already did).
- A frame header cut at a TCP segment end (fewer than 4 bytes left) now asks TCP for one more segment
  (`DESEGMENT_ONE_MORE_SEGMENT`); inside an inflated zlib slice no reassembly is requested (control packets included).
- A segment whose frame waits for reassembly no longer gets the "Stream Payload" Info text.
- Expert info (`tsw.expert.*`): CRC-32 mismatch (warning), bytes after the last frame that are not a frame header
  (warning), a segment with no TSW frame header at its start (note), errors caught while decoding (warning).

- Stateful zlib streams: a missing TCP segment is reported (`tsw.expert.zlib_gap`, warning) instead of the stream
  failing silently; the stream state is keyed by TCP stream index and direction, so a reused client port starts
  fresh; zlib segments shorter than 4 bytes are no longer dropped.

- Chat (port 7001, `TSW-CHAT` in the protocol column): IRC text, zlib-compressed both ways from the first byte
  (`protocol/PROTOCOL.md`). Each complete line is shown as `tsw.chat.line` in the segment that completes it; a partial
  line waits for the next segment. A chat stream that began before the capture cannot be inflated and gets the note
  `tsw.expert.chat_midstream`. `probe_chat7001.py` counts the chat streams of all captures (counts only).

- Labels corrected in the claims audit (2026-11-19): method 141 is shown as `GameCharAgent.Ping (i_nSequence)` and
  only for that interface (other interfaces' method 141 are different calls; the "Heartbeat (5.0s)" label had no
  source); BCC command classes use the names of `protocol/bcc_commands.json`; BCC phases are shown as numbers (no
  source gives their meanings); "Corpse" dropped from the loot-bag target type; the heuristic scan fields say they
  are heuristic; the IOz1 texts no longer name port 7002; directions in the Info column come from the ports.

- Spell names (2026-11-19): taken from LDB category 50210 of our own text extraction. Run
  `python -I tools\wireshark\make_spell_names.py` once to write `tsw_spell_names.tsv` into the plugins folder (game
  text, keep it local). The earlier `tsw_ldb_strings.tsv` is no longer read: most of its rows differ from this client's
  text (claims audit, HISTORY.md line 1349). A BCC spell id with no ability name shows no name.

Known limits, kept on purpose:
- Each compressed segment re-inflates its zlib stream from the first byte (Wireshark's Lua API has only whole-buffer
  `uncompress_zlib`), so the time grows with the square of the stream length. Fine for captures of a few MB; large
  captures take a slow first pass (splitting a capture does not help: the later parts lose the control packet that
  starts the zlib stream).
- Captures with packet loss (segments retransmitted, so they arrive out of order): the stateful zlib stream stops at
  the first such segment with the `tsw.expert.zlib_gap` warning. Turn on Edit > Preferences > Protocols > TCP >
  "Reassemble out-of-order segments" (`tcp.reassemble_out_of_order`; "Allow subdissector to reassemble TCP streams"
  must stay on): the streams then run to the end. Expect a much slower first pass on large captures, since the whole
  stream is now inflated (see the limit above). `count_reorder.py` and `count_reorder_pref.py` measure this.
- The UDP 9999 bookmark protocol (F9 markers) stays: many of the captures contain marker packets
  (`count_udp9999.py` counts them).

Test: `make_synthetic_pcap.py` writes a small capture with one TCP stream per case; `count_tshark.py` runs tshark
with an isolated copy of the plugin folder (the installed plugin is not touched) and writes counts only, checked
against `synthetic_expected.json`; `compare_counts.py` lists every count that differs between two runs.

Installed 2026-11-08: `tsw_dissector.lua` (with the sidecar support) and `tsw_decoded.lua` (all 8 captures) are in the plugins folder. The previous dissector is kept as `tsw_dissector.lua.before-decoded-20261108.bak`. **Roll back:** delete `tsw_dissector.lua` and `tsw_decoded.lua` there, then rename the `.bak` back to `tsw_dissector.lua`. Tested with tshark in an isolated plugin and config folder, and then with the normal configuration (no Lua errors; about 13 s for `tshark -V` on a 1.1 MB capture).
