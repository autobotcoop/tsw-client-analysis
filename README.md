# The Secret World: client analysis

Static reverse engineering of *The Secret World* game client (`TheSecretWorldDX11.exe`, build branch_tsw_v1.15, 2017) and of its network protocol. The goal is to understand and document how the client works and talks to the servers, from the binary and from packet captures of the live game. Nothing in this repo modifies the game or connects to its servers.

<!-- status:begin -->
## Status at a glance (2026-12-27)

| Decompilation | | |
|---|---|---|
| **Code matched** | `███░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░` **8.21%** | 1,546,254 of 18,841,309 bytes; 16,369 of 85,992 functions. Draft measurement, older rule. |
| **Library code, by the stricter rule (draft)** | **1.125%** | 212,951 of 18,931,821 bytes; 1,094 of 85,992 functions. A draft measurement: of the checks this rule asks, four passed, one failed, two had too few cases and one has not been run. |
| **Code linked** | `░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░` **0.00%** | not started |
| **Data matched** | `░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░` **not counted yet** | variables and tables are checked only where a matched function uses them |
| **Data linked** | `░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░` **0.00%** | not started |

*Matched* means: our source, built with the game's compiler, gives every instruction of the function, every call goes to the right function, and the data it uses are right. Three limits: of a variable only the value at the start is compared, one template of ours can stand for several functions of the game, and we do not claim that our sources are what the developers wrote. Open-source libraries and Microsoft's runtime, built from their own source or taken from the compiler, are part of the figure; our own sources alone give 11,809 functions. *Linked* means: the matched source takes the place of the original in a rebuilt program. Details: [MATCHING.md](MATCHING.md).

The row "Library code, by the stricter rule" counts open-source libraries again by a newer and stricter rule: the library function's exact name must be established at that place in the program, and every call and piece of data must be verified. It is far lower than the library part of the row above (4,752 functions), which was counted by an older, looser draft rule and has not been counted again. Two things make it lower: the stricter rule, and that the new count does not yet include a build of Microsoft's runtime itself (1,046 of the 4,752). How much each takes has not been measured. Neither row is official yet. Details: [MATCHING.md](MATCHING.md).

| Other figures (names counted on 2026-12-25) | Now |
|---|---|
| Functions named or described | 7,919 of 86,662 (9.1%) |
| Functions with the same instructions, libraries included, addresses not all checked | 30,202 of 85,992 (15.2% of the code) |
| Functions with a formal name | 7,277 (next mark: 10,000) |
| Functions described in plain English | 974 |
| Network messages decoded exactly | 4,205,046 of 4,205,426 in our captures (2026-12-31) |
| Game systems with a page of their own | 40 |

The goal is to match as much of the program as possible, and to write code that does the same for the rest.

**Formal names over time.** A falling number means that names were taken back after a recheck.

| Date | Formal names | Change |
|---|---|---|
| 2026-11-09 | 49 | +49 |
| 2026-11-10 | 3,458 | +3,409 |
| 2026-11-11 | 5,779 | +2,321 |
| 2026-11-12 | 6,379 | +600 |
| 2026-11-14 | 6,420 | +41 |
| 2026-12-10 | 6,998 | +578 |
| 2026-12-14 | 7,090 | +92 |
| 2026-12-15 | 6,974 | -116 |
| 2026-12-22 | 6,971 | -3 |
| 2026-12-24 | 7,277 | +306 |
| 2026-12-25 | 7,277 | +0 |
<!-- status:end -->

## Use of AI

I use AI in this project: Claude (Anthropic), through Claude Code, does much of the analysis work under my direction. I know many people are unhappy about AI, often for good reasons when it is used carelessly. My goal is the opposite: to get this done properly. So the work is set up so that nothing depends on trusting the AI:

- Every rule for naming a function is written down in a standard operating procedure that I adopt revision by revision. The AI drafts; I decide.
- A function gets a name only with three independent pieces of evidence from the binary itself, all checks passed and its decompiled code read in full. Anything less stays unnamed; names are never guessed.
- Nothing is written to the analysis database without my explicit approval of that specific change, and every change is planned, backed up, rehearsed and logged first.
- New kinds of evidence are tested against ground truth (for example the compiler's own symbols) before I adopt them, and every written name is checked again afterwards.
- Everything can be reproduced from the scripts in this repository.

If you find a mistake, it is a mistake no matter who made it: please report it.

**Status (run `tools/project_census.py` for the current numbers):**

- **Network protocol:** nearly every game message in the available captures decodes exactly (2026-12-31): 4,205,046 of 4,205,426 PassBlob messages and 333,713 of 333,713 direct RPC calls, 0 mismatches. The other 380 are dialogue window messages whose last bytes are not read yet; until 2026-12-23 they were wrongly counted as exact. Dispatcher field order is checked against the disassembly (tools/ghidra/dispatch_field_order.py). Server frames are named by their source endpoint, as the client's own dispatcher does (PROTOCOL.md). Login is traced through all stages (Universe Manager, Territory Manager, game server, chat, logout). 892 RPC methods are catalogued and 37 protobuf schemas recovered.
- **Code:** nearly all functions decompiled: 77,199 from the first export (10 failures left after a retry) plus 9,340 functions Ghidra had missed, found from pointers, calls and stored addresses into uncovered code (9,102 created on 2026-11-09, 238 on 2026-11-10) (`tools/ghidra/plan_function_creation.py`) and 100 UI handlers that the first export had left out (2026-12-14). Function names follow a strict three-anchor rule ([`NAMING.md`](NAMING.md)): **7,277 formal names so far** (2026-12-23; names withdrawn as folded code not counted): 3,528 library matches, including the code generated from Funcom's own .proto files (SOP Rev 1.7-1.15; [LIBRARY_MATCH.md](LIBRARY_MATCH.md)), 1,617 constructors, destructors and deleting destructors (Rev 1.18-1.20), 619 ActionScript UI handlers named from their registration (Rev 1.32/1.34), 379 outgoing RPC proxies (checked by a capture or by the static form of Gate 3, Rev 1.26), 371 names from our compiled vtables of the same classes (Rev 1.23), 244 virtual overrides (Rev 1.17), 248 client-side RPC handlers (Rev 1.28/1.29), 130 Lua bindings, 119 RPC dispatchers (Rev 1.16) and 22 others, most of them call-graph-anchored. About 22,150 candidate names (RTTI classes, constructors/destructors, UI bindings, networking code, debug strings, source files) wait in the name lists; they were bulk-applied earlier and removed on 2026-11-09 because they did not meet the rule. Ghidra's library matching names about 4,200 library and runtime functions; 1,952 stat objects are labelled.
- **Game data:** stat names (1,956), token table, game-action schemas, the localized text database and RDB resource decryption are understood well enough for the decoders to show names.

## What is not here, and why

Funcom's own material stays out of this repo: the game files, the decompiled code, the UI scripts, the game text, the Ghidra project and packet captures (which also contain personal login data). The one exception is the folder [`equipment`](equipment/README.md): it holds the names, descriptions and values of the items and the names of the abilities and the full texts of 560 of them, which belong to Funcom, with a [gear calculator](equipment/calculator/) and a [copy of the ability wheel](equipment/wheel/). [`REBUILD.md`](REBUILD.md) explains how to regenerate all of it from your own copy of the game. The repo does contain reference data extracted from the exe (protobuf schemas, the RPC catalog, stat and token names, type tables): facts about the client's interfaces, which the tools can also regenerate.

## Where to start

| If you want to... | Read |
|---|---|
| Understand the wire format (framing, compression, RPC routing) | [`protocol/PROTOCOL.md`](protocol/PROTOCOL.md) |
| Follow a login from password to game world | [`protocol/LOGIN_FLOW.md`](protocol/LOGIN_FLOW.md) |
| Decode game messages (PassBlobs): layouts, field meanings | [`protocol/PASSBLOB.md`](protocol/PASSBLOB.md) |
| Look up an RPC method and its arguments | [`protocol/RPC_CATALOG.md`](protocol/RPC_CATALOG.md) |
| See a decoded quest from a real capture | [`protocol/examples/`](protocol/examples/) |
| Understand encrypted game resources and item keys | [`protocol/RDB_ENCRYPTION.md`](protocol/RDB_ENCRYPTION.md) |
| Get an overview of the binary (subsystems, libraries) | [`MAP.md`](MAP.md), [`LIBRARY_MAP.md`](LIBRARY_MAP.md) |
| See which Direct3D 11 methods the client calls, and what its main global objects are | [`INDIRECT_CALLS.md`](INDIRECT_CALLS.md) |
| See how many global variables there are, which are used most, and where the fixed objects stand | [`GLOBALS.md`](GLOBALS.md) |
| See which third-party libraries and versions the client contains, and which are still open | [`LIBRARY_VERSIONS.md`](LIBRARY_VERSIONS.md) |
| Connect the Flash UI to the native code | [`AS_NATIVE_MAP.md`](AS_NATIVE_MAP.md) |
| Build a server: where to start, in which order, and what to check | [Building a server](systems/SERVER_GUIDE.md) |
| Read how a game system works, in plain English | [Inventory](systems/INVENTORY.md), [Combat](systems/COMBAT.md), [Targeting](systems/TARGETING.md), [Missions](systems/MISSIONS.md), [Character growth](systems/CHARACTER_GROWTH.md), [Crafting](systems/CRAFTING.md), [Conversations](systems/CONVERSATIONS.md), [Teams and cabals](systems/TEAMS_AND_CABALS.md), [Trading](systems/TRADING.md), [PvP](systems/PVP.md), [Item shop and membership](systems/ITEM_SHOP.md), [Death and fast travel](systems/DEATH_AND_TRAVEL.md), [What a character is doing](systems/CHARACTER_STATES.md), [Movement](systems/MOVEMENT.md), [Lore and achievements](systems/LORE_AND_ACHIEVEMENTS.md), [Helper NPCs](systems/HELPER_NPCS.md), [Chat and friends](systems/CHAT_AND_FRIENDS.md), [The interface](systems/INTERFACE.md), [Scripts](systems/SCRIPTS.md), [Signals and timers](systems/EVENTS.md), [Threads and background jobs](systems/THREADS.md), [Making a character](systems/CHARACTER_LOOKS.md), [Entering and loading the world](systems/WORLD_LOADING.md), [Cutscenes, camera and sound](systems/SOUND_CAMERA_CUTSCENES.md), [Characters on screen](systems/CHARACTERS_ON_SCREEN.md), [Animation](systems/ANIMATION.md), [Drawing a frame](systems/DRAWING_A_FRAME.md), [Shadows, light and mirrors](systems/SHADOWS_AND_LIGHT.md), [What is drawn](systems/WHAT_IS_DRAWN.md), [Ground, grass and water](systems/GROUND_GRASS_WATER.md), [Materials](systems/MATERIALS.md), [What is inside a mesh file](systems/MESHES.md), [Skeleton and animation files](systems/SKELETONS.md), [Texture files](systems/TEXTURES.md), [Map files](systems/MAP_FILES.md), [Map pictures](systems/MAP_PICTURES.md), [How the maps connect](systems/MAP_CONNECTIONS.md), [Wasted space](systems/WASTED_SPACE.md), [Test maps](systems/TEST_MAPS.md), [Age of Conan leftovers](systems/CONAN_LEFTOVERS.md), [Files that are gone](systems/REMOVED_FILES.md), [Traces of the Congo](systems/CONGO.md), [Holiday switches](systems/HOLIDAY_SWITCHES.md), [Chat commands and hidden settings](systems/COMMANDS_AND_SETTINGS.md), [Particles and effects](systems/PARTICLES_AND_EFFECTS.md), [The ground and the walls](systems/COLLISION.md), [The physics step](systems/PHYSICS_STEP.md), [Finding a way](systems/PATHFINDING.md), [Time and smooth movement](systems/TIME_AND_SMOOTHING.md) |
| Connect Lua scripts and shaders to the native code | [`LUA_SHADER_MAP.md`](LUA_SHADER_MAP.md) |
| See where the shaders come from and how the shader cache files are built | [`SHADERS.md`](SHADERS.md) |
| Understand how functions get names (three-anchor rule) | [`NAMING.md`](NAMING.md) |
| Rebuild the local artifacts | [`REBUILD.md`](REBUILD.md) |
| Know how the exe was built (toolchain, flags, link layout, what a matching rebuild still needs) | [`BUILD_FINGERPRINT.md`](BUILD_FINGERPRINT.md), [`BUILD_FLAGS.md`](BUILD_FLAGS.md) |
| See what the data of the exe is made of, how much of it is the same as in a library or our source, and which source files the order of it shows | [`DATA_MAP.md`](DATA_MAP.md) |
| Look up the names of the source files and headers the exe still holds, and how many functions we link to each | [`SOURCE_FILES.md`](SOURCE_FILES.md) |
| See how much of the program our own C++ reproduces, and what that does not show | [`MATCHING.md`](MATCHING.md) |
| Get the matched C++ sources and the list of matched functions | [`matched/`](matched/README.md) |

## Tools (`tools/`)

| Tool | What it does |
|---|---|
| `tsw_decoders.py` | Decodes every PassBlob message class seen so far, with names from the stat table and game text |
| `rpc_args.py` | Decodes the arguments of direct RPC calls (all of them in the captures) from the client's signatures and dispatchers |
| `passblobs.py`, `decode_capture.py` | Extract and list the messages in a capture (`tshark` required) |
| `project_census.py` | Project status report: formal and candidate names, decoding per capture, reference data, login stages, open items; `--readme` puts the current figures into this file (`census_readme.py`) |
| `libmatch.py`, `libmatch_merge.py`, `libbuild.ps1` | Library byte matching: rebuild third-party libraries with the game's compiler and match them against the exe ([`LIBRARY_MATCH.md`](LIBRARY_MATCH.md)) |
| `library_matcher.py`, `library_prototypes.py`, `reconstruction_compare.py` | The same matching, the signatures of library functions and the comparison of reconstructions in the current style, same results as `libmatch.py`, `libprotos.py` and `compare_compile.py`; the build scripts and the naming gates still use the older files |
| `remaining.py` | Lists messages that do not yet decode exactly |
| `login_prefs.py` | Extracts the preference files the server sends at login |
| `rdb.py`, `ldb_extract.py`, `token_table.py`, `stat_names.py`, `stat_tables.py` | Read game data: resource database, text, encrypted resources, tokens, stats (names; the per-stat value table from the two static initializers) |
| `wireshark/` | Wireshark dissector with RPC names and a decoded-contents view (see its README) |
| `ghidra/` | Candidate name lists, the read-only planner / approved committer scripts for naming, and the regression suites and fixture checks of the callee-summary tool and its verifier (see its README) |

Python dependencies: [`tools/requirements.txt`](tools/requirements.txt). Run tools with `python -I` (see `REBUILD.md`).

## Working rules

- **Decoders are exact or unhandled.** A decoder must consume a message to the last byte; anything uncertain raises "unhandled" instead of guessing. Every change is checked against all captures (`tools/project_census.py`, `tools/remaining.py`).
- **Names need three anchors.** A function gets a formal name only when Identity (RTTI or Funcom's own log string), Source (its assert/source path) and Mechanical (code or wire evidence) agree, its code has been read, the sanity gates pass and the change is approved. Everything else stays a candidate. See [`NAMING.md`](NAMING.md).
- **No personal data.** Captures, decoded capture data and character names stay local.

## Credits

Other people's published work has helped with matching the compiled code:

- [cpp_permuter](https://github.com/CriminalRETeam/cpp_permuter) by CriminalRETeam (MIT licence): tries many forms of a C++ source against the bytes of a function. It works with the game's compiler and link-time optimization here. So far it has been tried on test functions only.
- [halo2-decompiled](https://github.com/kirklandsig/halo2-decompiled), the Halo 2 decompilation: its notes on matching code built with link-time optimization gave us ideas to test. We use its ideas, not its code.

Two books were the starting point for the rules by which our own code is written (Python, C++). The rules are in our own words, and mistakes in them are ours:

- *Fluent Python*, 2nd edition, by Luciano Ramalho (O'Reilly, 2022).
- *C++ Coding Standards: 101 Rules, Guidelines, and Best Practices* by Herb Sutter and Andrei Alexandrescu (Addison-Wesley, 2004).

The articles, papers and other projects we have read are listed in [`REFERENCES.md`](REFERENCES.md).

## Status of this repo

A public snapshot of a private working repository, without its work log; some files name parts of that log (`HISTORY.md`, `OPEN_ITEMS.md`, rule and item numbers) that are not here. Static analysis only: no code from the game is redistributed here, and no game servers are contacted by these tools.
