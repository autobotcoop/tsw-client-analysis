# Matched sources

The C++ sources behind the figures in [MATCHING.md](../MATCHING.md). Compiled with the game's compiler, they give the same
instructions as 30,202 of the client's 85,992 functions. What "the same" covers, and what it leaves open, is written there.

**What this is not.** It is not the source code of the game, and it does not build the game. Most files are small templates and
stand-in classes of ours that produce a shape of code the game has many times: one short file can stand for hundreds of
functions. Class and variable names in them are ours unless a page of this project says otherwise.

## What is here

| | |
|---|---|
| [`FUNCTIONS.tsv`](FUNCTIONS.tsv) | every matched function: its address, size, part, the count that found it, and the group or library that makes it |
| `sources/` | our source files, each different file once, by part |
| [`groups.json`](groups.json) | which files are compiled together, and under which names |
| [`unpack.py`](unpack.py) | puts the files back into those groups |
| `library_changes/` | what we changed in open-source libraries, as patches |
| [`MICROSOFT_CHANGES.md`](MICROSOFT_CHANGES.md) | what to change in your own copy of three compiler headers |

In `FUNCTIONS.tsv`, *every place right* marks the 14,403 functions that also call and use the right things (the figure
"code matched" of the front page). For the others the instructions agree, and some addresses are not proven or not checked.

`FUNCTIONS.tsv`, column *source*: `shapes_...` and `libraries_final_...` are groups in `groups.json`; `library: ...` is an object
file of a library that was compiled unchanged from its public source, or that came with the compiler. Nothing of those is copied
here. The column *name in our build* is the name of our function, **not a proven name of the client's function**; proven names
are in [NAMING.md](../NAMING.md). Where one shape gives many functions, the same name stands many times.

## How to build a group

1. Get Visual C++ 2010 SP1 (`cl 16.00.40219.01`) and Python 3.13 or newer.
2. `unpack.py TARGET GROUP` writes one group; without a group, all of them.
3. The first line of each file, `// flags: ...`, holds its own compiler flags. Two words there are ours: `plain` means without
   `/GL`, `x87` means without `/arch:SSE2`. The flags for every file are in [BUILD_FLAGS.md](../BUILD_FLAGS.md).
4. Link the group with link-time code generation. The compiler makes the code only then, so a function comes out right only
   together with the rest of its group.
5. Compare with your own copy of the client. The steps are in [MATCHING.md](../MATCHING.md).

Some files include a library by a fixed path of the computer they were made on. Put the library anywhere and change the path:

| Path in the sources | Library |
|---|---|
| `dl_tbb30_20110704oss` | Threading Building Blocks 3.0, `tbb30_20110704oss` |
| `dl_luabind-0.9.1` | luabind 0.9.1 |
| `dl_luabind_git/04bcb66`, `_2`, `_3`, `_4` | luabind's public repository, state 04bcb66; `_2` to `_4` with the patches here |
| `dl_boost-1.45.0` | Boost 1.45.0 |
| `dl_mhook_old/v2.1_game` | mhook 2.1 with the patch here |
| `build/final/lua_src_patched` | Lua 5.1.4 with `LUA_IDSIZE` 256 (`luaconf.h`) and `MAXSRC` 256 (`llex.c`) |

The versions of the other libraries, and how each was found, are in [LIBRARY_MATCH.md](../LIBRARY_MATCH.md).

## What was left out or replaced

- **Microsoft's files.** Three headers of the compiler that we changed are not given out. Runtime functions are listed in
  `FUNCTIONS.tsv`, but none of their code is here.
- **Texts of the game.** A few error messages and file names of the game stood in our sources. Each is replaced by a repeated
  letter of the same length, because the code holds the length.
- **`tbbasm.lib`,** built from TBB's own assembler files, is not here. Build it from TBB.

After these changes the sources were compiled again and compared with the original ones:

- our own sources make the same 22,613 functions (N309);
- all 59 library builds with a changed file make the same functions of the client as before, 12,055 together (N312);
- 58 of the 59 have the same code to the last byte. One, `kinds_void`, does not: the linker sorts texts by names that hold the
  text, so a replaced text moved a constant, and some addresses with it.

## Licences

Files in `sources/game` and the drivers in the other parts are ours. The rest belongs to its authors:

| Part | Licence |
|---|---|
| `sources/tinyxml`: the files named `tinyxml*` | TinyXML, zlib licence, in the files. **These are altered copies, not the original TinyXML.** |
| `sources/tbb`: `ta_07_tb_tbb_misc_02.cpp` | Threading Building Blocks, GPL version 2 with the runtime exception, in the file and in `COPYING_TBB.txt`. **An altered copy.** |
| `library_changes/luabind_*` | luabind, MIT licence (`LICENSE_LUABIND.txt`) |
| `library_changes/mhook_2.1.patch` | mhook by Marton Anka, its own licence (`COPYING_MHOOK.txt`); the patch holds a whole file of the disassembler by Matt Conover |
| `library_changes/xdelta3_a80f2ee.patch` | xdelta3, GPL version 2 (the same text as `COPYING_TBB.txt`, without the exception) |
