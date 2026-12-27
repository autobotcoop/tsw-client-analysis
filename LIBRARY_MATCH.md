# Library byte matching

Which functions of `TheSecretWorldDX11.exe` are third-party library code, identified by compiling the same library
versions with the game's compiler (VC++ 2010 SP1) and matching the compiled code byte for byte (2026-11-10).

**Component ledger (2026-11-14):** every component, candidate version, rejected source or build and local patch
hypothesis is also kept machine-readably in [`LIBRARY_LEDGER.json`](LIBRARY_LEDGER.json), checked by
`tools/library_ledger.py` (verified function and object counts derived from the commit logs). Its labels are a working
convention outside the SOP status vocabulary (a later SOP revision); claims there are per verified object, not "the exe
contains release X".

**Status (2026-11-10):** the user made library matches a new evidence kind (NAMING.md, "Library matches"). Plan
`library_name_plan_20261110T071403Z.json`: 2,329 formal names, committed by the user on 2026-11-10 (log
`library_name_log_20261110T071652Z_COMMIT.json`; 576 replaced Function ID names; all verified in the live project). SOP-REV-001 Rev 1.7 (adopted by the user on 2026-11-10) describes this
kind in Phase 7, "Library-match evidence".

## Method

- `tools/libmatch.py` (READ_ONLY): every code section of every compiled object is a pattern; the bytes the linker
  patches (relocations: DIR32, DIR32NB, REL32, SECREL 4 bytes, SECTION 2 bytes) are masked. A pattern counts only if it
  matches **exactly one place** in the exe's `.text`. Patterns under 8 bytes, or with no unmasked run of 6 bytes, are
  skipped.
- Identical code under different names (for example `strftime` / `wcsftime`) is grouped. The group is attributed to
  one name only when that member's own call and data targets all agree with the targets established by other matches
  ("resolved by relocations"); otherwise it stays ambiguous.
- Cross-check: for every match, each patched target is read back from the exe (minus the stored addend) and compared,
  per target symbol, with the majority target of all matches. File-local (static) symbols are kept apart per object.
- Absent functions are split into "no identified caller" (the linker drops unreferenced code, or the game simply does
  not use it: nothing is claimed) and "referenced by an identified match" (a genuine mismatch, listed as open below).
- `tools/libmatch_merge.py` merges the inputs into `tools/ghidra/libmatch_candidates.tsv`: one row per address with the
  symbol, library, object, section size, agreeing and disagreeing targets, status and position. An address is
  `CANDIDATE_PENDING_GATES` when exactly one name is claimed and it is a function start in the decompile index;
  otherwise it is `[UNRESOLVED]` with the reason.
- `tools/libbuild.ps1` rebuilds every input from the downloaded sources with the settings below and reruns the match
  and the merge (reproduced the same counts on 2026-11-10). Sources and builds live in `C:\Tools\libsrc` (not in git).

## Libraries, versions and build settings

| Library | Version evidence | Build settings that reproduce the exe | How they were found |
|---|---|---|---|
| MSVC C runtime + C++ library | VC++ 2010 SP1 (Rich header build 40219; SP1 matches 11 more than RTM) | `libcmt.lib`, `libcpmt.lib` as shipped | none needed |
| zlib | "deflate 1.2.5" / "inflate 1.2.5" | `/O2 /Oy- /GS- /Ob1 /GF`, `ASMV` + `ASMINF` with `inffas32.asm` and `match686.asm` | `inflate_table` in the exe has no stack cookie (`/GS-`); `/Ob1` raised the count; then zlib's own `vc10\zlibstat.vcxproj` (the same `/Ob1 /GS-`, plus the assembly files: `inflate_fast` in the exe is the assembly version), except `ZLIB_WINAPI` (the exe's functions end in a cdecl `ret`) |
| libjpeg | "6b 27-Mar-1998" | `jconfig.vc`, `/O2 /GS-` | flag search (7 sets tried; `/O2 /GS-` places 155, `/O2 /GS` 140, every `/Oy-` set 10-11) |
| Lua | "Lua 5.1.4" | `/O2 /Oy- /GS`, **`LUA_IDSIZE` 256 and `MAXSRC` 256** | frame sizes: `luaL_where`/`luaL_argerror` 0x12c instead of 0x68 (lua_Debug is 196 bytes larger), `llex` 0xB0 larger (luaX_lexerror's buffer, inlined) |
| libcurl | "7.19.7"; OpenSSL backend, OpenSSL itself is a DLL (1.0.0e) | `/O2 /Oy- /GS /arch:SSE /fp:fast`, static, `USE_SSLEAY`, **synchronous resolver** | `fmul` by 0.001 instead of `fdiv` by 1000 (fp:fast), `cmov`; the connection structure is 24 bytes smaller than in the default build = `struct Curl_async`, which only the threaded resolver adds (curl's `setup.h` turns threading on for every `/MT` build, so the recipe forces it off in a copy) |
| protobuf | generated code checks version 2004000; the 2.4.0a source defines `GOOGLE_PROTOBUF_VERSION` 2004000 | 2.4.0a source (Google Code Archive), `/O2 /Oy- /GS /EHsc`, static | flag search (first done on 2.4.1, which places 15 fewer) |
| expat (Scaleform GFx's copy) | no version string linked; 2.0.1 places 232 with no genuine miss (2.1.0: 208 with 8 misses; 2.2.0 fewer); the exe's `XML_GetFeatureList` table (0x17ABB48) lists `char` XML_Char, XML_DTD, XML_CONTEXT_BYTES 1024, XML_NS = `winconfig.h` | VC++ 2010 SP1 `/O2 /Oy- /Ob1 /GS`, `COMPILED_FROM_DSP XML_STATIC` (RTM gives the same bytes; `/Ob0` too) | the exe keeps frame pointers (`/Oy-`) and its loop code differed only by inlining; `/Ob1` with `/Oy-` (2026-11-10). VC++ 2008 SP1 (124) and 2005 SP1 (41) are further away |

| DXUT (DirectX SDK June 2010) | Funcom's copy in `corerendering\gui` (`DXUTStripped.h`, `DXUTgui.cpp`, D3D11); 13 of its 22 DXUT strings are in the June 2010 SDK verbatim, the other 9 are Funcom's own | `/O2 /Oy- /GS /arch:SSE2 /EHsc`, `UNICODE`, SDK headers (added 2026-11-11) | flag sweep: 26 single places (`/O2 /Oy- /GS` 25, `/O2 /Oy- /GS-` 23, `/O2 /GS` 14, `/O1` 8); only unchanged functions match |
| luabind | the exe's paths name `luabind-0.9.1-funcom` and `boost-1.42.0` | 0.9.1 `src\*.cpp`, `/O2 /Oy- /GS /arch:SSE2 /EHsc`, `LUABIND_BUILDING`, Boost 1.42.0 + Lua 5.1.4 headers (added 2026-11-11) | flag sweep: 28 single places (`/O2 /Oy- /GS` 25); Funcom's copy is modified, many template functions are identical twins |

**DXUT and luabind (2026-11-11).** Sources: `DXSDK_Jun10.exe` from download.microsoft.com (SHA-256 `705271DC...02CB` =
Chocolatey's pinned value; SHA-512 = the DirectX SDK blog's value for the SHA-256-signed exe; Microsoft signature valid;
DXUT extracted with 7-Zip, the installer was not run); `luabind-0.9.1.tar.gz` from the project's SourceForge site
(SHA-256 `80DE5E04...49AAAE` = FreeBSD ports distinfo); `boost_1_42_0.tar.bz2` from archives.boost.io (SHA-256
`4B1EB95B...CA9E609` = Debian's orig tarball). 17 formal names committed (plan `library_name_plan_20261112T073507Z.json`,
log `library_name_log_20261112T073613Z_COMMIT.json`): 9 DXUT, 7 luabind, 1 Boost template instantiated in luabind's
objects (label `luabind_0.9.1_headers`). The luabind build also exposed three names committed earlier as **folded across
libraries**: luabind's objects claim byte-identical code at the same address under other symbols (0x5B0870
`vector::_Ucopy`, 0x15A2C80 `vector::push_back`, 0x15B68E0 `UnknownFieldSetFieldSkipper::SkipMessage` vs.
`luabind::adl::argument::push`). They were reset to default names as `QUARANTINED_SHARED_ICF` (plan
`library_quarantine_plan_20261112T073705Z.json`, log `library_quarantine_log_20261112T073840Z_COMMIT.json`;
`plan_library_quarantine.py` gained this third ground). A BSim trial on DXUT (significance >= 30: 12 of 12 top hits
correct, below that mostly ties) is recorded in HISTORY.md. The Rev 1.28 re-check against the two Rev 1.31 reference builds (2026-11-12) found two more cross-library folds: protobuf's `std::allocator<...Descriptor const*...>::allocate` instantiations at 0x5B0650 and 0x159CF90 share their bytes with luabind's allocators; both quarantined (log `library_quarantine_log_20261112T161033Z_COMMIT.json`). DXUT11 re-checked clean (8 of 8 same symbol).

**Reference builds for SOP Rev 1.31 (recorded 2026-11-12 in `tools/libbuild.ps1`, not merged into the byte-match
candidates).**
- *DXUT11* (`build\final\dxut11`): the same verified SDK extract, `Samples\C++\DXUT11` Core + Optional, without
  `DXUTguiIME.cpp` and `SDKsound.cpp` (the tree lacks their headers); the DXUT flags. 25 single and 6 identical-twin
  placements; 28 of the singles are the same address and symbol as the `dxut` build (none conflict). It serves Rev 1.23
  compiled-vtable evidence and the BSim reference database.
- *luabind 0.9.1 with asserts on* (`build\final\luabind_assert`): the luabind flags without `/DNDEBUG`, as Funcom built
  it. 26 single and 28 twin placements, 2 symbol conflicts. It serves the Rev 1.31 assert-line anchor and the BSim
  reference database.

**How Funcom modified DXUT (measured 2026-11-12, READ_ONLY; the scripts stay in the session scratch).**
- *Closest upstream:* the SDK ships two DXUT trees. `Samples\C++\DXUT11` (D3D11) fits better than `DXUT` (D3D9/10):
  15 of 19 line anchors align, against 14. A DXUT11 build with the same flags places 31 functions; 28 of them are the same
  address and symbol as the DXUT build, and none conflict. One committed name, 0x11AE510
  `CDXUTResourceCache::CreateTextureFromFile` (32 bytes), is placed by the DXUT build only; no other symbol claims the
  address. That name was withdrawn on 2026-12-24: its only vote was its own, and the function it calls
  is not the library's. DXUT11 was not added to `libbuild.ps1`.
- *Line map:* the 19 asserts and error traces in the exe (the game's assert handler gets expression, file, line) were
  aligned in order with the stock `DXUTgui.cpp` (7,265 lines; Funcom's copy has at least 9,301). The changes:
  - about -200 lines around the resource manager's `OnD3D9*` functions, -490 in the `CDXUTDialog` drawing functions and
    -155 at `CreateFont9`/`CreateTexture9`: the D3D9 paths were removed;
  - +1,061 lines around `CDXUTDialog::SendEvent`/`AddFont`/`SetFont`, with a Funcom-only `g_pDXUTSharedDialogManager`
    assert and texture loading (`D3DX11CreateResourceFromResource`) moved up from stock line 3,089;
  - +1,959 lines in the `CDXUTEditBox` functions (18 exe functions; 2 still match stock).

  Line counts measure source text, not code: an added block can be comments or disabled code.
- *Text changes:* stock `L"..."` assert messages are `_T("...")`; `DXUT_ERR` is routed into the game's assert handler
  with a `"%s - 0x%x\n"` message.
- *Classes:* `CDXUTComboBox`, `CDXUTListBox` and `CDXUTScrollBar` are absent from the exe. `CDXUTSlider` has 21 slots
  against stock's 20; the added slot 20 is an empty function. The other 6 DXUT control classes have the stock slot
  counts. No game class derives from a DXUT control; Funcom wraps them (`GuiDXUTWrapper.cpp`).

**How Funcom modified luabind (measured 2026-11-12, READ_ONLY).**
- *Version:* the exe's paths name `luabind-0.9.1-funcom`.
- *Asserts on:* luabind's own sources were built with asserts. 15 `_wassert` calls carry luabind file names: relative
  `src\*.cpp` paths, plus `luabind/detail/debug.hpp` and `inheritance.hpp`. The relative paths mean Funcom compiled
  from luabind's root folder.
- *Line anchors:* all 15 asserts sit on exactly the stock 0.9.1 line, across 8 files (`debug.hpp`, `inheritance.hpp`,
  `class.cpp`, `class_registry.cpp`, `class_rep.cpp`, `create_class.cpp`, `scope.cpp`, `weak_ref.cpp`). Funcom made no
  net line change above any of these asserts.
- *Build test:* the same build without `/DNDEBUG` (scratch, `build\luabind_assert`) places 26 single, against 28 for the
  official build, with 2 symbol conflicts. `libbuild.ps1` is unchanged.
- *`instance_holder` changed:* the base of every Lua-held object has 4 vtable slots against stock's 3 (destructor,
  `get`, `release`). Funcom inserted a non-pure virtual at slot 2, between `get` and `release`. It returns a bool:
  - the base's body returns `true`;
  - 38 of the 42 `pointer_holder` instantiations override it to return whether the held pointer (offset 0xC) is
    non-null.

  Slot 3 is stock `release()`: it stores the pointer in `weak` (0x10) and, for owning holders, clears `p` (0xC). The
  other 4 luabind classes with a vtable have the stock slot counts.
- *Functions differ despite unchanged lines:* 8 exe functions were paired with the stock function holding the same
  assert line (asserts-on build): `class_registration::register_`, `get_class_name`, `class_registry::add_class`, both
  `class_rep` constructors, `class_rep::add_base_class`, `create_class::stage2`, `registration_::register_`. Every exe
  copy is larger: 101 to 1,407 bytes against 71 to 1,135, with larger stack frames and instruction similarity 0.34 to
  0.72. Three of them (both `register_` and `stage2`) align the stack to 8 bytes (`and esp, -8`), which the stock
  copies do not. Since the lines are
  unchanged, the cause lies in the headers, types or settings these files compile against, not in edits to the `.cpp`
  files.
- *Cause: whole-program optimization (`/GL` + `/LTCG`), measured 2026-11-12.*
  - **Evidence in the game's copies:** several take parameters in registers no standard convention uses
    (`class_registry::add_class`: `this` in eax, the key in esi; also `add_base_class`, `stage2`, a `class_rep`
    constructor), and `std::map::find` is inlined where stock calls it. Only link-time code generation produces these.
  - **Test:** the stock luabind sources were compiled with `/GL` (asserts on) together with a small test program,
    linked with `/LTCG`, and compared with a plain build. The scratch build is kept outside the repo.
  - **Result:** the LTCG build reproduces the game's shape. `create_class::stage2` is 363 bytes against the game's
    368, with instruction similarity 0.96 (plain 0.61). `class_registration::register_` gains the game's
    `and esp, -8`, with similarity 0.79 (plain 0.37). `add_class` disappears into its callers. Both `class_rep`
    constructors rise from 0.66 to 0.70–0.71.
  - **Exceptions:** `add_base_class` is less similar under LTCG (0.61 against 0.75 plain) and `get_class_name` reaches
    only 0.53. LTCG's choices depend on the whole program, so a test program cannot reproduce them exactly.
  - **Consequence:** luabind's code in the exe was generated together with Funcom's own code. Byte matching against
    separately compiled objects can only place functions that LTCG left unchanged, and no flag sweep will raise that
    number. The `instance_holder` vtable change is not an LTCG effect, because vtable layout comes from the source: it
    stays a Funcom source edit.

## Results

| Library | Unique, identified | Functions at a function start | of which pass the strict cut* | Still `FUN_` in the live project |
|---|---|---|---|---|
| MSVC runtime | 815 patterns, 974 symbols | 855 (+59 EH stubs) | 764 | 173 (678 already named by Ghidra's Function ID) |
| zlib 1.2.5 | 51 | 51 | 36 | 51 |
| libjpeg 6b | 155 | 150 | 69 | 150 |
| Lua 5.1.4 | 558 | 557 | 511 | 557 |
| libcurl 7.19.7 | 373 | 373 | 324 | 373 |
| protobuf 2.4.0a | 1,002 patterns, 1,621 symbols | 868 (+744 EH stubs) | 764 | 866 |
| **All** | | **2,854 (+803 EH stubs)** | **2,468** | **2,170** |

\* Strict cut: section of at least 16 bytes, at least one patched target that agrees with other matches, none that
disagree. EH stubs are the compiler's unwind funclets and handlers (`__unwindfunclet$...`, `__ehhandler$...`), shown by
Ghidra as `Unwind@...` / `Catch@...`. 76 more addresses are `[UNRESOLVED]`: 33 inside another function and 35 outside
every function (secondary entry points of assembly routines, e.g. `__ftol2_pentium4`), 8 with two names (aliases
`__alloca_probe` / `__chkstk`, `__NLG_Dispatch` / `__NLG_Dispatch2`, and EH stubs shared by two protobuf constructors).

**Cross-check against Ghidra's Function ID** (MSVC runtime, 730 functions named by both): 648 agree (617 directly, 31
after demangling with Microsoft's `undname`); 8 differences are Ghidra's generic `Catch_All` labels and the rest are
generic `Unwind@`/`Catch@` labels, decorated forms (`_xtoa@16`) or aliases. Function ID left 9 conflicts that the byte
match settles (`FID_conflict:_cos` for acos, atan, cos, tan, sin, log, log10; printf / wprintf; vfprintf). One Function
ID name is wrong: 0x10f63a0 is `__Getcvt` (reads `+8`, `8b 70 08`), not `__Getcoll` (reads `+4`).

## Write-ups of unexplained differences (2026-11-14)

Both made with `tools/libdiff.py` (aligned instruction diff of a library object's function against the exe function,
relocated operands and branch targets normalized; read-only). Structured records: the `patch_hypotheses` of the
`protobuf_runtime` and `libpng` entries in [`LIBRARY_LEDGER.json`](LIBRARY_LEDGER.json). Nothing named.

- **protobuf `DescriptorPool::Tables::Rollback` (exe 0x15a63d0) = compiler build, not a source change.** Its source is
  identical in 2.4.0a and 2.4.1. Against the SP1 build every difference lies in the inlined `std::vector::resize` code
  (register choice and block layout around the vector end pointers at +0x6c / +0x7c). Compiled with **VC++ 2010 RTM**
  and the same flags, `Rollback` matches over all 1,465 bytes (relocations masked, their targets not yet checked), and
  `BuildFile` matches under both compilers. The Rich header's 217 RTM C++ objects fit a runtime built with RTM; RTM and
  SP1 emit the same bytes except where their headers differ, which is why SP1 placed the rest. **Confirmed the same
  day:** the whole runtime rebuilt with RTM places 1,689 functions vs 1,687 (gained `Rollback` and a
  `Descriptor::DebugString` overload, all relocation targets agreeing; 0 lost, 0 moved; called-but-different 49 -> 47).
  Added as its own library build `protobuf_2.4.0a_rtm` (tools/libbuild.ps1 block "protobuf_rtm", libgates.LIBS); the two
  gained functions were committed by the user (log `library_name_log_20261114T202500Z_COMMIT.json`, verified 2/0).
- **Boost is there twice (2026-12-26, N285):** the built libraries (regex, thread, date_time, system, filesystem) are
  1.45.0 or 1.46.x, built with bjam's flags: these two place 699 functions, 1.44.0 places 611, 1.47.0 697, 1.48.0 638. The
  game's own code was compiled with the headers of 1.42.0. **Logitech's LCD classes** (N286): 149 of 150 functions, plain
  `/O2 /GS- /arch:SSE /fp:fast` (the progress bar with `/arch:SSE2`), without link-time code generation. The source is
  the kit of 2005, changed by us to the client's newer state: texts as strings, a page class and a container of pages, the
  call that brings the game to the front, a dashed progress bar. It gives the client's bytes; it is not Logitech's own text.
- **Settled 2026-12-26 (N283, N284):** libpng was built with `/O2 /GS- /arch:SSE /fp:fast` (VC++ 2005 SP1), nvtt with
  `/O2 /GS- /fp:fast`; the misses in decimal functions came from the missing `/fp:fast`. The TinyXML in the client is
  of the 2.5 series, not 2.6.2; the functions matched under that label are the same in both.
- **luabind and Boost's network library compiled with the game, second round 2026-12-27 (N289): 154 functions no other count
  has.** luabind's own files fit best without SSE2, with `/GS /EHsc` and with `LUABIND_CPLUSPLUS_LUA`, a switch that makes the
  compiler expect that functions of Lua can throw. The client's own Lua leaves an error with `longjmp`, so the switch may stand
  for another cause with the same effect. *Version:* the state of luabind's public repository of 30 July 2011 (commit 04bcb66,
  "Fix bug in cast graph cache") gives the instructions of the client's `cast` at 0xDF3680; the released 0.9.1 does not. So the
  client's copy most likely holds that repair, taken from the repository or made by Funcom. Two calls of that function still
  lead elsewhere in our build, so it is not counted as matched. *Boost:* see the next entry. Open: luabind's larger destructors, `open`, and `insert` of the cast graph.
- **Boost's network library (asio), settled 2026-12-27 (N290): built without C++ exceptions.** Fits: no `/EH` switch,
  `BOOST_NO_EXCEPTIONS`, and a `boost::throw_exception` that does nothing; the client's `do_throw_error` at 0x43A670 makes the
  error object, destroys it and returns. Boost's small system library is linked as a ready-built file, not taken from the
  headers. *Version:* 1.45.0 and 1.46.1 give the same number of functions; 1.44.0, 1.47.0 and 1.48.0 give fewer, and 1.42.0 does
  not have the design seen in the client. *For someone who rebuilds the client:* after a failed call of this library the
  original goes on as if nothing had happened, where standard Boost would throw. N289 had said that the library fits best with
  `/EHa`; that was wrong. Of its 104 functions, the 39 in this part of the program also come out without exceptions.
  *Second part (N291):* Boost's own checks are off here (`NDEBUG`). The game sets the option `reuse_address`, connects in the
  blocking way, and asks for the other side's address. Boost's thread library is linked as a ready-built file too, and the
  timers use its copies of the time functions (0x893E00, 0x4A4400). luabind is different: in trials it fits only with exceptions
  switched on, and ready-built Boost libraries beside it change nothing.
- **luabind, third round 2026-12-27 (N293): built with its own switch `LUABIND_NO_EXCEPTIONS`, 69 more functions.** Signs in the
  client: giving up the ownership of a pointer raises no error (0x7AC8E0), and the texts of luabind's error classes are absent.
  The build also has the extra virtual function of `instance_holder` described above (0x7EE0C0). The compiler's own support for
  exceptions was still on: with it off, fewer functions fit. *The switch* `LUABIND_CPLUSPLUS_LUA`: in trials `/EHs` with Lua as C
  does nearly as well (118 functions in luabind's range against 120), and `/EHsc` with Lua as C clearly worse (106). What counts
  is that the compiler expects a call of Lua to throw; which of the two the game used is not settled. *For someone who rebuilds
  the client:* this luabind does not catch a C++ exception thrown by a function that a script calls.
- **luabind, fourth round 2026-12-27 (N294): two settings, 314 more functions.** luabind's own `.cpp` files: `/EHs` (`/EHsc` gives
  the same number in trials), no `/arch`, Lua as C. The game's files that use luabind's templates: no `/EH`. In trials this gave
  135 functions in luabind's range against 118 with one setting; `/EHa` for luabind's own files gave 98 and is refuted. The destructors of
  `class_rep`, `class_registration` and the cast graph, `insert` and `open` now agree. The game also uses luabind's `namespace_`
  (0xDF1F40, 0xDF2070). *Correction:* the entries above say that luabind fits only with exceptions switched on; that holds for its own files
  only. *Open:* 43 functions of the range, among them 0xDF3680, 0xDF2C20 and 0xDF5AD0.
- **Boost's network library, addition (N294):** the client looks up network addresses in the background (`async_resolve`; its thread is
  started at 0x891E80), and the game has memory functions of its own for arrays too (0x893710). 8 more functions.
- **Two settings, tried on the other libraries (2026-12-27, N295):** *TBB:* its own files with exceptions, the game's use of its templates
  without; 0xDFEFA0 and 0x46C5E0 come from that. *TinyXML:* one setting, that of the game; with exceptions for its own files the trials
  give 60 or 61 functions in its range, without SSE2 85, as the game 87. *Boost's network library:* one setting, since all of it is made in the
  game's files; without SSE2 the trials give 164 against 175.
- **luabind, fifth round 2026-12-27 (N296): 231 more functions.** *Kinds:* the client holds 502 type names of luabind; they state
  115 functions of classes, 80 properties and 26 constructors with their types, and the test program now registers functions of
  those kinds. Many classes also have a text operator (`tostring`). *A change of the game's copy:* the converters by value, by
  pointer and by constant pointer ask the holder first whether it still has an object, with the extra virtual function named
  above, and refuse the argument if not (0x7CE860, 0x7A4300, 0x7ACB30); the converters by reference do not ask. *The game's
  counted pointer:* the count stands at offset 8; the value 0x3BAA0C40 there means that the object counts its users itself; when the
  destruction of an unused object is refused, the count is taken down again (0x402890). *Limit:* the old linker breaks off when
  functions with `float` or `double` as the result are registered. No further function in luabind's own range.
- **Boost's network library, addition (N296): 31 functions of Boost.** The game's class for a connection has a virtual base, with
  the pointer to its table at 0x88 (0x891430), so its pointers to member functions take 16 bytes. A thread is made with
  `boost::make_shared`. *Tried without success:* the game's `delete` as an inline function (no effect on the choice), the error handler with a
  text stream (TinyXML unchanged). *TBB:* the numbers of the exception states depend on the list of errors in TBB's helper; no list
  tried gives the client's code.
- **When `operator delete` is called and when it is inline: open (2026-12-27, N297 to N299).** The client does both: 6,346 functions
  call only the free function 0x883070, 3,978 only `operator delete` 0x40D570, 522 both. *Correction:* the entry above first
  called a text less in the path of a wrong block refuted as the cause. It gives fewer equal functions (Boost 129 against 166,
  TinyXML 62 against 83), but it turns the choice round in nearly all functions of our builds, so the loop of calls does matter
  there; the client's mix comes from none of the forms tried. In the client `operator delete`, 0x883070 and `_Tidy` (0x4022B0) all
  align the stack; our free function does not, even written after the client's code.
- **The reviewer's tests on `operator delete` (2026-12-27, N301 and N302): what turns the choice round in our builds is now known, the
  client's mix is not reached.** Three findings. (1) With `operator delete` marked "do not put inline", `_Tidy` calls it again; so in
  our builds a direct call of the free function comes from putting `delete` inline. (2) One forwarding function in the loop of
  calls changes nothing when the linker can see into it, and turns the choice round when it is compiled in the ordinary way; so the
  loop that the linker sees decides. (3) With the same code, the place of the file of `delete` in the link decides too: early, `_Tidy`
  calls the free function and that one has no aligned stack; late, `_Tidy` calls `delete` and the free function begins with
  `and esp, -8` as in the client. No build has both as the client has them. *Correction:* the entry above says that our
  free function never aligns the stack; with the file of `delete` late in the link it does.
- **luabind, sixth round 2026-12-27 (N303): 308 more functions, 203 of the 221 in luabind's own range.** The client calls
  `bind_class_info`; with that call our build has the functions around `class_info` too. *More changes of the game's copy:* between
  `class_info` and `class_names` it registers `class_name` (0xDF8B90), whose body 0xDF7490 gives the name of an argument's class, or
  the name of its Lua type if it is no object of a class; and the function that pushes the value of an iterator does not check that
  both sides belong to one Lua state (0xDF8540). `weak_ref` (0xDF6C60, 0xDF6D10) and `get_main_thread` (0xDF7020) match once a
  class exists that scripts may derive from. *Mark:* 287 of the 312 new functions need `_Tidy` marked "do not put inline". *Open:*
  18 functions: 0xDF2100, 0xDF2A80, 0xDF2AF0, 0xDF2B60, 0xDF2C20, 0xDF3680, 0xDF5AD0, 0xDF5FB0, 0xDF74F0, 0xDF7E50, 0xDF7F20,
  0xDF80E0, 0xDF82C0, 0xDF85F0, 0xDF86E0, 0xDF9870, 0xDF9E10, 0xDF9ED0. The game's new memory code (N300) changes nothing in luabind.
- **mhook, 2026-12-27 (N304): version 2.1, 18 of its 27 functions.** *Version:* the client holds the file names and line numbers of
  its asserts (`..\disasm-lib\disasm_x86.c`), which agree with the author's sources; the record for each hook is 0x4C bytes as in
  2.1, while 2.2 and 2.3 have a longer one. *Setting:* without `/arch:SSE2`, compiled with the game as a whole. *Changes of the
  game's copy:* the three functions that list threads are looked up inside the function that suspends them (0xE04FA0), and memory
  comes from the game's own functions (0x882D10, 0x883070). *Mark:* one function (0xE05700) needs "do not put inline". *Open:*
  0xE04F10, 0xE05150, 0xE05260 (one number: 4 bytes more of stack), 0xE06520 and 0xE0AF00; the registers are given out
  differently in them, and no compiler setting that was tried changes that. *Correction, N305:* mhook has 27 functions here, not 23. Behind
  0xE0AF00 follow 0xE13210 (`SetModRM16`, by an assert's line number), 0xE13720, 0xE13F80 and 0xE145D0, all four open.
- **xdelta3, 2026-12-27 (N305): all 29 functions, 0x16361B0 to 0x1638CF0.** *Version:* the author's revisions of 2 to 14 December
  2007 (d13bec6 to a80f2ee; the last says 3.0t). Earlier and later ones lose functions, because the main record or the search
  code changed. *Compiler:* Visual C++ 2005 SP1 (14.00.50727.762), `/O2 /GS-`, compiled as C++, not with the game as a whole.
  *Changes of the game's copy:* the library's own `min` and `max` are used, not those of Windows and the compiler, and
  `xd3_blksize_div` is an inline function that is not `static`. Only the coder is in the client, not the decoder.
- **Microsoft's runtime by whole sections, 2026-12-27 (N308): 146 more functions.** *Source:* `libcmt.lib` (130), `libcpmt.lib` (15) and
  `delayimp.lib` (1) of Visual C++ 2010 SP1 as shipped. *Method:* each code section of each object file is laid at the start of
  each function; its bytes outside relocations must agree, and every symbol it holds or refers to must have the address that the
  other sections state. 15,713 placements hold; of 913 names that the earlier library match gives at the same addresses, 910 agree,
  two of the other three being two names of one place written together. *Open:* 18 functions of the runtime's area: 0x7D7160, 0xF7F9F0,
  0x1107180, 0x1108FA2, 0x1120ED9, 0x112C76E, 0x148A723, 0x148A75C, 0x16243C0, 0x1625510, 0x1625568, 0x1628AB0, 0x162943C, 0x162948C,
  0x1629495, 0x16294B8, 0x162CE54, 0x162D855; seen so far: twins with the same code (`write`, `lseek` and `locking`), and functions with
  a part that lies elsewhere (`strstr`, `floor`). *Area:* the functions at 0x162E940 to 0x1634100, listed as "runtime or
  Scaleform", are probably Scaleform's: their strings are words for the look of a text.
- **TBB, 2026-12-27 (N307): 290 of the 292 functions in 0xDFB600 to 0xE04CB0.** *Exception states:* the numbers that no list of errors
  gave come out right when the cases of `throw_exception_v4` that pass a text call one small function per kind of error (0xDFBA80,
  0xDFBBB0, 0xDFC2B0, 0xDFD870); a stand-in, not shown to be the game's text. *Stack:* 0xDFCC00 fits when `operator delete` is
  compiled without `/GL`. *Cutting:* `process_list` (0xDFCD00) and both forms of `local_wait_for_all` (0xE00170, 0xE00AB0) are equal
  with their catch blocks and jump tables. 0xE01750 (`_ITT_DoOneTimeInitialization`) and 0xE016C0 were equal before and not compared.
  *Open:* 0xDFEDD0 (`local_spawn`) and 0xE04180 (`task_stream::initialize`); with `/EHa` the first differs only in the place of two
  stores and the second in one store and 4 bytes of stack, but the same setting loses other functions in both files.
- **TinyXML, tried again on 2026-12-27 without gain, 11 functions open.** Trials, functions of the range with the same instructions: 87 as
  before; `_Tidy` marked 83; `/fp:fast` 87; `operator delete` without `/GL` 62; the text stream in 100 or 600 more functions 87; its
  destructor or its buffer's marked, or the stream used in a file without `/GL`, 84; three forms of the free function that reach the
  error handler or a decimal 87. In 0x851920 the client puts the stream's destructor inline inside a loop and calls it (0x40B980) outside.
- **NVIDIA Texture Tools, 2026-12-27 (N306): all 242 functions, 0x15EF810 to 0x15F2C5F and 0x1610F00 to 0x161D42F.** *Settings:*
  Visual C++ 2010 SP1, `/O2 /GS- /fp:fast /EHsc`, without `__SSE__`, `__SSE2__` and `__MMX__`. *Changes of the copy:* one more
  format before `Format_RGB` and one after it; the word `RDXT` and version 1.1.1 in the header of a DDS file; a DDS file is read
  from memory; image data may have three bytes a pixel; `compressRGB` takes 24 and 32 bits only; the memory of an image starts at a
  multiple of 16; a new `Image` is ARGB; the memory functions promise to change nothing else (`noalias`). The prefix `alg_`
  probably stands for Allegorithmic. *libjpeg:* the last five functions of the game's copy fit too, `jpeg_idct_float` with
  `/fp:fast`.
- **Substance (Allegorithmic), 2026-12-27:** the engine is not in the exe: the client imports 14 functions from
  `substance_sse2_blend.dll`. A second part is in the exe, around 0x15E4550 to 0x1610F00, with the texture tools and libjpeg in
  between; it holds the text "Substance CPU bitmaps". Its 36 functions from 0x15F4110 on (120,067 bytes) stood under the texture
  tools before. In a trial a median of 27 % of their 10-byte pieces were also in the DLL, of random functions 0 %. No source is
  available; they are left out.
- **TinyXML 2.5.3 compiled with the game, settled 2026-12-27 (N288): 93 of the 107 functions in 0x84E060 to 0x855800**, over five
  builds (/O2 /Oy- /GS /MT /GL /arch:SSE2). What the test program needs: one file without /GL that uses std::string and
  std::stringstream (the ready-built libraries in the client call them, so they keep ordinary calls); callers with values not
  known beforehand; a string destroyed in the error handler. A function that destroys a string has its stack aligned to
  8 bytes, one that only builds a string has not: the alignment comes with the destructor that is put inline.
  The game's TinyXML differs from 2.5.3: GetEntity has no unused string, GetChar tests the length before the character,
  and TiXmlDocument::Parse asks for the declaration before it parses the node. Open: 0x84E060, 0x84E6D0, 0x84F2F0, 0x850930,
  0x850B50, 0x851220, 0x851920, 0x851F10, 0x852BD0, 0x853930, 0x8551C0; the other three in that range are not TinyXML.
- **libpng 1.2.32: the 10 genuine misses are all floating-point functions** (gAMA, cHRM, pCAL, sCAL handlers and
  setters, `png_set_filter_heuristics`, `png_write_cHRM`; the 11th miss is a jump-table label). The exe compares doubles
  with `fcomi` / `fucomi` and never `fnstsw`, and does float arithmetic in SSE (`cvtsi2ss`, `mulss`); the VC++ 2005
  `/O2 /GS-` build uses `fcom` + `fnstsw` and no SSE. That is VC++ 2005's **`/arch:SSE`** code generation, the same
  option libcurl was built with. Next test: rebuild with `/arch:SSE` (and `/arch:SSE2` as a control); running VC++ 2005
  needs the user's approval per command.

## Open questions and limits

- **libjpeg is linked twice.** One copy (around 0x15xxxxx) matches `/O2 /GS-`. The other (0x13xxxxx-0x14xxxxx) belongs
  to Scaleform GFx: its callers are the SWF loader (log strings "SoundStreamBlock: size=%d", "define sound: ch=%d, ...").
  13 of its functions are byte-identical to copy B; the rest differ in code generation (`add r, 1` for `inc r`,
  instruction order), which neither VC++ 2010 compiler (SP1 or RTM, 6 flag sets each) reproduces. Likely VC++ 2008 SP1
  (the Rich header's build 30729 objects); that compiler is no longer offered by Microsoft (archive mirrors only). The 7
  target conflicts and 3 disagreeing rows come from calls between the two. 4 functions called by matched code differ.
- **libcurl (resolved 2026-11-10):** the configuration switch is the resolver: with the threaded resolvers disabled,
  curl places 426 functions (was 373) and no function called by matched code differs any more (was 18).
- **protobuf:** 49 functions called by matched code differ: 37 are standard-library templates and compiler helpers and
  11 are protobuf inline header functions (`Add<>`, `WriteInt32ToArray`, `mutable_options`, ...), which Funcom's own
  generated `.pb.cc` code also instantiates under whole-program optimization, so the linker kept that copy. One
  ordinary protobuf function differs: `DescriptorPool::Tables::Rollback`.
- **Incoming confirmation adopted (user, 2026-11-10; NAMING.md):** with it and the curl resolver fix, 318 more names were committed on 2026-11-10 (log library_name_log_20261110T074312Z_COMMIT.json; 2,647 library names in all), 117 stay below the cut. Scaleform's libjpeg copy with VC++ 2008 SP1 (run once with the user's approval): 32-33 functions placed instead of 13; not finished (modified source or VS2005 likely).
- **More libraries (sweep 2026-11-10 night):** Intel TBB: the first finding, "not linked in", was wrong
  (corrected 2026-12-24: version 3.0 Update 8 is linked in; see `LIBRARY_VERSIONS.md`).
  **TBB test build (2026-12-24, nothing named):** VC++ 2010 SP1, `/O2 /Oy- /GS /MT /EHsc`. Compiled file by
  file, 11 functions match in the TBB area of the exe (`0xdfb600` to `0xe05400`). With `/GL` and a joint `/LTCG`
  link with a small test program, 71 match, and all 45 calls between matched functions agree. `/GS-`, `/Ob1` and
  a build without `/Oy-` match fewer; `/arch:SSE` and `/arch:SSE2` one fewer.
  **Settled 2026-12-27 (N287): 277 of the 292 functions in 0xDFB600 to 0xE04CB0.** TBB's files: `/O2 /Oy- /GS /EHsc /MT /GL`,
  no `/arch`, `__TBB_DYNAMIC_LOAD_ENABLED=0`, `malloc` and `free` replaced by the game's own; the test program with
  `/arch:SSE2`. The files must be linked in the client's order (tbb_misc_ex, tbb_exception, task_group_context, task, governor,
  rml_tbb, observer_proxy, tbb_misc, cache_aligned_allocator, concurrent_vector, spin_mutex, spin_rw_mutex, scheduler, tbb_main,
  market, private_server, arena): the order changes what the linker puts inline. The game's `malloc` writes a 0 to a volatile
  local before the call; other allocations of the game have the same write. Open: 15 functions, some of them different only
  in the numbers of their exception states. Scripts of 2026-12-24:
  `next_batch\tbb_build_sweep_20261224.py`, `next_batch\tbb_ltcg_match_20261224.py`. **libpng 1.2.32** (compiled against zlib 1.2.3 headers; source verified identical in
  the SourceForge release and the official repository's tag) places at most 48 of ~320 functions with VC++ 2010 under
  15 flag/config sets: its code shows VC++ 2008-era generation (`add r, 1`, different register choice), like
  Scaleform's libjpeg. **expat** (2.0.1/2.1.0/2.2.0, archive SHA-256s match the published ones) places at most 107
  with VC++ 2010 and sits next to Scaleform's libjpeg (0x13f7xxx): most likely Scaleform's bundled copy. VC++ 2008 batch
  (`C:\Tools\libsrc\vc9_batch.ps1`, run with the user's approval 2026-11-10): expat 2.0.1 places 124 (VC++ 2010: 107),
  Scaleform's libjpeg 36 (13), libpng 52 (48): closer everywhere, complete nowhere. libpng is most likely a VC++ 2005
  build: the Rich header lists exactly 15 VS2005 C objects (build 50727) and libpng has 15 C files; the VC++ 2005 SP1
  compiler (14.00.50727.762) is now in C:\Tools\vc2005, from Microsoft's own download of the Windows SDK Update for
  Windows Vista (size equals the published one; the MSI and all compiler cabinets carry valid Microsoft signatures);
  its batch (`C:\Tools\libsrc\vc8_batch.ps1`) waits for the user's approval. **TinyXML 2.6.2** (sources
  identical in SourceForge's zip and Debian's tarball) was compiled inside Funcom's whole-program-optimized code: only
  18 of its functions match, adding 4 names, and it would add a second `std::string::compare` overload, putting the
  committed name at 0x4EC8D0 in conflict with the Gate 5 overload rule; left out of the merge (open question below). **Resolved 2026-11-11:** under rule B the overloads have distinct compiled symbols (compare(size_type, size_type, const char*, size_type) vs compare(const char*)); a rebuild from the recipe reproduced the same 52 claims; 10 names committed (5 TinyXML functions, label tinyxml_2.6.2; 5 VC++ 2010 templates instantiated in its objects, label tinyxml_2.6.2_headers as for the protobuf header code), together with __tzset (0x111C8ED, refused in 2026-11-10 rehearsals for lack of a function, now a function). Correction the same day: std::locale::facet::facet at 0x15D7970 was withdrawn ([UNRESOLVED]): its code is identical to facet's constructor except for the vtable it stores, which the exe's RTTI identifies as google::protobuf::io::StringOutputStream's. Since then the cross-check compares every vtable reference with the RTTI (libgates._vtable_check: 149 agree, 1 mismatch, 7 without RTTI over all library claims); plan library_name_plan_20261111T074341Z.json, log library_name_log_20261111T074504Z_COMMIT.json.
- **VC++ 2005 builds (2026-11-10, recipe `tools/libbuild_vc8.ps1`, run with the user's approval):** Scaleform's libjpeg
  copy = VC++ 2005 SP1 `/O2 /Ob1 /GS` (147 placed, 1 genuine miss); libpng 1.2.32 = VC++ 2005 SP1 `/O2 /GS-` (160 placed,
  11 genuine misses); Scaleform's expat stays closest with VC++ 2008 (124). Two copies of libjpeg: per-build Gate 5
  (user decision; SOP Rev 1.10, adopted 2026-11-10). Plan `library_name_plan_20261110T144053Z.json`: 266 new names (119 Scaleform
  libjpeg, 147 libpng), committed by the user on 2026-11-10 (log `library_name_log_20261110T145023Z_COMMIT.json`).
- **expat resolved (2026-11-10):** Scaleform's expat is expat 2.0.1 built with VC++ 2010 `/O2 /Oy- /Ob1 /GS` (the
  earlier builds never combined `/Oy-` with `/Ob1`): 232 functions placed, 0 target conflicts, none called by matched
  code missing; the 59 absent are API functions and processors Scaleform never calls. In `tools/libbuild.ps1`. Plan
  `library_name_plan_20261110T150107Z.json` (sha256 `fe625252...886a37`): 194 new names (37 below the strict cut),
  snapshot `ghidra_project_backup_20261110T150119Z`, committed by the user on 2026-11-10 (log
  `library_name_log_20261110T150249Z_COMMIT.json`; all 194 verified in the live project; 3,276 formal names).
- **Overload rule decided (user, 2026-11-10: rule B):** (94 names committed 2026-11-10, log
  `library_name_log_20261110T143959Z_COMMIT.json`) Gate 5 for library names compares compiled symbols; plan
  `library_name_plan_20261110T081034Z.json` adds 94 names (overloads, 11 replacing Function ID names; 6 `DName::DName`
  overloads excluded because a seventh, at 0x1125420, is not a library candidate), rehearsal clean, waiting for the
  user's COMMIT. SOP Rev 1.9 adopted (user, 2026-11-10).
- **Overload rule (history):** a committed library name stays correct when a later
  input reveals an overload sibling (its compiled symbol identifies the exact overload), but the Gate 5 rule as decided
  would then fail it on re-evaluation. Options: keep the rule per plan (a committed name is not re-judged), or let
  Gate 5 for library names compare the compiled symbols (each overload has a distinct one).
- **Below the strict cut (386, analysed 2026-11-10):** 344 fail only because they are leaf functions with no outgoing
  call or data reference to cross-check. Checked from the other side, 259 (at least 16 bytes) are the exact call or data
  target, under their own symbol name, of a relocation inside a strict match (13 more under 16 bytes); 110 have no strict
  caller; 2 have callers that disagree. Counting this incoming confirmation would change the strict cut (user decision).
- **MSVC runtime:** 140 single-place matches are identical twins that their targets do not tell apart (not claimed);
  45 runtime functions called by matched code are absent.
- A byte match proves the code is the library function; it cannot see a symbol renamed by a macro in Funcom's build
  (for example a prefixed copy of libjpeg). The candidate name is the library's own name for that code.
- Not covered: proprietary libraries without source (FMOD, Scaleform, PhysX extensions, Umbra, CRI Movie, SpeedTree, Substance),
  template-heavy code compiled inside Funcom's own objects (luabind, boost, the STL's templates), and game code.

## Decision for the SOP (user)

Decided 2026-11-10: option 1, names only for matches that pass the strict cut; the byte match with the named source
replaces the per-function code read; strict matches replace Function ID names; overloads and same-named file-local
functions stay `[UNRESOLVED]`. Plan accounting (3,733 claimed addresses): 2,329 candidates; [UNRESOLVED] 809 EH stubs,
386 below the strict cut, 118 Gate 5 (overloads and shared names; 2 also Gate 2), 13 Gate 2 (RTTI class not
comparable: templates, anonymous namespaces, `_purecall`), 68 not at a function start, 2 several names, 8 excluded
after the rehearsal (2 thunks incl. zlib's assembly `inflate_fast`, 4 with no function in the live project, 2 names
already held by an overload elsewhere).

The options as they were put to the user:

1. **A new evidence kind with its own anchors and gates.** Identity: the symbol name in the compiled library object;
   Source: the library, version, source file and the build recipe with input hashes (`libbuild.ps1`, `match.json`);
   Mechanical: a unique masked byte match whose patched targets agree. Gates: unique place, function start, single
   identity, the strict cut above. Names applied as the library's own names (demangled for C++), with a plate comment
   naming library, version and recipe.
2. **Labels outside the formal-name count**, under a separate status (for example `LIBRARY_MATCH`), so library code is
   visible in Ghidra but kept apart from the three-anchor names.
3. **Reference only:** keep the list, change nothing in Ghidra.

Related choices: whether a build that needed deduced source changes (Lua's two constants) counts; and what to do with the 678 existing Function ID
names (keep, replace where the byte match agrees, correct where it disagrees, as at 0x10f63a0).
