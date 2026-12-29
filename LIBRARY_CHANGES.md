# Libraries that were changed before they went into the client

Several open libraries in the client are not the public ones: Funcom, or the maker of a product that Funcom bought, changed
them. This page collects what differs, so that nobody has to find it again. Versions stand in
[`LIBRARY_VERSIONS.md`](LIBRARY_VERSIONS.md), measurements in [`LIBRARY_MATCH.md`](LIBRARY_MATCH.md), build flags in
[`BUILD_FLAGS.md`](BUILD_FLAGS.md). The page names no function and is no evidence for a match. "Line" means a line of
our private work log, N-numbers are saved results named there.

State: 2026-12-28. **When a further change is found, add it here in the same step, with the place where it is seen.**

| Library | Changed by | How well we know the changes | Our copy of them |
|---|---|---|---|
| luabind 0.9.1 | Funcom | Six changes known, 203 of 221 functions of its own part match | Patches |
| DXUT (June 2010) | Funcom | In outline only; the added code is not reproduced | None |
| mhook 2.1 | Funcom | Two changes known, 18 of 27 functions match | Patch |
| NVIDIA Texture Tools 2.0.8 | Allegorithmic | Known, all 242 functions match | Local folder, no patch yet |
| Lua 5.1.4 | Funcom | Two sizes raised, one of them in a source file | Two lines, below |
| TinyXML 2.5.3 | Funcom | Two changes known and three small differences, 93 of 107 functions in its range match | Altered sources, no patch yet |

The patches are in [`matched/library_changes/`](matched/library_changes/).

## luabind

The client's paths call it `luabind-0.9.1-funcom`. Our starting point is the state of its public repository at commit `04bcb66`
(30 July 2011), after the release: it repairs the cache for casts, and only with it does `0xDF3680` have the client's
instructions (line 2942). Whether Funcom took the repair from there is not known.

| File | What the game's copy does | Read more |
|---|---|---|
| `detail/instance_holder.hpp` | The class that holds an object for Lua has a fourth virtual function: is there still an object behind the pointer? | `LIBRARY_MATCH.md`; N293, line 2946 |
| `detail/instance_holder.hpp` | Only for holders of a smart pointer: in our matching copy, giving the object away does nothing; the public one throws an error. Holders of a plain pointer clear it, as in the public one | The patch |
| `detail/object_rep.hpp`, `detail/policy.hpp` | Before an object goes to a function, the holder is asked whether it still exists; if not, the function does not fit | N296, line 2949 |
| `class_info.cpp` | One more function for scripts, `class_name` (`0xDF8B90`, `0xDF7490`) | N303, line 2952 |
| `object.hpp` | No check of the Lua state where an iterator pushes its value (`0xDF8540`) | N303, line 2952 |
| `detail/format_signature.hpp` | The texts of a signature say `luabind::adl::object` and `luabind::adl::argument`; the public ones have no `adl` | Seen in the client on 2026-12-28. With this change 461 of the 474 functions that write out a signature have the client's instructions; 54 of them count as fully matched in a trial. Not in the patches yet |

- **Settings:** two different things. The compiler's exception handling (`/EHs`) is on for luabind's own files and off for its
  templates in the game's files (N294, line 2947). luabind's own switch `LUABIND_NO_EXCEPTIONS` is set everywhere, so luabind
  itself throws nothing (N293). Asserts are on.
- **File names in asserts:** no change of the library, but needed for a match. An assert keeps the name of its source file as a
  wide text. In the client luabind's own files are called `src\class.cpp` and so on; its headers and those of Boost 1.42.0 have
  the full path of the build machine. With one `#line` in front of each file to give the client's name, 49 more functions have
  the same bytes and data, `get_class_name` among them, and none is lost (N572, line 3150).
- **Not known:** why Funcom did it. That the first and third change protect scripts from deleted objects is our guess.

## DXUT

The windows and buttons of Microsoft's samples, in the client from `DXUTStripped.h` and `DXUTgui.cpp`. `LIBRARY_MATCH.md`
("How Funcom modified DXUT") has the measurement. Of the SDK's two copies the one for Direct3D 11 (`Samples\C++\DXUT11`) is
closer. In short:

- **Removed:** the paths for Direct3D 9; combo box, list box and scroll bar are not in the client.
- **Added:** about 1,060 lines around the dialog's events and fonts, with a manager shared by all dialogs, and about 1,960 lines in
  the edit box. Lines of source, counted from the line numbers in asserts; how much of it is code is not known.
- **Changed:** errors go to the game's own assert report; the slider has one more virtual function, which is empty.
- **Open:** the added code itself. This is the largest gap on this page.

## mhook

With it the client redirects functions of Windows. The copy is compiled with the game (N304, line 2953).

- **Memory** comes from the game's own functions (`0x882D10`, `0x883070`) in place of `malloc` and `free`.
- **Three thread functions of Windows** are looked up each time in the function that needs them (`0xE04FA0`), not once at the start.
- **File names in texts:** no change of the library, but needed for a match, as with luabind. The client's texts name
  `..\disasm-lib\disasm.c` and `..\disasm-lib\disasm_x86.c`. With one `#line` in front of each of the two files, ten more
  functions have the same bytes and data, and none is lost (N579).
- **Open:** nine functions do not match yet; whether through a further change is not known.

## NVIDIA Texture Tools

Allegorithmic, the makers of Substance, changed it; it came into the client with their code (N306, line 2955).

- **Names:** the namespaces are `alg_nv`, `alg_nvtt` and `alg_squish`.
- **Files:** two more formats of a DDS file, RDXT and one with the version 1.1.1 in its header; DDS files can be read from memory.
- **Images:** three bytes a pixel, uncompressed output with 24 and 32 bits, aligned memory; an image starts as ARGB (with alpha).
- **Memory:** the operators for new and delete are not inline as in the public header (N360, line 3014).
- **File names in texts:** no change of the library, but needed for a match. The client has `.\FloatImage.cpp` and
  `..\..\src\nvcore/StrLib.h`: the compiler ran in the folder of the source file and found the headers by `/I..\..\src`.
  Compiled like that, 14 more functions have the same bytes and data, and none is lost (N580).

## Lua

Only two sizes were raised, `LUA_IDSIZE` (`luaconf.h`) and `MAXSRC` (`llex.c`), both to 256. They were read from the size of
stack frames (`LIBRARY_MATCH.md`). They make the names of files in error
messages longer. `MAXSRC` stands in a source file, so that file was edited.

## TinyXML

It is compiled with the game (N287, N288, line 2941). Our altered copies are in [`matched/sources/tinyxml/`](matched/sources/tinyxml/).

- **Every write is checked:** if writing, flushing or closing a file fails, the game's own error report gets a message with the
  place and the number of the error. The public library mostly ignores such errors.
- **Opening a file:** the name is turned into wide letters first, and a failure is reported in the same way.
- **Three small differences:** `GetEntity` has no unused string, `GetChar` tests the length before the character, and
  `TiXmlDocument::Parse` asks whether a node is a declaration before it parses the node. The public 2.5.3 and 2.6.2 are the same as
  each other in these places. Whether Funcom changed them is not known.
- **Open:** eleven functions, listed in `LIBRARY_MATCH.md`.

## No change of the library known

- **TBB:** two changes in our copy help to match five functions; they are not shown to be the game's text (N307).
- **xdelta3:** our patch only makes the C file compile as C++; all 29 functions match (N305).
- **libcurl:** public source, but built with its synchronous resolver.
- **Boost, protobuf, zlib, libpng, libjpeg, expat:** no change was found. For Boost some functions are still open, so that is not
  shown for the whole library.
- **Closed libraries** (Scaleform, FMOD, PhysX, CRI, amBX, Umbra, Substance): we have no source to compare with and cannot tell.
