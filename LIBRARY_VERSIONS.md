# Third-party libraries in The Secret World's client

Which libraries `TheSecretWorldDX11.exe` (32-bit, build branch_tsw_v1.15, 2017) contains, which versions, and how sure
each answer is. If you worked with one of the open ones around 2010-2012, you may be able to settle it:
see [Can you help?](#can-you-help).

SHA-256 of the exe: `03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d`

## Confirmed by matching compiled code

The library was rebuilt from its public source (or taken as shipped) and its functions were found in the exe byte for
byte, apart from the addresses the linker fills in. Method and build flags: [`LIBRARY_MATCH.md`](LIBRARY_MATCH.md).
A match proves the functions matched, not that every file of the release is present.

| Library | Version | Notes |
|---|---|---|
| Microsoft Visual C++ runtime | 2010 SP1 (16.00.40219) | static (`/MT`) |
| zlib | 1.2.5 | with the assembly versions of the inner loops |
| libpng | 1.2.32 | built with VC++ 2005, against zlib 1.2.3 headers |
| libjpeg (IJG) | 6b | two copies: the game's own, and Scaleform's built with VC++ 2005 |
| Lua | 5.1.4 | `LUA_IDSIZE` and `MAXSRC` raised to 256 |
| luabind | 0.9.1 | Funcom's modified copy; most likely with a repair of the cast cache that luabind's repository got in July 2011, after the release |
| libcurl | 7.19.7 | static; OpenSSL 1.0.0e beside it as DLLs |
| Protocol Buffers | 2.4.x | matched with the 2.4.0a source |
| expat | 2.0.1 | Scaleform's copy |
| TinyXML | 2.5.3 | Funcom's changed copy, compiled with the game; 93 of 107 functions match (N288). Its function for comments has the repair of 2.5.3 and not the one its list of changes names for 2.5.4 (N567) |
| NVIDIA Texture Tools | 2.0.8 | a copy changed by Allegorithmic, built with `/fp:fast` and without SSE; namespaces renamed to `alg_nv`, `alg_nvtt`, `alg_squish`; all 242 functions match (N306) |
| DXUT | DirectX SDK June 2010 | Funcom's trimmed copy |
| Boost, built libraries | 1.45.0 or 1.46.x | regex, thread, date_time, system, filesystem; the network library asio, compiled with the game, fits the same versions and has exceptions switched off; other code of the game uses the headers of 1.42.0 |
| Logitech LCD classes | newer than the 2005 kit whose source we have | built with `/arch:SSE`; for the display of the G15 keyboard |
| xdelta3 | 3.0t, or a revision of the two weeks before it (2 to 14 December 2007) | built with VC++ 2005 as C++; all 29 functions match (N305) |
| mhook | 2.1 | Funcom's changed copy, compiled with the game; 18 of 27 functions match (N304); 2.2 and 2.3 have a longer record for each hook |

## Version known from text in the exe, code not matched

| Library | Version | Evidence |
|---|---|---|
| FMOD Ex | 4.36.04 | build paths name the folder `FMOD Ex\4.36.04`; built from source and linked statically |
| CRI Movie (CRIWARE) | PCx86 3.07.01, built 20 January 2012 | its version string |
| PhysX 3 / APEX | 3.2.x | build paths name `physx\3.2`; the DLLs are 3.2.0.1 (PhysX) and 1.2.0.1 (APEX) |
| Boost, headers used by the game | 1.42.0 | assert paths name `boost-1.42.0` |

## Still open

| Library | Best answer so far | Why |
|---|---|---|
| Autodesk Scaleform GFx | most likely 4.1, then 4.0; less likely 4.2 or later | It has the namespaces of generation 4 and the names of the ActionScript 3 XML, BitmapData and RegExp classes. It has no trace of PCRE, which Autodesk's migration guide says came with 4.2 and can be switched off. None of this is proof. |
| NVIDIA NVAPI | R290 generation, November 2011 | 198 of 198 comparable functions fit the November 2011 library, but the exe's exact build was not found |
| Umbra / dPVS | unknown | about 800 functions, by strings and position |
| Philips amBX | unknown | linked statically; about 120 functions |
| Allegorithmic Substance | unknown; the DLL's own time stamp is 20 August 2012 | the engine is `substance_sse2_blend.dll`, shipped with the game; a smaller part for images is linked into the exe |
| Intel TBB | 3.0 Update 8 (interface version 5008) | the exe holds TBB's own version text: 3.0, interface version 5008, built 27 September 2011. The open-source release of 4 July 2011 (`tbb30_20110704oss`) has the same number in its header, and its list of changes calls it 3.0 Update 8. The library's code is in the exe, not only its templates. A test build with VC++ 2010 SP1 and link-time optimization gave 71 of its functions byte for byte, addresses apart; with the right settings and link order 290 of the 292 functions in its area are reproduced (N287 and N307, 2026-12-27) |
| NVIDIA HBAO+ | most likely older than 3.0, the first published version; number unknown | ten Direct3D 11 shaders and the code around `0x10f4320`. Compared with the finished shaders in NVIDIA's [published source](https://github.com/NVIDIAGameWorks/HBAOPlus): the main one has 492 operations against 493 and all 22 of its literal numbers; two others are the same up to one or two instructions. The normal and blur shaders differ clearly ([`SHADERS.md`](SHADERS.md)) |

Function counts are estimates from strings and position in the file ([`LIBRARY_MAP.md`](LIBRARY_MAP.md)).

## Can you help?

The most useful answers, in this order:

1. **Scaleform GFx:** which 4.x build shipped to licensees for Windows 32-bit, VC++ 2010, in the first half of 2012? Is
   there a string, class or table that tells 4.0, 4.1 and 4.2 apart?
2. **Umbra / dPVS and amBX:** is there a version string or a constant in the runtime that gives the release?
3. **NVAPI:** which public or developer release sits next to the November 2011 one?
4. **NVIDIA HBAO+:** which early version has the constants `g_DetailAOAmount`, `g_TanAngleBias`, `g_Strength` and
   `g_ProjScale`? The published 3.0 and 4.0 do not.

Please say how you know: release notes, documentation or memory are all useful. **Please do not send or link SDK files,
source code or libraries that are under a licence or were leaked.** They cannot be used here.

The machine-readable list, with rejected versions and build recipes, is [`LIBRARY_LEDGER.json`](LIBRARY_LEDGER.json).
