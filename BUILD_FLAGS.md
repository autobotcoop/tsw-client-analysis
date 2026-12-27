# Build flags of TheSecretWorldDX11.exe (evidence, 2026-11-09)

Compiler: the binary's Rich header lists 2,240 C++ objects compiled by build **16.00.40219** with link-time code
generation (product id 175), plus non-LTCG objects of the same build and 255 objects of 16.00.30319 (VC++ 2010 RTM,
probably prebuilt libraries). A portable copy of both compilers and the Windows SDK 7.1, unpacked from Microsoft's own
packages, is in `C:\Tools\vc2010` (local; see `HISTORY.md`).

## Facts read from the binary (`tools/infer_build_flags.py`)

| Flag | Evidence | Result |
|---|---|---|
| linker | PE optional header: linker 10.0 | VS2010 linker |
| `/MT` | no C/C++ runtime DLL among the 30 imported DLLs | static runtime |
| `/GS` | 13,866 direct calls to `__security_check_cookie` (0x1106184) | on |
| `/arch:SSE2` | game code sample: 10,405 SSE scalar vs 1,880 x87 instructions | on |
| `/Oy-` | 82% of game functions start `push ebp; mov ebp, esp`; confirmed by a leaf probe below | frame pointers kept |
| exceptions (per file) | C++ exception tables (FuncInfo, magic 0x19930522): EHFlags bit 0 clear (`/EHa`) for 1,404 game functions, set (`/EHs`) for 245; third-party libraries (Boost, protobuf, NVIDIA texture tools, amBX, CRI) set it (`/EHsc`). But game functions with a destructible local and **no** exception frame exist: `n3Dynel::OnPlayfieldChange` (0x512280) keeps a `std::ostringstream` without any EH state, and only compiles to the same shape with exceptions off (no `/EH`; recon/n3dynel.cpp) | varies by source file: most probably without `/EH` (N292: 1.9 % of 5,880 functions that clean up a string have a frame), some `/EHa` |
| `/GL` + `/LTCG` | Rich header product id 175; custom register conventions inside game code | on |
| `/DEBUG` (`/Zi`) | CodeView RSDS entry, PDB `E:\Dev-Env\BUILD\branch_tsw_v1.15\code\TSWCode\live\TheSecretWorldDX11.pdb` | on |
| `/LARGEADDRESSAWARE`, `/NXCOMPAT` | PE characteristics | on |
| `/DYNAMICBASE` | DLL characteristics | off |
| `/SAFESEH` | no load configuration directory | off |
| `/OPT:ICF` | identical functions folded into one body (Gate 5's `SHARED_ICF` cases) | on (needs `/Gy`) |
| `/OPT:REF` | container functions of the C++ library have small helpers inline as our builds have them only with `/OPT:REF`, not with `/OPT:NOREF` (HISTORY.md line 2927; concluded from the code) | probably on |

Owners of the exception tables were found through the handler stubs: each `mov eax, <FuncInfo>; jmp <frame handler>`
stub is pushed by its function's prologue (x86 FuncInfo records carry no IP-to-state map).

## Optimization level (compile-and-compare)

Four small leaf virtual methods of game code were rebuilt as C++ with the same field offsets (virtual methods keep the
standard `__thiscall` convention under LTCG, so a single function can be compiled alone) and compiled with
`cl 16.00.40219.01 /c /GS /arch:SSE2 /EHa` plus the flags below; the machine code was compared byte for byte with the
exe:

| Flags | `0x6a97d0` (TransitionCommand_c slot 58) | `0x6d91b0` (TimelineSound slot 5) | `0xa19f60` (ObjectGroupIsInState_c slot 1) | `0x6abe30` (DanceCommand_c slot 22, leaf with an EBP frame) |
|---|---|---|---|---|
| **`/O2 /Oy-`** | **match** | **match** | **match** | **match** |
| `/O2` | match | match | match | differs (no frame) |
| `/Ox /Oy-` | match | match | match | match |
| `/O1 /Oy-` | differs | differs | differs | differs |
| `/Od` | differs | differs | differs | differs |

Conclusion for game code: **`/O2 /Oy- /GS /arch:SSE2 /MT /GL`**, with the exception model chosen per source file (mostly none, some `/EHa`), linked with **`/LTCG /OPT:ICF /DEBUG
/LARGEADDRESSAWARE /NXCOMPAT`**. `/O2` and `/Ox` give the same code here; `/O2` is preferred because it implies `/Gy`,
which the folded functions require. The `/fp` model is `/fp:fast` (2026-12-26, next section). Not yet determined: struct
packing (`/Zp`, default 8); functions shaped by LTCG (inlining across files, custom register conventions) can only be compared
approximately.

## The float model is `/fp:fast` (2026-12-26)

Two measurements (probe N278, `C:\TSW_Analysis\next_batch\float_model_20261226.py`):

- **Results.** The damage calculation written as C++ (`recon/damage.cpp`) gives the client's numbers bit for bit in 480
  of 480 results when it is built with `/fp:fast`. With the default `/fp:precise` it does so in 364.
- **Code.** With `/fp:precise` this compiler turns floats into doubles to add them and back again. With `/fp:fast` it
  adds them as floats, and it calls the float version of `exp`. In the client 1,651 functions add floats as floats, and 23
  have the mark of `/fp:precise`. Some of these may simply use a double in their source; we did not check them.

`/fp:strict` is out: the compiler does not accept it together with `/arch:SSE2`. A library in the client may have been built
with another setting. The matching work up to N276 used the default, so functions that calculate with floats could not
match there.

## LTCG confirmed by a harness build (2026-11-09)

`tools/reconstruction_compare.py --ltcg` compiles reconstructions with `/GL` and links them with `/LTCG` (recon/README.md).
Three traits of game functions that a standalone compile does not produce appear in the harness build: the 8-byte
aligned frame (`and esp, -8`), the `std::ostringstream` constructor called with `this` in EDI (0x40ce70 in the exe),
and a free function taking its pointer in EAX (0x895ae0). Strict similarity rose from 0.59 to 0.85
(`n3Dynel::OnPlayfieldChange`) and from 0.54 to 0.77 (nine proxy methods).

## How often the compiler chose its own registers (2026-12-23)

With `/GL` + `/LTCG` a function may take its arguments in any register its callers agree on. A screen over all
85,992 functions compared what each function reads before writing it (eax, ebx, ecx, edx, esi, edi) with what stands
in these registers at its direct calls:

| Functions | Number |
|---|---:|
| called directly | 46,593 |
| of these, read an argument register | 32,941 |
| of these, the callers agree at every direct call | 32,546 |
| of these, use eax, ebx, esi or edi, which no standard x86 calling convention does | 16,766 |

The result per function is in `tools/register_args.tsv`: the registers (`none` = none seen), those it reads itself,
`ecx?` where ecx is only pushed (perhaps just to make room on the stack), the direct call places, and the places where
a register is not set. `tools/function_code.py` prints it above the code of a function.

**A screen, not a proof.** It does not see arguments in xmm registers or on the stack, or calls through pointers, and it
was repaired twice when its own controls failed. As a check it was compared with 12 functions whose `this` was found by
reading them: the four with `this` in a register show that register, and the other eight do not contradict it.
