# Build fingerprint of TheSecretWorldDX11.exe

One place for everything known about **how the exe was built**: what a later byte-for-byte (matching) rebuild, or
anyone identifying the original build artifacts, would start from. Facts come from the binary itself
(`tools/build_fingerprint.py`, read-only), from compile-and-compare experiments ([`BUILD_FLAGS.md`](BUILD_FLAGS.md))
and from library byte matching ([`LIBRARY_MATCH.md`](LIBRARY_MATCH.md)). Written 2026-11-14.

Status words below: **proven** (read from the binary, or reproduced byte for byte), **consistent** (agrees with every
observation but not proven), **unknown**.

## 1. Target identity (proven)

| Item | Value |
|---|---|
| File | `TheSecretWorldDX11.exe`, 27,029,920 bytes |
| SHA-256 | `03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d` |
| Build branch | `branch_tsw_v1.15` (in the PDB path of the debug entry; full path in `BUILD_FLAGS.md`) |
| Link timestamp | `0x589C9371` = 2017-02-09 16:06:09 UTC |
| PDB identity | CodeView RSDS, symbol-server key `3C37FE0C93414041AE185BEF73E8BBF11` (GUID + age 1). The PDB is not available; this key would identify it if it ever surfaced. |
| Signature | Authenticode certificate table (0x17A0 bytes) at the end of the file; PE checksum `0x019CF3BF` = the computed checksum |

## 2. Toolchain (Rich header)

The Rich header lists the tools and object counts that went into the link. Product names follow the public comp.id
tables; the "evidence" column says what in this project corroborates them.

| Product id | Build | Objects | Tool | Evidence |
|---|---|---|---|---|
| 175 | 40219 | 2,240 | VC++ 2010 SP1 C++, link-time code generation (`/GL`) | proven: game code compiled with `/GL` reproduces LTCG traits (`BUILD_FLAGS.md`) |
| 171 | 40219 | 368 | VC++ 2010 SP1 C++ | consistent: DXUT, luabind, protobuf matched with 16.00.40219 |
| 170 | 40219 | 443 | VC++ 2010 SP1 C | consistent: zlib, Lua, libcurl, expat matched with 16.00.40219 |
| 171 / 170 | 30319 | 217 / 38 | VC++ 2010 RTM C++ / C | consistent: prebuilt libraries (RTM and SP1 give the same bytes for expat) |
| 158 | 40219 / 30319 | 73 / 2 | MASM 10 | consistent: the C runtime's assembly objects; zlib's `inffas32.asm` / `match686.asm` |
| 157, 155, 154 | 40219 | 1 each | linker 10.0, export (17 exports), cvtres (resources) | proven: PE linker version 10.0, export and resource directories present |
| 156 | 40219 / 30319 / 21202 | 14 / 4 / 10 | import libraries (VS 2010, Windows SDK) | consistent |
| 132 / 131 | 30729 | 12 / 96 | VC++ 2008 SP1 C++ / C | consistent: Scaleform's expat and libjpeg come closest with VC++ 2008 |
| 147 | 30729 | 35 | VS 2008 tool (probably import libraries of third-party DLLs) | unknown |
| 110 / 109 | 50727 | 144 / 15 | VC++ 2005 C++ / C | proven for libpng 1.2.32 (15 C files, VC++ 2005 SP1 `/O2 /GS-`) and Scaleform's libjpeg (VC++ 2005 SP1 `/O2 /Ob1 /GS`) |
| 96 / 95 | 3077 | 1 / 1 | VS .NET 2003 tools (exact product unknown) | unknown |
| 152 | 20115 | 12 | not identified | unknown |
| 1 | 0 | 726 | imported symbols (the import tables name 655 + 18 delay-loaded; not reconciled) | — |
| 0 | 0 | 5 | unmarked objects | — |

Local toolchains for experiments (outside the repo, unpacked from Microsoft's own packages): VC++ 2010 SP1 and RTM with
Windows SDK 7.1 (`C:\Tools\vc2010`), VC++ 2008 SP1 (`C:\Tools\vc2008`), VC++ 2005 SP1 (`C:\Tools\vc2005`). Running them
needs the user's approval per command.

## 3. Compile flags (proven by compile-and-compare; details in `BUILD_FLAGS.md`)

Game code: **`/O2 /Oy- /GS /arch:SSE2 /MT /GL`**, exception model per source file (`/EHa`, `/EHs`, or none), linked with
**`/LTCG /OPT:ICF /DEBUG /LARGEADDRESSAWARE /NXCOMPAT`**, no `/DYNAMICBASE`, no `/SAFESEH`. Unknown: the `/fp` model
and struct packing (`/Zp`) of game code.

## 4. Link layout (proven, from the PE headers)

| Item | Value |
|---|---|
| Image base | `0x400000`, fixed (no `/DYNAMICBASE`), base relocations still present (`.reloc`, 0x123540 bytes) |
| Entry point | RVA `0xD07DA1` |
| Subsystem | Windows GUI 5.01, OS version 5.1 (Windows XP target) |
| Characteristics | `0x122` (executable, large-address-aware, 32-bit); DLL characteristics `0x8100` (NX compatible, terminal-server aware) |
| Stack / heap | reserve 1 MB, commit 4 KB each |
| Alignment | file 0x200, section 0x1000 |
| TLS | present (`.tls`, 2 bytes) |

| Section | RVA | Virtual size | Raw size | Flags |
|---|---|---|---|---|
| `.text` | 0x1000 | 0x12E213B | 0x12E2200 | code, execute, read |
| `PSFD00` | 0x12E4000 | 0x1D78 | 0x1E00 | code, execute, read: 17 functions; `MAP.md` attributes it to PhysX/APEX; its origin is **unknown** (a named code section of some library) |
| `.rdata` | 0x12E6000 | 0x390528 | 0x390600 | read-only data (import address table at its start) |
| `.data` | 0x1677000 | 0x1C25C10 | 0x11A200 | data (mostly uninitialized) |
| `.tls` | 0x329D000 | 0x2 | 0x200 | TLS data |
| `.rsrc` | 0x329E000 | 0xC26CC | 0xC2800 | resources |
| `.reloc` | 0x3361000 | 0x17423C | 0x174400 | base relocations |

## 5. Third-party code

**Statically linked, byte-matched** (versions and build recipes in `LIBRARY_MATCH.md`; inputs and hashes in
`tools/libbuild.ps1`): MSVC runtime (VC++ 2010 SP1 `libcmt` / `libcpmt`), zlib 1.2.5, libjpeg 6b (two copies: one
VC++ 2010, Scaleform's VC++ 2005), Lua 5.1.4 (`LUA_IDSIZE` / `MAXSRC` 256), libcurl 7.19.7 (synchronous resolver,
`/fp:fast`), protobuf 2.4.0a, expat 2.0.1 (Scaleform's copy), libpng 1.2.32 (VC++ 2005), DXUT (DirectX SDK June 2010,
Funcom's copy), luabind 0.9.1 (Funcom's modified copy, Boost 1.42.0), TinyXML 2.5.3 (Funcom's modified copy,
compiled with the game, partial). Scaleform GFx itself is linked statically but not matched (no source).

**Dynamically linked** (30 import DLLs, 2 delay-loaded): Direct3D 11 / DXGI, D3DX and D3DCompiler `_43` (DirectX SDK
June 2010), OpenSSL 1.0.0e (`libeay32` / `ssleay32`), PhysX 3 (`physx3_x86`, `physx3common_x86`,
`physx3cooking_x86`), APEX (`apexframework_x86`), Awesomium, Steam API, WinHTTP, Winsock; delay-loaded NVIDIA TXAA
(`Txaa.win32.dll`) and Allegorithmic Substance (`substance_sse2_blend.dll`). A rebuild needs the matching import
libraries.

## 6. What a byte-for-byte rebuild would still need (unknown or not reproducible)

1. **Game source**: about 85,000 functions; the matched libraries cover a few thousand.
2. **Whole-program effects**: with `/GL` + `/LTCG` the compiler inlines across files and changes register conventions,
   so a game function matches only when its callers and callees are rebuilt with it.
3. **Link order**: the order of objects and COMDATs in `.text` / `.rdata`, and which identical functions
   `/OPT:ICF` folded (the folded pairs found so far are in the Gate 5 and quarantine logs). A first piece of the order:
   the start-up list and the places of the variables keep source files together ([`DATA_MAP.md`](DATA_MAP.md)).
4. **Open toolchain items**: the VS 2003 objects (product ids 95 / 96), product id 152 build 20115, product id 147, the
   origin of `PSFD00`, `/fp` and `/Zp` of game code.
5. **Not reproducible by compiling** (patch or exclude when comparing): the Authenticode certificate table, the PE
   checksum (recompute), the link timestamp and the RSDS GUID / age; `.rsrc` can be taken from the original exe.

## 7. How to re-read these facts

```
tools\.venv\Scripts\python.exe -I tools\build_fingerprint.py game_src\TheSecretWorldDX11.exe
tools\.venv\Scripts\python.exe -I tools\infer_build_flags.py
```
