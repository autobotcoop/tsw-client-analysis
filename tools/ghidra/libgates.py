"""Anchors and gates for the library-match evidence kind (decided by the user on 2026-11-10;
NAMING.md, LIBRARY_MATCH.md).

Runtime:
    Python: >=3.13
    Environments: analysis; pyghidra
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY: a module without a command line; it writes no file. It reads the match results named
in LIBS, the two build recipes, the manifest of the generated code, the withdrawal logs of the
Ledger and the exe, each only when a function that needs it is called.

A library match names a function after the compiled library code it is byte-identical to.
  Identity    the symbol name in the compiled library object (C: undecorated; C++: demangled by
              Microsoft undname)
  Source      the library, its version, the source archive's SHA-256, the object file (SHA-256)
              and the build recipe (tools/libbuild.ps1, SHA-256)
  Mechanical  a unique masked byte match in .text (tools/libmatch.py) that passes the strict
              cut: section >= 16 bytes, 0 disagreeing targets, single identity, and a
              cross-check: >= 1 of its own patched targets agrees with the other matches
              (outgoing), or (user decision 2026-11-10) >= 1 reference from a match that passes
              the outgoing cut lands exactly at this address under this symbol and none lands
              elsewhere (incoming); counted by library_votes.py without the match's own votes
              (r683, HISTORY.md line 2810)
  Code review the proven byte identity with the named source function replaces the per-function
              code read (user decision 2026-11-10)
Gates
  1 arity          PASS: byte-identical code, the return instruction included (the calling
                   convention is the library's)
  2 namespace      the namespace path comes from the symbol itself; FAIL if the address is
                   bound in an RTTI vtable of a class that is neither the symbol's class nor
                   derived from it
  3 byte sum       NOT_APPLICABLE (no network payload)
  4 vtable bounds  PASS when the address is bound in a vtable (the slot comes from the vtable
                   scan), else NOT_APPLICABLE
  5 uniqueness     one place in .text, one identity, and the compiled symbol used by no other
                   candidate address (rule B, user decision 2026-11-10: overloads share a
                   readable name but not a compiled symbol, so they pass; same-named file-local
                   functions share the symbol string and stay [UNRESOLVED])
"""
import bisect
import collections
import glob
import json
import os
import re
import sys
from collections.abc import Collection, Iterable, Mapping
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fold_context
import library_votes as V
import sop_gates as S

# loaded by path: putting tools\ on sys.path would make tools\ghidra\ shadow the real ghidra
# package under pyghidra
N = S.load_module("libnames", S.P("tools", "libnames.py"))

FINAL = r"C:\Tools\libsrc\build\final"
PBGEN = r"C:\Tools\libsrc\build\pbgen"
PBGEN_MANIFEST = os.path.join(PBGEN, "manifest.json")
PBGEN_RECIPE = S.P("tools", "pbgen_build.ps1")
PBGEN_LIBS = ("protobuf_generated_2.4.0a", "protobuf_2.4.0a_headers")
RECIPE = S.P("tools", "libbuild.ps1")
VC8_RECIPE = S.P("tools", "libbuild_vc8.ps1")
EH_PREFIX = ("__unwindfunclet$", "__catch$", "__ehhandler$", "__tryblock", "__unwind$")
MIN_BYTES, MIN_AGREE = 16, 1
# label: (match.json, library and version, source archive / input, its SHA-256, compiler
# settings)
LIBS = {
    "msvc_crt_2010sp1": (
        os.path.join(FINAL, "msvc_crt", "match.json"),
        "Microsoft C runtime and C++ library, VC++ 2010 SP1",
        "C:\\Tools\\vc2010\\VS10\\VC\\lib\\libcmt.lib + libcpmt.lib (as shipped)",
        None,
        "as shipped"),
    "zlib_1.2.5": (
        os.path.join(FINAL, "zlib", "match.json"),
        "zlib 1.2.5",
        "https://zlib.net/fossils/zlib-1.2.5.tar.gz",
        "6064E52E513FACB0FBB7998C6413406CF253CFB986063D68F4771C2BF7A3F958",
        "/O2 /Oy- /GS- /Ob1 /GF /MT /Gy ASMV ASMINF + inffas32.asm, match686.asm (ml /coff)"),
    "libjpeg_6b": (
        os.path.join(FINAL, "jpeg", "match.json"),
        "IJG libjpeg 6b",
        "https://www.ijg.org/files/jpegsrc.v6b.tar.gz",
        "75C3EC241E9996504FE02A9ED4D12F16B74ADE713972F3DB9E65CE95CD27E35D",
        "jconfig.vc; /O2 /GS- /MT /Gy"),
    "lua_5.1.4": (
        os.path.join(FINAL, "lua", "match.json"),
        "Lua 5.1.4",
        "https://www.lua.org/ftp/lua-5.1.4.tar.gz",
        "B038E225EAF2A5B57C9BCC35CD13AA8C6C8288EF493D52970C9545074098AF3A",
        "/O2 /Oy- /GS /MT /Gy; LUA_IDSIZE 256, MAXSRC 256 (deduced from frame sizes)"),
    "curl_7.19.7": (
        os.path.join(FINAL, "curl", "match.json"),
        "libcurl 7.19.7",
        "https://curl.se/download/archeology/curl-7.19.7.tar.gz",
        "98D247406D2B5EF7621D7A5475DFCF48836B2B454E22C954CFBB379E6DBB44C7",
        "/O2 /Oy- /GS /arch:SSE /fp:fast /MT /Gy; static, USE_SSLEAY (OpenSSL 1.0.0e "
        "headers); synchronous resolver (deduced from structure offsets)"),
    "protobuf_2.4.0a": (
        os.path.join(FINAL, "protobuf", "match.json"),
        "Protocol Buffers 2.4.0a",
        "https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/"
        "protobuf/protobuf-2.4.0a.tar.gz",
        "BB20941D4958BCF2FA76FDE251BB4F71463D4FE28884A015C7335894344CFFCB",
        "/O2 /Oy- /GS /EHsc /MT /Gy; static"),
    # protobuf 2.4.0a compiled with VC++ 2010 RTM (added 2026-11-14; tools/libbuild.ps1 block
    # "protobuf_rtm"; write-up in LIBRARY_MATCH.md): a separate library build (Rev 1.10). It
    # reproduces every SP1 placement at the same address and adds the functions whose inlined
    # RTM standard-library code differs from SP1's (DescriptorPool::Tables::Rollback)
    "protobuf_2.4.0a_rtm": (
        os.path.join(FINAL, "protobuf_rtm", "match.json"),
        "Protocol Buffers 2.4.0a, built with VC++ 2010 RTM",
        "https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/"
        "protobuf/protobuf-2.4.0a.tar.gz",
        "BB20941D4958BCF2FA76FDE251BB4F71463D4FE28884A015C7335894344CFFCB",
        "VC++ 2010 RTM (16.00.30319.01) /O2 /Oy- /GS /EHsc /MT /Gy; static (the protobuf "
        "recipe with the RTM compiler and headers)"),
    # SOP Rev 1.15 (adopted 2026-11-11): code generated by protoc 2.4.0a from Funcom's .proto
    # files, each reconstructed from the descriptor embedded in the exe and accepted only when
    # protoc reproduces it byte for byte; recipe tools/pbgen_build.ps1, per-file provenance in
    # PBGEN_MANIFEST
    "protobuf_generated_2.4.0a": (
        os.path.join(PBGEN, "match.json"),
        "Code generated by protoc 2.4.0a from Funcom's .proto files (SOP Rev 1.15)",
        "protoc 2.4.0a built from protobuf-2.4.0a.tar.gz (the matched runtime's archive)",
        "BB20941D4958BCF2FA76FDE251BB4F71463D4FE28884A015C7335894344CFFCB",
        "/O2 /Oy- /GS /EHsc /MT /Gy (the protobuf runtime recipe)"),
    # Rev 1.7 (2026-11-11): protobuf 2.4.0a header code and VC++ 2010 standard-library
    # templates that the generated .pb.cc objects instantiate (same build and match results as
    # protobuf_generated_2.4.0a; claims whose compiled symbol lies in google::protobuf or std
    # are given this label by load_claims)
    "protobuf_2.4.0a_headers": (
        os.path.join(PBGEN, "match.json"),
        "Protocol Buffers 2.4.0a header code and VC++ 2010 SP1 standard-library templates, "
        "instantiated in the generated .pb.cc objects (SOP Rev 1.7)",
        "VC++ 2010 SP1 headers (C:\\Tools\\vc2010) and the headers of protobuf-2.4.0a.tar.gz",
        "BB20941D4958BCF2FA76FDE251BB4F71463D4FE28884A015C7335894344CFFCB",
        "/O2 /Oy- /GS /EHsc /MT /Gy (the protobuf runtime recipe)"),
    "expat_2.0.1": (
        os.path.join(FINAL, "expat", "match.json"),
        "Expat 2.0.1, Scaleform GFx copy",
        "https://github.com/libexpat/libexpat/releases/download/R_2_0_1/expat-2.0.1.tar.gz",
        "847660B4DF86E707C9150E33CD8C25BC5CD828F708C7418E765E3E983A2E5E93",
        "VC++ 2010 SP1 /O2 /Oy- /Ob1 /GS /MT /Gy (RTM gives the same bytes); WIN32 NDEBUG "
        "_WINDOWS COMPILED_FROM_DSP XML_STATIC (winconfig.h)"),
    # TinyXML 2.6.2 (added 2026-11-11): compiled inside Funcom's whole-program-optimized code,
    # so only functions whose code comes out identical match (18 TinyXML functions plus
    # standard-library templates); rebuilt from the recipe on 2026-11-11 with identical claims
    # (52 symbols at the same 52 addresses). Held back on 2026-11-10 for a second
    # std::string::compare overload; Gate 5 rule B (SOP Rev 1.9) compares compiled symbols, so
    # overloads pass.
    "tinyxml_2.6.2": (
        os.path.join(FINAL, "tinyxml", "match.json"),
        "TinyXML 2.6.2",
        "tinyxml_2_6_2.zip from SourceForge (sources identical to Debian's "
        "tinyxml_2.6.2.orig.tar.gz)",
        "AC6BB9501C6F50CC922D22F26B02FAB168DB47521BE5E845B83D3451A3E1D512",
        "VC++ 2010 SP1 /O2 /Oy- /GS /arch:SSE2 /EHsc /MT /Gy; TIXML_USE_STL WIN32 NDEBUG"),
    # Rev 1.7 header code, as for protobuf_2.4.0a_headers: VC++ 2010 standard-library templates
    # that TinyXML's objects instantiate (same build and match results; claims whose own
    # qualified name lies in std are given this label)
    "tinyxml_2.6.2_headers": (
        os.path.join(FINAL, "tinyxml", "match.json"),
        "VC++ 2010 SP1 standard-library templates, instantiated in the TinyXML 2.6.2 objects "
        "(SOP Rev 1.7)",
        "VC++ 2010 SP1 headers (C:\\Tools\\vc2010), compiled with the sources of "
        "tinyxml_2_6_2.zip",
        "AC6BB9501C6F50CC922D22F26B02FAB168DB47521BE5E845B83D3451A3E1D512",
        "VC++ 2010 SP1 /O2 /Oy- /GS /arch:SSE2 /EHsc /MT /Gy (the TinyXML recipe)"),
    # NVIDIA Texture Tools 2.0.8 (added 2026-11-11): namespaces renamed as the exe's RTTI shows
    # (alg_nv, alg_nvtt, alg_squish); flags by sweep (tools/libbuild.ps1, block "nvtt");
    # compiled with link-time code generation in the exe, so only identical functions match
    "nvtt_2.0.8": (
        os.path.join(FINAL, "nvtt", "match.json"),
        "NVIDIA Texture Tools 2.0.8 (namespaces renamed alg_nv / alg_nvtt / alg_squish as in "
        "the exe's RTTI)",
        "https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/"
        "nvidia-texture-tools/nvidia-texture-tools-2.0.8-1.tar.gz",
        "6B3C83500B420EE976F61EEAE16E5727E2401E133F543BAEAC76C66C381EED2E",
        "VC++ 2010 SP1 /O2 /GS- /EHsc /MT /Gy; WIN32 NDEBUG _LIB __SSE2__ __SSE__ __MMX__; "
        "project\\vc8\\nvconfig.h; "
        "nv=alg_nv nvtt=alg_nvtt squish=alg_squish; source change deduced from the exe: "
        "nvcore/Memory.h without its inline operators new and delete (HISTORY.md line 2817)"),
    "nvtt_2.0.8_headers": (
        os.path.join(FINAL, "nvtt", "match.json"),
        "VC++ 2010 SP1 standard-library templates, instantiated in the NVIDIA Texture Tools "
        "2.0.8 objects (SOP Rev 1.7)",
        "VC++ 2010 SP1 headers (C:\\Tools\\vc2010), compiled with the sources of "
        "nvidia-texture-tools-2.0.8-1.tar.gz",
        "6B3C83500B420EE976F61EEAE16E5727E2401E133F543BAEAC76C66C381EED2E",
        "VC++ 2010 SP1 /O2 /GS- /EHsc /MT /Gy (the NVTT recipe)"),
    # DXUT from the DirectX SDK June 2010 (added 2026-11-11): Funcom keeps a trimmed, modified
    # copy (corerendering\gui, DXUTStripped.h), so only unchanged functions match; flags by
    # sweep (tools/libbuild.ps1, block "DXUT")
    "dxut_jun2010": (
        os.path.join(FINAL, "dxut", "match.json"),
        "DXUT (DirectX SDK June 2010, Samples\\C++\\DXUT)",
        "https://download.microsoft.com/download/A/E/7/AE743F1F-632B-4809-87A9-AA1BB3458E31/"
        "DXSDK_Jun10.exe "
        "(Microsoft Authenticode signature valid; SHA-512 equals the DirectX SDK blog's value "
        "for the SHA-256-signed exe)",
        "705271DC83BFEE54D9B94E028426E288D5F070784B7446D164F48ECFBB2A02CB",
        "VC++ 2010 SP1 /O2 /Oy- /GS /arch:SSE2 /EHsc /MT /Gy; WIN32 NDEBUG _WINDOWS UNICODE "
        "_UNICODE; DXSDK Include"),
    # luabind 0.9.1 (added 2026-11-11): the exe's paths name luabind-0.9.1-funcom (modified)
    # and boost-1.42.0; only unchanged functions match; flags by sweep (tools/libbuild.ps1,
    # block "luabind")
    "luabind_0.9.1": (
        os.path.join(FINAL, "luabind", "match.json"),
        "luabind 0.9.1",
        "https://downloads.sourceforge.net/project/luabind/luabind/0.9.1/luabind-0.9.1.tar.gz "
        "(equals FreeBSD ports distinfo, size 194,560); "
        "Boost 1.42.0 headers from "
        "https://archives.boost.io/release/1.42.0/source/boost_1_42_0.tar.bz2 "
        "(sha256 4B1EB95B...CA9E609, equals Debian)",
        "80DE5E04918678DD8E6DAC3B22A34B3247F74BF744C719BAE21FAAA49649AAAE",
        "VC++ 2010 SP1 /O2 /Oy- /GS /arch:SSE2 /EHsc /MT /Gy; WIN32 NDEBUG _WINDOWS "
        "LUABIND_BUILDING; Lua 5.1.4 headers"),
    "luabind_0.9.1_headers": (
        os.path.join(FINAL, "luabind", "match.json"),
        "VC++ 2010 SP1 standard-library and Boost 1.42.0 templates, instantiated in the "
        "luabind 0.9.1 objects (SOP Rev 1.7)",
        "VC++ 2010 SP1 headers (C:\\Tools\\vc2010) and Boost 1.42.0 headers, compiled with "
        "the sources of luabind-0.9.1.tar.gz",
        "80DE5E04918678DD8E6DAC3B22A34B3247F74BF744C719BAE21FAAA49649AAAE",
        "VC++ 2010 SP1 /O2 /Oy- /GS /arch:SSE2 /EHsc /MT /Gy (the luabind recipe)"),
    # Boost 1.42.0 compiled libraries (added 2026-11-15; tools/libbuild.ps1 block "boost"): one
    # library build of the four bjam libraries the exe's RTTI points to; uniqueness is judged
    # over all four together (the stricter choice)
    "boost_1.42.0": (
        os.path.join(FINAL, "boost", "match.json"),
        "Boost 1.42.0 compiled libraries system, thread (win32), regex, date_time",
        "https://archives.boost.io/release/1.42.0/source/boost_1_42_0.tar.bz2 (equals "
        "Debian's boost1.42 orig tarball)",
        "4B1EB95BD250CE15AC66435D6167F225B072B0D3A7EB72477A31847A9CA9E609",
        "VC++ 2010 SP1, Boost.Build release defaults for msvc: /Zm800 /Zc:forScope "
        "/Zc:wchar_t /wd4675 /O2 /Ob2 /W3 /GR /EHs /MT; NDEBUG BOOST_ALL_NO_LIB=1; "
        "static-link defines per library (BOOST_SYSTEM_STATIC_LINK=1, "
        "BOOST_THREAD_BUILD_LIB=1, BOOST_DATE_TIME_STATIC_LINK DATE_TIME_INLINE); no /Gy"),
    "boost_1.42.0_headers": (
        os.path.join(FINAL, "boost", "match.json"),
        "VC++ 2010 SP1 standard-library templates, instantiated in the Boost 1.42.0 library "
        "objects (SOP Rev 1.7)",
        "VC++ 2010 SP1 headers (C:\\Tools\\vc2010), compiled with the sources of "
        "boost_1_42_0.tar.bz2",
        "4B1EB95BD250CE15AC66435D6167F225B072B0D3A7EB72477A31847A9CA9E609",
        "the boost recipe (tools/libbuild.ps1 block \"boost\")"),
    # Intel TBB 3.0 Update 8 (added 2026-12-24; HISTORY.md lines 2806, 2829), built by
    # next_batch\tbb_build_sweep_20261224.py, set "Oy-", the best of twelve settings
    "tbb_3.0u8": (r"C:\Tools\libsrc\build\tbb30u8\Oy-\match.json",
                  "Intel Threading Building Blocks 3.0 Update 8",
                  "tbb30_20110704oss_src.tgz (openSUSE build service)",
                  "93C6F9C76C8740A79499CCC91DB6B39885187B5FA7D447C95DF37F3AE72295AF",
                  "VC++ 2010 SP1 /O2 /Oy- /GS /EHsc /GR /MT; DO_ITT_NOTIFY USE_WINTHREAD "
                  "__TBB_BUILD=1 _WIN32_WINNT=0x0501"),
    "tbb_3.0u8_headers": (r"C:\Tools\libsrc\build\tbb30u8\Oy-\match.json",
                          "VC++ 2010 SP1 standard-library templates, instantiated in the "
                          "TBB 3.0 Update 8 objects (SOP Rev 1.7)",
                          "VC++ 2010 SP1 headers (C:\\Tools\\vc2010), compiled with the "
                          "sources of tbb30_20110704oss_src.tgz",
                          "93C6F9C76C8740A79499CCC91DB6B39885187B5FA7D447C95DF37F3AE72295AF",
                          "the TBB recipe (label tbb_3.0u8)"),
    # VC++ 2005 SP1 builds (cl 14.00.50727.762 from the Microsoft-signed Windows SDK Update for
    # Windows Vista cabinets; recipe tools/libbuild_vc8.ps1, run with the user's approval
    # 2026-11-10)
    "libjpeg_6b_scaleform": (
        r"C:\Tools\libsrc\build\vc8_jpeg_O2_Ob1_GS\match.json",
        "IJG libjpeg 6b, Scaleform GFx copy",
        "https://www.ijg.org/files/jpegsrc.v6b.tar.gz",
        "75C3EC241E9996504FE02A9ED4D12F16B74ADE713972F3DB9E65CE95CD27E35D",
        "VC++ 2005 SP1 (14.00.50727.762) /O2 /Ob1 /GS /MT /Gy; jconfig.vc; decompression "
        "sources"),
    "libpng_1.2.32": (
        r"C:\Tools\libsrc\build\vc8_png_plain_O2_GS-\match.json",
        "libpng 1.2.32",
        "https://downloads.sourceforge.net/project/libpng/libpng12/older-releases/1.2.32/"
        "libpng-1.2.32.tar.gz (sources identical to the official repository tag v1.2.32)",
        "F49E68A3D9749EC0D2CBCF3FDE4054FF64E2F7AAA15FCC8F045B8F607B649F3D",
        "VC++ 2005 SP1 (14.00.50727.762) /O2 /GS- /MT /Gy; WIN32 NDEBUG; zlib 1.2.3 headers "
        "(zlib.net fossils, sha256 1795C7D0...)"),
}


# label -> the script that built the library (item 432, HISTORY.md line 2833). Every label is
# listed: a label without an entry stops the run and is not written as tools/libbuild.ps1.
_LIBBUILD, _VC8 = "tools/libbuild.ps1", "tools/libbuild_vc8.ps1"
_PBGEN = "tools/pbgen_build.ps1"
# TBB's script lies outside the repository; its hash is checked before it is named
TBB_RECIPE = os.path.join(S.ROOT, "next_batch", "tbb_build_sweep_20261224.py")
TBB_RECIPE_SHA256 = "83E707EAA8CBF4C9704B017BB3CDD48A95081D0F4BA4433E90FD37E37270F004"
_TBB = ("next_batch/tbb_build_sweep_20261224.py (set Oy-; outside the repository; sha256 "
        f"{TBB_RECIPE_SHA256[:8]}...)")
RECIPES = {
    "msvc_crt_2010sp1": _LIBBUILD, "zlib_1.2.5": _LIBBUILD, "libjpeg_6b": _LIBBUILD,
    "lua_5.1.4": _LIBBUILD, "curl_7.19.7": _LIBBUILD, "protobuf_2.4.0a": _LIBBUILD,
    "protobuf_2.4.0a_rtm": _LIBBUILD, "protobuf_generated_2.4.0a": _PBGEN,
    "protobuf_2.4.0a_headers": _PBGEN, "expat_2.0.1": _LIBBUILD, "tinyxml_2.6.2": _LIBBUILD,
    "tinyxml_2.6.2_headers": _LIBBUILD, "nvtt_2.0.8": _LIBBUILD,
    "nvtt_2.0.8_headers": _LIBBUILD, "dxut_jun2010": _LIBBUILD, "luabind_0.9.1": _LIBBUILD,
    "luabind_0.9.1_headers": _LIBBUILD, "boost_1.42.0": _LIBBUILD,
    "boost_1.42.0_headers": _LIBBUILD, "tbb_3.0u8": _TBB, "tbb_3.0u8_headers": _TBB,
    "libjpeg_6b_scaleform": _VC8, "libpng_1.2.32": _VC8}


def recipe(label: str) -> str:
    """The build script of a label, as the comment and the source anchor name it."""
    if label not in RECIPES:
        raise SystemExit(f"refused: no build script is listed for the label {label}")
    if RECIPES[label] == _TBB:
        if not os.path.isfile(TBB_RECIPE):
            raise SystemExit(f"refused: the build script {TBB_RECIPE} is missing")
        if S.sha256_file(TBB_RECIPE) != TBB_RECIPE_SHA256.lower():
            raise SystemExit(f"refused: the build script {TBB_RECIPE} has changed")
    return RECIPES[label]


def pbgen_file(obj: Any) -> tuple[str, dict[str, Any], str] | None:
    """Rev 1.15 provenance of a generated object: (.proto name, manifest entry, protoc
    version), or None."""
    with open(PBGEN_MANIFEST, encoding="utf-8") as handle:
        m = json.load(handle)
    for n, e in m["files"].items():
        if e["object"].lower() == str(obj).lower():
            return n, e, m["protoc_version"]
    return None


# header-code labels (Rev 1.7): label -> (the library whose objects instantiate the code,
# qualified-name prefixes)
HEADER_LABELS = {"protobuf_2.4.0a_headers": ("protobuf_generated_2.4.0a",
                                             ("google::", "std::")),
                 "tinyxml_2.6.2_headers": ("tinyxml_2.6.2", ("std::",)),
                 "nvtt_2.0.8_headers": ("nvtt_2.0.8", ("std::",)),
                 "luabind_0.9.1_headers": ("luabind_0.9.1", ("std::", "boost::")),
                 "boost_1.42.0_headers": ("boost_1.42.0", ("std::",)),
                 "tbb_3.0u8_headers": ("tbb_3.0u8", ("std::",))}


def input_hashes() -> dict[str, str]:
    """The SHA-256 of every match result, of the four recipes and of the pbgen manifest."""
    h = {lab: S.sha256_file(v[0]) for lab, v in LIBS.items() if lab not in HEADER_LABELS}
    h["tools/libbuild.ps1"] = S.sha256_file(RECIPE)
    h["tools/pbgen_build.ps1"] = S.sha256_file(PBGEN_RECIPE)
    h["tools/libbuild_vc8.ps1"] = S.sha256_file(VC8_RECIPE)
    h["next_batch/tbb_build_sweep_20261224.py"] = S.sha256_file(TBB_RECIPE)
    h["pbgen manifest.json"] = S.sha256_file(PBGEN_MANIFEST)
    return h


def _other_vtables(ctx: Mapping[str, Any], targets: Iterable[Any]) -> list[str]:
    """The targets named as a class's vtable that are, per the RTTI, another class's vtable."""
    rn, u = ctx["rn"], ctx["rn"].u

    def norm(s: str) -> str:
        return re.sub(r"\?A0x[0-9a-f]+", "?A", s)
    bad = []
    for t in targets:
        if not (t[0].startswith("??_7") and t[0].endswith("6B@")):
            continue
        va = int(t[1], 16) if isinstance(t[1], str) else t[1]
        col = u(va - 4)
        try:
            td = rn.td_name(u(col + 12))
        # kept as it was: any failure to read the RTTI at a target means a target without RTTI
        except Exception:  # noqa: BLE001
            td = None
        if not td or not td.startswith(".?A"):
            continue
        if norm(td[4:]) != norm(t[0][4:-3]):
            bad.append(f"{t[0]} -> vtable of {td}")
    return bad


def _own_symbols(match: Mapping[str, Any], member: Mapping[str, Any]) -> dict[str, int]:
    """The symbols of a match and their addresses, as its own targets write them."""
    return {name: int(match["va"], 16) + off for off, n in member["symbols"]
            for name in (n, f"{member['obj']}:{n}")}


def _why_no_witness(ctx: Mapping[str, Any] | None, imports: Mapping[int, str | None],
                    match: Mapping[str, Any], member: Mapping[str, Any]) -> str:
    """Why a match may not be a witness, or "" (r685, r690): 16 bytes or more, and not ruled
    out by the import table, by a reference to itself that lands elsewhere, by the RTTI of a
    vtable it names or by Gate 2 at its own address. No vote is used."""
    if match["length"] < MIN_BYTES:
        return "under 16 bytes"
    own = _own_symbols(match, member)
    for s, t in member.get("targets") or []:
        target = V.Target(s, int(t, 16), {}, own.get(s))
        if V.judge(target, imports) == V.DISAGREES:
            return "import" if s not in own else "self-reference mismatch"
    if ctx is None:
        return ""
    if _other_vtables(ctx, member.get("targets") or []):
        return "vtable of another class"
    start, slots = int(match["va"], 16), ctx["rn"].vt_slots
    bound = {n: {b[0] for b in slots[start + off]} for off, n in member["symbols"]
             if not n.startswith("$") and slots.get(start + off)}
    names = N.ghidra_names(sorted(bound)) if bound else {}
    said = [_class_conflict(names[n]["member"], "::".join(
        N.split_path(names[n]["name"])[:-1]), classes, ctx["rn"].bases)
        for n, classes in bound.items()]
    return next((s for s in (MISMATCH, NOT_COMPARED) if s in said), "")


def _vtable_check(ctx: Mapping[str, Any], claims: Mapping[int, list[dict[str, Any]]]) -> None:
    """A relocation target whose symbol is a vftable ('??_7<class>6B@') must land on that
    class's vtable per the exe's RTTI (Complete Object Locator at target-4, type descriptor's
    mangled name; anonymous-namespace hashes ?A0x... normalized, they are per-file by design).
    A target landing on another class's vtable is a disagreeing target (added 2026-11-11: the
    byte match masks the address, so code differing only in its vtable passed; audit: 149
    agree, 1 mismatch, 7 targets without RTTI). Targets without RTTI are left as they are.
    Changes the claims."""
    for cs in claims.values():
        for c in cs:
            bad = _other_vtables(ctx, c["targets"])
            if bad:
                c["reloc_disagree"] += len(bad)
                c["vtable_mismatch"] = bad


# the mutable default stays: callers see it as part of the interface, and it is only read
def load_claims(ctx: Mapping[str, Any] | None = None,
                imports: Mapping[int, str | None] = {}) -> dict[int, list[dict[str, Any]]]:
    """{address: [claim]} from the match results (same rules as tools/libmatch_merge.py); with
    ctx, vtable targets are checked against the RTTI (_vtable_check).
    witnessed: the targets with the eligible other matches that place them; it needs ctx and
    the imports. no_vote: why the match is no witness, or "". rivals: the same targets for
    each possible name of a match that its own targets settle (r688)."""
    claims = collections.defaultdict(list)
    for lab, (path, *_rest) in LIBS.items():
        if lab in HEADER_LABELS:  # read with the instantiating library below
            continue
        with open(path, encoding="utf-8") as handle:
            d = json.load(handle)
        if d.get("sha256") != S.LOCKED_SHA256:
            raise SystemExit(f"[SCHEMA_MISMATCH] {path} is for another exe")
        found = [(p, next(m for m in p["members"]
                          if [n for _, n in m["symbols"]] == list(p["resolved"])))
                 for p in d["patterns"] if p["status"] == "unique" and p.get("resolved")]
        reasons = [_why_no_witness(ctx, imports, p, mem) for p, mem in found]
        several = [(p, m) for p, _ in found if p["identity"] != "single" for m in p["members"]]
        votes = V.witnessed(
            V.Match(int(p["va"], 16),
                    tuple((s, int(t, 16)) for s, t in mem.get("targets") or []),
                    p["identity"] == "single" and not reason, _own_symbols(p, mem))
            for (p, mem), reason in [*zip(found, reasons, strict=True),
                                     *((one, "possible name") for one in several)])
        rivals = collections.defaultdict(dict)
        for (p, mem), row in zip(several, votes[len(found):], strict=True):
            rivals[p["va"]].setdefault(tuple(n for _, n in mem["symbols"]), row)
        for (p, mem), witnessed, reason in zip(
                found, votes[:len(found)], reasons, strict=True):
            for off, name in mem["symbols"]:
                if name.startswith("$"):
                    continue
                claims[int(p["va"], 16) + off].append({
                    "symbol": name, "library": lab, "object": mem["obj"],
                    "lib_file": mem["lib"],
                    "object_sha256": (d["input_sha256"].get(mem["lib"])
                                      or d["input_sha256"].get(mem["obj"])),
                    "section_bytes": p["length"], "masked_bytes": p["masked_bytes"],
                    "identity": p["identity"],
                    "reloc_agree": mem.get("reloc_agree") or 0,
                    "reloc_disagree": mem.get("reloc_disagree") or 0,
                    "targets": mem.get("targets") or [],
                    "start": int(p["va"], 16), "witnessed": witnessed,
                    "eligible": not reason, "resolved": tuple(p["resolved"]),
                    "no_vote": reason or (
                        "" if p["identity"] == "single" else "several names"),
                    "rivals": rivals.get(p["va"])})
    # header code instantiated in a library's objects: decided by the function's own qualified
    # (demangled) name, not by parameter types (generated methods take google::protobuf types
    # as parameters)
    for hlab, (parent, prefixes) in HEADER_LABELS.items():
        syms = sorted({c["symbol"] for cs in claims.values() for c in cs
                       if c["library"] == parent})
        if not syms:
            continue
        nm = N.ghidra_names(syms)
        for cs in claims.values():
            for c in cs:
                if c["library"] == parent and nm[c["symbol"]]["name"].startswith(prefixes):
                    c["library"] = hlab
    if ctx is not None:
        _vtable_check(ctx, claims)
    return claims


def withdrawn(ledger: str | None = None) -> dict[tuple[int, str], str]:
    """{(address, symbol): log} of the withdrawal COMMIT logs (SOP Rev 1.40: the names are no
    candidate). A rolled-back run withdraws nothing; a log in no known form stops the run."""
    gone = {}
    for path in sorted(glob.glob(os.path.join(ledger or S.LEDGER,
                                              "library_withdrawal_log_*_COMMIT.json"))):
        try:
            with open(path, encoding="utf-8") as handle:
                log = json.load(handle)
            done, entries = log["count_verification"], log["entries"]
            known = (log["artifact_type"] == "library_withdrawal_log"
                     and (bool(entries) if done["saved"] else done["failure"] and all(
                         e["result"] in ("ROLLED_BACK", "SAVE_FAILED") for e in entries)))
            found = {(int(e["function_entry"], 16), e["symbol"]): os.path.basename(path)
                     for e in entries if done["saved"]}
        except (ValueError, KeyError, TypeError):
            known = False
        if not known:
            raise SystemExit(f"refused: {path} cannot be read as a withdrawal log")
        gone |= found
    return gone


MISMATCH, NOT_COMPARED = "class mismatch", "comparison not established"


def _class_conflict(member: Any, cls: str, bound: Collection[str],
                    bases: Mapping[str, Any]) -> str:
    """Rev 1.7, Gate 2: "" when every class whose vtable binds the function is the symbol's
    class or derived from it; else what is wrong (r690). A template or anonymous stand-in
    cannot be compared."""
    known = [b for b in bound if not fold_context._STANDIN.search(b)]
    if not all(member and (cls == b or cls in bases.get(b, ())) for b in known):
        return MISMATCH
    return "" if len(known) == len(bound) and member else NOT_COMPARED


def evaluate_all(ctx: dict[str, Any], exclude: Collection[int] = frozenset(),
                 restore: Collection[int] = frozenset()) -> list[dict[str, Any]]:
    """Records for every claimed address, with status, reason, proposed name, anchors and
    gates. restore: the addresses of a restore plan; any other quarantined body is closed."""
    rn, body = ctx["rn"], ctx["body"]
    starts = set(body)
    ranges = sorted((s, e) for rs in body.values() for s, e in rs)
    r0 = [r[0] for r in ranges]

    def position(v: int) -> str:
        if v in starts:
            return "function start"
        k = bisect.bisect_right(r0, v) - 1
        if k >= 0 and ranges[k][0] <= v <= ranges[k][1]:
            return "inside another function"
        return "outside every function"
    with open(S.P("TheSecretWorldDX11.exe"), "rb") as handle:
        imports = V.import_names(handle.read())
    claims, gone = load_claims(ctx, imports), withdrawn()
    names = N.ghidra_names(sorted({c["symbol"] for cs in claims.values() for c in cs}))
    # the stored counts of the match results hold each match's own vote: counted again without
    # it (r683). The fold proofs read their own copy of the claims, with the stored counts
    for c in (c for cs in claims.values() for c in cs):
        c["cross"] = V.outgoing(c["witnessed"], imports)
        c["reloc_agree"] = c["cross"].agree
        c["reloc_disagree"] = c["cross"].disagree + len(c.get("vtable_mismatch", ()))

    # incoming confirmation (user decision 2026-11-10): references made by matches that pass
    # the outgoing cut, per (library, symbol); statics are qualified "object:name" as in the
    # match results
    def may_refer(va: int, cs: list[dict[str, Any]]) -> bool:
        c = cs[0]
        return (len({x["symbol"] for x in cs}) == 1 and position(va) == "function start"
                and not c["symbol"].startswith(EH_PREFIX)
                and c["eligible"] and c["reloc_disagree"] == 0)
    references = V.References(imports)
    for va, cs in claims.items():
        if may_refer(va, cs):
            c = cs[0]
            references.add(c["library"], c["start"], c["witnessed"], c["resolved"],
                           c["rivals"])
    recs = []
    import fold_gates as FG
    refc = FG._claims(ctx)[1]
    fold3, decided = {}, {}
    for va in sorted(claims):
        cs = claims[va]
        syms = sorted({c["symbol"] for c in cs})
        # Rev 1.7 Anchor 3: byte-identical code under several names counts only when the
        # members' own targets decide it; SOP Rev 1.35 ground 3: two builds (reference builds
        # included) whose different symbols both fit is a fold
        other_ref = sorted({x["symbol"] for x in refc.get(va, [])} - set(syms))
        if (len(syms) > 1 or other_ref) and va not in exclude:
            g3 = FG.ground3(ctx, va)
            if g3["holds"]:
                fold3[va] = g3
            elif (len(g3["fit"]) == 1 and not (set(g3["untested"]) - set(g3["fit"]))
                  and next(iter(g3["fit"])) in syms):
                keep = next(iter(g3["fit"]))
                decided[va] = ("other claim(s) ruled out by their relocation targets: "
                               + "; ".join(f"{label} {s[:90]} ({', '.join(w)})"
                                           for label, s, w in g3["ruled_out"] if s != keep))
                cs = [x for x in cs if x["symbol"] == keep]
                syms = [keep]
                other_ref = []
        c = cs[0]
        nm = names[c["symbol"]]
        rec = {"function_entry": f"{va:08X}", "kind": "library", "symbol": c["symbol"],
               "proposed_name": nm["name"], "full_declaration": nm["full"],
               "member": nm["member"], "library": c["library"], "object": c["object"],
               "object_sha256": c["object_sha256"], "section_bytes": c["section_bytes"],
               "masked_bytes": c["masked_bytes"], "identity": c["identity"],
               "reloc_agree": c["reloc_agree"], "reloc_disagree": c["reloc_disagree"],
               "incoming_confirmations": 0,
               "position": position(va), "status": "CANDIDATE_PENDING_GATES", "reason": "",
               "gate_preview": {}}
        why = None
        if va in exclude:
            why = "excluded with --exclude (failed in a committer rehearsal)"
        elif c["symbol"].startswith(EH_PREFIX):
            why = "compiler exception-handling stub, not a function name"
        elif va in fold3:
            why = None  # status set below (SOP Rev 1.35 ground 3)
        elif len(syms) > 1:
            why = ("several names claimed, not decided by the relocation targets: "
                   + " | ".join(syms))
        elif other_ref:
            why = ("a reference build claims the same bytes under another symbol that its "
                   "relocation targets do not rule out: "
                   + " | ".join(s[:120] for s in other_ref))
        elif (va, c["symbol"]) in gone:
            why = f"withdrawn by {gone[va, c['symbol']]}"
        elif rec["position"] != "function start":
            why = rec["position"]
        else:
            cross = c["cross"]
            inc = references.incoming(
                c["library"], (c["symbol"], f"{c['object']}:{c['symbol']}"), va, c["start"])
            rec["incoming_confirmations"] = inc.confirming
            fits = c["section_bytes"] >= MIN_BYTES and c["reloc_disagree"] == 0
            routed = c["reloc_agree"] >= MIN_AGREE or inc.verdict == V.PASSES
            if not (fits and routed):
                why = (f"below the strict cut ({c['section_bytes']} bytes, "
                       f"{c['reloc_agree']} agreeing / {c['reloc_disagree']} disagreeing / "
                       f"{cross.unconfirmed} unconfirmed targets, "
                       f"{inc.confirming} confirming strict references"
                       + (f"; strict references to the symbol also land at "
                          f"{[hex(x) for x in inc.elsewhere[:2]]}"
                          if inc.elsewhere else "") + ")")
        library = LIBS[c["library"]]
        proto = pbgen_file(c["object"]) if c["library"] in PBGEN_LIBS else None
        generated = ""
        if proto:
            proto_name, entry, protoc = proto
            generated = (f"{proto_name} (embedded descriptor {entry['descriptor_va']}, "
                         f"{entry['descriptor_size']} bytes, "
                         f"sha256 {entry['descriptor_sha256'][:16]}..., "
                         f"reproduced byte for byte by {protoc}); ")
        rec["anchors"] = {
            "identity": (f"compiled library symbol {c['symbol']}"
                         + (f" = {nm['full']}" if nm["full"] else "")),
            "source": (f"{library[1]}; {generated}"
                       f"object {c['object']} (sha256 {str(c['object_sha256'])[:16]}...); "
                       f"recipe {recipe(c['library'])}: {library[4]}"),
            "mechanical": (f"unique masked byte match: {c['section_bytes']} bytes, "
                           f"{c['masked_bytes']} masked; "
                           f"{c['reloc_agree']} patched targets agree, "
                           f"{c['reloc_disagree']} disagree; "
                           f"{rec['incoming_confirmations']} references from strict matches "
                           f"land here; identity {c['identity']}"
                           + (f"; {decided[va]}" if va in decided else ""))}
        if why:
            rec.update(status="[UNRESOLVED]", reason=why)
        recs.append(rec)
    # Gate 5 (rule B, user decision 2026-11-10): the compiled symbol must belong to exactly one
    # candidate address; overloads share a readable name but each has its own compiled
    # (mangled) symbol. Same-named file-local functions share the symbol string and still fail.
    # per build (user decision 2026-11-10): two copies of one library (e.g. Funcom's and
    # Scaleform's libjpeg) carry the same compiled symbols; uniqueness is checked within each
    # library build
    used = collections.Counter((r["library"], r["symbol"]) for r in recs
                               if r["status"] == "CANDIDATE_PENDING_GATES")
    named = collections.Counter(r["proposed_name"] for r in recs
                                if r["status"] == "CANDIDATE_PENDING_GATES")
    for r in recs:
        if r["status"] != "CANDIDATE_PENDING_GATES":
            continue
        va = int(r["function_entry"], 16)
        g = {"1_arity": {"result": "PASS",
                         "rule": "byte-identical code including the return instruction"},
             "3_byte_sum": {"result": "NOT_APPLICABLE", "evidence": "no network payload"}}
        binds = sorted(set(rn.vt_slots.get(va, [])))
        parts = N.split_path(r["proposed_name"])
        cls = "::".join(parts[:-1])
        if binds:
            bound = {b[0] for b in binds}
            # Rev 1.7: [NAMESPACE_CONFLICT] when the function sits in a vtable of ANY class
            # that is neither the symbol's class nor derived from it. Until 2026-11-11 this
            # read any() instead of all(), which passed 0x108DDD0 (one folded Clear bound in 8
            # vtables, only one of them the symbol's class); all 182 vtable-bound committed
            # names were re-checked with all(): that address is the only one that changes.
            wrong = _class_conflict(r["member"], cls, bound, rn.bases)
            g["2_namespace"] = {
                "result": "FAIL" if wrong else "PASS",
                "evidence": ((f"{wrong}: " if wrong else "")
                             + f"symbol class {cls or '(global)'}; "
                               f"RTTI vtable bindings {sorted(bound)[:4]}")}
            g["4_vtable_bounds"] = {
                "result": "PASS",
                "evidence": f"bound at {[(b[0], b[1], b[2]) for b in binds][:3]}"}
        else:
            g["2_namespace"] = {
                "result": "PASS",
                "evidence": (f"namespace from the symbol: {cls or '(global)'}; "
                             "no vtable binding")}
            g["4_vtable_bounds"] = {"result": "NOT_APPLICABLE",
                                    "evidence": "not bound in any vtable"}
        g["5_uniqueness"] = {
            "result": "PASS" if used[(r["library"], r["symbol"])] == 1 else "FAIL",
            "evidence": (f"one place in .text, identity {r['identity']}; compiled symbol used "
                         f"by {used[(r['library'], r['symbol'])]} candidate address(es) of "
                         f"this build; readable name shared by "
                         f"{named[r['proposed_name']]} (overloads allowed, rule B)")}
        r["gate_preview"] = g
        fails = [k for k, v in g.items() if v["result"] == "FAIL"]
        if fails:
            r.update(status="[UNRESOLVED]", reason="failing " + ", ".join(fails) + ": " +
                     "; ".join(g[k]["evidence"] for k in fails))
        else:
            r["reason"] = ("all three anchors present; gates pass (3, and 4 when unbound, "
                           "NOT_APPLICABLE); needs a user COMMIT")
    # ---- SOP Rev 1.35 fold proofs: ground 3 (decided above), then grounds 1 and 2 for every
    # remaining candidate ----
    for r in recs:
        va = int(r["function_entry"], 16)
        if va in fold3:
            g3 = fold3[va]
            r["gate_preview"] = {"5_uniqueness": {"result": "FAIL", "fold_check": {
                "rule": "SOP Rev 1.35 fold ground 3", "fit": g3["fit"]}}}
            claimed = " | ".join(f"{s[:90]} ({', '.join(labels)})"
                                 for s, labels in g3["fit"].items())
            r.update(status=FG.STATUS,
                     reason="SOP Rev 1.35 fold proof (ground 3): the same bytes are claimed "
                            f"under {claimed}; each claim fits its relocation targets")
            _held_beside(r, va, exclude)
            continue
        if r["status"] != "CANDIDATE_PENDING_GATES":
            _held_beside(r, va, exclude)
            continue
        g1 = FG.ground1(ctx, va, r["proposed_name"])
        g2 = FG.ground2(r["library"], r["symbol"], va)
        g5 = r["gate_preview"]["5_uniqueness"]
        g5["fold_check"] = {"rule": "SOP Rev 1.35 fold grounds 1-3", "ground1": g1["verdict"],
                            "ground1_proofs": g1["proofs"][:4],
                            "ground2": g2["result"], "ground2_checked": g2["checked"],
                            **({"ground2_says": g2["says"]} if "says" in g2 else {}),
                            **{f"ground2_{key}": g2[key] for key in ("not_represented", "held")
                               if g2[key]},
                            "ground2_others": g2["others"][:3],
                            "ground3": ("decided by targets" if va in decided
                                        else "single claim")}
        if g1["holds"] or g2["holds"]:
            g5["result"] = "FAIL"
            proofs = []
            if g1["holds"]:
                proofs.append(f"ground 1: {'; '.join(g1['proofs'][:2])}")
            if g2["holds"]:
                proofs.append("ground 2: linker folds it with "
                              f"{', '.join(s[:80] for s in g2['others'][:3])} "
                              f"({', '.join(g2['logs'])})")
            r.update(status=FG.STATUS, reason="SOP Rev 1.35 fold proof: " + "; ".join(proofs))
        elif g2["result"] == "HELD":  # item 376, part 3: no proof and no negative result
            g5["result"] = "HELD"
            r.update(status="[UNRESOLVED]",
                     reason="ground 2 held: " + FG.held_text(g2["held"]))
    return [S.close_quarantined(ctx, r, restore) for r in recs]


def _held_beside(r: dict[str, Any], va: int, exclude: Collection[int]) -> None:
    """C4a, r582 (b): ground 2 for a record decided earlier; HELD alone is written."""
    import fold_gates as FG
    if va in exclude:
        return
    g2 = FG.ground2(r["library"], r["symbol"], va)
    if g2["result"] != "HELD":
        return
    g5 = r["gate_preview"].setdefault("5_uniqueness", {})
    g5.setdefault("fold_check", {}).update(
        {"ground2": "HELD", "ground2_checked": g2["checked"],
         **{f"ground2_{key}": g2[key] for key in ("not_represented", "held") if g2[key]}})
    if r["status"] == FG.STATUS:
        return
    r["reason"] = r["reason"] + "; ground 2 held: " + FG.held_text(g2["held"])
    if g5.get("result") != "FAIL":
        g5["result"] = "HELD"


def gold_comment(rec: Mapping[str, Any], snapshot: str, plan_name: str, plan_sha: str,
                 stamp: str, script: str) -> str:
    """The plate comment of a committed library name."""
    lab = LIBS[rec["library"]]
    g = rec["gate_preview"]
    bar = "=" * 80
    lines = [bar, f"[Library Match] {rec['proposed_name']}", bar, "LIBRARY PROVENANCE:",
             f"  - Library:        {lab[1]}",
             f"  - Source:         {lab[2]}" + (f" (sha256 {lab[3]})" if lab[3] else ""),
             f"  - Object:         {rec['object']} (sha256 {rec['object_sha256']})"]
    proto = (pbgen_file(rec["object"]) if rec["library"] == "protobuf_generated_2.4.0a"
             else None)
    if proto:
        name, entry, protoc = proto
        lines += [f"  - Proto File:     {name}: embedded descriptor at "
                  f"{entry['descriptor_va']} ({entry['descriptor_size']} bytes,",
                  f"                    sha256 {entry['descriptor_sha256']}), "
                  f"reproduced byte for byte by {protoc}",
                  f"  - Generated:      {name[:-6]}.pb.cc (sha256 {entry['pb_cc_sha256']})"]
    proto = (pbgen_file(rec["object"]) if rec["library"] == "protobuf_2.4.0a_headers"
             else None)
    if proto:
        name, entry, _ = proto
        lines.append(f"  - Instantiated:   in {name[:-6]}.pb.cc "
                     f"(sha256 {entry['pb_cc_sha256']}), generated from {name}")
    lines += [f"  - Build Recipe:   {recipe(rec['library'])}: {lab[4]}",
              f"  - Symbol:         {rec['symbol']}",
              *([f"  - Declaration:    {rec['full_declaration']}"]
                if rec["full_declaration"] else []),
              "", "MECHANICAL MATCH:",
              f"  - Byte Match:     {rec['section_bytes']} bytes, {rec['masked_bytes']} "
              "masked (relocations); one place in .text",
              f"  - Cross-Check:    {rec['reloc_agree']} patched targets agree with the other "
              f"matches, {rec['reloc_disagree']} disagree;",
              f"                    {rec['incoming_confirmations']} references from strict "
              "matches land at this address under this symbol",
              "", "INTEGRITY METADATA:",
              f"  - DB Baseline:    snapshot {snapshot}",
              "  - Gates:          arity PASS (byte-identical incl. return); namespace "
              + g["2_namespace"]["result"]
              + "; byte sum NOT_APPLICABLE (no payload); vtable bounds "
              + g["4_vtable_bounds"]["result"] + "; uniqueness PASS",
              "  - Code Review:    byte identity with the named source function (replaces the "
              "per-function code read,",
              "                    user decision 2026-11-10)",
              f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed "
              f"{stamp} by {script}", bar]
    return "\n".join(lines)
