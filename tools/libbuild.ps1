# Rebuild the third-party libraries found in TheSecretWorldDX11.exe with the build settings deduced on 2026-11-10,
# byte-match them (tools/libmatch.py) and merge the results (tools/libmatch_merge.py). READ_ONLY with respect to the
# exe and the Ghidra project; writes only under C:\Tools\libsrc\build\final and tools\ghidra\libmatch_candidates.tsv.
#
#   powershell -File tools\libbuild.ps1
#
# Sources (downloaded 2026-11-10 into C:\Tools\libsrc\dl_*, outside the repo; SHA-256 of the archives):
#   zlib 1.2.5     https://zlib.net/fossils/zlib-1.2.5.tar.gz                        6064E52E...A3F958
#   libjpeg 6b     https://www.ijg.org/files/jpegsrc.v6b.tar.gz                      75C3EC24...27E35D
#   Lua 5.1.4      https://www.lua.org/ftp/lua-5.1.4.tar.gz                          B038E225...98AF3A
#   curl 7.19.7    https://curl.se/download/archeology/curl-7.19.7.tar.gz            98D24740...BB44C7
#   OpenSSL 1.0.0e https://www.openssl.org/source/old/1.0.0/openssl-1.0.0e.tar.gz    E361DC27...7380F7 (headers only;
#                  the game loads OpenSSL 1.0.0e as LIBEAY32/SSLEAY32.dll)
#   protobuf 2.4.0a https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/protobuf/protobuf-2.4.0a.tar.gz
#                  (Google Code Archive)                                            BB20941D...44CFFCB
#                  GOOGLE_PROTOBUF_VERSION 2004000 = the version the exe's generated code checks
#   expat 2.0.1    https://github.com/libexpat/libexpat/releases/download/R_2_0_1/expat-2.0.1.tar.gz  847660B4...2E5E93
#                  (equals the published SHA-256; SourceForge's copy of the same file)
#   DXUT           DirectX SDK June 2010 (downloaded 2026-11-11 into dl_dxsdk_jun10, extracted with 7-Zip into
#                  dxsdk_jun10_extract: Samples\C++\DXUT and Include; the installer was not run)
#                  https://download.microsoft.com/download/A/E/7/AE743F1F-632B-4809-87A9-AA1BB3458E31/DXSDK_Jun10.exe
#                  705271DC...02A02CB (= Chocolatey's pinned SHA-256; SHA-512 24E1E9BD...562BA73F = Microsoft's DirectX
#                  SDK blog value for the SHA-256-signed exe; Authenticode signature Microsoft Corporation, valid)
#   luabind 0.9.1  https://downloads.sourceforge.net/project/luabind/luabind/0.9.1/luabind-0.9.1.tar.gz  80DE5E04...49AAAE
#                  (2026-11-11; = FreeBSD ports distinfo, size 194,560)
#   Boost 1.42.0   https://archives.boost.io/release/1.42.0/source/boost_1_42_0.tar.bz2  4B1EB95B...CA9E609
#                  (2026-11-11; = Debian's boost1.42 orig tarball; headers only, for luabind)
#   MSVC runtime   C:\Tools\vc2010\VS10\VC\lib\libcmt.lib, libcpmt.lib (VC++ 2010 SP1; matched as shipped)
# Full hashes are in each match.json ("input_sha256" covers the compiled objects).
$ErrorActionPreference = "Stop"
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
$S = "C:\Tools\libsrc"; $OUT = "$S\build\final"; $PY = "C:\TSW_Analysis\ghidra_work\tools\.venv\Scripts\python.exe"
$TOOLS = "C:\TSW_Analysis\ghidra_work\tools"
function Build($name, $dir, $flags, $files) {
  $o = "$OUT\$name"; New-Item -ItemType Directory -Force $o | Out-Null; Remove-Item "$o\*.obj" -ErrorAction SilentlyContinue
  Push-Location $dir
  & cl.exe /nologo /c /W0 /MT /Gy @flags "/Fo$o\" @files 2>&1 | Where-Object { $_ -match ": (fatal )?error" }
  Pop-Location
  return $o
}
function Match($o) {
  $objs = Get-ChildItem $o -Filter *.obj | ForEach-Object FullName
  & $PY -I "$TOOLS\libmatch.py" --out "$o\match.json" @objs 2>&1 | Select-Object -Last 1
}

# zlib 1.2.5: settings of zlib's own contrib\vstudio\vc10\zlibstat.vcxproj (Release: /Ob1, /GS-, /GF, /MT, /Gy, ASMV,
# ASMINF with the two MASM files) without ZLIB_WINAPI (the exe's functions are cdecl), and /Oy-.
$z = "$S\dl_zlib-1.2.5\zlib-1.2.5"
$o = Build "zlib" $z @("/GF", "/O2", "/Oy-", "/GS-", "/Ob1", "/DWIN32", "/D_CRT_NONSTDC_NO_DEPRECATE", "/D_CRT_SECURE_NO_DEPRECATE", "/DASMV", "/DASMINF") `
  @("adler32.c","compress.c","crc32.c","deflate.c","gzclose.c","gzlib.c","gzread.c","gzwrite.c","infback.c","inffast.c","inflate.c","inftrees.c","trees.c","uncompr.c","zutil.c")
Push-Location "$z\contrib\masmx86"; ml.exe /nologo /coff /c "/Fo$o\inffas32.obj" inffas32.asm | Out-Null; ml.exe /nologo /coff /c "/Fo$o\match686.obj" match686.asm | Out-Null; Pop-Location
"zlib:     " + (Match $o)

# libjpeg 6b: jconfig.vc as jconfig.h; /O2 (frame pointers omitted) /GS-. Two copies are linked into the exe; this
# build matches the copy at 0x15xxxxx (LIBRARY_MATCH.md).
$j = "$S\dl_jpeg-6b\jpeg-6b"; if (-not (Test-Path "$j\jconfig.h")) { Copy-Item "$j\jconfig.vc" "$j\jconfig.h" }
$jf = "jcomapi jutils jerror jmemmgr jmemnobs jcapimin jcapistd jctrans jcparam jdatadst jcinit jcmaster jcmarker jcmainct jcprepct jccoefct jccolor jcsample jchuff jcphuff jcdctmgr jfdctfst jfdctflt jfdctint jdapimin jdapistd jdtrans jdatasrc jdmaster jdinput jdmarker jdhuff jdphuff jdmainct jdcoefct jdpostct jddctmgr jidctfst jidctflt jidctint jidctred jdsample jdcolor jquant1 jquant2 jdmerge" -split " " | ForEach-Object { "$_.c" }
"libjpeg:  " + (Match (Build "jpeg" $j @("/O2", "/GS-") $jf))

# Lua 5.1.4 with two constants changed, both deduced from stack-frame sizes in the exe: LUA_IDSIZE 60 -> 256 (luaconf.h;
# lua_Debug.short_src, frames of luaL_where / luaL_argerror) and MAXSRC 80 -> 256 (llex.c; luaX_lexerror's buffer,
# inlined into llex). The downloaded tree is not modified: the build uses a patched copy.
$lsrc = "$S\dl_lua-5.1.4\lua-5.1.4\src"; $lmod = "$OUT\lua_src_patched"; New-Item -ItemType Directory -Force $lmod | Out-Null
Copy-Item "$lsrc\*.c", "$lsrc\*.h" $lmod -Force
(Get-Content "$lmod\luaconf.h" -Raw).Replace("#define LUA_IDSIZE	60", "#define LUA_IDSIZE	256") | Set-Content "$lmod\luaconf.h" -NoNewline -Encoding ascii
[regex]::Replace((Get-Content "$lmod\llex.c" -Raw), "#define MAXSRC\s+80", "#define MAXSRC          256") | Set-Content "$lmod\llex.c" -NoNewline -Encoding ascii
$lf = "lapi lauxlib lbaselib lcode ldblib ldebug ldo ldump lfunc lgc linit liolib llex lmathlib lmem loadlib lobject lopcodes loslib lparser lstate lstring lstrlib ltable ltablib ltm lundump lvm lzio" -split " " | ForEach-Object { "$_.c" }
"lua:      " + (Match (Build "lua" $lmod @("/O2", "/Oy-", "/GS") $lf))

# curl 7.19.7: lib\Makefile.inc CSOURCES; static, OpenSSL; /O2 /Oy- /GS /arch:SSE /fp:fast (fmul by 0.001 in
# curlx_tvdiff_secs, cmov); synchronous resolver (deduced 2026-11-10: Funcom's connection structure is 24 bytes
# smaller = struct Curl_async, which only the threaded resolver adds; with the threaded resolvers disabled every
# function called by matched code matches). setup.h enables threading for every /MT build, so the build uses a copy of
# lib\ with that test forced; the downloaded tree is not modified.
$c = "$S\dl_curl-7.19.7\curl-7.19.7"; $inc = "$S\build\openssl_inc"
$cmod = "$OUT\curl_src_patched"; if (Test-Path $cmod) { Remove-Item $cmod -Recurse -Force }
New-Item -ItemType Directory -Force "$cmod\lib" | Out-Null; Copy-Item "$c\lib\*" "$cmod\lib" -Recurse -Force
(Get-Content "$cmod\lib\setup.h" -Raw).Replace("#if (defined(_MSC_VER) && !defined(__POCC__)) && !defined(_MT) && !defined(USE_ARES)", "#if 1 /* synchronous resolver, as in the exe */") | Set-Content "$cmod\lib\setup.h" -NoNewline -Encoding ascii
if (-not (Test-Path "$inc\openssl\ssl.h")) {
  New-Item -ItemType Directory -Force "$inc\openssl" | Out-Null
  Get-ChildItem "$S\dl_openssl-1.0.0e\openssl-1.0.0e\crypto", "$S\dl_openssl-1.0.0e\openssl-1.0.0e\ssl" -Recurse -Filter *.h | Where-Object { $_.Length -gt 0 } | ForEach-Object { Copy-Item $_.FullName "$inc\openssl" -Force }
  Copy-Item "$S\dl_openssl-1.0.0e\openssl-1.0.0e\e_os2.h" "$inc\openssl" -Force
}
$m = [regex]::Match((Get-Content "$c\lib\Makefile.inc" -Raw), "CSOURCES\s*=\s*((?:[^\n]*\\\r?\n)*[^\n]*)")
$cf = ($m.Groups[1].Value -replace "\\", " " -split "\s+") | Where-Object { $_ -like "*.c" }
"curl:     " + (Match (Build "curl" "$cmod\lib" @("/O2", "/Oy-", "/GS", "/arch:SSE", "/fp:fast", "/DWIN32", "/DBUILDING_LIBCURL", "/DCURL_STATICLIB", "/DUSE_SSLEAY", "/DUSE_OPENSSL", "/D_CRT_SECURE_NO_DEPRECATE", "/I$c\include", "/I$cmod\lib", "/I$inc") $cf))

# protobuf 2.4.0a (library sources: src\google\protobuf\**\*.cc without compiler\, testing\, tests and mocks); static,
# /O2 /Oy- /GS /EHsc, protobuf's vsprojects\config.h, zlib 1.2.5 headers for gzip_stream.
$pb = "$S\dl_protobuf-2.4.0a\protobuf-2.4.0a"
$pf = Get-ChildItem "$pb\src\google\protobuf" -Recurse -Filter *.cc | Where-Object { $_.Name -notmatch "test|unittest|mock" -and $_.FullName -notmatch "\\compiler\\|\\testing\\" } | ForEach-Object FullName
"protobuf: " + (Match (Build "protobuf" "$pb\vsprojects" @("/O2", "/Oy-", "/GS", "/EHsc", "/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/wd4244", "/wd4267", "/wd4018", "/wd4355", "/wd4800", "/wd4251", "/wd4996", "/wd4146", "/wd4305", "/I$pb\src", "/I$pb\vsprojects", "/I$z") $pf))

# TinyXML 2.6.2 (tinyxml_2_6_2.zip from SourceForge, SHA-256 AC6BB950...D512; the four sources and two headers are
# identical to Debian's tinyxml_2.6.2.orig.tar.gz): TIXML_USE_STL, /O2 /Oy- /GS /arch:SSE2 /EHsc. Funcom compiled it
# inside its whole-program-optimized code (its functions are scattered through game code), so only the functions whose
# code comes out identical match (2026-11-10: 18 TinyXML functions plus standard-library templates).
$tx = "$S\dl_tinyxml-2.6.2\tinyxml"
# Held back on 2026-11-10 (a second std::string::compare overload next to the committed one at 0x4EC8D0); in since
# 2026-11-11: Gate 5 rule B (SOP Rev 1.9) compares compiled symbols, and compare(size_type, size_type, const char*,
# size_type) differs from compare(const char*). A rebuild with this line reproduced the same 52 claims.
"tinyxml:  " + (Match (Build "tinyxml" $tx @("/O2", "/Oy-", "/GS", "/arch:SSE2", "/EHsc", "/DTIXML_USE_STL", "/DWIN32", "/DNDEBUG") @("tinyxml.cpp", "tinystr.cpp", "tinyxmlerror.cpp", "tinyxmlparser.cpp")))

# expat 2.0.1 (Scaleform GFx's copy, 0x13f6830-0x1409040): expat's Windows configuration (COMPILED_FROM_DSP ->
# winconfig.h: XML_NS, XML_DTD, XML_CONTEXT_BYTES 1024; char XML_Char), which the exe's XML_GetFeatureList table at
# 0x17ABB48 reports exactly; /O2 /Oy- /Ob1 /GS (deduced 2026-11-10: frame pointers kept, no automatic inlining; /Ob0
# gives the same bytes). VC++ 2010 RTM (16.00.30319.01) produces the same code bytes as SP1; VC++ 2008 SP1 and 2005
# SP1 do not (124 and 41 placed at most). 232 functions placed, none called by matched code missing; the 59 absent
# are API functions and processors Scaleform never calls (handler setters, external entities, DTD copies).
$ex = "$S\dl_expat-2.0.1\expat-2.0.1\lib"
"expat:    " + (Match (Build "expat" $ex @("/O2", "/Oy-", "/Ob1", "/GS", "/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/DCOMPILED_FROM_DSP", "/DXML_STATIC") @("xmlparse.c", "xmlrole.c", "xmltok.c")))

# >>> nvtt
# NVIDIA Texture Tools 2.0.8 (nvidia-texture-tools-2.0.8-1.tar.gz from the Google Code archive, SHA-256
# 6B3C8350...1EED2E): the static libraries nvcore, nvmath, nvimage, squish and nvtt with the file lists of the source's
# own project\vc8 projects (no CUDA), project\vc8\nvconfig.h (HAVE_PNG, HAVE_JPEG; headers from the source's gnuwin32),
# __SSE2__ __SSE__ __MMX__ as in those projects. The exe's RTTI names the namespaces alg_nv, alg_nvtt and alg_squish:
# renamed by macro. Flags deduced 2026-11-11 by sweep (VC++ 2010 SP1): /O2 /GS- /EHsc places 137 (+2 by relocations);
# /O2 /GS 106, with /Oy- 33, with /arch:SSE2 116, VC++ 2005 SP1 66. Funcom compiled it with link-time code generation,
# so only functions whose code comes out identical match. One object per source, prefixed with its module.
# One source change, deduced from the exe (2026-12-24, HISTORY.md line 2817): nvcore\Memory.h without its four inline
# operators new and delete. With them one symbol (nv::mem::malloc, free) stands for two functions of the exe; other
# libraries place operator new, delete, new[] and delete[] at those addresses. The downloaded tree is not modified:
# the build uses a patched copy.
$nvs = "$S\dl_nvtt-2.0.8\nvidia-texture-tools"; $nv = "$OUT\nvtt_src_patched"
if (-not (Test-Path $nv)) { Copy-Item $nvs $nv -Recurse }
$latin = [Text.Encoding]::GetEncoding(28591); $mem = $latin.GetString([IO.File]::ReadAllBytes("$nvs\src\nvcore\Memory.h"))
$from = $mem.IndexOf("inline void * operator new (size_t size) throw()"); $to = $mem.LastIndexOf("/*", $mem.IndexOf("#ifdef _DEBUG"))
if ($from -lt 0 -or [regex]::Matches($mem.Substring($from, $to - $from), "inline void").Count -ne 4) { throw "nvtt: Memory.h" }
[IO.File]::WriteAllBytes("$nv\src\nvcore\Memory.h", $latin.GetBytes($mem.Remove($from, $to - $from)))
$nvo = "$OUT\nvtt"; New-Item -ItemType Directory -Force $nvo | Out-Null
Remove-Item "$nvo\*.obj" -ErrorAction SilentlyContinue
foreach ($mod in "nvcore", "nvmath", "nvimage", "squish", "nvtt") {
  $px = [xml](Get-Content "$nv\project\vc8\$mod\$mod.vcproj" -Raw)
  foreach ($rel in ($px.SelectNodes("//File") | ForEach-Object { $_.RelativePath } | Where-Object { $_ -like "*.cpp" })) {
    $src = [IO.Path]::GetFullPath((Join-Path "$nv\project\vc8\$mod" $rel))
    & cl.exe /nologo /c /W0 /MT /Gy /O2 /GS- /EHsc /DWIN32 /DNDEBUG /D_LIB /D__SSE2__ /D__SSE__ /D__MMX__ /Dnv=alg_nv `
      /Dnvtt=alg_nvtt /Dsquish=alg_squish "/I$nv\project\vc8" "/I$nv\src" "/I$nv\gnuwin32\include" "/I$nv\src\nvtt\squish" `
      "/Fo$nvo\${mod}_$([IO.Path]::GetFileNameWithoutExtension($src)).obj" $src 2>&1 | Where-Object { $_ -match ": (fatal )?error" }
  }
}
"nvtt:     " + (Match $nvo)
# <<< nvtt

# DXUT (DirectX SDK June 2010, Samples\C++\DXUT Core + Optional): Funcom keeps a trimmed, modified copy in
# corerendering\gui (DXUTStripped.h, DXUTgui.cpp; 9 of its 22 DXUT strings are Funcom's own), so only unchanged
# functions match. UNICODE (DXUT's strings are wide); flags by sweep 2026-11-11: /O2 /Oy- /GS /arch:SSE2 places 26
# single (/O2 /Oy- /GS 25, /O2 /Oy- /GS- 23, /O2 /GS 14, /O2 /GS- 13, /O1 /GS 8).
$dx = "$S\dxsdk_jun10_extract\DXSDK"
$dxf = @(Get-ChildItem "$dx\Samples\C++\DXUT\Core\*.cpp", "$dx\Samples\C++\DXUT\Optional\*.cpp" | ForEach-Object FullName)
"dxut:     " + (Match (Build "dxut" "$dx\Samples\C++\DXUT" @("/O2", "/Oy-", "/GS", "/arch:SSE2", "/EHsc", "/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/DUNICODE", "/D_UNICODE", "/I$dx\Samples\C++\DXUT\Core", "/I$dx\Samples\C++\DXUT\Optional", "/I$dx\Include") $dxf))

# luabind 0.9.1 (the exe's paths name luabind-0.9.1-funcom, a modified copy, and boost-1.42.0): the 17 sources of
# src\, LUABIND_BUILDING, Boost 1.42.0 and Lua 5.1.4 headers; flags by sweep 2026-11-11: /O2 /Oy- /GS /arch:SSE2 places
# 28 single (/O2 /Oy- /GS 25, /O2 /Oy- /GS- 22, /O2 /GS 13, /O2 /GS- 11); many template functions are identical twins.
$lb = "$S\dl_luabind-0.9.1\luabind-0.9.1"
$lbf = @(Get-ChildItem "$lb\src\*.cpp" | ForEach-Object FullName)
"luabind:  " + (Match (Build "luabind" $lb @("/O2", "/Oy-", "/GS", "/arch:SSE2", "/EHsc", "/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/DLUABIND_BUILDING", "/wd4251", "/wd4996", "/I$lb", "/I$S\dl_boost-1.42.0\boost_1_42_0", "/I$S\dl_lua-5.1.4\lua-5.1.4\src") $lbf))

# >>> boost
# Boost 1.42.0 compiled libraries system, thread (win32), regex, date_time (added 2026-11-15; reviewer's library-
# identification guidance 2026-11-14 sections 4-5; LIBRARY_LEDGER.json entry boost). The exe's RTTI names
# boost::system::error_category / system_error, boost::thread_* exceptions, boost::regex_error / re_detail and
# boost::gregorian::bad_* (next_batch\boost_census.py); its assert paths name ExternalLibraries\boost-1.42.0\include,
# i.e. prebuilt libraries. Flags = Boost.Build (bjam) release defaults for msvc, link=static runtime-link=static
# threading=multi, read from the 1.42.0 tree: tools\build\v2\tools\msvc.jam lines 930, 207, 208, 1142, 1153, 1155, 1160,
# 1168, 1173; builtin.jam line 384; Jamroot line 182 (BOOST_ALL_NO_LIB=1); per-library defines and file lists from
# libs\<lib>\build\Jamfile.v2. No /Gy (bjam does not set it). Measured 2026-11-15 (next_batch\boost_tu_build.ps1,
# boost_A_build.ps1, boost_tu_analyse.py): these flags place the libraries' own code (e.g. this_thread::interruptible_wait,
# re_detail::mem_block_cache::get); our usual Funcom flags (/O2 /Oy- /GS /arch:SSE2 /EHsc /Gy) place almost none of it.
$bo = "$OUT\boost"; $bB = "$S\dl_boost-1.42.0\boost_1_42_0"
$bA = @("/Zm800", "/nologo", "/c", "/Zc:forScope", "/Zc:wchar_t", "/wd4675", "/O2", "/Ob2", "/W3", "/GR", "/EHs", "/MT", "/DNDEBUG", "/DBOOST_ALL_NO_LIB=1")
foreach ($bl in @(
  @{ name = "system"; dir = "libs\system\src"; defs = @("/DBOOST_SYSTEM_STATIC_LINK=1"); files = @("error_code.cpp") },
  @{ name = "thread"; dir = "libs\thread\src\win32"; defs = @("/DBOOST_THREAD_BUILD_LIB=1"); files = @("thread.cpp", "tss_dll.cpp", "tss_pe.cpp") },
  @{ name = "regex"; dir = "libs\regex\src"; defs = @(); files = @("c_regex_traits.cpp", "cpp_regex_traits.cpp", "cregex.cpp", "fileiter.cpp",
     "icu.cpp", "instances.cpp", "posix_api.cpp", "regex.cpp", "regex_debug.cpp", "regex_raw_buffer.cpp", "regex_traits_defaults.cpp",
     "static_mutex.cpp", "w32_regex_traits.cpp", "wc_regex_traits.cpp", "wide_posix_api.cpp", "winstances.cpp", "usinstances.cpp") },
  @{ name = "date_time"; dir = "libs\date_time\src\gregorian"; defs = @("/DBOOST_DATE_TIME_STATIC_LINK", "/DDATE_TIME_INLINE");
     files = @("greg_month.cpp", "greg_weekday.cpp", "date_generators.cpp") })) {
  $blo = "$bo\$($bl.name)"; New-Item -ItemType Directory -Force $blo | Out-Null; Remove-Item "$blo\*.obj" -ErrorAction SilentlyContinue
  Push-Location "$bB\$($bl.dir)"
  & cl.exe @bA @($bl.defs) "/I$bB" "/Fo$blo\" @($bl.files) 2>&1 | Where-Object { $_ -match ": (fatal )?error" }
  Pop-Location
}
$bobjs = @(Get-ChildItem $bo -Recurse -Filter *.obj | ForEach-Object FullName)
"boost:    " + (& $PY -I "$TOOLS\libmatch.py" --out "$bo\match.json" @bobjs 2>&1 | Select-Object -Last 1)
# <<< boost

# SOP Rev 1.31 reference builds (NOT merged into libmatch_candidates.tsv; byte-match names keep coming from the builds
# above). Their match.json files are kept for the record.
# - DXUT11 (same SDK extract, Samples\C++\DXUT11: the D3D11 tree the game's copy derives from; LIBRARY_MATCH.md):
#   compiled vtables for Rev 1.23 and a reference for the Rev 1.31 BSim screen. The DXUT flags. DXUTguiIME.cpp and
#   SDKsound.cpp are left out: the SDK's DXUT11 tree lacks their headers (DXUTguiIME.h, SDKwavefile.h). Measured
#   2026-11-12: 31 single places, 28 of them the same address and symbol as the dxut build above, none conflicting.
$d11 = "$dx\Samples\C++\DXUT11"
$d11f = @(Get-ChildItem "$d11\Core\*.cpp", "$d11\Optional\*.cpp" | Where-Object { $_.Name -notin @("DXUTguiIME.cpp", "SDKsound.cpp") } | ForEach-Object FullName)
"dxut11:   " + (Match (Build "dxut11" $d11 @("/O2", "/Oy-", "/GS", "/arch:SSE2", "/EHsc", "/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/DUNICODE", "/D_UNICODE", "/I$d11\Core", "/I$d11\Optional", "/I$dx\Include") $d11f))
# - luabind 0.9.1 with asserts on (the luabind flags without /DNDEBUG): the game's luabind calls _wassert with luabind's
#   own file and line, so the Rev 1.31 assert-line Identity anchor reads these objects.
"luabind_assert: " + (Match (Build "luabind_assert" $lb @("/O2", "/Oy-", "/GS", "/arch:SSE2", "/EHsc", "/DWIN32", "/D_WINDOWS", "/DLUABIND_BUILDING", "/wd4251", "/wd4996", "/I$lb", "/I$S\dl_boost-1.42.0\boost_1_42_0", "/I$S\dl_lua-5.1.4\lua-5.1.4\src") $lbf))

# protobuf 2.4.0a built with VC++ 2010 RTM (16.00.30319.01) (added 2026-11-14; LIBRARY_LEDGER.json, protobuf_runtime
# hypothesis; LIBRARY_MATCH.md "Write-ups"): the same sources and flags as the protobuf block above, compiled with the RTM
# compiler and its own headers. Measured 2026-11-14: 1,689 single places vs 1,687 with SP1 (gains DescriptorPool::Tables::
# Rollback and a Descriptor::DebugString overload, whose inlined std::vector code differs between RTM and SP1), 0 lost,
# 0 moved. A separate library build (SOP Rev 1.10: uniqueness per build); the SP1 build above stays the evidence of the
# names committed from it.
$rtm = "C:\Tools\vc2010\VS10_RTM"; $keep = @($env:PATH, $env:INCLUDE, $env:LIB)
$env:PATH = "$rtm\VC\bin;$rtm\Common7\IDE;C:\Tools\vc2010\SDK71\Bin;" + $keep[0]
$env:INCLUDE = "$rtm\VC\include;C:\Tools\vc2010\SDK71\Include;C:\Tools\vc2010\shim"; $env:LIB = "$rtm\VC\lib;C:\Tools\vc2010\SDK71\Lib"
"protobuf_rtm: " + (Match (Build "protobuf_rtm" "$pb\vsprojects" @("/O2", "/Oy-", "/GS", "/EHsc", "/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/wd4244", "/wd4267", "/wd4018", "/wd4355", "/wd4800", "/wd4251", "/wd4996", "/wd4146", "/wd4305", "/I$pb\src", "/I$pb\vsprojects", "/I$z") $pf))
$env:PATH, $env:INCLUDE, $env:LIB = $keep

# MSVC runtime as shipped
$o = "$OUT\msvc_crt"; New-Item -ItemType Directory -Force $o | Out-Null
"crt:      " + (& $PY -I "$TOOLS\libmatch.py" --out "$o\match.json" C:\Tools\vc2010\VS10\VC\lib\libcmt.lib C:\Tools\vc2010\VS10\VC\lib\libcpmt.lib 2>&1 | Select-Object -Last 1)

& $PY -I "$TOOLS\libmatch_merge.py" --out "$TOOLS\ghidra\libmatch_candidates.tsv" "msvc_crt_2010sp1=$OUT\msvc_crt\match.json" `
  "zlib_1.2.5=$OUT\zlib\match.json" "libjpeg_6b=$OUT\jpeg\match.json" "lua_5.1.4=$OUT\lua\match.json" `
  "curl_7.19.7=$OUT\curl\match.json" "protobuf_2.4.0a=$OUT\protobuf\match.json" "protobuf_2.4.0a_rtm=$OUT\protobuf_rtm\match.json" "expat_2.0.1=$OUT\expat\match.json" `
  "tinyxml_2.6.2=$OUT\tinyxml\match.json" "nvtt_2.0.8=$OUT\nvtt\match.json" `
  "dxut_jun2010=$OUT\dxut\match.json" "luabind_0.9.1=$OUT\luabind\match.json" "boost_1.42.0=$OUT\boost\match.json" `
  "libjpeg_6b_scaleform=$S\build\vc8_jpeg_O2_Ob1_GS\match.json" "libpng_1.2.32=$S\build\vc8_png_plain_O2_GS-\match.json"   # VC++ 2005 builds: tools\libbuild_vc8.ps1 (needs the user's approval to run)
