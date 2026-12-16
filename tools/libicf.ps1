# Linker fold maps (/VERBOSE:ICF) for the library builds the byte matcher reads (tools/libbuild.ps1, libbuild_vc8.ps1,
# libbuild_vc9.ps1, pbgen_build.ps1). Batch 1 of the folding review (2026-11-12). READ_ONLY with respect to the exe,
# the Ghidra project and the compiled objects: nothing is recompiled; the objects are linked as they are, after their
# SHA-256 is checked against the match.json that placed them (input_sha256), so the fold map belongs to exactly the
# objects that produced the committed library names.
#
#   powershell -File tools\libicf.ps1            (all builds; or -Only zlib,lua)
#
# Every build is linked with the VC++ 2010 SP1 linker, also the VC++ 2005 objects: the exe's PE header says linker 10.0,
# and identical-COMDAT folding happens at the game's final link, so the game's own linker is the one to ask.
# Link: /DLL /NOENTRY /OPT:NOREF /OPT:ICF /VERBOSE:ICF /FORCE:UNRESOLVED /FORCE:MULTIPLE.
#   - /OPT:NOREF: with /OPT:REF every unreferenced function is dropped before folding and nothing is reported (pilot:
#     a control link printed no folds under REF). NOREF keeps every COMDAT, so every pair of identical functions shows.
#   - /FORCE:UNRESOLVED: library objects call the game (Lua API for luabind, D3D for DXUT, ...); unresolved targets do
#     not stop the link.
#   - The objects are compiled with /Gy (function-level COMDATs), which ICF needs; /O2 implies it too.
# Positive/negative control: icfctl.c (two identical functions must fold; a different body and a body with the same
# bytes but different relocation targets must not) is linked into every build; a build whose log lacks the control fold,
# or shows a control non-fold folded, is reported FAILED.
# The MSVC runtime (libcmt.lib + libcpmt.lib) is linked with /INCLUDE of every public symbol (dumpbin /LINKERMEMBER:1),
# so all of it is present, not only the members the other objects pull in.
#
# Output (outside the repo): C:\Tools\libsrc\build\icf\<label>\{icf.log, link.map, link.txt}. Logs of the open-source
# libraries and the MSVC runtime are copied to tools\icf_logs\<label>.log (build output, not Funcom material); the logs
# of protobuf_generated (symbols from Funcom's .proto files) and of the combined link stay local.
# Format of a fold in the log (VC++ 2010 linker, observed in the pilot):
#       Selected symbol:
#           _twin_a from ctl.obj
#       Replaced symbol(s):
#           _twin_b from ctl.obj
# tools/ghidra/icf_folds.py parses the logs and checks the committed library names against them.
param([string[]]$Only)
$ErrorActionPreference = "Stop"
if ($Only) { $Only = @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ }) }   # -File passes "a,b" as one string
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
$S = "C:\Tools\libsrc\build"; $OUT = "$S\icf"; $REPO_LOGS = "C:\TSW_Analysis\ghidra_work\tools\icf_logs"
New-Item -ItemType Directory -Force $OUT, $REPO_LOGS | Out-Null

# label -> match.json (the builds of tools/ghidra/libgates.py LIBS and the Rev 1.31 reference builds); local = log stays local
$BUILDS = [ordered]@{
  "msvc_crt_2010sp1"          = @("$S\final\msvc_crt\match.json", $false)
  "zlib_1.2.5"                = @("$S\final\zlib\match.json", $false)
  "libjpeg_6b"                = @("$S\final\jpeg\match.json", $false)
  "lua_5.1.4"                 = @("$S\final\lua\match.json", $false)
  "curl_7.19.7"               = @("$S\final\curl\match.json", $false)
  "protobuf_2.4.0a"           = @("$S\final\protobuf\match.json", $false)
  "protobuf_generated_2.4.0a" = @("$S\pbgen\match.json", $true)
  "expat_2.0.1"               = @("$S\final\expat\match.json", $false)
  "tinyxml_2.6.2"             = @("$S\final\tinyxml\match.json", $false)
  "nvtt_2.0.8"                = @("$S\final\nvtt\match.json", $false)
  "dxut_jun2010"              = @("$S\final\dxut\match.json", $false)
  "luabind_0.9.1"             = @("$S\final\luabind\match.json", $false)
  "libjpeg_6b_scaleform"      = @("$S\vc8_jpeg_O2_Ob1_GS\match.json", $false)
  "libpng_1.2.32"             = @("$S\vc8_png_plain_O2_GS-\match.json", $false)
  "dxut11_jun2010"            = @("$S\final\dxut11\match.json", $false)
  "luabind_0.9.1_assert"      = @("$S\final\luabind_assert\match.json", $false)
}
# The combined link: every build merged into the byte-match candidates, as the game links them together (folds across
# libraries). Left out: the reference builds (they redefine the dxut / luabind symbols) and the Scaleform libjpeg copy
# (same symbol names as libjpeg_6b; with /FORCE:MULTIPLE one copy's COMDATs would silently replace the other's).
$COMBINED = @("msvc_crt_2010sp1", "zlib_1.2.5", "libjpeg_6b", "lua_5.1.4", "curl_7.19.7", "protobuf_2.4.0a",
              "protobuf_generated_2.4.0a", "expat_2.0.1", "tinyxml_2.6.2", "nvtt_2.0.8", "dxut_jun2010", "luabind_0.9.1",
              "libpng_1.2.32")

# control object
$ctl = "$OUT\_control"; New-Item -ItemType Directory -Force $ctl | Out-Null
@'
/* ICF control (tools/libicf.ps1): icfctl_twin_a / icfctl_twin_b have identical bytes and relocations (must fold);
   icfctl_diff_c differs (must not fold); icfctl_reloc_d / icfctl_reloc_e have identical bytes but different
   relocation targets (must not fold). */
static int icfctl_g1, icfctl_g2;
int icfctl_twin_a(int x) { return x * 7 + 3; }
int icfctl_twin_b(int x) { return x * 7 + 3; }
int icfctl_diff_c(int x) { return x * 9 + 3; }
int icfctl_reloc_d(void) { return icfctl_g1 + 1; }
int icfctl_reloc_e(void) { return icfctl_g2 + 1; }
void icfctl_touch(void) { icfctl_g1 = 1; icfctl_g2 = 2; }
'@ | Set-Content "$ctl\icfctl.c" -Encoding ascii
Push-Location $ctl; & cl.exe /nologo /c /W0 /MT /Gy /O2 icfctl.c 2>&1 | Where-Object { $_ -match "error" }; Pop-Location

function Inputs($label) {
  $mj = $BUILDS[$label][0]; $m = Get-Content $mj -Raw | ConvertFrom-Json; $dir = Split-Path $mj
  $files = @(); $bad = @()
  foreach ($x in $m.inputs) {
    if ($x -like "*.lib") { $f = "C:\Tools\vc2010\VS10\VC\lib\$x" }
    else { $f = @(Get-ChildItem $dir -Recurse -Filter $x | ForEach-Object FullName); if ($f.Count -ne 1) { $bad += "$x (found $($f.Count))"; continue }; $f = $f[0] }
    $want = $m.input_sha256.$x
    if ($want -and ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne $want.ToLower())) { $bad += "$x (sha256 differs from match.json)" }
    $files += $f
  }
  return @{ files = $files; bad = $bad }
}

function LinkIt($label, $files, [bool]$crtAll) {
  $o = "$OUT\$label"; New-Item -ItemType Directory -Force $o | Out-Null
  $rsp = @("/nologo", "/DLL", "/NOENTRY", "/OPT:NOREF", "/OPT:ICF", "/VERBOSE:ICF", "/FORCE:UNRESOLVED", "/FORCE:MULTIPLE",
           "/MAP:`"$o\link.map`"", "/OUT:`"$o\icf.dll`"", "`"$ctl\icfctl.obj`"") + ($files | ForEach-Object { "`"$_`"" })
  if ($crtAll) {
    foreach ($lib in "libcmt.lib", "libcpmt.lib") {
      $rsp += "`"C:\Tools\vc2010\VS10\VC\lib\$lib`""
      # first linker member: the symbol lines follow "<n> public symbols" (after one blank line) up to the next blank
      # line (dumpbin's section summary at the end has the same "<hex> <name>" shape)
      $in = $false; $n = 0; $syms = @()
      foreach ($ln in (& dumpbin.exe /nologo /LINKERMEMBER:1 "C:\Tools\vc2010\VS10\VC\lib\$lib")) {
        if ($ln -match '^\s+(\d+) public symbols') { $in = $true; $n = [int]$Matches[1]; continue }
        if ($in -and -not $ln.Trim()) { if ($syms.Count) { break } else { continue } }
        if ($in -and $ln -match '^\s+[0-9A-F]+\s+(\S+)$') { $syms += $Matches[1] }
      }
      if ($syms.Count -ne $n) { throw "$lib : read $($syms.Count) public symbols, dumpbin says $n" }
      $rsp += ($syms | ForEach-Object { "/INCLUDE:$_" })
    }
  }
  $rsp | Set-Content "$o\link.rsp" -Encoding ascii
  & link.exe "@$o\link.rsp" > "$o\icf.log" 2>&1
  $code = $LASTEXITCODE
  $log = Get-Content "$o\icf.log"
  $txt = $log -join "`n"
  $ok = ($txt -match "Selected symbol:\s+_icfctl_twin_[ab] from icfctl\.obj\s+Replaced symbol\(s\):\s+_icfctl_twin_[ab] from icfctl\.obj") -and
        ($txt -notmatch "_icfctl_(diff_c|reloc_d|reloc_e) from")
  $folds = ($log | Where-Object { $_ -match "^\s+Selected symbol:" }).Count
  $fatal = ($log | Where-Object { $_ -match "fatal error" }) -join "; "
  $status = if ($fatal) { "FAILED (fatal: $fatal)" } elseif (-not $ok) { "FAILED (control)" } else { "ok" }
  "label=$label link_exit=$code folds=$folds control=$ok status=$status inputs=$($files.Count)" | Set-Content "$o\link.txt" -Encoding ascii
  return "{0,-27} {1,-6} fold groups {2,5}  inputs {3,4}  link exit {4}" -f $label, $status, $folds, $files.Count, $code
}

foreach ($label in $BUILDS.Keys) {
  if ($Only -and $label -notin $Only) { continue }
  $in = Inputs $label
  if ($in.bad) { "{0,-27} REFUSED: {1}" -f $label, ($in.bad -join "; "); continue }
  $isCrt = $label -eq "msvc_crt_2010sp1"
  LinkIt $label ($(if ($isCrt) { @() } else { $in.files })) $isCrt
  if (-not $BUILDS[$label][1]) { Copy-Item "$OUT\$label\icf.log" "$REPO_LOGS\$label.log" -Force }
}
if (-not $Only -or "combined" -in $Only) {
  $all = @(); $refused = @()
  foreach ($label in $COMBINED) {
    if ($label -eq "msvc_crt_2010sp1") { continue }
    $in = Inputs $label; if ($in.bad) { $refused += $label } else { $all += $in.files }
  }
  if ($refused) { "combined                    REFUSED: inputs changed in $($refused -join ', ')" }
  else { LinkIt "combined" $all $true }   # stays local (contains protobuf_generated)
}
# combined_ref: the same link with the Rev 1.31 reference builds in place of the builds they shadow (dxut11 for dxut,
# luabind with asserts for luabind), so folds between a reference build and the other libraries show too (the Rev 1.28
# re-check of 2026-11-12 found two such folds: protobuf allocators vs luabind_assert).
if (-not $Only -or "combined_ref" -in $Only) {
  $swap = @{ "dxut_jun2010" = "dxut11_jun2010"; "luabind_0.9.1" = "luabind_0.9.1_assert" }
  $all = @(); $refused = @()
  foreach ($label in $COMBINED) {
    if ($label -eq "msvc_crt_2010sp1") { continue }
    $l2 = if ($swap.Contains($label)) { $swap[$label] } else { $label }
    $in = Inputs $l2; if ($in.bad) { $refused += $l2 } else { $all += $in.files }
  }
  if ($refused) { "combined_ref                REFUSED: inputs changed in $($refused -join ', ')" }
  else { LinkIt "combined_ref" $all $true }   # stays local (contains protobuf_generated)
}
