# Linker fold maps (/VERBOSE:ICF) for the library builds the byte matcher reads (tools/libbuild.ps1, libbuild_vc8.ps1,
# libbuild_vc9.ps1, pbgen_build.ps1). Batch 1 of the folding review (2026-11-12). READ_ONLY with respect to the exe,
# the Ghidra project and the compiled objects: nothing is recompiled; the objects are linked as they are, after their
# SHA-256 is checked against the match.json that placed them (input_sha256), so the fold map belongs to exactly the
# objects that produced the committed library names.
#
#   pwsh -File tools\libicf.ps1            (all builds; or -Only zlib_1.2.5,lua_5.1.4)
#   -Out <folder>: the logs go there and not to build\icf, and nothing is copied to tools\icf_logs; the folder must hold
#   _control\icfctl.obj. -Linker <path>: another linker is refused unless it is the same file (SHA-256).
#   -Plan (with -Out): writes link.rsp of every link and stops there; no manifest, no link.txt. No program is started,
#   neither the linker nor dumpbin, so link.rsp of a link with the whole runtime holds no /INCLUDE line.
#
# Every build is linked with the VC++ 2010 SP1 linker, also the VC++ 2005 objects: the exe's PE header says linker 10.0,
# and identical-COMDAT folding happens at the game's final link, so the game's own linker is the one to ask.
# Link: /DLL /NOENTRY /OPT:NOREF /OPT:ICF /VERBOSE:ICF /VERBOSE /FORCE:UNRESOLVED /FORCE:MULTIPLE.
#   - /VERBOSE (general progress output, SOP Rev 1.43): the linker reports each archive member it loads; the manifest
#     key `resolved` holds one row for each report (Get-ResolvedRecord). /VERBOSE:LIB names no member and is not given.
#   - /OPT:NOREF: with /OPT:REF every unreferenced function is dropped before folding and nothing is reported (pilot:
#     a control link printed no folds under REF). NOREF keeps every COMDAT, so every pair of identical functions shows.
#   - /FORCE:UNRESOLVED: library objects call the game (Lua API for luabind, D3D for DXUT, ...); unresolved targets do
#     not stop the link.
#   - The objects are compiled with /Gy (function-level COMDATs), which ICF needs; /O2 implies it too.
# Positive/negative control: icfctl.c (two identical functions must fold; a different body and a body with the same
# bytes but different relocation targets must not) is linked into every build; a build whose log lacks the control fold,
# or shows a control non-fold folded, is reported FAILED. The control object is the saved one (<out>\_control\icfctl.obj,
# compiled 2026-11-12, cl /nologo /c /W0 /MT /Gy /O2); it and the linker must have the SHA-256 below, else nothing is
# linked (reviewer's ruling on r553, HISTORY.md line 2439). No compiler is started. Source of the control object:
#   static int icfctl_g1, icfctl_g2;
#   int icfctl_twin_a(int x) { return x * 7 + 3; }          int icfctl_twin_b(int x) { return x * 7 + 3; }   (must fold)
#   int icfctl_diff_c(int x) { return x * 9 + 3; }          (must not fold)
#   int icfctl_reloc_d(void) { return icfctl_g1 + 1; }      int icfctl_reloc_e(void) { return icfctl_g2 + 1; } (must not)
#   void icfctl_touch(void) { icfctl_g1 = 1; icfctl_g2 = 2; }
# The MSVC runtime (libcmt.lib + libcpmt.lib) is linked with /INCLUDE of every public symbol (dumpbin /LINKERMEMBER:1),
# so all of it is present, not only the members the other objects pull in.
#
# Output (outside the repo): C:\Tools\libsrc\build\icf\<label>\{icf.log, link.map, link.rsp, link.txt,
# manifest.json}; the manifest names this tool, the linker, the options, every input and library file with its SHA-256
# and the hashes of the results; the gates use no log without it (tools/ghidra/icf_folds.py). Logs of the open-source
# libraries and the MSVC runtime are copied to tools\icf_logs\<label>.log (build output, not Funcom material); the logs
# of protobuf_generated (symbols from Funcom's .proto files), of the combined links, of Boost, of protobuf RTM and of
# TBB stay local.
# Format of a fold in the log (VC++ 2010 linker, observed in the pilot):
#       Selected symbol:
#           _twin_a from ctl.obj
#       Replaced symbol(s):
#           _twin_b from ctl.obj
# tools/ghidra/icf_folds.py parses the logs and checks the committed library names against them.
param([string[]]$Only, [string]$Out, [string]$Linker = "C:\Tools\vc2010\VS10\VC\bin\link.exe", [switch]$Plan)
$ErrorActionPreference = "Stop"
if ($Plan -and -not $Out) { throw "-Plan needs -Out" }
if ($Only) { $Only = @($Only | ForEach-Object { $_ -split "," } | Where-Object { $_ }) }   # -File passes "a,b" as one string
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
$S = "C:\Tools\libsrc\build"; $REPO_LOGS = "C:\TSW_Analysis\ghidra_work\tools\icf_logs"
$CONTROL_SHA256 = "e4ad5e49f121c5e953533d2391501f5ba4459d414d2b9df0c40896eb295c021e"   # the same two strings stand in
$LINKER_SHA256 = "3378e5852bebe3817a49cbf1bb722d3bf846b45bc4fe63863da9f7a69b1f80bb"    # tools/ghidra/icf_folds.py
$toRepo = -not $Out
if (-not $Out) { $Out = "$S\icf" }
New-Item -ItemType Directory -Force $Out | Out-Null
if ($toRepo) { New-Item -ItemType Directory -Force $REPO_LOGS | Out-Null }
$Out = (Resolve-Path -LiteralPath $Out).ProviderPath
function Get-Sha256($path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() }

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
  "boost_1.42.0"              = @("$S\final\boost\match.json", $true)          # own link, joint links A, B and C
  "protobuf_2.4.0a_rtm"       = @("$S\final\protobuf_rtm\match.json", $true)   # own link, joint link C
  "tbb_3.0u8"                 = @("$S\tbb30u8\Oy-\match.json", $true)          # own link only
}
# Joint link A (SOP Rev 1.42, Ground 2, "Links"), folder combined: these builds in this order, then the runtime, so
# that folds across libraries show. Joint links B and C are A with other builds in the places of some (below). The
# Scaleform libjpeg copy stands in no joint link (same symbol names as libjpeg_6b; with /FORCE:MULTIPLE one copy's
# COMDATs would silently replace the other's).
$COMBINED = @("msvc_crt_2010sp1", "zlib_1.2.5", "libjpeg_6b", "lua_5.1.4", "curl_7.19.7", "protobuf_2.4.0a",
              "protobuf_generated_2.4.0a", "expat_2.0.1", "tinyxml_2.6.2", "nvtt_2.0.8", "dxut_jun2010", "luabind_0.9.1",
              "libpng_1.2.32", "boost_1.42.0")

# the saved control object and the linker are checked before any link
$ctl = "$Out\_control"; $controlObject = "$ctl\icfctl.obj"
if (-not (Test-Path -LiteralPath $controlObject)) { throw "control object $controlObject is missing (wanted sha256 $CONTROL_SHA256)" }
$found = Get-Sha256 $controlObject
if ($found -ne $CONTROL_SHA256) { throw "control object $controlObject has sha256 $found, wanted $CONTROL_SHA256" }
$linkerHash = Get-Sha256 $Linker
if ($linkerHash -ne $LINKER_SHA256) { throw "linker $Linker has sha256 $linkerHash, wanted $LINKER_SHA256" }
$DUMPBIN = "C:\Tools\vc2010\VS10\VC\bin\dumpbin.exe"
# every library file the linker can find by name (folders of LIB); hashed once per run
$libraries = @(foreach ($folder in ($env:LIB -split ";" | Where-Object { $_ })) {
  Get-ChildItem -LiteralPath $folder -Filter *.lib -File | Sort-Object Name | ForEach-Object {
    [ordered]@{ folder = $folder; name = $_.Name; size = $_.Length; sha256 = Get-Sha256 $_.FullName } } })
$held = @{}   # input path -> the match file holds a hash for it

function Inputs($label) {
  $mj = $BUILDS[$label][0]; $m = Get-Content $mj -Raw | ConvertFrom-Json; $dir = Split-Path $mj
  $files = @(); $bad = @()
  foreach ($x in $m.inputs) {
    if ($x -like "*.lib") { $f = "C:\Tools\vc2010\VS10\VC\lib\$x" }
    else { $f = @(Get-ChildItem $dir -Recurse -Filter $x | ForEach-Object FullName); if ($f.Count -ne 1) { $bad += "$x (found $($f.Count))"; continue }; $f = $f[0] }
    $want = $m.input_sha256.$x
    if ($want -and ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne $want.ToLower())) { $bad += "$x (sha256 differs from match.json)" }
    $files += $f; $held[$f] = [bool]$want
  }
  return @{ files = $files; bad = $bad }
}

# The record of the archives and members of one link (SOP Rev 1.43, "Silent folds"): one row for each line
# "Loaded <archive name>(<member>)", bound to the block of the listing it stands in ("Searching <full path>:") and to
# the one "Found" line before it. Lines are numbered from 1 and end at each line feed. $inputRows and $libraryRows are
# those of the manifest. Returns the rows up to the first failure and the failure ("" where there is none).
function Get-ResolvedRecord($logPath, $inputRows, $libraryRows) {
  $wanted = @{}
  foreach ($row in $inputRows) { $wanted[$row.path.ToLowerInvariant()] = $row.sha256 }
  foreach ($row in $libraryRows) { $wanted[[IO.Path]::Combine($row.folder, $row.name).ToLowerInvariant()] = $row.sha256 }
  $rows = [Collections.Generic.List[object]]::new(); $failures = [Collections.Generic.List[object]]::new()
  $foundLines = [Collections.Generic.List[object]]::new()
  $pathOfName = @{}; $hashes = @{}; $listing = 0; $isListed = $false; $archive = $null; $searchingLine = 0; $number = 0
  foreach ($line in [IO.File]::ReadAllText($logPath).Split("`n")) {
    $number++; $text = $line.Trim()
    if ($text -ceq "Searching libraries") {
      if ($listing) { $failures.Add(@($listing, "listing not closed")) }
      $listing = $number; $isListed = $true; $archive = $null; $foundLines.Clear()
    } elseif ($text -ceq "Finished searching libraries") {
      $listing = 0; $archive = $null; $foundLines.Clear()
    } elseif ($text -cmatch '^Searching (.+):$') {
      $path = $Matches[1]; $name = [IO.Path]::GetFileName($path).ToLowerInvariant()
      if (-not $pathOfName.Contains($name)) { $pathOfName[$name] = $path.ToLowerInvariant() }
      elseif ($pathOfName[$name] -cne $path.ToLowerInvariant()) { $failures.Add(@($number, "two paths")) }
      if ($listing) { $archive = $path; $searchingLine = $number; $foundLines.Clear() }
    } elseif ($text.StartsWith("Found", [StringComparison]::Ordinal)) {
      $foundLines.Add(@($number, ($text -creplace '^Found ', '')))
    } elseif ($text -cmatch '^Loaded (.+?)\((.+)\)$') {
      $archiveName = $Matches[1]; $member = $Matches[2]; $reason = ""
      if ($null -eq $archive) { $reason = "outside a block" }
      elseif ([IO.Path]::GetFileName($archive).ToLowerInvariant() -cne $archiveName.ToLowerInvariant()) { $reason = "archive name" }
      elseif ($foundLines.Count -ne 1) { $reason = "found lines" }
      else {
        if (-not $hashes.Contains($archive)) {   # taken after the link, once for each archive
          $hashes[$archive] = if (Test-Path -LiteralPath $archive -PathType Leaf) { Get-Sha256 $archive } else { "" }
        }
        if (-not $hashes[$archive]) { $reason = "no file exists at $archive" }
        elseif ($wanted[$archive.ToLowerInvariant()] -cne $hashes[$archive]) { $reason = "the manifest does not hold the hash of $archive" }
      }
      if ($reason) { $failures.Add(@($number, $reason)) }
      else {
        $rows.Add([ordered]@{ archive = $archive; sha256 = $hashes[$archive]; archive_name = $archiveName; member = $member
          symbol = $foundLines[0][1]; searching_line = $searchingLine; found_line = $foundLines[0][0]; loaded_line = $number })
      }
      $foundLines.Clear()
    }
  }
  if (-not $isListed) { $failures.Add(@(0, "no line 'Searching libraries'")) }
  if ($listing) { $failures.Add(@($listing, "listing not closed")) }
  $first = $failures | Sort-Object { $_[0] } | Select-Object -First 1
  if ($null -eq $first) { return @{ rows = $rows.ToArray(); failure = "" } }
  return @{ rows = @($rows | Where-Object { $_.loaded_line -lt $first[0] }); failure = "line $($first[0]): $($first[1])" }
}

function LinkIt($label, $files, [bool]$crtAll) {
  $o = "$Out\$label"; New-Item -ItemType Directory -Force $o | Out-Null
  $rsp = @("/nologo", "/DLL", "/NOENTRY", "/OPT:NOREF", "/OPT:ICF", "/VERBOSE:ICF", "/VERBOSE", "/FORCE:UNRESOLVED", "/FORCE:MULTIPLE",
           "/MAP:`"$o\link.map`"", "/OUT:`"$o\icf.dll`"", "`"$controlObject`"") + @($files | Where-Object { $_ } | ForEach-Object { "`"$_`"" })
  if ($crtAll) {
    $crt = Inputs "msvc_crt_2010sp1"; if ($crt.bad) { throw "msvc_crt_2010sp1: $($crt.bad -join "; ")" }
    foreach ($lib in "libcmt.lib", "libcpmt.lib") {
      $rsp += "`"C:\Tools\vc2010\VS10\VC\lib\$lib`""
      if ($Plan) { continue }
      # first linker member: the symbol lines follow "<n> public symbols" (after one blank line) up to the next blank
      # line (dumpbin's section summary at the end has the same "<hex> <name>" shape)
      $in = $false; $n = 0; $syms = @()
      foreach ($ln in (& $DUMPBIN /nologo /LINKERMEMBER:1 "C:\Tools\vc2010\VS10\VC\lib\$lib")) {
        if ($ln -match '^\s+(\d+) public symbols') { $in = $true; $n = [int]$Matches[1]; continue }
        if ($in -and -not $ln.Trim()) { if ($syms.Count) { break } else { continue } }
        if ($in -and $ln -match '^\s+[0-9A-F]+\s+(\S+)$') { $syms += $Matches[1] }
      }
      if ($syms.Count -ne $n) { throw "$lib : read $($syms.Count) public symbols, dumpbin says $n" }
      $rsp += ($syms | ForEach-Object { "/INCLUDE:$_" })
    }
  }
  $rsp | Set-Content "$o\link.rsp" -Encoding ascii
  if ($Plan) { return "{0,-27} planned, not linked  inputs {1,4}" -f $label, $files.Count }
  & $Linker "@$o\link.rsp" > "$o\icf.log" 2>&1
  $code = $LASTEXITCODE
  $log = Get-Content "$o\icf.log"
  $txt = $log -join "`n"
  $ok = ($txt -match "Selected symbol:\s+_icfctl_twin_[ab] from icfctl\.obj\s+Replaced symbol\(s\):\s+_icfctl_twin_[ab] from icfctl\.obj") -and
        ($txt -notmatch "_icfctl_(diff_c|reloc_d|reloc_e) from")
  $folds = ($log | Where-Object { $_ -match "^\s+Selected symbol:" }).Count
  $fatal = ($log | Where-Object { $_ -match "fatal error" }) -join "; "
  $inputRows = @($rsp | Where-Object { $_.StartsWith("`"") } | ForEach-Object { $f = $_.Trim("`"")
    [ordered]@{ path = $f; sha256 = Get-Sha256 $f; hash_in_match_file = [bool]$held[$f] } })
  $record = Get-ResolvedRecord "$o\icf.log" $inputRows $libraries
  $status = if ($fatal) { "FAILED (fatal: $fatal)" } elseif (-not $ok) { "FAILED (control)" } elseif ($record.failure) { "FAILED (resolved)" } else { "ok" }
  "label=$label link_exit=$code folds=$folds control=$ok status=$status inputs=$($files.Count)" | Set-Content "$o\link.txt" -Encoding ascii
  $manifest = [ordered]@{
    producer = "tools/libicf.ps1"; producer_sha256 = Get-Sha256 $PSCommandPath
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'"); label = $label
    linker = [ordered]@{ path = $Linker; sha256 = Get-Sha256 $Linker }
    control = [ordered]@{ path = $controlObject; sha256 = Get-Sha256 $controlObject }
    options = @($rsp | Where-Object { -not $_.StartsWith("`"") })
    inputs = $inputRows
    LIB = $env:LIB; libraries = $libraries; resolved = @($record.rows)
    results = [ordered]@{ "icf.log" = Get-Sha256 "$o\icf.log"; "link.rsp" = Get-Sha256 "$o\link.rsp"
                          "link.map" = $(if (Test-Path -LiteralPath "$o\link.map") { Get-Sha256 "$o\link.map" }) }
    link_txt = (Get-Content "$o\link.txt" -Raw).Trim() }
  if ($record.failure) { $manifest.resolved_failure = $record.failure }
  [IO.File]::WriteAllText("$o\manifest.json", ($manifest | ConvertTo-Json -Depth 5) + "`n")
  return "{0,-27} {1,-6} fold groups {2,5}  inputs {3,4}  link exit {4}" -f $label, $status, $folds, $files.Count, $code
}

foreach ($label in $BUILDS.Keys) {
  if ($Only -and $label -notin $Only) { continue }
  $in = Inputs $label
  if ($in.bad) { "{0,-27} REFUSED: {1}" -f $label, ($in.bad -join "; "); continue }
  $isCrt = $label -eq "msvc_crt_2010sp1"
  LinkIt $label ($(if ($isCrt) { @() } else { $in.files })) $isCrt
  if ($toRepo -and -not $BUILDS[$label][1]) { Copy-Item "$Out\$label\icf.log" "$REPO_LOGS\$label.log" -Force }
}
# The joint links; all stay local (they hold protobuf_generated). combined_ref (B): the Rev 1.31 reference builds in
# place of the builds they shadow (dxut11 for dxut, luabind with asserts for luabind), so folds between a reference
# build and the other libraries show too (the Rev 1.28 re-check of 2026-11-12 found two such folds: protobuf
# allocators vs luabind_assert). combined_rtm (C): protobuf RTM in place of protobuf.
$SWAPS = [ordered]@{
  "combined"     = @{}
  "combined_ref" = @{ "dxut_jun2010" = "dxut11_jun2010"; "luabind_0.9.1" = "luabind_0.9.1_assert" }
  "combined_rtm" = @{ "protobuf_2.4.0a" = "protobuf_2.4.0a_rtm" }
}
foreach ($joint in $SWAPS.Keys) {
  if ($Only -and $joint -notin $Only) { continue }
  $swap = $SWAPS[$joint]; $all = @(); $refused = @()
  foreach ($label in $COMBINED) {
    if ($label -eq "msvc_crt_2010sp1") { continue }
    $l2 = if ($swap.Contains($label)) { $swap[$label] } else { $label }
    $in = Inputs $l2; if ($in.bad) { $refused += $l2 } else { $all += $in.files }
  }
  if ($refused) { "{0,-27} REFUSED: inputs changed in {1}" -f $joint, ($refused -join ", ") }
  else { LinkIt $joint $all $true }
}
