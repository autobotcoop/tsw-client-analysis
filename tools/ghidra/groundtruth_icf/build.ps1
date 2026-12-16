# Ground-truth build for the folding review, batch 3: VC++ 2010 SP1 (the exe's linker 10.0), game-like flags.
# Two configurations (plain /O2 and /GL + /LTCG, as the game's own code), each linked twice with a map:
#   /OPT:REF,NOICF  every function keeps its own body (answer key: symbol -> its own address)
#   /OPT:REF,ICF    identical code folded, as in the game (/VERBOSE:ICF log kept as a second answer key)
# gt_a.cpp is compiled with RTTI (/GR), gt_b.cpp without (/GR-: vtables without a Complete Object Locator).
$ErrorActionPreference = "Stop"
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
$d = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $d
try {
  foreach ($cfg in @(@("plain", ""), @("ltcg", "/GL"))) {
    $n = $cfg[0]; $gl = $cfg[1]
    New-Item -ItemType Directory -Force $n | Out-Null
    $common = @("/nologo", "/c", "/O2", "/Oy-", "/GS", "/EHsc", "/MT", "/arch:SSE2")
    if ($gl) { $common += $gl }
    & cl.exe @common /GR "/Fo$n\gt_a.obj" gt_a.cpp 2>&1 | Where-Object { $_ -match "error|warning C4" }
    & cl.exe @common /GR- "/Fo$n\gt_b.obj" gt_b.cpp 2>&1 | Where-Object { $_ -match "error|warning C4" }
    foreach ($v in @("NOICF", "ICF")) {
      $o = "$n\gt_$($v.ToLower())"
      $lt = @(); if ($gl) { $lt = @("/LTCG") }
      $out = & link.exe /nologo /SUBSYSTEM:CONSOLE /DYNAMICBASE /FIXED:NO /OPT:REF "/OPT:$v" /VERBOSE:ICF @lt "/MAP:$o.map" "/OUT:$o.exe" "$n\gt_a.obj" "$n\gt_b.obj" 2>&1
      $out | Set-Content -Encoding utf8 "$o.link.log"
      $out | Where-Object { $_ -match "error|warning" }
      "built $o.exe: " + (Test-Path "$o.exe") + "; output " + (& ".\$o.exe")
    }
  }
} finally { Pop-Location }
