# Build a generated ground-truth program (gen.py output in <dir>) as build.ps1 does: plain and /GL+/LTCG, each linked
# /OPT:NOICF and /OPT:ICF with a map. gen_a.cpp with /GR, gen_b.cpp with /GR-. Outputs <dir>\plain and <dir>\ltcg.
param([Parameter(Mandatory = $true)][string]$Dir)
$ErrorActionPreference = "Stop"
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
Push-Location $Dir
try {
  foreach ($cfg in @(@("plain", ""), @("ltcg", "/GL"))) {
    $n = $cfg[0]; $gl = $cfg[1]
    New-Item -ItemType Directory -Force $n | Out-Null
    $common = @("/nologo", "/c", "/O2", "/Oy-", "/GS", "/EHsc", "/MT", "/arch:SSE2", "/bigobj")
    if ($gl) { $common += $gl }
    & cl.exe @common /GR "/Fo$n\gen_a.obj" gen_a.cpp 2>&1 | Where-Object { $_ -match "error|warning C4" }
    & cl.exe @common /GR- "/Fo$n\gen_b.obj" gen_b.cpp 2>&1 | Where-Object { $_ -match "error|warning C4" }
    foreach ($v in @("NOICF", "ICF")) {
      $o = "$n\gt_$($v.ToLower())"
      $lt = @(); if ($gl) { $lt = @("/LTCG") }
      $out = & link.exe /nologo /SUBSYSTEM:CONSOLE /DYNAMICBASE /FIXED:NO /OPT:REF "/OPT:$v" /VERBOSE:ICF @lt "/MAP:$o.map" "/OUT:$o.exe" "$n\gen_a.obj" "$n\gen_b.obj" 2>&1
      $out | Set-Content -Encoding utf8 "$o.link.log"
      $out | Where-Object { $_ -match "error|warning" }
      "built $o.exe: " + (Test-Path "$o.exe") + "; output " + (& ".\$o.exe")
    }
  }
} finally { Pop-Location }
