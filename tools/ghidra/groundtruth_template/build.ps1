# Ground truth for deleting destructors of template classes: VC++ 2010 SP1, game-like flags, as
# ..\groundtruth_icf\build.ps1 does it: plain and /GL + /LTCG, each linked with and without folding,
# each with a map file. Outputs plain\ and ltcg\ (not tracked).
$ErrorActionPreference = "Stop"
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
Push-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)
try {
  foreach ($configuration in "plain", "ltcg") {
    New-Item -ItemType Directory -Force $configuration | Out-Null
    $compile = @("/nologo", "/c", "/O2", "/Oy-", "/GS", "/EHsc", "/MT", "/arch:SSE2", "/GR", "/W3")
    $link = @("/nologo", "/SUBSYSTEM:CONSOLE", "/DYNAMICBASE", "/FIXED:NO", "/OPT:REF", "/VERBOSE:ICF")
    if ($configuration -eq "ltcg") { $compile += "/GL"; $link += "/LTCG" }
    & cl.exe @compile "/Fo$configuration\gt_t.obj" gt_t.cpp
    if ($LASTEXITCODE) { throw "compiler: $LASTEXITCODE" }
    foreach ($folding in "NOICF", "ICF") {
      $name = "$configuration\gt_$($folding.ToLower())"
      & link.exe @link "/OPT:$folding" "/MAP:$name.map" "/OUT:$name.exe" "$configuration\gt_t.obj" 2>&1 |
        Set-Content -Encoding utf8 "$name.link.log"
      if ($LASTEXITCODE) { Get-Content "$name.link.log"; throw "linker: $LASTEXITCODE" }
      "built $name.exe; output " + (& ".\$name.exe")
    }
  }
} finally { Pop-Location }
