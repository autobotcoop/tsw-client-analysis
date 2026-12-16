# Ground truth for the SOP Rev 1.37 DRAFT callee summaries: neg.cpp with VC++ 2010 SP1, plain (/O2 /Oy- /GS, as the
# game libraries) and link-time (/GL + /LTCG), each linked with /OPT:REF /OPT:NOICF and a map. Outputs are gitignored.
$ErrorActionPreference = "Stop"
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
$d = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $d
foreach ($v in @("plain", "ltcg")) {
  $cargs = @("/nologo", "/c", "/O2", "/Oy-", "/GS", "/EHsc", "/MT", "/Foneg_$v.obj", "neg.cpp")
  $largs = @("/nologo", "/SUBSYSTEM:CONSOLE", "/OPT:REF", "/OPT:NOICF", "/MAP:neg_$v.map", "/OUT:neg_$v.exe", "neg_$v.obj")
  if ($v -eq "ltcg") { $cargs = @("/GL") + $cargs; $largs = @("/LTCG") + $largs }
  & cl.exe @cargs 2>&1 | Where-Object { $_ -match "error|warning C4" }
  & link.exe @largs 2>&1 | Where-Object { $_ -match "error|warning" }
  "built neg_$v.exe: " + (Test-Path "neg_$v.exe") + "; output " + (& (Join-Path $d "neg_$v.exe"))
}
Pop-Location
