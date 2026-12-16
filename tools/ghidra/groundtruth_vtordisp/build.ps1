# Ground-truth test build: VC++ 2010 SP1, the game libraries' flags plus /GR (RTTI), linked twice with a map:
# /OPT:REF,NOICF (every thunk keeps its own symbol) and /OPT:REF,ICF (as the game: identical code folded).
$ErrorActionPreference = "Stop"
. C:\Tools\vc2010\vcvars2010.ps1 | Out-Null
$d = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $d
& cl.exe /nologo /c /O2 /Oy- /GS /GR /EHsc /MT gt.cpp 2>&1 | Where-Object { $_ -match "error|warning C4" }
foreach ($v in @(@("noicf", "/OPT:REF", "/OPT:NOICF"), @("icf", "/OPT:REF", "/OPT:ICF"))) {
  & link.exe /nologo /SUBSYSTEM:CONSOLE $v[1] $v[2] "/MAP:gt_$($v[0]).map" "/OUT:gt_$($v[0]).exe" gt.obj 2>&1 | Where-Object { $_ -match "error|warning" }
  "built gt_$($v[0]).exe: " + (Test-Path "gt_$($v[0]).exe") + "; output " + (& ".\gt_$($v[0]).exe")
}
"vtordisp thunk symbols in the map (noicf): " + (Select-String -Path gt_noicf.map -Pattern '\$4' | Measure-Object).Count
Pop-Location
