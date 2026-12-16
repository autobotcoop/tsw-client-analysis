# VC++ 2005 SP1 batch (for one user approval): build libpng (likely VC++ 2005: 15 VS2005 C objects in the Rich header)
# and, for comparison, Scaleform's libjpeg copy and expat, with cl 14.00.50727.762 (C:\Tools\vc2005, extracted from the
# Microsoft-signed cabinets of the Windows SDK Update for Windows Vista) and byte-match them with tools\libmatch.py.
# Read-only towards the exe, the Ghidra project and the repo; writes only C:\Tools\libsrc\build\vc8_*.
$vc = "C:\Tools\vc2005\SOURCEDIR\Microsoft SDKs\Windows\v6.0\VC"
$env:PATH = "$vc\Bin;" + $env:PATH
$env:INCLUDE = "$vc\Include;C:\Tools\vc2010\SDK71\Include"; $env:LIB = "$vc\Lib;C:\Tools\vc2010\SDK71\Lib"
$PY = "C:\TSW_Analysis\ghidra_work\tools\.venv\Scripts\python.exe"; $LM = "C:\TSW_Analysis\ghidra_work\tools\libmatch.py"
$S = "C:\Tools\libsrc"
function BM([string]$name, [string]$dir, [string[]]$srcs, [string[]]$extra) {
  $o = "$S\build\vc8_$name"; New-Item -ItemType Directory -Force $o | Out-Null; Remove-Item "$o\*.obj" -ErrorAction SilentlyContinue
  Push-Location $dir; & cl.exe /nologo /c /W0 /MT /Gy $extra "/Fo$o\" $srcs 2>&1 | Where-Object { $_ -match ": (fatal )?error" } | Select-Object -First 2; Pop-Location
  $objs = @(Get-ChildItem $o -Filter *.obj | ForEach-Object FullName)
  if (-not $objs) { "{0,-34} no objects" -f $name; return }
  $r = & $PY -I $LM --out "$o\match.json" $objs 2>&1
  $by = & $PY -I -c "import json,sys,collections; d=json.load(open(sys.argv[1])); print(dict(collections.Counter(('lo' if int(p['va'],16)<0x1500000 else 'hi') for p in d['patterns'] if p['status']=='unique')), d.get('absent_by_kind'))" "$o\match.json"
  "{0,-34} {1} | unique by region {2}" -f $name, (($r | Select-String "search done").Line -replace "search done in \d+ s: ", ""), $by
}
$flagsets = [ordered]@{ "O2_GS-" = @("/O2", "/GS-"); "O2_GS" = @("/O2", "/GS"); "O2_Oy-_GS" = @("/O2", "/Oy-", "/GS"); "O2_Ob1_GS-" = @("/O2", "/Ob1", "/GS-"); "O2_Ob1_GS" = @("/O2", "/Ob1", "/GS"); "Ox_GS-" = @("/Ox", "/GS-") }
# libjpeg 6b (Scaleform's copy at 0x13-0x14xxxxx is the 'lo' region)
$j = "$S\dl_jpeg-6b\jpeg-6b"; if (-not (Test-Path "$j\jconfig.h")) { Copy-Item "$j\jconfig.vc" "$j\jconfig.h" }
$jf = "jcomapi jutils jerror jmemmgr jmemnobs jdapimin jdapistd jdtrans jdatasrc jdmaster jdinput jdmarker jdhuff jdphuff jdmainct jdcoefct jdpostct jddctmgr jidctfst jidctflt jidctint jidctred jdsample jdcolor jquant1 jquant2 jdmerge" -split " " | ForEach-Object { "$_.c" }
foreach ($k in $flagsets.Keys) { BM "jpeg_$k" $j $jf $flagsets[$k] }
# expat (Scaleform's copy at 0x13f7xxx)
foreach ($v in "2.0.1", "2.1.0") {
  $lib = (Get-ChildItem "$S\dl_expat-$v" -Directory | Select-Object -First 1).FullName + "\lib"
  foreach ($k in $flagsets.Keys) { BM "expat$($v.Replace('.',''))_$k" $lib @("xmlparse.c", "xmlrole.c", "xmltok.c") ($flagsets[$k] + @("/DWIN32", "/DNDEBUG", "/D_WINDOWS", "/DCOMPILED_FROM_DSP", "/DXML_STATIC")) }
}
# libpng 1.2.32 with zlib 1.2.3 headers (copy at 0x14d5xxx-0x14e1xxx)
$p = "$S\dl_libpng-1.2.32\libpng-1.2.32"; $z = "$S\dl_zlib-1.2.3\zlib-1.2.3"
$pf = "png pngerror pngget pngmem pngpread pngread pngrio pngrtran pngrutil pngset pngtrans pngwio pngwrite pngwtran pngwutil" -split " " | ForEach-Object { "$_.c" }
foreach ($dk in "plain", "nommx") { foreach ($k in $flagsets.Keys) {
  $d = @("/DWIN32", "/DNDEBUG", "/D_CRT_SECURE_NO_WARNINGS", "/I$z"); if ($dk -eq "nommx") { $d += "/DPNG_NO_MMX_CODE" }
  BM "png_${dk}_$k" $p $pf ($flagsets[$k] + $d)
} }

