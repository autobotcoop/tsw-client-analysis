<#
.SYNOPSIS
BinDiff pilot (read-only screen, HISTORY.md line 2094): BinExport of TSW from a COPY of the
Ghidra project, under the 20 GB memwatch wrapper. Never opens the live project for writing.

.DESCRIPTION
1. Stops if a Ghidra process runs or the live project holds a lock file.
2. Copies ghidra_project\TSW.gpr and TSW.rep to <OutDir>\project (the live project is only read).
3. Runs headless Ghidra 12.2 on the copy: -process TheSecretWorldDX11.exe -noanalysis -readOnly,
   post-script BinExport.java (option "Prepend Namespace to Function Names"), heap 12 GB, inside
   tools\ghidra\memwatch.py --limit-gb 20.
4. Writes <OutDir>\manifest.json: UTC start and end, the exe's SHA-256, the live TSW.rep's last
   write time, file count and byte total of the copy, Ghidra version, the BinExport extension's
   version, export option, export SHA-256 and size, whether the log says "Export successful",
   and memwatch's exit code (the headless run's own, or 97 when the memory limit stopped it).
Output fixed before the first run: <OutDir>\TheSecretWorldDX11.BinExport, headless.log,
manifest.json; memwatch writes its own Ledger file. No other file is written.

.PARAMETER OutDir
New folder for the copy and the outputs; must not exist. Default:
C:\TSW_Analysis\ref_bindiff\tsw_export_<UTC>.
#>
[CmdletBinding()]
param(
    [string]$OutDir = ("C:\TSW_Analysis\ref_bindiff\tsw_export_" +
        (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ"))
)
$ErrorActionPreference = "Stop"

$workRoot = "C:\TSW_Analysis\ghidra_work"
$liveProject = Join-Path $workRoot "ghidra_project"
$exePath = Join-Path $workRoot "TheSecretWorldDX11.exe"
$ghidraHome = Join-Path $env:USERPROFILE "scoop\apps\ghidra\current"
$extensionProps = Join-Path $env:APPDATA "ghidra\ghidra_12.2_PUBLIC\Extensions\BinExport\extension.properties"
$exportOption = "Prepend Namespace to Function Names"
$startUtc = (Get-Date).ToUniversalTime().ToString("o")

$ghidraProcesses = Get-CimInstance Win32_Process -Filter "Name = 'java.exe' OR Name = 'javaw.exe'" |
    Where-Object { $_.CommandLine -match "ghidra" }
if ($ghidraProcesses) { throw "A Ghidra process is running; close Ghidra first." }
if (Get-ChildItem $liveProject -Recurse -Filter "*.lock*" -ErrorAction SilentlyContinue) {
    throw "The live project holds a lock file; close Ghidra first."
}
if (Test-Path $OutDir) { throw "OutDir exists already: $OutDir" }

$copyDir = Join-Path $OutDir "project"
New-Item -ItemType Directory -Path $copyDir | Out-Null
Copy-Item -Path (Join-Path $liveProject "TSW.gpr") -Destination $copyDir
Copy-Item -Path (Join-Path $liveProject "TSW.rep") -Destination $copyDir -Recurse
$copiedFiles = Get-ChildItem $copyDir -Recurse -File
$liveRepWrite = (Get-Item (Join-Path $liveProject "TSW.rep")).LastWriteTimeUtc.ToString("o")

$exportPath = Join-Path $OutDir "TheSecretWorldDX11.BinExport"
$headlessLog = Join-Path $OutDir "headless.log"
$env:JAVA_HOME = Join-Path $env:USERPROFILE "scoop\apps\temurin25-jdk\current"
$env:GHIDRA_HEADLESS_MAXMEM = "12G"
$python = Join-Path $workRoot "tools\.venv\Scripts\python.exe"
$memwatch = Join-Path $workRoot "tools\ghidra\memwatch.py"
$headless = Join-Path $ghidraHome "support\analyzeHeadless.bat"

& $python -I $memwatch --limit-gb 20 --label bindiff_tsw_export -- `
    $headless $copyDir TSW -process TheSecretWorldDX11.exe -noanalysis -readOnly `
    -postScript BinExport.java $exportPath $exportOption -log $headlessLog
$memwatchExit = $LASTEXITCODE

$exportItem = Get-Item $exportPath -ErrorAction SilentlyContinue
$ghidraVersion = (Select-String -Path (Join-Path $ghidraHome "Ghidra\application.properties") `
    -Pattern "^application.version=(.*)$").Matches[0].Groups[1].Value
$extensionVersion = (Select-String -Path $extensionProps -Pattern "^version=(.*)$").Matches[0].Groups[1].Value
$manifest = [ordered]@{
    purpose            = "BinDiff pilot set A, TSW side; read-only screen; not SOP evidence"
    start_utc          = $startUtc
    end_utc            = (Get-Date).ToUniversalTime().ToString("o")
    exe_sha256         = (Get-FileHash $exePath -Algorithm SHA256).Hash.ToLower()
    live_rep_last_write_utc = $liveRepWrite
    copy_file_count    = $copiedFiles.Count
    copy_byte_total    = ($copiedFiles | Measure-Object Length -Sum).Sum
    ghidra_version     = $ghidraVersion
    binexport_extension_version = $extensionVersion
    binexport_source_commit = "77c09ad0ab50765788fa8fb71da6b2fb1114ccb0"
    export_option      = $exportOption
    export_path        = $exportPath
    export_size        = if ($exportItem) { $exportItem.Length } else { $null }
    export_sha256      = if ($exportItem) { (Get-FileHash $exportPath -Algorithm SHA256).Hash.ToLower() } else { $null }
    export_successful  = [bool](Select-String -Path $headlessLog -Pattern "Export successful" -Quiet)
    memwatch_exit      = $memwatchExit
}
$manifest | ConvertTo-Json | Set-Content -Path (Join-Path $OutDir "manifest.json") -Encoding utf8
$manifest | ConvertTo-Json
