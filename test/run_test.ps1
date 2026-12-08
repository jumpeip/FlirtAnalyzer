# Headless test of the FLIRT analyzer. Installs dist\*.zip into a throwaway Ghidra settings dir
# (APPDATA/LOCALAPPDATA redirected under test\work) so your own Ghidra profile is untouched.
# usage: powershell -File test\run_test.ps1 -Exe <file> -Tag <name> [-Fidb <file.fidb>]
#          [-Selection BEST_MATCH|GREEDY|ALL] [-NoFlirt] [-OneShot: run FLIRT as a one-shot after analysis]
#          [-Sigs <.sig file or folder>: use only these instead of the bundled set] [-Ghidra <ghidra_12.2_PUBLIC dir>]
# -Ghidra defaults to $env:GHIDRA_INSTALL_DIR. Results: test\work\<Tag>.report.txt / .names.txt / .log
param([string]$Exe, [string]$Tag, [string]$Fidb = "", [string]$Selection = "GREEDY", [switch]$NoFlirt, [switch]$OneShot, [string]$Sigs = "",
      [string]$Ghidra = $env:GHIDRA_INSTALL_DIR)
$ErrorActionPreference = 'Continue'
if (-not $Ghidra) { throw "Set -Ghidra or GHIDRA_INSTALL_DIR" }
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'test\work'
$tmp = Join-Path $work 'tmp'; $proj = Join-Path $work 'proj'
New-Item -ItemType Directory -Force $tmp, $proj | Out-Null
$env:TMP = $tmp; $env:TEMP = $tmp
# fresh Ghidra profile per run: options set by an earlier run must not carry over
Remove-Item -Recurse -Force (Join-Path $work 'appdata') -ErrorAction SilentlyContinue
$env:APPDATA = Join-Path $work 'appdata\Roaming'; $env:LOCALAPPDATA = Join-Path $work 'appdata\Local'
$ext = Join-Path $env:APPDATA "ghidra\$(Split-Path -Leaf $Ghidra)\Extensions"
New-Item -ItemType Directory -Force $ext | Out-Null
if (Test-Path (Join-Path $ext 'FlirtAnalyzer')) { Remove-Item -Recurse -Force (Join-Path $ext 'FlirtAnalyzer') }
$zip = Get-ChildItem (Join-Path $root 'dist\*.zip') | Sort-Object LastWriteTime | Select-Object -Last 1
Expand-Archive $zip.FullName -DestinationPath $ext -Force
# headless must not run in a folder holding same-named .java scripts
Set-Location $work
$H = Join-Path $Ghidra 'support\analyzeHeadless.bat'
# one script dir (a ';' list would be split by cmd.exe)
$S = Join-Path $work 'scripts'; New-Item -ItemType Directory -Force $S | Out-Null
Copy-Item (Join-Path $root 'test\*.java') $S -Force
$report = Join-Path $work "$Tag.report.txt"; $dump = Join-Path $work "$Tag.names.txt"; $log = Join-Path $work "$Tag.log"
Remove-Item $report, $dump -ErrorAction SilentlyContinue
$pre = @('-preScript', 'FlirtTestOptions.java', "report:$report", "selection:$Selection")
if ($NoFlirt) { $pre += 'flirt:false' }
if ($Sigs) { $pre += @('bundled:false', "sigs:$Sigs") }
if ($Fidb) { $pre = @('-preScript', 'FlirtTestFidAttach.java', "fidb:$Fidb") + $pre } else { $pre += 'fid:false' }
$post = @()
if ($OneShot) { $post = @('-postScript', 'FlirtTestOneShot.java', 'analyzer:FLIRT Signatures') }
& $H $proj $Tag -import $Exe -overwrite -deleteProject -scriptPath $S @pre @post -postScript FlirtTestDump.java "out:$dump" *> $log
Select-String $log -Pattern 'FLIRT Signatures|FlirtTest|ERROR|Exception' | Select-Object -First 20 | ForEach-Object { $_.Line.Trim() }
