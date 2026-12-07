# Checks that "Signature locations" set in one headless session is the default in the next one.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot; $G = 'D:\ghidra_12.2_PUBLIC'
$work = Join-Path $root 'test\work_persist'
if (Test-Path $work) { Remove-Item -Recurse -Force -LiteralPath $work }
$tmp = "$work\tmp"; $proj = "$work\proj"; New-Item -ItemType Directory -Force $tmp, $proj | Out-Null
$env:TMP = $tmp; $env:TEMP = $tmp; $env:APPDATA = "$work\appdata\Roaming"; $env:LOCALAPPDATA = "$work\appdata\Local"
$ext = "$env:APPDATA\ghidra\ghidra_12.2_PUBLIC\Extensions"; New-Item -ItemType Directory -Force $ext | Out-Null
$zip = Get-ChildItem "$root\dist\*.zip" | Sort-Object LastWriteTime | Select-Object -Last 1
Expand-Archive $zip.FullName -DestinationPath $ext -Force
Set-Location $work
$S = "$work\scripts"; New-Item -ItemType Directory -Force $S | Out-Null; Copy-Item "$root\test\*.java" $S
$H = "$G\support\analyzeHeadless.bat"; $exe = 'D:\claudecode\delphi-flirt\corpus\downloads\delphidoom\dd-ide-2.0.7.735-win32\ddc.exe'
$loc = 'D:\claudecode\delphi-flirt\sigs'
"--- session 1: set location to $loc"
& $H $proj p1 -import $exe -overwrite -deleteProject -scriptPath $S `
  -preScript FlirtTestSetLoc.java "loc:$loc" -postScript FlirtTestShowOpt.java *> "$work\s1.log"
Select-String "$work\s1.log" -Pattern 'FlirtTest|Exception' | % { $_.Line.Trim() }
"--- session 2: new import, nothing set"
& $H $proj p2 -import $exe -overwrite -deleteProject -scriptPath $S -postScript FlirtTestShowOpt.java *> "$work\s2.log"
Select-String "$work\s2.log" -Pattern 'FlirtTest|Exception' | % { $_.Line.Trim() }
"--- saved preferences"
Get-ChildItem -Recurse "$env:APPDATA\ghidra" -Filter preferences | % { Select-String $_.FullName -Pattern 'FlirtAnalyzer' | % { $_.Line } }
