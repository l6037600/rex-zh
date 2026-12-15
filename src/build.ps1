$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Src = Join-Path $Root 'src'
$Dist = Join-Path $Root 'dist'
$Obj = Join-Path $Root 'build'
New-Item -ItemType Directory -Force -Path $Dist, $Obj | Out-Null

Write-Host "[1/3] Generating build\catalog_data.h from catalog\zh-CN.json..." -ForegroundColor Cyan
$genHeader = Join-Path $Obj 'catalog_data.h'
python (Join-Path $Src 'gen_catalog.py') $genHeader
if ($LASTEXITCODE -ne 0) { throw "gen_catalog.py failed" }

Write-Host "[2/3] Locating MSVC x64 Build Tools..." -ForegroundColor Cyan
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw "MSVC Build Tools not found" }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'

Write-Host "[3/3] Compiling dist\DWrite.dll (C++20, /O2, /MT, zero runtime deps)..." -ForegroundColor Cyan
$outDll = Join-Path $Dist 'DWrite.dll'
$cmd = @"
call "$vcvars" >nul && cl.exe /nologo /std:c++20 /O2 /MT /EHsc /W4 /wd4100 /wd4201 /DUNICODE /D_UNICODE /DNOMINMAX /utf-8 /I"$Obj" /I"$Src" /Fo"$Obj\\" /LD "$Src\dllmain.cpp" "$Src\translator.cpp" /link /DEF:"$Src\dwrite.def" /OUT:"$outDll" /OPT:REF /OPT:ICF /NOIMPLIB /NOEXP kernel32.lib user32.lib shell32.lib comdlg32.lib
"@
cmd.exe /d /c $cmd
if ($LASTEXITCODE -ne 0) { throw "Compilation failed" }

$fi = Get-Item $outDll
Remove-Item -LiteralPath $Obj -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Built $outDll ($([math]::Round($fi.Length / 1KB, 1)) KB)" -ForegroundColor Green
