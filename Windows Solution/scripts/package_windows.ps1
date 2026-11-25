param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
$solutionRoot = Split-Path $PSScriptRoot -Parent
$parserRoot = Join-Path (Split-Path $solutionRoot -Parent) 'parser'
$uiStaticData = (Join-Path $parserRoot 'alibitrace/ui/static') + ';alibitrace/ui/static'
$promptRiskModel = (Join-Path $parserRoot 'alibitrace/prompt_risk_model.json.gz') + ';alibitrace'
& $Python -m PyInstaller --noconfirm --clean --onefile --name AlibiTrace --paths $parserRoot --add-data $uiStaticData --add-data $promptRiskModel --distpath (Join-Path $solutionRoot 'dist') --workpath (Join-Path $solutionRoot 'build') --specpath (Join-Path $solutionRoot 'build') (Join-Path $PSScriptRoot 'entrypoint.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed. Install the pinned build requirements first.' }
& (Join-Path $solutionRoot 'dist/AlibiTrace.exe') --version
if ($LASTEXITCODE -ne 0) { throw 'Packaged executable smoke test failed.' }
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $solutionRoot 'dist/AlibiTrace.exe')
