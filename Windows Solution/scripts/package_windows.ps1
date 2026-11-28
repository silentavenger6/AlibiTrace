param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
$solutionRoot = Split-Path $PSScriptRoot -Parent
$parserRoot = Join-Path (Split-Path $solutionRoot -Parent) 'parser'
$uiStaticData = (Join-Path $parserRoot 'alibitrace/ui/static') + ';alibitrace/ui/static'
# The prompt classifier's runtime is always bundled (it is a required dependency: `pip install -e ./parser` in the
# build Python); ship the prompt_risk_transformer folder beside AlibiTrace.exe for it to score prompts.
& $Python -c "import onnxruntime, tokenizers, numpy" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw 'onnxruntime/tokenizers/numpy are not in the build Python: run `python -m pip install -e ./parser` (Python 3.10-3.14) first.'
}
$mlArgs = @('--collect-all', 'onnxruntime', '--collect-all', 'tokenizers', '--hidden-import', 'numpy')
& $Python -m PyInstaller --noconfirm --clean --onefile --name AlibiTrace --paths $parserRoot --add-data $uiStaticData @mlArgs --distpath (Join-Path $solutionRoot 'dist') --workpath (Join-Path $solutionRoot 'build') --specpath (Join-Path $solutionRoot 'build') (Join-Path $PSScriptRoot 'entrypoint.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed. Install the pinned build requirements first.' }
& (Join-Path $solutionRoot 'dist/AlibiTrace.exe') --version
if ($LASTEXITCODE -ne 0) { throw 'Packaged executable smoke test failed.' }
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $solutionRoot 'dist/AlibiTrace.exe')
