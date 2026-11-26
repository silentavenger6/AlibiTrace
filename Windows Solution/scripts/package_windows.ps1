param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
$solutionRoot = Split-Path $PSScriptRoot -Parent
$parserRoot = Join-Path (Split-Path $solutionRoot -Parent) 'parser'
$uiStaticData = (Join-Path $parserRoot 'alibitrace/ui/static') + ';alibitrace/ui/static'
# The prompt classifier runs in the exe only when its runtime is bundled (install it into the build Python with
# `pip install onnxruntime tokenizers numpy`) and the prompt_risk_transformer folder sits beside AlibiTrace.exe.
$mlArgs = @()
& $Python -c "import onnxruntime, tokenizers, numpy" 2>$null
if ($LASTEXITCODE -eq 0) {
    $mlArgs = @('--collect-all', 'onnxruntime', '--collect-all', 'tokenizers', '--hidden-import', 'numpy')
} else {
    Write-Host 'onnxruntime/tokenizers/numpy not in the build Python: AlibiTrace.exe will parse cases without scoring prompts.'
}
& $Python -m PyInstaller --noconfirm --clean --onefile --name AlibiTrace --paths $parserRoot --add-data $uiStaticData @mlArgs --distpath (Join-Path $solutionRoot 'dist') --workpath (Join-Path $solutionRoot 'build') --specpath (Join-Path $solutionRoot 'build') (Join-Path $PSScriptRoot 'entrypoint.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed. Install the pinned build requirements first.' }
& (Join-Path $solutionRoot 'dist/AlibiTrace.exe') --version
if ($LASTEXITCODE -ne 0) { throw 'Packaged executable smoke test failed.' }
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $solutionRoot 'dist/AlibiTrace.exe')
