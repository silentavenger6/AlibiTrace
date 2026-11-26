# Start the AlibiTrace web UI from a project-local virtual environment (parser\.venv), so the fine-tuned
# transformer prompt classifier can run without installing anything into the global Python.
# The first run creates the environment (about 180 MB). Arguments are passed to `alibitrace ui`, e.g.:
#   powershell -ExecutionPolicy Bypass -File parser\run_ui.ps1 --port 8765
# Without parser\alibitrace\prompt_risk_transformer\ (shared separately, not in git) the UI still works,
# but prompts are not scored.
$ErrorActionPreference = 'Stop'
$parser = $PSScriptRoot
$venvPython = Join-Path $parser '.venv\Scripts\python.exe'

if (-not (Test-Path $venvPython)) {
    Write-Host 'Creating parser\.venv with the classifier runtime (onnxruntime, tokenizers, numpy)...'
    & python -m venv (Join-Path $parser '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'could not create the virtual environment; is Python 3.10+ on PATH?' }
    & $venvPython -m pip install --quiet --disable-pip-version-check -e "$parser[ml]"
    if ($LASTEXITCODE -ne 0) { throw 'could not install the classifier runtime into parser\.venv' }
}

if (-not (Test-Path (Join-Path $parser 'alibitrace\prompt_risk_transformer\model.onnx'))) {
    Write-Host 'Transformer model not found in parser\alibitrace\prompt_risk_transformer; prompts will not be scored. Get the folder from a teammate.'
}
Push-Location $parser
try { & $venvPython -m alibitrace ui @args } finally { Pop-Location }
