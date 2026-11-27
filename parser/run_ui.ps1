# Start the AlibiTrace web UI from the project's one virtual environment (.venv at the repo root), with the
# fine-tuned transformer prompt classifier, without installing anything into the global Python.
# The first run creates the environment (about 180 MB). Arguments are passed to `alibitrace ui`, e.g.:
#   powershell -ExecutionPolicy Bypass -File parser\run_ui.ps1 --port 8765
# After that, `alibitrace ui` works too in a shell where .venv is activated (.venv\Scripts\Activate.ps1).
# Without parser\alibitrace\prompt_risk_transformer\ (shared separately, not in git) the UI still works,
# but prompts are not scored.
$ErrorActionPreference = 'Stop'
$parser = $PSScriptRoot
$venvDir = Join-Path (Split-Path $parser -Parent) '.venv'
$venvPython = Join-Path $venvDir 'Scripts\python.exe'

if (-not (Test-Path $venvPython)) {
    # onnxruntime only publishes wheels for some Python versions (not yet 3.14+), so prefer one it supports
    # through the Windows launcher, and fall back to whatever `python` is on PATH.
    $base = $null
    if (Get-Command py -ErrorAction SilentlyContinue) {
        # a missing version makes py.exe write to stderr, which 'Stop' would turn into a fatal error
        $ErrorActionPreference = 'Continue'
        foreach ($v in '3.13', '3.12', '3.11', '3.10') {
            & py "-$v" -c "import sys" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $base = @('py', "-$v"); break }
        }
        $ErrorActionPreference = 'Stop'
    }
    if (-not $base) { $base = @('python') }
    Write-Host "Creating .venv with $($base -join ' ') and the classifier runtime (onnxruntime, tokenizers, numpy)..."
    & $base[0] $base[1..($base.Count)] -m venv $venvDir
    if ($LASTEXITCODE -ne 0) { throw 'could not create the virtual environment; is Python 3.10-3.13 installed?' }
    & $venvPython -m pip install --quiet --disable-pip-version-check -e "$parser[ml,dev]"
    if ($LASTEXITCODE -ne 0) {
        # remove the half-built environment, or the next run would skip the install and start without the classifier
        Remove-Item -Recurse -Force $venvDir
        throw 'could not install the classifier runtime; onnxruntime needs Python 3.10-3.13 (install one from python.org and run this again)'
    }
} else {
    # an existing .venv (perhaps made by hand): add the classifier runtime if it is missing
    $ErrorActionPreference = 'Continue'
    & $venvPython -c "import onnxruntime, tokenizers, numpy" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'Adding the classifier runtime (onnxruntime, tokenizers, numpy) to .venv...'
        & $venvPython -m pip install --quiet --disable-pip-version-check -e "$parser[ml,dev]"
        if ($LASTEXITCODE -ne 0) {
            $ver = & $venvPython -c "import sys; print('%d.%d' % sys.version_info[:2])"
            Write-Host "Could not install onnxruntime into .venv (Python $ver); prompts will not be scored. onnxruntime needs Python 3.10-3.13: delete .venv and run this again to rebuild it."
        }
    }
    $ErrorActionPreference = 'Stop'
}

if (-not (Test-Path (Join-Path $parser 'alibitrace\prompt_risk_transformer\model.onnx'))) {
    Write-Host 'Transformer model not found in parser\alibitrace\prompt_risk_transformer; prompts will not be scored. Get the folder from a teammate.'
}
Push-Location $parser
try { & $venvPython -m alibitrace ui @args } finally { Pop-Location }
