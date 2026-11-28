# Start the AlibiTrace web UI from the project's one virtual environment (.venv at the repo root), with the
# fine-tuned transformer prompt classifier, without installing anything into the global Python.
# The first run creates the environment (about 180 MB). Arguments are passed to `alibitrace ui`, e.g.:
#   powershell -ExecutionPolicy Bypass -File parser\run_ui.ps1 --port 8765
# After that, `alibitrace ui` works too in a shell where .venv is activated (.venv\Scripts\Activate.ps1).
# The classifier's model, parser\alibitrace\prompt_risk_transformer\, is stored with Git LFS: run `git lfs pull`
# after cloning. Without it the UI still works, but prompts are not scored (each case's warnings say so).
$ErrorActionPreference = 'Stop'
$parser = $PSScriptRoot
$venvDir = Join-Path (Split-Path $parser -Parent) '.venv'
$venvPython = Join-Path $venvDir 'Scripts\python.exe'

if (-not (Test-Path $venvPython)) {
    # onnxruntime only publishes wheels for some Python versions (not yet 3.15+), so prefer one it supports
    # through the Windows launcher, and fall back to whatever `python` is on PATH.
    $base = $null
    if (Get-Command py -ErrorAction SilentlyContinue) {
        # a missing version makes py.exe write to stderr, which 'Stop' would turn into a fatal error
        $ErrorActionPreference = 'Continue'
        foreach ($v in '3.13', '3.14', '3.12', '3.11', '3.10') {
            & py "-$v" -c "import sys" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $base = @('py', "-$v"); break }
        }
        $ErrorActionPreference = 'Stop'
    }
    if (-not $base) { $base = @('python') }
    Write-Host "Creating .venv with $($base -join ' ') and the classifier runtime (onnxruntime, tokenizers, numpy)..."
    & $base[0] $base[1..($base.Count)] -m venv $venvDir
    if ($LASTEXITCODE -ne 0) { throw 'could not create the virtual environment; is Python 3.10-3.14 installed?' }
    & $venvPython -m pip install --quiet --disable-pip-version-check -e "$parser[dev]"
    if ($LASTEXITCODE -ne 0) {
        # remove the half-built environment, or the next run would skip the install and start without the classifier
        Remove-Item -Recurse -Force $venvDir
        throw 'could not install AlibiTrace and the classifier runtime; onnxruntime needs Python 3.10-3.14 (install one from python.org and run this again)'
    }
} else {
    # an existing .venv (perhaps made by hand): add the classifier runtime if it is missing
    $ErrorActionPreference = 'Continue'
    & $venvPython -c "import onnxruntime, tokenizers, numpy" 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'Adding the classifier runtime (onnxruntime, tokenizers, numpy) to .venv...'
        & $venvPython -m pip install --quiet --disable-pip-version-check -e "$parser[dev]"
        if ($LASTEXITCODE -ne 0) {
            $ver = & $venvPython -c "import sys; print('%d.%d' % sys.version_info[:2])"
            Write-Host "Could not install onnxruntime into .venv (Python $ver); prompts will not be scored. onnxruntime needs Python 3.10-3.14: delete .venv and run this again to rebuild it."
        }
    }
    $ErrorActionPreference = 'Stop'
}

$onnx = Join-Path $parser 'alibitrace\prompt_risk_transformer\model.onnx'
if (-not (Test-Path $onnx)) {
    Write-Host 'Transformer model not found in parser\alibitrace\prompt_risk_transformer; prompts will not be scored. Run `git lfs pull` in the repo.'
} elseif ((Get-Item $onnx).Length -lt 1MB) {
    # a clone without Git LFS has a small text pointer where the 350 MB model should be
    Write-Host 'parser\alibitrace\prompt_risk_transformer\model.onnx is a Git LFS pointer, not the model; prompts will not be scored. Run `git lfs install` then `git lfs pull`.'
}
Push-Location $parser
try { & $venvPython -m alibitrace ui @args } finally { Pop-Location }
