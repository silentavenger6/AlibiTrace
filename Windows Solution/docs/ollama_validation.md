# Ollama use and validation

Completed synthetic and executable checks are recorded in `ollama_validation_results.md`.

The offline implementation is ready for synthetic testing and VM evaluation.
The installed-release, desktop-activity and KAPE runtime gates are **pending**.
Hermes VM validation remains on hold. No Ollama application has been installed
or started on the analysis host as part of implementation.

## Run the parser

From the repository root, Python 3.10+:

```powershell
python -m pip install -e ./parser
alibitrace scan C:\Evidence\KapeOutput -o C:\Cases\Inventory --input-format kape --app ollama
alibitrace parse C:\Evidence\KapeOutput -o C:\Cases\Ollama --input-format kape --app ollama --no-carve
alibitrace validate C:\Cases\Ollama
```

Add `--ollama-models D:/OllamaModels` for an already collected custom root.
Add `--extract-attachments` to export bounded attachment copies. Use separate
input/output/workspace paths. No recorded commands are executed, no Ollama API
is queried, and no model is loaded by the parser.

Outputs include the shared JSONL/CSV/manifest/diagnostics plus:

- `metadata_requests.json`: missing referenced metadata, with digest/path/source.
- `correlations.jsonl`: explicitly unconfirmed contextual candidates.
- `attachments/`: optional bounded copies with generated filenames and hashes.

## Synthetic regression and second-pass acquisition definitions

```powershell
python -m pip install -r 'Windows Solution/requirements-dev.txt'
python -m unittest discover -s parser/tests -v
python -m unittest discover -s 'Windows Solution/tests' -v
python 'Windows Solution/tests/fixtures/ollama/build_fixture.py' C:\Lab\OllamaFixture
alibitrace parse C:\Lab\OllamaFixture -o C:\Lab\OllamaReports --app ollama --input-format kape --ollama-models D:/OllamaModels --no-carve
alibitrace validate C:\Lab\OllamaReports
python 'Windows Solution/scripts/evaluate_ollama_fixture.py' C:\Lab\OllamaFixture\ground_truth.json C:\Lab\OllamaReports\records.jsonl
python 'Windows Solution/scripts/build_ollama_metadata_target.py' C:\Lab\OllamaReports\metadata_requests.json --output C:\Lab\AlibiTrace_Ollama_Metadata.tkape
```

The last command creates a reviewable definition only: exact blob filenames,
no recursive search, and a 2 MiB file cap. It rejects traversal, variable expansion
and weight media types. It does not acquire evidence or invoke KAPE. A complete
second acquisition is still subject to the VM's collector behavior. Reparse-point
preservation/materialization must be checked in that build.

## Pending VM acceptance gates

1. Snapshot a disposable Windows VM. Pin Ollama v0.40.8 for the initial comparison
   or explicitly document another release as untested. Save installer/executable
   hashes, source commit, OS build, KAPE version and actual database DDL/version.
2. Record a baseline before installing/using the app. Inventory desktop, CLI,
   default model and custom model paths before/after each action.
3. Generate desktop chat, multiple-turn, second-chat, attachment/tool (if
   supported), restart and incomplete-generation cases with independent UTC action
   logs. Record actual native IDs and model identity. Do not substitute the
   source-derived synthetic database for these observed artifacts.
4. Test CLI single/multiline input with history enabled/disabled. Test direct API
   generate/chat and streaming separately. Optional lab driver:

   ```powershell
   python 'Windows Solution/scripts/ollama_lab_driver.py' --model <already-installed-local-model> --output C:\Lab\ApiGroundTruth
   ```

   Run this only in the disposable VM. It sends three benign loopback requests
   and records requests/responses/errors as research ground truth, changing lab
   runtime state/logs. It does not produce ordinary pre-existing evidence. Compare
   markers with desktop DB, CLI history and logs without assuming API retention.
5. Deploy both Ollama targets and the binary/module. Acquire stopped and live
   states separately. Measure default/custom-root coverage, sidecars, rotations,
   denied files, links and dependency omissions. Compare standalone and module
   results, retaining KAPE logs and exit codes.
6. On disposable snapshots, delete chats and collect immediately, after shutdown,
   after later writes and after maintenance. Record actual checkpoint/secure-delete
   behavior. Evaluate eligible recovery precision/recall; include zero-yield cases.
7. Repeat with two concurrent clients and differing/reused model references.
   Measure false confident matches; contextual correlation must never populate a
   confirmed initiating instruction. Test clock offsets separately.
8. Hash originals before/after, validate reports and rerun the full regressions.
   Publish per-version coverage and limitations before declaring real support.

Model pull/update/removal, remote/cloud mode and default/debug logging comparisons
also remain real-VM experiments. The parser reports evidence that exists; it
does not manufacture absent source data or carry out these actions on evidence.
