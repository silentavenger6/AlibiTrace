# AlibiTrace Windows KAPE extension

Status: shared foundation, Hermes integration and Ollama adapters under synthetic
validation. Real KAPE acquisition/module validation and a pinned native Hermes
release are **on hold**. Ollama's installed-release VM acceptance is pending.
Do not describe this build as a validated forensic release yet.

The source of the shared Python parser is `../parser/`, used by Linux/UAC and
Windows/KAPE. Windows-only targets, packaging, tests and documentation live here.
This supersedes the separate-parser layout proposed in `kape-extension.md`.

Ollama desktop/CLI/runtime parsing is implemented in the shared parser. See
`ollama-extension.md`, `docs/ollama_artifact_inventory.md` and
`docs/ollama_validation.md` for scope, commands and pending real-VM acceptance.

From the repository root, using Python 3.10+:

```powershell
python -m pip install -e ./parser
alibitrace scan C:\Evidence\Collection -o C:\Cases\Inventory --input-format kape
alibitrace parse C:\Evidence\Collection -o C:\Cases\Hermes --input-format kape --no-carve
alibitrace validate C:\Cases\Hermes
alibitrace parse C:\Evidence\Collection -o C:\Cases\Ollama --input-format kape --app ollama --no-carve
```

KAPE input layout must recreate drives, for example
`Collection/C/Users/Alice/AppData/Local/hermes/state.db`. Paths are resolved
case-insensitively within the collection. Drive letters come from the collection,
never the analysis machine. Input, output and optional workspace must not overlap.
If the collected home was relocated, add `--hermes-home D:/AgentData` (repeatable).
This option locates already collected files; it does not collect the custom path.
Direct copies without drive folders can use the existing raw directory reader;
use KAPE layout to preserve Windows OS and original path identification.

Select `--app hermes`, `--app ollama` or `--app all` (default). Source-derived
Ollama schema 19 is tested against synthetic fixtures; actual release support
requires the documented VM checks. Add `--ollama-models D:/ModelStore` for an
already collected custom model root.

Outputs: `records.jsonl` (canonical shared schema), `timeline.csv`, `records.csv`
(compatibility alias), `evidence_manifest.json`, `errors.jsonl`, `summary.json`,
`README.md` and the CLI's `parser.log`. JSONL preserves content; formula-leading
CSV cells are escaped. `scan` inventories and hashes without parsing content.
Ollama also produces `metadata_requests.json` and unconfirmed candidate groups
in `correlations.jsonl`; bounded attachment exports are opt-in.
`validate` checks record types/enums/IDs and hashes against the report manifest;
it does not rehash original evidence or authenticate the acquisition.

Windows attribution preserves native call/result IDs. A preceding user message
is recorded only as `extra.candidate_instruction_id`, with
`extra.attribution_status=inferred_candidate`. It does not become a confirmed
originating instruction or proof of authorization. See `docs/evidence_schema.md`.

## Tests and packaging

```powershell
python -m pip install -r 'Windows Solution/requirements-dev.txt'
python -m unittest discover -s parser/tests -v
python -m unittest discover -s 'Windows Solution/tests' -v
python -m pip install -r 'Windows Solution/requirements-build.txt'
& '.\Windows Solution\scripts\package_windows.ps1' -Python python
```

For environments whose default temporary directory is inaccessible, set both
`TEMP` and `TMP` to an existing writable directory outside the evidence/output.
Deploy `dist/AlibiTrace.exe` into `KAPE/Modules/bin/AlibiTrace/`, and copy target
and module definitions into the VM's corresponding KAPE directories. See
`docs/kape_validation.md` for the held validation steps.

For an existing collection containing `C/Users/...`, disable Target processing
in gkape and set Module source to that collection root. Select
`AlibiTrace_Ollama` and a separate Module destination. Targets are for acquisition
from the original source drive; they are not needed to parse a collection again.
KAPE 1.3.0.2 was observed to quote the module source/destination substitutions
itself, so module definitions must not wrap those placeholders in extra quotes.
An earlier definition double-quoted paths with spaces and failed argument parsing.

Generate disposable staged evidence without installing Hermes:

```powershell
python 'Windows Solution/tests/fixtures/build_windows_fixture.py' C:\Lab\StagedCollection
```

The fixture directory is newly created and must not already exist. It contains
synthetic schema-31 sessions and ground truth, not a genuine KAPE acquisition.
