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

## File check: agent file writes against NTFS

Each file an agent's tool call wrote, deleted or ran a command on is checked
against the NTFS metadata of the evidence host, like the Linux bodyfile check:

- `$MFT` gives each file's state at collection (path, size, `$STANDARD_INFORMATION`
  and `$FILE_NAME` times). A created time earlier in `$STANDARD_INFORMATION` than in
  `$FILE_NAME` is flagged as possible timestomping.
- `$J` (the USN change journal) gives the history. A write during the call is
  **confirmed** even if the file changed again later, and every later change is
  listed. If the journal reaches back before the call and shows no write during it,
  the verdict is **not changed**. If the journal starts after the call (it is a fixed
  size and overwrites its oldest entries), only the `$MFT` times are used and the
  UI says so.

The parser reads MFTECmd's CSV output, not raw NTFS. Collect `$MFT` and `$J` with
the `AlibiTrace_FileSystem` target; the parser runs MFTECmd on them itself (see
[KAPE modules](#kape-modules-run-by-the-parser)). To parse on the collection host
instead, use the `AlibiTrace_FileSystem` compound module or run MFTECmd by hand:

```powershell
.\MFTECmd.exe -f 'E:\Evidence\Collection\C\$MFT' --csv E:\Evidence\Collection\alibitrace\fs
```

```powershell
.\MFTECmd.exe -f 'E:\Evidence\Collection\C\$Extend\$J' --csv E:\Evidence\Collection\alibitrace\fs
```

CSVs are recognised by their header row wherever they are: in the collection (so
they travel in the zip uploaded to the web UI), in folders given with
`--fs-evidence <dir>`, or in KAPE's `<mdest>\FileSystem` next to the AlibiTrace
module output. Only the paths the agent's calls name and the files changed while
a call ran are kept in memory. `summary.json` lists the CSVs with their SHA-256
and the journal's time coverage per volume.

## Execution check: programs the agent ran (Prefetch, Amcache, SRUM)

Windows records which programs started, which program files exist and how much
CPU, disk and network each program used. The parser matches that to the agent's
tool calls by time, the way the file check matches file changes:

| Source | Tool | What it gives | Matched to a call by |
|---|---|---|---|
| Prefetch (`C:\Windows\Prefetch\*.pf`) | PECmd | the last 8 start times and the run count of each program | a start between the call and its result (+10 s, Prefetch's delay); stronger when the command names the program |
| Amcache (`Amcache.hve`) | AmcacheParser | program files with SHA-1 and the time they were first recorded | first recorded while the call ran (+60 s) |
| SRUM (`SRUDB.dat`) | SrumECmd | CPU cycles, disk and network bytes per program, per hour | the call ran in that hour **and** the call is already known to have run that program |

What comes out of it:

- **Calls logged without arguments** (rebuilt from `agent.log`) show the
  programs that started while they ran.
- **Programs the agent downloaded or wrote** (any write, copy or download of an
  `.exe`, `.dll`, `.msi`, `.ps1` ... that the file check resolved) are flagged
  when Prefetch, Amcache or SRUM shows them, with their SHA-1 and first run.
- **Agent activity with no surviving chat**: runs and SRUM hours of the agent's
  own programs (Hermes, Ollama, OpenClaw, LM Studio) at times no message or tool
  call of that agent covers (10 minutes either side; for SRUM, the hour).

Matches are labelled with how they were found (`time_window`, `command`,
`same_hour` ...). A time match alone does not prove the agent started the
program: anything else running in the same seconds matches too. Background
Windows programs (`svchost`, `RuntimeBroker` ...) are left out unless the
command names them.

Every source has a status in `summary.json` (`execution.sources`): **found**,
**empty** (CSV with no rows) or **missing**, and every tool call an
`extra.execution.status`: `matched`, `none` (Prefetch was checked, nothing
started) or `not_checked` with the reason. The web UI's Execution tab shows the
missing sources in red, with what they would have shown.

Collect with the `AlibiTrace_Execution` target; the parser runs PECmd,
AmcacheParser and SrumECmd itself (see [KAPE modules](#kape-modules-run-by-the-parser)).
To parse on the collection host instead, use the `AlibiTrace_Execution` compound
module or run the tools by hand:

```powershell
.\PECmd.exe -d 'E:\Evidence\Collection\C\Windows\Prefetch' --csv E:\Evidence\Collection\alibitrace\exec
```

```powershell
.\AmcacheParser.exe -f 'E:\Evidence\Collection\C\Windows\appcompat\Programs\Amcache.hve' -i --csv E:\Evidence\Collection\alibitrace\exec
```

```powershell
.\SrumECmd.exe -d 'E:\Evidence\Collection\C' --csv E:\Evidence\Collection\alibitrace\exec
```

The CSVs are found the same way as MFTECmd's: by header row, in the collection,
in `--fs-evidence` folders, or in KAPE's `<mdest>\ProgramExecution` and
`<mdest>\SRUMDatabase`. The new records are `execution` records with app
`windows`; their `source_file` and `source_sha256` are the CSV's, and
`extra.artifact_path` names the original artifact.

## KAPE modules run by the parser

Collect with KAPE **targets only**; zip the collection and upload it. For each
source whose raw file is in the collection but has no CSV yet, the parser (web UI
and CLI) runs the Eric Zimmerman tool that KAPE's module would run, with the same
arguments, and reads the CSVs it writes:

| Raw file in the collection | Module (tool) | Target that collects it |
|---|---|---|
| `Prefetch\*.pf` | `PECmd` | `AlibiTrace_Execution` |
| `Amcache.hve` | `AmcacheParser` | `AlibiTrace_Execution` |
| `SRUDB.dat` (+ `SOFTWARE` hive when present) | `SrumECmd` | `AlibiTrace_Execution` |
| `$MFT` | `MFTECmd_$MFT` | `AlibiTrace_FileSystem` |
| `$J` | `MFTECmd_$J` (with `-m $MFT` of the same drive) | `AlibiTrace_FileSystem` |

- **Where KAPE is.** `--kape PATH` (KAPE folder or `kape.exe`), then the
  `ALIBITRACE_KAPE` environment variable, then `Windows Solution\kape\tools\kape`
  (where the project keeps it) or `tools\kape` in the project folder. The tools
  must be in `KAPE\Modules\bin` (`Get-KAPEUpdate.ps1`, or `kape.exe --sync` and
  Eric Zimmerman's tools page).
- **No Administrator rights needed.** `kape.exe` refuses to run unelevated even in
  module-only mode ("Administrator privileges not found"), and the web server is not
  elevated, so the parser calls the tools in `Modules\bin` directly. The CSVs are the
  same.
- **The evidence is never written to.** `Amcache.hve` and `SRUDB.dat` are copied
  (with their logs) into the workspace first. If `Amcache.hve` is dirty and its
  logs were not collected, it is parsed with `--nl`. A `SRUDB.dat` copied from a
  running system is usually dirty: the copy is recovered with
  `esentutl /r sru /i` and parsed again. `esentutl /p` (repair, may drop data, asks
  for confirmation) is not run; the note says when it may be needed.
- **CSVs already in the upload win.** If the collection (or `--fs-evidence`)
  already holds a source's CSV, its tool is not run again. `--no-kape` turns this
  off.
- **What the summary says.** `summary.json` → `kape.sources.<source>.status` is
  `generated`, `csv_in_zip`, `not_collected`, `kape_not_found`, `kape_failed`
  (could not start or timed out after 30 minutes), `tool_failed` (ran, wrote no
  CSV) or `disabled`, with a `note`. The note replaces the generic "no CSV found"
  in `execution.sources` and in `ntfs.note`, so the Execution tab says, for
  example, "SRUDB.dat not collected (collect with the AlibiTrace_Execution KAPE
  target)" or "raw SRUDB.dat collected, but KAPE was not found (put it in Windows Solution/kape/tools/kape, ...)".
  The Execution tab's *KAPE modules* list shows every source, the tool versions
  and the time taken. The generated CSVs live in the run's workspace; their
  SHA-256 is recorded in `execution.csv_files` and `ntfs.sources`
  (`--keep-workspace` keeps the files, with each tool's console log in
  `kape_modules\logs`).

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
Copy the target definitions into the VM's KAPE `Targets` directory. There are no
KAPE modules: KAPE only collects, and the collection is parsed with `alibitrace`.
An earlier definition double-quoted paths with spaces and failed argument parsing.

Generate disposable staged evidence without installing Hermes:

```powershell
python 'Windows Solution/tests/fixtures/build_windows_fixture.py' C:\Lab\StagedCollection
```

The fixture directory is newly created and must not already exist. It contains
synthetic schema-31 sessions and ground truth, not a genuine KAPE acquisition.
