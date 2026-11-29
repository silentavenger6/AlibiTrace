# AlibiTrace

Do you have what it takes to be an alibi?! Never fear, we will trace down every single artifact that's produced by an LLM. We will expose them to the world. We will show them that humans are superior. We are AlibiTrace.

AlibiTrace answers one question: **what did the user use their local LLM for?** It collects the artifacts left by local LLM apps (Ollama, Hermes Agent, OpenClaw, LM Studio), recovers deleted data, and shows each session in a local web UI: what the user asked, the model's reasoning, its replies and the actions it took (for example writing a file).

This README explains how the project works and how the repository is organised.

> **Want to use it?** The [User Manual](USER_MANUAL.md) walks through collecting evidence with KAPE (Windows) or UAC (Linux), starting the web UI, and reading a case.

More background: [docs/CONSTITUTION.md](docs/CONSTITUTION.md) (mission and team). Licence: MIT.

---

## 1. Architecture

AlibiTrace has three parts: two collection extensions and one platform that both feed into.

```
 TARGET (evidence, nothing installed)            ANALYSIS WORKSTATION (Windows or Linux)
 ┌──────────────────────────────────┐
 │ Linux:   UAC + alibitrace profile │──► uac-<host>-linux-<time>.tar.gz ─┐
 └──────────────────────────────────┘                                     │    ┌─────────────────────────────┐
                                                                          ├──► │ AlibiTrace platform         │
 ┌──────────────────────────────────┐                                     │    │  parser  →  records         │
 │ Windows: KAPE + AlibiTrace_*      │──► Collection\C\...  (zipped) ─────┘    │  web UI at 127.0.0.1:8765   │
 │          targets                  │                                          └─────────────────────────────┘
 └──────────────────────────────────┘
```

| Part | What it is | Where it lives |
|---|---|---|
| **Platform** | Python parser, CLI and web UI. Reads either kind of collection into one record format. | [parser/](parser/) |
| **Linux extension** | UAC artifacts and the `alibitrace` profile. UAC itself is not modified. | [Linux Solution/](Linux%20Solution/) |
| **Windows extension** | KAPE targets (`AlibiTrace_*.tkape`) and optional compound modules | [Windows Solution/](Windows%20Solution/) |

The extensions only **collect**. They add AlibiTrace's artifact definitions to tools investigators already trust, the same way you would drop extra targets into KAPE. Everything else (recovery, attribution, checks and the UI) runs on the workstation, so the target is touched once and only to copy files.

### Supported applications

| Application | Windows (KAPE) | Linux (UAC) | Main evidence |
|---|---|---|---|
| Hermes Agent | ✓ | ✓ | `state.db` (+ WAL), `agent.log*`, history, memories, config backups |
| Ollama | ✓ | ✓ | Desktop app `db.sqlite` (Windows), CLI `history`, server logs or journal, model manifests |
| OpenClaw | ✓ | ✓ | Agent SQLite databases and session JSONL |
| LM Studio | ✓ | | Conversations, project chat databases, server logs, model metadata |

---

## 2. How a collection is processed

Each upload or `alibitrace parse` run goes through the same pipeline ([parser/alibitrace/pipeline.py](parser/alibitrace/pipeline.py)). The stage names are the ones the web UI's progress bar shows.

| Stage | What happens | Code |
|---|---|---|
| **open** | Detects the input (UAC archive, KAPE collection, mounted image or copied folder) and opens it through one interface addressed by original on-system paths. The evidence is never written to; databases are copied into a workspace first. | `inputs/` |
| **kape** *(Windows)* | Runs Eric Zimmerman's tools (MFTECmd, PECmd, AmcacheParser, SrumECmd) on raw `$MFT`, `$J`, Prefetch, Amcache and SRUM files that have no CSV yet. | `kape_modules.py` |
| **read** | Each application adapter finds its homes and turns its stores into records, recovering deleted rows from SQLite WAL frames, stale pages, freelist pages and freeblocks. | `apps/`, `sqlite/` |
| **carve** | Searches swap and unallocated space for log lines, chat JSON and database rows. | `carve/` |
| **link** | Rebuilds agent runs and links each tool call to the instruction that started it. It also adds labelled, inferred links, such as untimed Ollama CLI prompts placed at the time of their server requests. | `attribution.py`, `apps/*.link_records` |
| **files** | Checks each file the agent says it wrote against the file system: the Linux bodyfile or NTFS `$MFT`/`$J`. | `filecheck.py`, `ntfs.py` |
| **execution** | Checks whether the agent's commands really ran: Prefetch, Amcache and SRUM on Windows; journal, auth.log, audit, process accounting and histories on Linux. | `winexec.py`, `linuxlogs/` |
| **scan** | Finds runtime correlations, gaps in the timeline, which models were used, and keyword hits. | `correlation.py`, `gaps.py`, `models.py`, `keywords.py` |
| **classify** | Scores each user prompt with the malicious-prompt classifier (a fine-tuned DeBERTa model run with ONNX). | `prompt_risk.py` |
| **write** | Writes the records, summary, manifest and a plain-language `README.md` for the run. | `output.py`, `report.py` |

### Rules every stage follows

- **One record format.** Every fact becomes a record in the shared schema ([parser/record.schema.json](parser/record.schema.json), source in [schema.py](parser/alibitrace/schema.py)). The record format is the contract between the Linux and Windows sides, and both sides must agree before it changes.
- **Provenance on every record.** Each record says how it was obtained: `intact`, `recovered_wal`, `recovered_stale_page`, `recovered_freelist`, `recovered_freeblock`, `log_only`, `carved_swap` or `carved_unallocated`. Each also carries its source file and SHA-256.
- **Nothing is invented.** A time the application did not record stays empty. An inferred value goes in a separate field (`extra.inferred_*`) with the reasoning beside it.
- **Attribution is labelled.** Each tool call is `user_requested`, `autonomous`, `scheduled` or `unattributed`, with the basis for that decision (`db_link`, `log_link`, `time_window` …). On Windows, a preceding prompt is recorded only as a candidate.
- **A match is not proof.** "This program ran during this tool call" carries its basis and strength, and missing logs are reported as missing, not as "nothing happened".
- **Credentials are redacted** to `[REDACTED:<type>]` unless `--show-secrets` is given.

---

## 3. Repository structure

```
AlibiTrace/
├── README.md                  how the project works (this file)
├── USER_MANUAL.md             how to collect and analyse, step by step
├── Modelfile                  Ollama model used to generate test activity
├── docs/                      CONSTITUTION.md, showcase prompts, screenshots for the manual
├── sample_data/               real KAPE and UAC collections for demos (Git LFS; may hold credentials)
│
├── parser/                    THE PLATFORM: the `alibitrace` Python package
│   ├── pyproject.toml         package definition (Python 3.10–3.14)
│   ├── record.schema.json     shared record schema (generated from schema.py)
│   ├── run_ui.ps1             installs into .venv and starts the UI
│   ├── alibitrace/
│   │   ├── cli.py             commands: parse, scan, validate, ui, carve, schema, classify
│   │   ├── pipeline.py        the stages in section 2
│   │   ├── schema.py          the Record dataclass and enums
│   │   ├── inputs/            evidence readers: uac.py, kape.py, rawdir.py
│   │   ├── apps/              one adapter per application (hermes*, ollama*, openclaw, lmstudio*)
│   │   ├── sqlite/            SQLite format engine: b-tree, WAL, freelist, freeblocks, FTS5
│   │   ├── carve/             swap and unallocated carving
│   │   ├── system/            Linux install evidence: shell history, packages, systemd
│   │   ├── linuxlogs/         Linux execution check: journal, syslog, audit, pacct, utmp …
│   │   ├── winexec.py, ntfs.py, kape_modules.py   Windows execution and file checks
│   │   ├── attribution*.py    run reconstruction and instruction matching
│   │   ├── prompt_risk.py + prompt_risk_transformer/   prompt classifier (model in Git LFS)
│   │   ├── report.py, output.py                        output files
│   │   └── ui/                server.py (cases, uploads, API) and static/ (plain JS pages)
│   ├── tests/                 pytest suites on synthetic fixtures
│   └── training/              how the prompt classifier was built (data, training, reports)
│
├── Linux Solution/            LINUX EXTENSION
│   ├── uac/
│   │   ├── install.sh         copies the two folders below into a UAC checkout
│   │   ├── artifacts/alibitrace/   agents.yaml, swap.yaml, system_context.yaml, system_logs.yaml
│   │   ├── profiles/alibitrace.yaml   our artifacts plus the UAC built-ins we rely on
│   │   └── backup/            retired Hermes-only artifacts (not installed)
│   └── eval/                  scenario driver, scenarios and scorer for lab measurement
│
└── Windows Solution/          WINDOWS EXTENSION
    ├── kape/Targets/          the 8 AlibiTrace_*.tkape targets
    ├── kape/Modules/          optional compound modules (to parse on the collection host)
    ├── kape/tools/kape/       where the parser looks for KAPE and EZ tools (not in git)
    ├── scripts/               packaging (AlibiTrace.exe) and Ollama lab helpers
    ├── docs/                  artifact inventories, validation notes, limitations
    └── tests/                 Windows/KAPE, Ollama, OpenClaw and LM Studio suites
```

### What each extension collects

**Linux** ([artifacts/alibitrace/](Linux%20Solution/uac/artifacts/alibitrace/)):

| Artifact file | Collects |
|---|---|
| `agents.yaml` | Every Hermes, OpenClaw and Ollama home (including `/usr/share/ollama/.ollama`). It also collects their journals, running processes and connections, and timestamps for excluded runtimes. It replaces UAC's built-in `ai_tools/hermes.yaml`, which misses the WAL, logs and history. |
| `swap.yaml` | Swap files and partitions, for carving |
| `system_context.yaml` | Date, time zone and host name, so local log times can be converted to UTC |
| `system_logs.yaml` | What UAC's built-ins miss for the execution check: dpkg manifests, executables in temp and download folders, extra histories, journald settings |

The profile adds UAC built-ins: `/var/log`, shell history, systemd, the system-wide bodyfile and live response. For the full list, see [LINUX_README.md](Linux%20Solution/LINUX_README.md).

**Windows** ([kape/Targets/](Windows%20Solution/kape/Targets/)):

| Target | Collects |
|---|---|
| `AlibiTrace_Hermes` | Hermes under `%LOCALAPPDATA%\hermes*` and its profiles |
| `AlibiTrace_Ollama_Runtime` | Ollama logs, CLI history, config and model manifests (no weights) |
| `AlibiTrace_Ollama_Desktop` | The Ollama desktop app's SQLite database and sidecars |
| `AlibiTrace_OpenClaw` | OpenClaw agent sessions (SQLite and legacy JSONL) |
| `AlibiTrace_LMStudio_Conversations` | LM Studio chats, presets, and LM Studio 0.4+ project chat databases and workspaces |
| `AlibiTrace_LMStudio_Runtime` | LM Studio server and app logs, and model metadata (no weights) |
| `AlibiTrace_FileSystem` | `$MFT` and `$J`, using KAPE's standard targets |
| `AlibiTrace_Execution` | Prefetch, Amcache and SRUM, using KAPE's standard targets |

For how the Windows checks use these files, see [WINDOWS_README.md](Windows%20Solution/WINDOWS_README.md).

---

## 4. Output of a run

The web UI stores each case in `~/alibitrace-cases/<case>/`:

- `case.json`
- `evidence/`: the upload, unchanged, with its SHA-256
- `out/`: the parser output

The parser output (also what `alibitrace parse -o` writes) is:

| File | Contents |
|---|---|
| `records.jsonl` | Every record in the shared schema: the canonical output |
| `records.csv`, `timeline.csv` | The same records flattened, for Timeline Explorer or Excel |
| `summary.json` | Counts, recovery statistics, the time-zone decision, hash checks, file and execution checks, models, attribution, warnings |
| `evidence_manifest.json` | Every file read, with its original path, size, times and SHA-256 |
| `errors.jsonl`, `parser.log` | Problems met, and what the parser did |
| `README.md` | A plain-language guide to that run |
| `metadata_requests.json`, `correlations.jsonl` | Ollama only: model metadata to look up, and unconfirmed correlation groups |

---

## 5. Command-line reference

The web UI is the usual way in (see the [User Manual](USER_MANUAL.md)). The CLI is for scripts, evaluation and large or mounted inputs.

```bash
alibitrace ui [--port 8765] [--cases DIR] [--no-browser]
alibitrace parse    <input> -o <out>     # UAC archive/dir, KAPE folder or zip, mounted root, app folder
alibitrace scan     <input> -o <out>     # inventory and hashes only, no content parsed
alibitrace validate <out>                # check a run's schema, IDs and manifest hashes
alibitrace carve    swap.img -o <out>    # carve one raw image on its own
alibitrace schema   -o record.schema.json
alibitrace classify "some prompt"        # try the prompt classifier
```

Without installing: `cd parser && python -m alibitrace <command>`.

| `parse` option | Effect |
|---|---|
| `--app hermes\|ollama\|openclaw\|lmstudio\|all` | Which applications to parse (default `all`) |
| `--input-format auto\|kape\|rawdir` | Force the input type |
| `--tz Europe/London` | Override the evidence host's time zone |
| `--hermes-home`, `--ollama-home`, `--ollama-desktop`, `--ollama-models`, `--openclaw-home`, `--lmstudio-home` | Point at relocated, already-collected application folders |
| `--swap`, `--unallocated` | Extra raw images to carve, for example `blkls` output from a disk image |
| `--no-recovery` / `--no-carve` | Skip deleted-row recovery / carving |
| `--no-system-logs` | Skip the Linux execution check |
| `--fs-evidence DIR`, `--kape PATH`, `--no-kape` | Where to find pre-made CSVs or KAPE, or don't run the EZ tools |
| `--show-secrets` | Keep credentials instead of `[REDACTED:<type>]` |
| `--workspace DIR --keep-workspace` | Keep the working copies for review |

The input, output and workspace folders must not overlap; the parser refuses to run if they do.

---

## 6. Development

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .\.venv\Scripts\Activate.ps1
git lfs pull                                       # classifier model and samples
python -m pip install -e "./parser[dev]"           # alibitrace + pytest, pyyaml

python -m pytest parser/tests                                 # shared parser
python -m unittest discover -s "Windows Solution/tests" -v    # Windows, Ollama, OpenClaw, LM Studio
```

Every test runs on synthetic fixtures; no real evidence or credentials are needed.

- **Adding an application:** add `apps/<name>.py` with `discover(ctx)` and `collect(ctx) -> list[Record]` and register it in `apps/registry.py` and the `--app` choices in `cli.py`. SQLite stores reuse `sqlite.recover.recover()`. For details, see [PARSER_README.md](parser/PARSER_README.md).
- **Standalone `AlibiTrace.exe`:** `python -m pip install -r "Windows Solution/requirements-build.txt"`, then `& '.\Windows Solution\scripts\package_windows.ps1' -Python python`. It prints the SHA-256 to record in case notes.
- **Prompt classifier:** to see how it was trained and how accurate it is, see [TRAINING_README.md](parser/training/TRAINING_README.md).
- **Lab evaluation (Linux):** `Linux Solution/eval/driver.py` plays the user on a VM snapshot and records ground truth; `score.py` scores a parse against it. The scenarios are `benign`, `autonomous_task`, `prompt_injection`, `deletion` and the execution-check variants ([LINUX_README.md §3](Linux%20Solution/LINUX_README.md)). On Windows, `Windows Solution/tests/fixtures/build_windows_fixture.py` builds a synthetic collection.

---

## 7. Further documentation

| Document | Covers |
|---|---|
| [USER_MANUAL.md](USER_MANUAL.md) | Collecting with KAPE and UAC, using the web UI, troubleshooting |
| [parser/PARSER_README.md](parser/PARSER_README.md) | Parser internals: provenance, attribution, adding apps |
| [Linux Solution/LINUX_README.md](Linux%20Solution/LINUX_README.md) | UAC artifacts in detail, dead-box collection, Linux execution check, evaluation |
| [Windows Solution/WINDOWS_README.md](Windows%20Solution/WINDOWS_README.md) | NTFS file check, Prefetch/Amcache/SRUM check, KAPE modules run by the parser |
| [Windows Solution/docs/](Windows%20Solution/docs/) | Per-application artifact inventories, validation and limitations |
