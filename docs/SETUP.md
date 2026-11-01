# Setting up AlibiTrace


| Part | What you set up | Where it lives |
|---|---|---|
| **AlibiTrace parser and platform** | The Python parser, its CLI and the web interface. Every other part feeds into it. | [parser/](parser/) |
| **Linux extension (UAC)** | AlibiTrace artifacts and a profile, installed into a copy of UAC | [Linux Solution/uac/](Linux%20Solution/uac/) |
| **Windows extension (KAPE)** | AlibiTrace targets and modules, plus a packaged `AlibiTrace.exe` for KAPE | [Windows Solution/kape/](Windows%20Solution/kape/) |

> **Before you start:** an evidence machine (the *target*) is never used as the analysis machine (the *workstation*). On the target you only collect, using a kit on external media. Installation, parsing and the web interface all run on the workstation.

---

## 1. Prerequisites

### Workstation (analysis): Windows or Linux

| Requirement | Why |
|---|---|
| Python **3.10 or newer** | The parser uses only the standard library, so it needs no runtime dependencies. |
| Git | To clone this repository, and UAC on Linux |
| A modern browser | For the web interface at `http://127.0.0.1:8765` |
| *Optional:* `pytest`, `pyyaml` | To run the test suites |
| *Optional:* `pyinstaller==6.16.0` | To build `AlibiTrace.exe` for KAPE |

On Windows, make sure `python` points to a real installation. If it opens the Microsoft Store, install Python from python.org (tick "Add to PATH") or turn off the alias under *Settings → Apps → Advanced app settings → App execution aliases*.

### Linux target (evidence)

Nothing is installed on it. You need `sudo` access to run UAC from the kit, plus a USB stick or VM shared folder to hold the kit and the evidence.

### Windows target (evidence)

Nothing is installed on it. You need KAPE (from Kroll) on external media, run as Administrator.

---

## 2. Install the parser on the workstation

```bash
git clone <this repository> AlibiTrace
cd AlibiTrace

# Recommended: a virtual environment
python -m venv .venv
# Linux/macOS:  source .venv/bin/activate
# Windows:      .\.venv\Scripts\Activate.ps1

python -m pip install -e ./parser          # adds the `alibitrace` command
python -m pip install -e "./parser[dev]"   # optional: pytest + pyyaml for tests

alibitrace --version                       # should print: alibitrace 0.2.0
```

You can skip the install: `cd parser && python -m alibitrace <command>` works from a plain clone.

### Check it works

```bash
python -m pytest parser/tests                                 # shared parser (synthetic data)
python -m unittest discover -s "Windows Solution/tests" -v    # Windows/KAPE and Ollama
```

Every test runs on synthetic fixtures. No real evidence or credentials are needed.

---

## 3. Linux extension: collect with UAC

UAC is not modified. `install.sh` copies the AlibiTrace artifacts and the `alibitrace` profile into your copy of UAC, the same way you would drop KAPE targets into `Targets/`.

### 3a. Build the collection kit (on the workstation)

`<kit>` is a USB stick or VM shared folder:

```bash
git clone https://github.com/tclahr/uac.git <kit>/uac
sh "AlibiTrace/Linux Solution/uac/install.sh" <kit>/uac
```

This installs:

- `artifacts/alibitrace/hermes.yaml`: every Hermes home, including `state.db-wal`, rotated logs, history, memories and config backups. It replaces UAC's built-in `ai_tools/hermes.yaml`.
- `artifacts/alibitrace/hermes_execution.yaml`: launchers, journal entries, processes and model-backend connections.
- `artifacts/alibitrace/swap.yaml`: swap files and partitions, which get carved later.
- `artifacts/alibitrace/system_context.yaml`: date, time zone and host name.
- `profiles/alibitrace.yaml`: the profile that ties them together with UAC's built-ins (shell history, logs, systemd, bodyfile and live response).

### 3b. Collect (on the target)

**Live system.** This is the only command you run on the target:

```bash
cd <kit>/uac && sudo ./uac -p alibitrace <kit>/evidence
```

The result is `<kit>/evidence/uac-<host>-linux-<time>.tar.gz`.

**Powered-off system or VM image.** This makes no change to the target. Mount the image read-only on the workstation and parse the mount point directly. For the full `qemu-img`, `losetup`, `mount -o ro,noload` and `blkls` procedure, see [Linux Solution/README.md §1b](Linux%20Solution/README.md).

---

## 4. Windows extension: collect with KAPE

> **Status:** the KAPE targets and modules have only been validated against staged, synthetic collections. Validation with a real KAPE run in a VM is still on hold (see [Windows Solution/docs/kape_validation.md](Windows%20Solution/docs/kape_validation.md)). Do not present Windows output as a validated forensic release yet.

### 4a. Build `AlibiTrace.exe` (on a Windows workstation)

```powershell
python -m pip install -r 'Windows Solution/requirements-build.txt'   # pyinstaller==6.16.0
& '.\Windows Solution\scripts\package_windows.ps1' -Python python
```

The script builds `Windows Solution/dist/AlibiTrace.exe`, smoke-tests it with `--version` and prints its SHA-256. Record that hash in your case notes.

If your default temp folder is inaccessible, set both `TEMP` and `TMP` to a writable folder outside the evidence and output folders.

### 4b. Install into KAPE (on the KAPE kit)

| Copy from this repo | To the KAPE kit |
|---|---|
| `Windows Solution/kape/Targets/*.tkape` | `KAPE/Targets/AlibiTrace/` |
| `Windows Solution/kape/Modules/*.mkape` | `KAPE/Modules/AlibiTrace/` |
| `Windows Solution/dist/AlibiTrace.exe` | `KAPE/Modules/bin/AlibiTrace/AlibiTrace.exe` |

Targets:

- `AlibiTrace_Hermes`: native Windows Hermes under `%LOCALAPPDATA%\hermes*` and its profiles.
- `AlibiTrace_Ollama_Runtime`: Ollama logs, CLI history, config and model manifests. Model weights are excluded.
- `AlibiTrace_Ollama_Desktop`: the Ollama desktop app's SQLite database and sidecar files.

Modules:

- `AlibiTrace`: runs `parse --input-format kape --no-carve`.
- `AlibiTrace_Ollama`: the same, with `--app ollama`.

### 4c. Collect (on the target)

From the KAPE kit, as Administrator:

```powershell
.\kape.exe --tsource C: --tdest E:\Evidence\Collection --target AlibiTrace_Hermes,AlibiTrace_Ollama_Runtime,AlibiTrace_Ollama_Desktop
```

Keep the collection's recreated drive layout, for example `Collection\C\Users\Alice\AppData\Local\hermes\state.db`. The parser takes drive letters and original paths from that layout.

You can run the module during collection (`--module AlibiTrace --mdest ...`). The recommended route is to collect only and parse on the workstation (§5).

---

## 5. Parse and view: the AlibiTrace platform

### 5a. Web interface (recommended)

```bash
alibitrace ui                 # or: cd parser && python -m alibitrace ui
```

This opens `http://127.0.0.1:8765`. Click **Upload collection** and choose either:

- the UAC archive (`uac-*.tar.gz`, `.tgz` or `.tar`), or
- a `.zip` of the KAPE collection. The drive folders (`C\`, `D\` …) must be at the top level of the zip.

Each upload becomes a case. The evidence is stored unchanged with its SHA-256 and parsed in the background, after which you can browse **Overview**, **Conversations**, **Actions** and **Timeline**.

| Option | Default |
|---|---|
| `--port` | `8765` (127.0.0.1 only) |
| `--cases DIR` | `~/alibitrace-cases` |
| `--no-browser` | opens a browser |

The cases folder holds evidence and, unless redacted, credentials. Keep it off shared drives and out of git.

### 5b. Command line (scripts, evaluation, large cases)

```bash
# Linux / UAC
alibitrace parse <kit>/evidence/uac-<host>-linux-<time>.tar.gz -o ~/cases/case1
sudo alibitrace parse /mnt/target -o ~/cases/case1 --unallocated unalloc.bin   # dead-box

# Windows / KAPE
alibitrace scan  E:\Evidence\Collection -o C:\Cases\Inventory --input-format kape   # inventory + hashes only
alibitrace parse E:\Evidence\Collection -o C:\Cases\Case1 --input-format kape --no-carve
alibitrace validate C:\Cases\Case1                                                  # check the output
```

Useful options:

| Option | Effect |
|---|---|
| `--app hermes\|ollama\|all` | Which applications to parse (default `all`) |
| `--tz Europe/London` | Override the evidence host's time zone |
| `--hermes-home`, `--ollama-home`, `--ollama-desktop`, `--ollama-models` | Point at relocated, already-collected application folders |
| `--no-recovery` / `--no-carve` | Skip deleted-row recovery / swap and unallocated carving |
| `--show-secrets` | Keep credentials instead of `[REDACTED:<type>]` |
| `--workspace DIR --keep-workspace` | Keep the working copies for review |

The input, output and workspace folders must not overlap; the parser refuses to run if they do.

### 5c. What you get

Every output folder contains:

- `records.jsonl`: the canonical records in the shared schema ([parser/record.schema.json](parser/record.schema.json))
- `records.csv` and `timeline.csv`: flattened, for Timeline Explorer or Excel
- `summary.json`: counts, recovery statistics, the time-zone decision, hash checks and warnings
- `evidence_manifest.json` and `errors.jsonl`
- `README.md`: a plain-language guide to that run
- For Ollama only: `metadata_requests.json` and `correlations.jsonl`

---

## 6. Evaluation (lab only)

You only need this if you are measuring the tool. Run it on VM snapshots, never on real evidence. Linux:

```bash
# On the target VM (with Hermes configured): generate activity + ground truth
python3 <kit>/eval/driver.py <kit>/eval/scenarios/prompt_injection.json --out <kit>/runs/injection
# Collect (§3b), then on the workstation:
alibitrace parse <evidence> -o ~/cases/injection
python3 "Linux Solution/eval/score.py" <kit>/runs/injection/ground_truth.jsonl ~/cases/injection/records.jsonl --json score.json
```

The scenarios are `benign`, `autonomous_task`, `prompt_injection` and `deletion`. Revert the snapshot between them.

On Windows, without installing Hermes, you can build a synthetic staged collection:

```powershell
python 'Windows Solution/tests/fixtures/build_windows_fixture.py' C:\Lab\StagedCollection
```

---

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `Python was not found` on Windows | The Store alias is active. Install Python 3.10+ and turn off the alias (§1). |
| "no Hermes Agent home found" | The home was relocated. Pass `--hermes-home <original path>`, which must already be in the collection. |
| KAPE zip parsed as a plain folder | The drive folders are not at the top of the zip. Re-zip from inside the collection folder, or use the CLI with `--input-format kape`. |
| UI port in use | `alibitrace ui --port 8766` |
| Times look shifted | Check `summary.json → timezone`. Override with `--tz` if the collection's own zone was wrong or missing. |
| Packaging fails | Install the pinned `requirements-build.txt` first, and set `TEMP`/`TMP` (§4a). |
