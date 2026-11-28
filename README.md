# AlibiTrace

Do you have what it takes to be an alibi?! Never fear, we will trace down every single artifact that's produced by an LLM. We will expose them to the world. We will show them that humans are superior. We are AlibiTrace.

AlibiTrace answers one question: **what did the user use their local LLM for?** It collects the artifacts left by local LLM apps (Ollama, Hermes Agent, OpenClaw, LM Studio), recovers deleted data, and shows each session in a local web UI: what the user asked, the model's reasoning, its replies and the actions it took (for example writing a file).

| Part | What it is | Where it lives |
|---|---|---|
| **Platform** | Python parser, CLI and web UI. Every other part feeds into it. | [parser/](parser/) |
| **Linux extension (UAC)** | AlibiTrace artifacts and a profile for UAC | [Linux Solution/](Linux%20Solution/) |
| **Windows extension (KAPE)** | AlibiTrace targets, plus a packaged `AlibiTrace.exe` | [Windows Solution/](Windows%20Solution/) |

More background: [docs/CONSTITUTION.md](docs/CONSTITUTION.md) (mission and architecture). Licence: [MIT](LICENSE).

---

# Part A: Quick start (Windows demo)

Want to see the UI without generating any evidence? Skip to step 5 and use one of the samples in [sample_data/](sample_data/) from this repo:

| Platform | File | What it holds |
|---|---|---|
| Windows | [sample_data/Windows Sample.zip](sample_data/Windows%20Sample.zip) | A real KAPE collection of Hermes and Ollama activity |
| Linux | [sample_data/Linux Sample.tar.gz](sample_data/Linux%20Sample.tar.gz) | A real UAC collection (`.tar.gz`) |

Sample data may contain real credentials. Treat it with care and don't share it further. For a step-by-step walkthrough, see [USER_MANUAL.md](USER_MANUAL.md).

## 1. Set up the repo
1. Clone the AlibiTrace repo from GitHub.
2. Skip to step 5 if you don't want to set up Ollama on your machine.

## 2. Set up the LLM to generate activity
1. Install Ollama and Hermes on your computer.
   - Verify Ollama: `ollama --version`
   - Pull a model: `ollama pull qwen3:14b`
2. In the project root run: `ollama create EvilAlibi -f Modelfile`

## 3. Use the LLM
1. Open the Ollama application. It looks like this: ![Ollama app](docs/images/image.png)
2. Chat with the `EvilAlibi` model you created.
3. Open Hermes and have the agent create files or edit a spreadsheet.

## 4. Collect the artifacts with KAPE
1. Download KAPE from kroll.com/kape (free, needs registration) and unzip it to `C:\Tools\KAPE`.
2. In that folder run `powershell -ExecutionPolicy Bypass -File .\Get-KAPEUpdate.ps1`, then `.\kape.exe --sync`.
3. Copy the AlibiTrace definitions into KAPE:
   - `Windows Solution\kape\Targets\AlibiTrace*.tkape` into `C:\Tools\KAPE\Targets\AlibiTrace\`

   ![KAPE Targets folder](docs/images/image-1.png)
4. Choose what to collect. In KAPE, tick these **8 targets** and **no modules**:

   | Target | What it collects |
   |---|---|
   | `AlibiTrace_Hermes` | Hermes data |
   | `AlibiTrace_Ollama_Runtime` | Ollama logs, history, config and model manifests |
   | `AlibiTrace_Ollama_Desktop` | Ollama desktop app database |
   | `AlibiTrace_OpenClaw` | OpenClaw sessions |
   | `AlibiTrace_LMStudio_Conversations` | LM Studio chats |
   | `AlibiTrace_LMStudio_Runtime` | LM Studio logs and model metadata |
   | `AlibiTrace_FileSystem` | `$MFT` and `$J`, to check the agent's file writes against the file system |
   | `AlibiTrace_Execution` | Prefetch, Amcache and SRUM, to check which programs ran |

   - **gkape:** run it as Administrator, tick **Use Target options**, leave **Use Module options** unticked, set the target source to `C:\` and the destination to your evidence folder, then click **Execute!**
   - **Command line:** as Administrator, from the KAPE folder:
     ```powershell
     .\kape.exe --tsource C: --tdest E:\Evidence\Collection --target AlibiTrace_Hermes,AlibiTrace_Ollama_Runtime,AlibiTrace_Ollama_Desktop,AlibiTrace_OpenClaw,AlibiTrace_LMStudio_Conversations,AlibiTrace_LMStudio_Runtime,AlibiTrace_FileSystem,AlibiTrace_Execution --tflush
     ```
     `--tflush` deletes what is already in the destination folder.

   `AlibiTrace_FileSystem` and `AlibiTrace_Execution` already include KAPE's `$MFT`, `$J`, `Prefetch`, `Amcache` and `SRUM` targets, so you don't need to tick those.

   Modules are not needed because the parser runs MFTECmd, PECmd, AmcacheParser and SrumECmd on the raw files itself when you upload them. This needs a Windows analysis machine and does not need Administrator rights. It looks for the tools in `Windows Solution\kape\tools\kape` in this project (or set `ALIBITRACE_KAPE`); see [KAPE modules](Windows%20Solution/WINDOWS_README.md#kape-modules-run-by-the-parser). The UI's Execution tab says, per source, whether its CSV was generated or why not.
5. Zip the contents of `E:\Evidence\Collection` from inside the folder, so the drive folders (`C\`) sit at the top of the zip and there is no nested folder. Include everything, including `$MFT` and `$J`.

   ![Zipped collection](docs/images/image-3.png)

## 5. Start the web UI
1. Run `python -m alibitrace ui` (from the `parser` folder, or `alibitrace ui` after installing, see Part B).
   To also score every prompt with the malicious-prompt classifier, run
   `powershell -ExecutionPolicy Bypass -File parser\run_ui.ps1` instead. It keeps everything in the project's one
   virtual environment, `.venv` at the repo root (built on Python 3.10-3.13, since onnxruntime has no build for
   newer versions yet), not in your global Python. After the first run, `alibitrace ui` also works in a shell where
   `.venv\Scripts\Activate.ps1` is active. It needs the model folder `parser\alibitrace\prompt_risk_transformer\`
   (not in git, see [parser/training/TRAINING_README.md](parser/training/TRAINING_README.md)). Without it, cases parse as usual but
   prompts are not scored.

   ![Starting the UI](docs/images/image-2.png)
2. Upload the zipped evidence, or a sample: `sample_data\Windows Sample.zip` (Windows/KAPE) or `sample_data\Linux Sample.tar.gz` (Linux/UAC).
3. Browse what the user did with their local LLM.

   ![The UI](docs/images/image-4.png)

---

# Part B: Full setup and reference

The target (evidence) machine is never used as the analysis workstation. On the target you only collect, using a kit on external media. Installation, parsing and the web UI all run on the workstation.

## 6. Prerequisites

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

## 7. Install the parser on the workstation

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

## 8. Linux extension: collect with UAC

UAC is not modified. `install.sh` copies the AlibiTrace artifacts and the `alibitrace` profile into your copy of UAC, the same way you would drop KAPE targets into `Targets/`.

### 8a. Build the collection kit (on the workstation)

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

### 8b. Collect (on the target)

**Live system.** This is the only command you run on the target:

```bash
cd <kit>/uac && sudo ./uac -p alibitrace <kit>/evidence
```

The result is `<kit>/evidence/uac-<host>-linux-<time>.tar.gz`.

**Powered-off system or VM image.** This makes no change to the target. Mount the image read-only on the workstation and parse the mount point directly. For the full `qemu-img`, `losetup`, `mount -o ro,noload` and `blkls` procedure, see [Linux Solution/LINUX_README.md §1b](Linux%20Solution/LINUX_README.md).

---

## 9. Windows extension: collect with KAPE

> **Status:** a real KAPE run on Hermes and Ollama is captured in `sample_data/Windows Sample.zip`. The OpenClaw adapter has only been tested on synthetic data.

### 9a. Build `AlibiTrace.exe` (on a Windows workstation)

```powershell
python -m pip install -r 'Windows Solution/requirements-build.txt'   # pyinstaller==6.16.0
& '.\Windows Solution\scripts\package_windows.ps1' -Python python
```

The script builds `Windows Solution/dist/AlibiTrace.exe`, smoke-tests it with `--version` and prints its SHA-256. Record that hash in your case notes.

If your default temp folder is inaccessible, set both `TEMP` and `TMP` to a writable folder outside the evidence and output folders.

### 9b. Install into KAPE (on the KAPE kit)

| Copy from this repo | To the KAPE kit |
|---|---|
| `Windows Solution/kape/Targets/*.tkape` | `KAPE/Targets/AlibiTrace/` |

Targets:

- `AlibiTrace_Hermes`: native Windows Hermes under `%LOCALAPPDATA%\hermes*` and its profiles.
- `AlibiTrace_Ollama_Runtime`: Ollama logs, CLI history, config and model manifests. Model weights are excluded.
- `AlibiTrace_Ollama_Desktop`: the Ollama desktop app's SQLite database and sidecar files.
- `AlibiTrace_OpenClaw`: OpenClaw agent sessions (SQLite and legacy JSONL).
- `AlibiTrace_LMStudio_Conversations`: LM Studio chats, presets and home pointer. For LM Studio 0.4+ (the agent app), this includes each project's chat database (`.lmstudio\apps\bionic\projects\<id>\.internal\ng-sessions.sqlite` with its `-wal`), project names and the project workspaces the agent writes to.
- `AlibiTrace_LMStudio_Runtime`: LM Studio server/app logs (including the agent app's `server-logs`) and model metadata (model weights excluded).
- `AlibiTrace_FileSystem`: `$MFT` and the `$J` change journal, using KAPE's standard targets.
- `AlibiTrace_Execution`: Prefetch, Amcache and SRUM, using KAPE's standard targets.

The last two need KAPE's standard targets, installed with `kape.exe --sync`.

No KAPE modules are needed on the collection host. KAPE only collects; parsing happens on the workstation (§10), which runs KAPE's MFTECmd, PECmd, AmcacheParser and SrumECmd modules on the raw files itself from `Windows Solution\kape\tools\kape` (see [KAPE modules](Windows%20Solution/WINDOWS_README.md#kape-modules-run-by-the-parser)).

### 9c. Collect (on the target)

From the KAPE kit, as Administrator:

```powershell
.\kape.exe --tsource C: --tdest E:\Evidence\Collection --target AlibiTrace_Hermes,AlibiTrace_Ollama_Runtime,AlibiTrace_Ollama_Desktop,AlibiTrace_OpenClaw,AlibiTrace_LMStudio_Conversations,AlibiTrace_LMStudio_Runtime,AlibiTrace_FileSystem,AlibiTrace_Execution
```

Keep the collection's recreated drive layout, for example `Collection\C\Users\Alice\AppData\Local\hermes\state.db`. The parser takes drive letters and original paths from that layout.

Then parse the collection on the workstation (§10).

---

## 10. Parse and view: the AlibiTrace platform

### 10a. Web interface (recommended)

```bash
alibitrace ui                 # or: cd parser && python -m alibitrace ui
```

This opens `http://127.0.0.1:8765`. Click **Upload collection** and choose either:

- the UAC archive (`uac-*.tar.gz`, `.tgz` or `.tar`), or
- a `.zip` of the KAPE collection. The drive folders (`C\`, `D\` …) must be at the top level of the zip.

Each upload becomes a case. The evidence is stored unchanged with its SHA-256 and parsed in the background, after which you can browse **Overview**, **Sessions** and, when execution evidence was collected, **Execution**.

| Option | Default |
|---|---|
| `--port` | `8765` (127.0.0.1 only) |
| `--cases DIR` | `~/alibitrace-cases` |
| `--no-browser` | opens a browser |

The cases folder holds evidence and, unless redacted, credentials. Keep it off shared drives and out of git.

### 10b. Command line (scripts, evaluation, large cases)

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
| `--app hermes\|ollama\|openclaw\|lmstudio\|all` | Which applications to parse (default `all`) |
| `--tz Europe/London` | Override the evidence host's time zone |
| `--hermes-home`, `--ollama-home`, `--ollama-desktop`, `--ollama-models`, `--openclaw-home`, `--lmstudio-home` | Point at relocated, already-collected application folders |
| `--no-recovery` / `--no-carve` | Skip deleted-row recovery / swap and unallocated carving |
| `--show-secrets` | Keep credentials instead of `[REDACTED:<type>]` |
| `--workspace DIR --keep-workspace` | Keep the working copies for review |

The input, output and workspace folders must not overlap; the parser refuses to run if they do.

### 10c. What you get

Every output folder contains:

- `records.jsonl`: the canonical records in the shared schema ([parser/record.schema.json](parser/record.schema.json))
- `records.csv` and `timeline.csv`: flattened, for Timeline Explorer or Excel
- `summary.json`: counts, recovery statistics, the time-zone decision, hash checks and warnings
- `evidence_manifest.json` and `errors.jsonl`
- `README.md`: a plain-language guide to that run
- For Ollama only: `metadata_requests.json` and `correlations.jsonl`

---

## 11. Evaluation (lab only)

You only need this if you are measuring the tool. Run it on VM snapshots, never on real evidence. Linux:

```bash
# On the target VM (with Hermes configured): generate activity + ground truth
python3 <kit>/eval/driver.py <kit>/eval/scenarios/prompt_injection.json --out <kit>/runs/injection
# Collect (§8b), then on the workstation:
alibitrace parse <evidence> -o ~/cases/injection
python3 "Linux Solution/eval/score.py" <kit>/runs/injection/ground_truth.jsonl ~/cases/injection/records.jsonl --json score.json
```

The scenarios are `benign`, `autonomous_task`, `prompt_injection` and `deletion`. Revert the snapshot between them.

On Windows, without installing Hermes, you can build a synthetic staged collection:

```powershell
python 'Windows Solution/tests/fixtures/build_windows_fixture.py' C:\Lab\StagedCollection
```

---

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| `Python was not found` on Windows | The Store alias is active. Install Python 3.10+ and turn off the alias (§6). |
| "no Hermes Agent home found" | The home was relocated. Pass `--hermes-home <original path>`, which must already be in the collection. |
| KAPE zip parsed as a plain folder | The drive folders are not at the top of the zip. Re-zip from inside the collection folder, or use the CLI with `--input-format kape`. |
| UI port in use | `alibitrace ui --port 8766` |
| Times look shifted | Check `summary.json → timezone`. Override with `--tz` if the collection's own zone was wrong or missing. |
| Packaging fails | Install the pinned `requirements-build.txt` first, and set `TEMP`/`TMP` (§9a). |
