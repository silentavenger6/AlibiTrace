# AlibiTrace User Manual

A step-by-step guide to collecting evidence of local LLM use and reading it in AlibiTrace. To learn how the project works inside and how the repository is organised, see the [README](README.md).

---

## The steps at a glance

0. **Prepare** your analysis computer (once).
1. **Collect** evidence from the suspect computer: [Windows with KAPE](#step-1a-collect-from-windows-with-kape) or [Linux with UAC](#step-1b-collect-from-linux-with-uac).
2. **Start** AlibiTrace.
3. **Upload** the evidence. It becomes a *case*.
4. **Read** the results in the Overview, Sessions and Execution tabs.
5. **Save** the result files.

Only want to look around? Do step 0, then go to [Try it with the sample data](#try-it-with-the-sample-data).

> **Important:** never use the suspect (evidence) computer to analyse. On it you only *collect*, from external media, writing to external media. Installation, parsing and the web UI all run on your analysis computer.

---

## Step 0: Prepare your analysis computer

You need:

- Windows or Linux, with Python **3.10 to 3.14** (onnxruntime has no build for newer versions yet)
- Git, with Git LFS (`git lfs version` should print a version)
- A modern web browser

On Windows, check that `python` runs a real installation. If it opens the Microsoft Store instead, install Python from python.org and tick "Add to PATH", or turn off the alias under *Settings → Apps → Advanced app settings → App execution aliases*.

Then get AlibiTrace and install it:

```powershell
git clone https://github.com/silentavenger6/AlibiTrace.git
cd AlibiTrace
git lfs pull                          # the prompt classifier's model and the sample data
python -m pip install -e ./parser     # adds the `alibitrace` command
alibitrace --version                  # should print: alibitrace 0.2.0
```

> Prefer not to touch your global Python? Skip the `pip install` and run `powershell -ExecutionPolicy Bypass -File parser\run_ui.ps1` in step 2. It installs into a private `.venv` and starts the UI.

---

## Step 1a: Collect from Windows with KAPE

KAPE (Kroll Artifact Parser and Extractor) copies files from a running Windows computer. AlibiTrace adds 8 *targets* that tell KAPE which files to copy.

### Build the KAPE kit (once, on your analysis computer)

1. Download KAPE from [kroll.com/kape](https://www.kroll.com/kape) (free, needs registration) and unzip it to a USB stick or external drive, for example `E:\KAPE`.
2. In that folder, update KAPE and download its standard targets:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Get-KAPEUpdate.ps1
   .\kape.exe --sync
   ```
3. Copy AlibiTrace's targets from this repo into KAPE: `Windows Solution\kape\Targets\AlibiTrace*.tkape` go into `E:\KAPE\Targets\AlibiTrace\` (create the folder).

   ![KAPE Targets folder](docs/images/image-1.png)

4. **For the Execution tab:** AlibiTrace runs Eric Zimmerman's tools on the collected files itself. You need **MFTECmd**, **PECmd**, **AmcacheParser** and **SrumECmd** in a KAPE folder's `Modules\bin` on your **analysis computer**. Download them from [ericzimmerman.github.io](https://ericzimmerman.github.io/) or with `kape.exe --sync`.
   - Then copy that KAPE folder to `Windows Solution\kape\tools\kape` in this repo, or set the `ALIBITRACE_KAPE` environment variable to it.
   - Without these tools, cases still parse, but the Execution tab marks those sources as missing.

### Collect (on the suspect computer)

Plug in the kit and run KAPE **as Administrator**. Tick these **8 targets** and **no modules**:

| Target | What it collects |
|---|---|
| `AlibiTrace_Hermes` | Hermes Agent data |
| `AlibiTrace_Ollama_Runtime` | Ollama logs, history, config and model manifests |
| `AlibiTrace_Ollama_Desktop` | Ollama desktop app database |
| `AlibiTrace_OpenClaw` | OpenClaw sessions |
| `AlibiTrace_LMStudio_Conversations` | LM Studio chats |
| `AlibiTrace_LMStudio_Runtime` | LM Studio logs and model metadata |
| `AlibiTrace_FileSystem` | `$MFT` and `$J`, to check the agent's file writes |
| `AlibiTrace_Execution` | Prefetch, Amcache and SRUM, to check which programs ran |

You can collect with either the gkape window or the command line:

- **gkape (the KAPE window):**
  1. Tick **Use Target options** and leave **Use Module options** unticked.
  2. Set **Target source** to `C:` and **Target destination** to a folder on your external drive, for example `E:\Evidence\Collection`.
  3. Tick the 8 targets and click **Execute!**
- **Command line (as Administrator, from the KAPE folder):**
  ```powershell
  .\kape.exe --tsource C: --tdest E:\Evidence\Collection --target AlibiTrace_Hermes,AlibiTrace_Ollama_Runtime,AlibiTrace_Ollama_Desktop,AlibiTrace_OpenClaw,AlibiTrace_LMStudio_Conversations,AlibiTrace_LMStudio_Runtime,AlibiTrace_FileSystem,AlibiTrace_Execution --tflush
  ```
  `--tflush` empties the destination folder first.

You don't need to tick KAPE's own `$MFT`, `$J`, `Prefetch`, `Amcache` or `SRUM` targets: the AlibiTrace ones already include them. You also don't need modules, because parsing happens on your analysis computer. KAPE keeps the original folder layout (for example `Collection\C\Users\Alice\AppData\Local\hermes\state.db`), and AlibiTrace uses it to work out drive letters and original paths.

### Zip the collection

Open `E:\Evidence\Collection` and zip its **contents**, so the drive folders (such as `C\`) are at the very top of the zip with no extra folder around them. Include everything, including `$MFT` and `$J`.

![Zipped collection](docs/images/image-3.png)

**Timing tips:**

- The change journal (`$J`) overwrites its oldest entries, so collect soon after the activity.
- SRUM is written to disk about once an hour, so wait at least an hour after the activity before collecting.

---

## Step 1b: Collect from Linux with UAC

UAC (Unix-like Artifacts Collector) is a shell script that copies files from a running Linux computer. AlibiTrace adds an `alibitrace` *profile* that tells UAC what to collect. UAC itself is not modified.

### Build the UAC kit (once, on your analysis computer)

The kit is a USB stick or a VM shared folder, written `<kit>` below.

1. Download UAC onto the kit:
   ```bash
   git clone https://github.com/tclahr/uac.git <kit>/uac
   ```
2. Install AlibiTrace's profile and artifacts into it. From the AlibiTrace folder, on Linux or in Git Bash on Windows:
   ```bash
   sh "Linux Solution/uac/install.sh" <kit>/uac
   ```
   It prints `Installed AlibiTrace artifacts into <kit>/uac`. You should now have:
   - `<kit>/uac/profiles/alibitrace.yaml`: the profile you run.
   - `<kit>/uac/artifacts/alibitrace/`, containing:
     - `agents.yaml`: Hermes, OpenClaw and Ollama, including the Ollama service journal.
     - `swap.yaml`: swap files and partitions.
     - `system_context.yaml`: date, time zone and host name.
     - `system_logs.yaml`: extra logs for the Execution tab.

Run `install.sh` again whenever you update this repo, so the kit has the latest artifacts.

### Collect (on the suspect computer)

Plug in or mount the kit, then run this one command. `sudo` is needed to read other users' homes and the Ollama service store (`/usr/share/ollama/.ollama`):

```bash
cd <kit>/uac && sudo ./uac -p alibitrace <kit>/evidence
```

When it finishes you have `<kit>/evidence/uac-<host>-linux-<time>.tar.gz`, plus UAC's own log of what it did. Swap is included, so the file can be large. Copy the `.tar.gz` to your analysis computer.

> **Powered-off computer or VM disk image?** You can avoid touching the target at all:
> 1. Mount the image read-only on your analysis computer.
> 2. Parse the mount point from the command line, for example `sudo alibitrace parse /mnt/target -o ~/cases/case1 --unallocated unalloc.bin`. The web UI only takes uploads, so this has to be done from the command line.
>
> The full `qemu-img`, `losetup`, `mount -o ro,noload` and `blkls` procedure is in [LINUX_README.md §1b](Linux%20Solution/LINUX_README.md).

---

## Optional: generate test activity

To practise on your own computer, create some local LLM activity before collecting:

1. Install Ollama (and optionally Hermes Agent), then check Ollama works: `ollama --version`.
2. Pull the base model named on the `FROM` line of the repo's `Modelfile`.
3. In the repo root, create the test model: `ollama create EvilAlibi -f Modelfile`.
4. Chat with `EvilAlibi` in the Ollama app or with `ollama run EvilAlibi`. ![Ollama app](docs/images/image.png)
5. In Hermes, ask the agent to create files or edit a spreadsheet.

Then collect with step 1a or 1b.

---

## Step 2: Start AlibiTrace

On your analysis computer, in the AlibiTrace folder:

```powershell
alibitrace ui
```

Your browser opens at **http://127.0.0.1:8765**. The server only listens on your own computer.

Handy options:

| Option | What it does |
|---|---|
| `--port 8766` | Use another port if 8765 is busy |
| `--cases D:\MyCases` | Store cases in this folder (default `~/alibitrace-cases`) |
| `--no-browser` | Don't open the browser automatically |

![Starting the UI](docs/images/image-2.png)

---

## Step 3: Upload and open a case

1. On the home page (**Cases**), click **Upload collection**.
2. Choose your Windows `.zip` or Linux `.tar.gz` (`.tgz` and `.tar` also work).
3. A new row appears in the cases table. Wait for the status to become **Ready**.
4. Click the case to open it.

AlibiTrace keeps your original file unchanged and records its SHA-256 hash.

What the status badges mean:

| Status | Meaning |
|---|---|
| **Queued** / **Parsing** | Waiting, or working on it. The page refreshes by itself. |
| **Ready** | Done. Open the case. |
| **No agent data** | Nothing from a supported app was found. Check the zip layout (see Troubleshooting). |
| **Failed** | Something went wrong. Check `parser.log` or try uploading again. |
| **Stopped** / **Interrupted** | Parsing was cancelled or cut short. Parse again. |

After updating AlibiTrace, open **Case details** and click **Parse again** so existing cases pick up the changes.

---

## Step 4: Read the results

Inside a case you will see up to three tabs. Use the **Times in** switch at the top to show times in the evidence computer's local time zone or in **UTC**.

![The UI](docs/images/image-4.png)

### Overview: the case at a glance

- **Case summary and activity heatmap:** what was found and when.
- **Timeline:** each burst of activity per app, with its first prompt and badges for anything unusual.
- **Also on this tab:** the tools used, hash checks and warnings.

Times marked **≈ … time inferred** were not recorded by the app. AlibiTrace worked them out, for example by matching Ollama CLI prompts on Linux to the server's request log. Hover over the label to see how.

### Sessions: what happened, conversation by conversation

- The **left list** has every conversation. Pick one.
- On the right you read it turn by turn: the user's prompt, the model's thinking, its replies, and every **tool call** with its input and output.
- Use **Find in this session** to search inside a conversation.
- Badges show how much of a session was **intact** versus **recovered** from deleted data. If a message was edited, a slider lets you replay its earlier versions.
- Each prompt has a **risk score** from the malicious-prompt classifier. A "–" means the classifier could not be loaded when the case was parsed; the case's warnings say why.

![Sessions](docs/images/image-5.png)

### Execution: did it really run?

This tab appears only if the collection included execution evidence (Windows Prefetch/Amcache/SRUM, or Linux system logs). On Linux it is called **Execution (Linux logs)**.

It lines up what the agent *claimed* it did with what the operating system *recorded*:

- Which evidence sources were available (Generated, CSV in upload, Not collected; red means missing).
- **Programs the agent wrote to disk**, marked with an **agent download** badge.
- What ran during each conversation.
- Agent programs that ran *outside* any conversation.

![Execution](docs/images/image-6.png)

![Execution](docs/images/image-7.png)

### Record details

Click any record anywhere to open a side panel with all its fields, where it came from, and its hash. Each record has its own link, so you can bookmark or share an exact spot in the case.

---

## Step 5: Save your results

1. Open the case's **Overview** tab.
2. Click **Case details ▾** near the top of the tab to expand it, then **scroll to the bottom of the expanded section**. You will find a row called **Parser output**.
3. Click a file to download it:

| File | What it is | Best for |
|---|---|---|
| `records.csv` | Every recovered record as a table | Excel, Timeline Explorer |
| `records.jsonl` | The same records in full detail | Scripts and tools |
| `summary.json` | Totals, time zone used, hash checks, warnings | Quick facts for your report |
| `README.md` | A plain-language guide to this run | Reading first |
| `parser.log` | What the parser did, including problems | Troubleshooting |

The same files (plus `timeline.csv` and `evidence_manifest.json`) are also on disk in your cases folder, in a sub-folder for the case (default `~/alibitrace-cases`).

---

## Try it with the sample data

You can explore without collecting anything. After step 0 (including `git lfs pull`), start the UI (step 2) and upload one of these from [`sample_data`](sample_data/):

| Platform | File | What it holds |
|---|---|---|
| Windows | `Windows Sample.zip` | A real KAPE collection of Hermes and Ollama activity |
| Linux | `Linux Sample.tar.gz` | A real UAC collection of Hermes, OpenClaw and Ollama activity |

> Sample data may contain real credentials. Treat it with care and don't share it further.

---

## Good to know

- **Execution matches are circumstantial.** "This program ran around the time of this tool call" is strong supporting evidence, not proof of which process did what.
- **A tool result is what the app reported.** It is the application's claim, not independently verified.
- **Ollama on Linux keeps no replies.** You see the typed prompts and the server's request log, not the model's answers.
- **Credentials are hidden** as `[REDACTED:<type>]` only when they match known patterns.
- **Protect the cases folder.** It holds the evidence and may hold credentials. Keep it off shared drives and out of git.
- **The Execution tab needs Windows** to produce its Windows results, because the parser runs Windows tools on the raw files.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Python was not found` | Install Python 3.10–3.14 and turn off the Microsoft Store alias (step 0). |
| `pip install` fails on onnxruntime | Your Python is newer than 3.14. Install 3.14 or older. |
| Port already in use | `alibitrace ui --port 8766` |
| Status says **No agent data** | The zip layout is likely wrong. Re-zip from *inside* the collection folder so `C\` is at the top. |
| Zip treated as a plain folder | Same fix as above, or use the command line with `--input-format kape` ([README §5](README.md#5-command-line-reference)). |
| `install.sh` says "does not look like a UAC checkout" | Point it at the folder that contains the `uac` script, `artifacts/` and `profiles/`. |
| UAC says the profile `alibitrace` does not exist | `install.sh` was not run on this copy of UAC. Run it (step 1b). |
| No Ollama data from a Linux computer | UAC was not run with `sudo`, or the kit has older artifacts. Re-run `install.sh` and collect again. |
| Times look wrong | Check `summary.json` for the time zone used. Re-parse from the command line with `--tz <zone>` if needed. |
| Execution tab is empty or red | The tools could not run (not a Windows analysis computer, or MFTECmd, PECmd, AmcacheParser and SrumECmd are missing; see step 1a), or those items weren't collected. See the status of each source on the tab. |
| Risk score shows "–" | The classifier could not be loaded. Run `git lfs pull` and reinstall, then **Parse again**. |

---

## Learn more

- [README](README.md): how AlibiTrace works, repository structure, command-line reference
- [Linux guide](Linux%20Solution/LINUX_README.md): everything the UAC profile collects, dead-box collection, the Linux execution check
- [Windows guide](Windows%20Solution/WINDOWS_README.md): the NTFS and Prefetch/Amcache/SRUM checks
