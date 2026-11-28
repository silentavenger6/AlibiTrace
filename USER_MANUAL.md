# AlibiTrace User Manual

A short, step-by-step guide to using AlibiTrace. For full setup and command-line details, see the [README](README.md).

---

## The 5 steps at a glance

1. **Collect** evidence from the suspect computer.
2. **Start** AlibiTrace.
3. **Upload** the evidence. It becomes a *case*.
4. **Read** the results in the Overview, Sessions and Execution tabs.
5. **Save** the result files.

---

## Before you start

You need, on your **analysis computer**:

- Python **3.10 or newer**
- Git
- A modern web browser

> **Important:** never use the suspect (evidence) computer to analyse. On it you only *collect*.

---

## Step 1: Collect the evidence

Pick the one that matches the suspect computer. The exact commands are in the [README](README.md) (Part A step 4 and Part B sections 8 and 9), so they are not repeated here.

| Suspect computer | Tool | What you end up with |
|---|---|---|
| **Windows** | KAPE with the 8 `AlibiTrace_*` targets (no modules) | A **`.zip`** of the collection |
| **Linux** | UAC with the `alibitrace` profile | A **`uac-<host>-linux-<time>.tar.gz`** file |

> **Get your own Windows parsing tools (Execution tab).** To get Windows Execution results you must download **PECmd** (Prefetch), **AmcacheParser** (Amcache) and **SrumECmd** (SRUM) yourself, plus **MFTECmd** for the file-system check, from [ericzimmerman.github.io](https://ericzimmerman.github.io/) or via `kape.exe --sync`. Put them in `Windows Solution\kape\tools\kape`, or set the `ALIBITRACE_KAPE` environment variable to the folder that holds them. Without them the Execution tab will show those sources as missing.

**Windows zip tip:** zip the *contents* of the collection folder, so the drive folders (such as `C\`) are at the very top of the zip, with no extra folder around them. Include `$MFT` and `$J`.

---

## Step 2: Start AlibiTrace

On your analysis computer, in the AlibiTrace folder, with Python 3.10 to 3.14:

```powershell
git lfs pull
python -m pip install -e ./parser
alibitrace ui
```

`git lfs pull` fetches the malicious-prompt classifier's model, and the install includes its runtime (onnxruntime), so every prompt gets a risk score.

Your browser opens at **http://127.0.0.1:8765**.

Handy options:

| Option | What it does |
|---|---|
| `--port 8766` | Use another port if 8765 is busy |
| `--cases D:\MyCases` | Store cases in this folder (default `~/alibitrace-cases`) |
| `--no-browser` | Don't open the browser automatically |

> Prefer not to touch your global Python? `powershell -ExecutionPolicy Bypass -File parser\run_ui.ps1` does the same
> install in a private `.venv` at the repo root and starts the UI.

If the risk score shows "–", the classifier could not be loaded when that case was parsed; the case's warnings say why.
Fix that, then use **Parse again** under Case details.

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

---

## Step 4: Read the results

Inside a case you will see up to three tabs. Use the **Times in** switch at the top to show times in the evidence computer's local time zone or in **UTC**.

![The UI](docs/images/image-4.png)

### Overview: Review the case summary, activity heatmap, timeline, tools, hash checks, and warnings. Full setup and command details are in the README.

### Sessions: what happened, conversation by conversation

- The **left list** has every conversation. Pick one.
- On the right you read it turn by turn: the user's prompt, the model's thinking, its replies, and every **tool call** with its input and output.
- Use **Find in this session** to search inside a conversation.
- Badges show how much of a session was **intact** versus **recovered** from deleted data. If a message was edited, a slider lets you replay its earlier versions.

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

You can explore without collecting anything. Upload one of the files in the [`sample_data`](sample_data/) folder:

| Platform | File |
|---|---|
| Windows | `Windows Sample.zip` |
| Linux | `Linux Sample.tar.gz` |
| Linux | `Linux Sample 2.tar.gz` |

> Sample data may contain real credentials. Treat it with care and don't share it further.

---

## Good to know

- **Execution matches are circumstantial.** "This program ran around the time of this tool call" is strong supporting evidence, not proof of which process did what.
- **Collect soon, and not too early.** The Windows change journal (`$J`) wraps and forgets old entries, so collect promptly. SRUM is saved to disk about hourly, so collect more than an hour after the activity.
- **A tool result is what the app reported.** It is the application's claim, not independently verified.
- **Credentials are hidden** as `[REDACTED:<type>]` only when they match known patterns.
- **Protect the cases folder.** It holds the evidence and may hold credentials. Keep it off shared drives and out of git.
- **The Execution tab needs Windows** to produce its Windows results, because the parser runs KAPE's Windows tools on the raw files.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Python was not found` | Install Python 3.10+ and turn off the Microsoft Store alias. |
| Port already in use | `alibitrace ui --port 8766` |
| Status says **No agent data** | The zip layout is likely wrong. Re-zip from *inside* the collection folder so `C\` is at the top. |
| Zip treated as a plain folder | Same fix as above, or use the command line with `--input-format kape`. |
| Times look wrong | Check `summary.json` for the time zone used. Re-parse with `--tz <zone>` if needed. |
| Execution tab is empty or red | The tools could not run (not a Windows analysis computer, or you haven't added PECmd, AmcacheParser, SrumECmd and MFTECmd, see Step 1), or those items weren't collected. See the status of each source on the tab. |
| Risk score shows "–" | The optional risk model isn't installed. This is normal. |

---

## Learn more

- [README](README.md): full setup, KAPE and UAC commands, command-line options
- [Parser and web UI details](parser/PARSER_README.md)
- [Windows guide](Windows%20Solution/WINDOWS_README.md)
- [Linux guide](Linux%20Solution/LINUX_README.md)
