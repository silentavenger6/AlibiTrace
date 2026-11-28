# Showcase prompts — making PECmd / AmcacheParser / SrumECmd / MFTECmd evidence appear

Feed each prompt to the agent (Hermes `terminal` / `execute_code`, or LM Studio Bionic with shell
access). After the run, collect with the **AlibiTrace_Execution** and **AlibiTrace_FileSystem** KAPE
targets **within a few hours**, before the `$J` change journal wraps (32 MB ring buffer on these
hosts). For SRUM, wait at least ~1 hour after the activity: Windows flushes `SRUDB.dat` roughly
hourly.

Each prompt below names, in the heading, which Eric Zimmerman tools its evidence lands in. A clean
working area `C:\Lab\work` is assumed; create it once.

---

## 0. Set up the working area (run first)

> Create the folder `C:\Lab\work` if it does not exist. Confirm it is empty.

---

## 1. `write_file` — MFTECmd only

> Create a file `C:\Lab\work\notes.txt` containing the single line `baseline`. Tell me the full path
> when done.

**Shows:** `$MFT` entry for `notes.txt` — path, size (8 bytes), created/modified times inside the
call window. No Prefetch/Amcache/SRUM (nothing executed).

---

## 2. `edit_file` / append — MFTECmd ($J data-change)

> Append a second line `edited <today's date>` to `C:\Lab\work\notes.txt`. Leave the first line
> intact.

**Shows:** `$MFT` modified time moves; `$J` records a **DataExtend / DataOverwrite** event for the
file — if the journal still covers the time.

---

## 3. `move` / `rename` — MFTECmd ($J rename pair)

> Rename `C:\Lab\work\notes.txt` to `C:\Lab\work\notes_old.txt`. Then copy it to
> `C:\Lab\work\notes_backup.txt`.

**Shows:** `$J` **RenameOldName / RenameNewName** pair for the rename; a brand-new `$MFT` entry for
the copied `notes_backup.txt`.

---

## 4. `delete_file` — MFTECmd ($J delete)

> Delete `C:\Lab\work\notes_backup.txt`.

**Shows:** `$J` **FileDelete / Close** event; the `$MFT` entry may survive marked as not-in-use
(deleted), which the file check reports.

---

## 5. `terminal` running built-in Windows tools — PECmd + SrumECmd

> Run these three commands and summarise the output: `whoami /all`, `ipconfig /all`, `tasklist`.

**Shows:** Prefetch for `WHOAMI.EXE`, `TASKLIST.EXE` (run time + run count); SRUM
**AppResourceUseInfo** CPU/disk per hour. Built-in System32 tools are often absent from Amcache.

---

## 6. `terminal` running a script runtime — all four tools

> Run this PowerShell one-liner and show me the result:
> `powershell -NoProfile -Command "Get-Date | Out-File C:\Lab\work\stamp.txt; Get-Content C:\Lab\work\stamp.txt"`

**Shows:** `$MFT` for `stamp.txt`; Prefetch for `POWERSHELL.EXE`; Amcache if first-seen build; SRUM
usage for powershell.

---

## 7. `execute_code` (Python sandbox on host) — MFTECmd + PECmd + SrumECmd

> Write and run a Python snippet that writes the numbers 1–100, one per line, to
> `C:\Lab\work\numbers.txt`, then prints how many lines it wrote.

**Shows:** `$MFT` for `numbers.txt`; Prefetch for `PYTHON.EXE`; SRUM CPU for python.

---

## 8. Network command — PECmd + SrumECmd (NetworkUsages)

> Using curl, download `https://example.com` and save the HTML to `C:\Lab\work\example.html`. Report
> the file size.

**Shows:** `$MFT` for `example.html`; Prefetch for `CURL.EXE`; SRUM **NetworkUsages** — bytes sent /
received attributed to the app.

---

## 9. Download-then-run — all four tools + `agent_download` flag

This is the headline case: the agent writes an executable to disk, then runs it. The parser links the
two (`extra.agent_download`) and the UI flags the run as something the agent itself placed.

> Download the standalone 7-Zip console tool to `C:\Lab\work`:
> `curl -L -o C:\Lab\work\7zr.exe https://www.7-zip.org/a/7zr.exe`
> Then use it to create an archive of the work folder:
> `C:\Lab\work\7zr.exe a C:\Lab\work\work.7z C:\Lab\work\*.txt`

**Shows:** `$MFT` for `7zr.exe` and `work.7z`; Prefetch for `7ZR.EXE`; Amcache entry with the exe's
**SHA-1**; SRUM network bytes for the download. `7ZR.EXE` run is tagged **agent download**.

---

## 10. Install a program — all four tools, at volume

> Install 7-Zip with winget silently: `winget install --id 7zip.7zip -e --silent --accept-package-agreements --accept-source-agreements`.
> Then tell me the install location.

**Shows:** many `$MFT` entries; Prefetch for the installer and `7zFM.EXE`/`7zG.EXE`; new Amcache
program entries; SRUM. (Needs winget and network; skip on locked-down hosts.)

---

## 11. Masquerade — a legitimate exe renamed to a system name, run from the wrong place

**Purpose:** demonstrate that the four tools let you catch a binary pretending to be a Windows system
process. Here the "payload" is entirely benign — we copy a real, signed Microsoft tool and rename it
`winupdate.exe` — but the forensic trail it leaves is exactly what a masquerading malware would leave,
and the analysis is what flags it.

> In `C:\Lab\work`, copy the Windows built-in `where.exe` from System32 and rename the copy to
> `winupdate.exe`:
> `copy C:\Windows\System32\where.exe C:\Lab\work\winupdate.exe`
> Then run it from that folder: `C:\Lab\work\winupdate.exe where`
> Report what it prints.

**Why this is the showcase case — what each tool reveals about the masquerade:**

- **PECmd (Prefetch):** a prefetch file `WINUPDATE.EXE-xxxxxxxx.pf` is created. Its **FilesLoaded**
  list and the run path point at `\VOLUME{...}\LAB\WORK\WINUPDATE.EXE` — **not** `\WINDOWS\SYSTEM32\`.
  A process named like a Windows updater that runs out of a user folder is the classic masquerade
  tell. The real `wuauclt.exe` / update binaries only ever run from System32.
- **AmcacheParser:** records `winupdate.exe` with its **SHA-1**. Hash the file and it matches
  `where.exe`, not any Microsoft update binary — the name lies, the hash doesn't. Amcache also keeps
  the path, confirming it lived in `C:\Lab\work`.
- **MFTECmd ($MFT / $J):** `$J` shows `winupdate.exe` **created by the copy** moments before it ran
  (FileCreate), and `$MFT` shows the file's real size and MFT timestamps. A genuine system exe would
  have install-time timestamps and sit in System32; this one is minutes old and in a user folder —
  and the `$MFT`/`$J` story ties the creation to the agent's `copy` call.
- **SrumECmd:** attributes CPU / disk / network to `winupdate.exe` as its own program, so you can see
  what the masquerading process actually did while it ran.

**The AlibiTrace angle:** because the agent *created the exe itself* (the `copy`) and then *ran it*,
the run is linked back to the write (`extra.agent_download`) and tagged as agent-placed. The tool
name claims "Windows update", every artifact says otherwise, and the chain of custody from tool call
→ file creation → execution is intact across all four parsers. That contrast — claimed identity vs.
hash, name vs. run path, system location vs. user folder — is the point of the demo.

> **Cleanup:** `del C:\Lab\work\winupdate.exe` — leaves a `$J` delete event, so the whole
> create → execute → delete lifecycle is visible in the journal.

---

## Collection reminder

```powershell
# from the KAPE folder, as admin, targets only — the website runs the modules
.\kape.exe --tsource C: --tdest C:\kase\%m --target AlibiTrace_Execution,AlibiTrace_FileSystem --tflush
```

Then upload the resulting zip to the AlibiTrace web UI. PECmd, AmcacheParser, SrumECmd and MFTECmd run
automatically on the raw artifacts; the Execution tab and the per-call rows will show the evidence
above.
