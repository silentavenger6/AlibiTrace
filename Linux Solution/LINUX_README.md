# AlibiTrace for Linux (Ubuntu)

The Linux component has two parts, the same split as the Windows/KAPE side:

| Part | What it is | Where it lives |
|---|---|---|
| Collection | UAC artifacts and a profile (UAC itself is not modified) | `uac/` |
| Parsing, recovery, attribution | The shared AlibiTrace parser (Python 3.10+, standard library only) | `../parser/` |
| Evaluation | Scripted scenarios, ground truth and scoring | `eval/` |

UAC already ships `files/applications/ai_tools/hermes.yaml`, but its file-name filter (`*.db`, `*.json`, `*.yaml`…) leaves out the evidence that matters most:

- `state.db-wal`, which holds uncommitted rows and frames from older WAL generations (deleted messages);
- `logs/agent.log*`, where every agent action is tagged with its session and every prompt's first 80 characters are logged;
- `.hermes_history`, `memories/` and `SOUL.md`;
- the timestamped `config.yaml` backups.

It also has no exclusions, so it copies about 2.5 GB of bundled source code and runtimes. `uac/artifacts/alibitrace/agents.yaml` replaces it, and collects OpenClaw and Ollama in the same run (one section per agent, scoped like the Windows KAPE targets).

The earlier Hermes-only artifacts (`hermes.yaml`, `hermes_execution.yaml`) are kept for reference in `uac/backup/`, which `install.sh` does not copy. Do not put them back in `artifacts/alibitrace/`: the profile runs every file there, so Hermes would be collected twice and its journal entries duplicated.

## 1. Collect

The machine that ran the LLM tools is the evidence. Nothing is installed or analysed on it. It is touched only to collect, from external media, writing to external media, or not at all if its disk is imaged. Analysis runs on a separate workstation: a clean Linux VM, or Windows.

| Machine | Role | What runs there |
|---|---|---|
| Target (ran Hermes) | Evidence | UAC from a collection kit, or nothing (dead-box) |
| Workstation | Analysis | `alibitrace parse`, recovery, carving, reports |

### a) Live collection (target running)

This is the only way to capture running processes, network connections and the swap in use.

On the workstation, build a collection kit on a USB stick or a VM shared folder (`<kit>` below). `install.sh` copies `artifacts/alibitrace/` and `profiles/alibitrace.yaml` into the UAC copy:

```bash
git clone https://github.com/tclahr/uac.git <kit>/uac
sh "AlibiTrace/Linux Solution/uac/install.sh" <kit>/uac
```

On the target, run UAC from the kit and write the evidence back to it. This is the only command run on the target:

```bash
cd <kit>/uac && sudo ./uac -p alibitrace <kit>/evidence
```

UAC records its own actions in `uac.log`; its small footprint (the `sudo` log entry, its processes) is part of the report. Check `./uac --help` for artifact and profile validation.

### b) Dead-box collection (target powered off)

This makes no change to the target, and suits VM-based evaluation. Copy the VM's disk to the workstation and open it read-only:

```bash
sudo apt install -y qemu-utils sleuthkit
qemu-img convert -O raw target.vmdk target.raw && sha256sum target.raw > target.raw.sha256
sudo losetup --read-only --find --show -P target.raw    # e.g. /dev/loop0
lsblk /dev/loop0                                         # the ext4 root partition (LVM: sudo vgchange -ay)
sudo mkdir -p /mnt/target && sudo mount -o ro,noload /dev/loop0p3 /mnt/target   # noload: no journal replay
sudo blkls -A /dev/loop0p3 > unalloc.bin                 # unallocated space, for carving
```

Parse `/mnt/target` directly in step 2. AlibiTrace reads a mounted filesystem the same way it reads a UAC collection: it finds every user's Hermes home and carves `/swap.img`. It needs `sudo` because home folders are private.

What the `alibitrace` profile collects:

| Artifact | Contents |
|---|---|
| `alibitrace/agents.yaml`, Hermes | Every Hermes home (`~/.hermes`, profiles): databases with `-wal`/`-shm`, rotated logs, prompt history, memories, persona, config and backups, cron, kanban, session routing, gateway/runtime state. Also a bodyfile with original MACB times and file hashes. The excluded source checkout and runtimes (`hermes-agent/`, `tools/`) get timestamps only (`hermes_runtime.bodyfile.txt`), which show packages the agent installed or code it changed. Launchers, desktop entries, and journal entries of the `hermes-gateway` service and of `hermes` processes (JSON) go to `alibitrace/hermes_execution/`. |
| `alibitrace/agents.yaml`, OpenClaw | Every `~/.openclaw*` home: `openclaw.json*`, `state/openclaw.sqlite*` and each `agents/*/agent/openclaw-agent.sqlite*` with sidecars, session JSON/JSONL (including deleted/reset transcripts), gateway logs, and the gateway's journal. Workspaces, auth files, browser profiles and media are not copied; the bodyfile still records their timestamps. |
| `alibitrace/agents.yaml`, Ollama | `~/.ollama` and the service store `/usr/share/ollama/.ollama`: CLI `history`, `server.json`, `config.json`, the public key and model manifests. Model blobs get timestamps only. The `ollama.service` journal holds one line per API request (time, client, endpoint). |
| `alibitrace/agents.yaml`, all agents | Relocated homes (`HERMES_HOME`, `OPENCLAW_STATE_DIR`, `OLLAMA_MODELS`), launcher timestamps, running agent processes and their connections (Ollama :11434, OpenClaw gateway :18789), in `alibitrace/agents/`. |
| `alibitrace/swap.yaml` | `/swap.img`, `/swapfile`, other active swap files, swap partitions (`dd`, gzip). |
| `alibitrace/system_context.yaml` | `date -R`, time zone and host name: Hermes logs are in local time, `state.db` in UTC. |
| `alibitrace/system_logs.yaml` | Only what UAC's built-ins miss: dpkg file manifests and shipped MD5 sums (`/var/lib/dpkg/info/*.list`, `*.md5sums`), RPM file lists, executable files in `/tmp`, `/var/tmp`, `/dev/shm`, `~/Downloads`, `~/.local/bin` (up to 50 MB each) and their hashes, user desktop entries, `getcap` output, mysql/psql/node histories, `journalctl --header`, the effective `journald.conf`, `/proc/net/dev` and CPU/memory/I/O counters of running agent processes. Every entry only reads. |
| UAC built-ins added for the execution check | All of `/var/log` (`var_log.yaml`: auth.log, syslog, kern.log, persistent journal incl. `*.journal~`, audit, `account/pacct`, wtmp/btmp/lastlog, sysstat, apt/dpkg and their rotations), `/run/log` (volatile journal), python/sqlite/less/vim/wget histories, `recently-used.xbel`, trash info, `known_hosts`, dpkg status, `journalctl --list-boots`, `auditctl -l/-s`, `mount`, `findmnt`, `dpkg -l/-V`. |
| UAC built-ins | Shell history, `/var/log` (apt/dpkg), the journal, systemd units, `/etc`, users, processes, sockets, and a system-wide bodyfile (`bodyfile/bodyfile.txt`, timestamps of every file, no copies) for the effects of the agent's commands outside its home. |

UAC does not collect unallocated space. Take it from a disk image as in 1b (`blkls -A`) and pass it with `--unallocated`.

## 2. Parse (on the workstation, Linux or Windows)

The simplest way is the web interface. It opens in the browser; upload the `uac-*.tar.gz` with the **Upload collection** button and browse the overview timeline and the sessions when parsing finishes:

```bash
cd parser
python3 -m alibitrace ui        # http://127.0.0.1:8765, cases stored in ~/alibitrace-cases
```

From the command line, for scripts and evaluation:

```bash
cd parser
python3 -m alibitrace parse <kit>/evidence/uac-<host>-linux-<time>.tar.gz -o ~/cases/case1   # from 1a
sudo python3 -m alibitrace parse /mnt/target -o ~/cases/case1 --unallocated unalloc.bin    # from 1b
#   optional: --tz Europe/London (override the time zone)   --show-secrets (keep credentials)
#   Ollama's service store (/usr/share/ollama/.ollama) is found automatically; other relocated stores: --ollama-home <dir>
```

Ollama on Linux gives three kinds of records: the CLI `history` (typed prompts, no times), the model inventory from the manifests, and the server journal that UAC exports (`alibitrace/ollama/journal_ollama.json.gz`). From the journal, every API request (`[GIN]` line: time, client, method, endpoint, status), each structured server event (model loads, start-up) and the GGUF metadata lines are emitted as timestamped `log_event` records. llama-server's internal output (slots, samplers, graph) is only counted, in `summary.json` → `ollama`. Ollama stores no replies on disk, so there are no Ollama sessions to rebuild.

The history has no times, but its last CLI session can be placed: `ollama run` sends one `/api/chat` request per prompt, and the file is last written by the session's final line. The session's prompts (not `/bye`, `/set` …) are paired, newest first, with the `/api/chat` requests before that write; the time is the request's start (log time minus its logged latency). It goes in `extra.inferred_time_utc` with the reasoning in `extra.inferred_time_basis`; `timestamp_utc` stays empty. Nothing is paired when another agent was active within 2 minutes of the requests, or when no request falls in the 30 minutes before the write. Earlier sessions stay untimed. The record list is in `summary.json` → `attribution.ollama.history_times`.

In the web UI's Overview, Ollama model requests (`/api/chat`, `/api/generate`, `/v1/chat/completions` …) show as Ollama activity with the inferred prompts (marked "≈ … time inferred"). A request during another agent's burst (±2 min) is counted on that burst as "N Ollama requests" instead, since that agent most likely used Ollama as its model server: the log names no client.

The output is:

- `out/records.jsonl`: one record per line, in the shared schema (`parser/record.schema.json`);
- `out/records.csv`: the same records, flattened for Timeline Explorer or Excel;
- `out/summary.json`: counts, recovery and WAL statistics, the time-zone decision and how it was made, carving statistics, integrity checks against UAC hashes, and warnings.
- `out/README.md`: a plain-language guide to that run. It covers what was found, what each field means and where to start looking.

`INPUT` can also be an extracted UAC directory, a mounted filesystem root, or a copied `~/.hermes` folder (the original path is worked out from the copy's own files). Credentials such as bot tokens and API keys are redacted to `[REDACTED:<type>]` unless `--show-secrets` is given.

## Execution check: system logs

The Linux counterpart of the Windows Prefetch/Amcache/SRUM check. It runs after the file check on every Linux input (UAC collection or mounted root; skip it with `--no-system-logs`), parses the host's own logs directly (no `journalctl` or other host tool is run, so the workstation can be Windows), and answers per tool call and per agent:

1. Did the command run, as whom, when, and how strong is that evidence? Tool calls logged without arguments get the commands seen in the system logs as `inferred`, never overwriting the original record.
2. What did the agent's own processes do when no chat survives?
3. Did programs the agent wrote run?
4. What was the logging like, and are there signs of clearing or retention loss?

It is built for the ordinary endpoint where nobody enabled extra logging before the incident. Enhanced telemetry (auditd, process accounting) makes the answers stronger when it exists, but is never required. Results go to `summary.json` → `linux_logs`, to `execution` and `deletion_indicator` records with `app: "linux"`, and to `extra.execution` on each shell/code tool call. The web UI shows them in the **Execution (Linux logs)** tab, under each action, and in an Overview card.

### Sources

| Tier | Source | Parsed by | What it can say |
|---|---|---|---|
| 1 | `auth.log*`, `secure*` | `linuxlogs/syslog_text.py` | sudo/pkexec commands (user, TTY, working directory), su, SSH logins, sessions, account changes |
| 1 | `syslog*`, `messages*`, `kern.log*`, `cron*` | `syslog_text.py` | CRON commands, service starts/stops, systemd resource accounting (`Consumed … CPU time …`), UFW, NetworkManager, OOM kills, Ollama `[GIN]` requests, snoopy and `HISTORY:` command loggers when present |
| 1 | systemd journal `*.journal`, `*.journal~` (`/var/log/journal`, `/run/log/journal`) | `linuxlogs/journal_file.py` (binary format, regular and compact) | everything above plus `_COMM`, `_PID`, `_UID`, `_EXE`, `_CMDLINE`, units, invocation IDs, boot IDs, structured resource accounting, kernel audit records |
| 1 | wtmp, btmp, lastlog | `linuxlogs/utmp.py` | boots, logins, logouts, failed logins |
| 1 | apt/dpkg logs, dpkg status and manifests | `system/packages.py`, `linuxlogs/exeinfo.py` | package history incl. removed packages, executable ownership, shipped MD5 |
| 1 | bash/zsh/fish history, python/sqlite/mysql/psql/node/less/vim histories, wget HSTS, recently-used.xbel, known_hosts, trash | `linuxlogs/user_histories.py` (shell parsing in `system/shell_history.py`) | recorded commands (times only with `HISTTIMEFORMAT`, zsh extended history, fish), files opened, deleted files |
| 2 | auditd `audit.log*` | `linuxlogs/audit_log.py` | every exec with full argv, pid/ppid, auid, cwd and `success=` when an execve rule is loaded |
| 2 | process accounting `pacct*` (acct v3) | `linuxlogs/pacct.py` | every process that ended: 15-character name, start, elapsed, ppid, exit, CPU, memory |
| 2 | sysstat text reports `sarDD` | `linuxlogs/sysstat.py` | system CPU and per-interface network rates per interval |
| 3 | bodyfile | `filecheck.py`, `linuxlogs/linexec.py` | MACB times, inode, mode (setuid/setgid), size: possible access only |
| 3 | live response (`ps` with `lstart`, `ss`, `/proc` counters) | `linuxlogs/live.py` | processes, sockets and cumulative counters at collection time |
| 3 | swap / unallocated | `linuxlogs/carve_logs.py` | deleted or paged-out sudo/CRON lines, journal `_CMDLINE=` objects, audit EXECVE lines (`carved_swap` / `carved_unallocated`) |

### Source statuses

Every source reports one status, so "nothing found" is never confused with "this source was not there":

| Status | Meaning |
|---|---|
| `found` | collected and parsed; `parsing` is `complete`, `partial_fields` (e.g. zstd-compressed journal fields) or `partial` (a damaged file read up to the first invalid object) |
| `empty` | collected, holds nothing |
| `not_collected` | the bodyfile shows the host had it, but the collection does not |
| `not_enabled` | evidence says the host did not log it (package/program absent, `Storage=volatile`, history disabled). This is current state; `basis` says it does not prove the configuration at the time of the activity |
| `rotated_out` | present but starting after the activity, and rotation is shown to be the cause (rotated files at the logrotate limit, journal archives removed at the start of the sequence) |
| `unreadable` | collected but undecodable, with the reason |
| `unknown` | nothing collected and the evidence cannot tell disabled logging, incomplete collection, deletion and retention loss apart |

Temporal coverage (first/last record, `covers_activity` per agent session) is kept apart from event-type coverage (`records_execution`): a journal that spans a tool call says nothing about processes that never wrote to it.

### Execution claims and the tie to the agent

Two separate questions are answered for every record:

- **What the record can say** (`claim`): `presence` < `possible_access` (an atime) < `recorded_command` (shell history) < `privileged_invocation` (sudo/pkexec) < `exec_attempt` (audit EXECVE; `success=no` stays an attempt) < `exec_success` (successful exec, a running process, or a log record written by the process) < `completion` (pacct exit). A record never claims more than its semantics allow.
- **Why it belongs to this call** (`basis`, `strength`): `pid` (descends from the agent's own process in the same boot; PID reuse across boots and other agents on the same account are excluded), `command` (the recorded command line contains the call's command), `same_session` (shared audit/login session: recorded, but never raises the strength), `program` (basename only), `time_window`. Strength is strong (lineage plus command or program), moderate (command, or lineage) or weak (program or time only).

Per call, `extra.execution.status` is `matched` (tied by lineage or command), `none` (nothing matched, and auditd with execve records, process accounting, or for a sudo-only command auth.log/journal, covered the whole window), or `not_checked` with the reason. Weak candidates and bodyfile access times are listed but never promote a call. Copies of one event (journal + rsyslog, audit + pacct of one process) are merged; `observed_executions` counts distinct observations and is never the total number of runs.

Programs the agent wrote (by command, file tool, chmod +x, or executable extension; changes seen only in the time window do not count) get `ran`: `yes` (an exec-grade record names the path), `possible_access` (atime after the write, with the mount's `relatime`/`noatime` policy), `no` (an exec-recording source covered write to collection), or `unknown`.

Executable identity (the Amcache counterpart) lists file type, ELF class/machine/interpreter/build ID or script shebang, package ownership (`package` / `standalone` / `unknown`, which is not evidence of malice), version and history, SHA-256 of the collected copy, the hashes UAC recorded at collection, the package's shipped MD5 and whether it still matches, setuid/setgid, file capabilities, bodyfile MACB times and desktop entries. Presence, installation, access and execution stay separate claims.

Resource and network measurements (the SRUM counterpart) keep their scope (`process`, `service`, `interface`, `system`), units, interval and whether they are cumulative or live snapshots. Only service accounting of agent units and counters of agent processes are attributed to the agent. System-wide and interface traffic never is. Values that were not reported are `null`, never 0. A connection or command is not treated as a completed transfer.

Retention and integrity indicators (`deletion_indicator` records) cover:
- `*.journal~` files, journal sequence gaps and journal vacuum messages;
- zeroed or backwards wtmp records;
- logs modified long after their last line, and empty logs;
- history-clearing and log-clearing commands in history, sudo/audit records or the agent's own tool calls;
- auditd stops and rule changes.

Each one carries the observation, possible legitimate explanations, a confidence (low unless an explicit command is recorded) and any independent evidence. None is reported as confirmed tampering or attributed to the agent on its own.

### Limits

- Traditional syslog lines have no year or zone. The year comes from the file's mtime (rolled back over New Year), the zone from the collected host zone (`time_basis: syslog_no_year`). RFC 3339 lines (Ubuntu 24.04+ default) are exact.
- Shell history without timestamps is order-only. No times are invented; the file's mtime is recorded as an upper bound.
- Journal fields compressed with zstd or lz4 cannot be decoded with the Python standard library (zstd is decoded on Python 3.14+). The rest of each entry is kept and the source reports `partial_fields`. On the sample Ubuntu VM this affected about 3,100 long Hermes messages, while `_COMM`, `_PID`, `_CMDLINE` survived.
- `relatime` moves atime at most once a day, `noatime` never. Reads, scans and copies move it too. An atime is possible access, never execution.
- `ctime` is the inode change time, not creation. Missing birth times stay unknown. Hard links are suggested only for the same inode on the same mounted filesystem. A bodyfile is one snapshot, not a change journal.
- Process accounting has 15-character names, no arguments, and only processes that ended. Without auditd's execve rule and without acct, no Linux source records every execution, so most calls on a default host are honestly `not_checked`.
- Not decoded: binary sysstat (`saDD`, reported unsupported), the RPM database (use the collected `rpm_files.txt`), lastlog2 and other non-glibc utmp layouts (reported unreadable, not guessed).

### Better logging on a test VM (never on an endpoint under investigation)

```bash
sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald             # persistent journal
sudo apt install -y auditd && echo '-a always,exit -F arch=b64 -S execve -k exec' | sudo tee /etc/audit/rules.d/exec.rules && sudo augenrules --load
sudo apt install -y acct && sudo accton on                                              # process accounting
echo 'export HISTTIMEFORMAT="%F %T "' >> ~/.bashrc                                      # timestamped history
```

### What was verified

- `parser/tests/test_linux_logs.py`:
  - each reader on synthetic bytes: regular, compact, truncated, XZ, zstd and lz4 journal files; RFC 3339 and yearless syslog; utmp in both byte orders and a foreign layout; acct v3 and an unsupported version; audit with hex argv and a failed exec; sar; gz/zstd rotations; bounded decompression;
  - coverage statuses and integrity indicators;
  - executable identity (ELF build ID, shebang, package ownership, shipped-MD5 mismatch, setuid, capabilities);
  - matching, including the negative controls: downloaded never executed, read but not run, failed exec, unrelated process in the window, program-name-only matches, PID reuse across boots, a concurrent agent on the same account, a journal spanning the window without recording the execution, one execution logged twice, untimed history, system-wide measurements, same inode on different filesystems, partial journals;
  - a full-logging and a minimal-logging UAC-shaped pipeline run.
- `test_eval_score.py` scores the execution check against independent ground truth: full logging gives precision 1.0, recall 1.0, both strong; minimal logging gives 100 % indeterminate and no false positives. These are synthetic fixtures, not field measurements.
- On a real default Ubuntu VM collection (journal + auth.log + syslog, no auditd, no acct, untimestamped history):
  - all 89 shell/code calls were reported `not_checked` with the reason, none falsely `matched`;
  - auditd and acct were reported `not_enabled` (basis: no program in the system-wide bodyfile);
  - one `.journal~` was reported as a low-confidence indicator;
  - 32 bursts of Hermes activity without a surviving chat were listed.
- No percentage of Windows-equivalent coverage is claimed. Field precision/recall still needs runs of `execution_controls`, `*_logging_full` and `*_logging_minimal` on test VMs.

## 3. Evaluate

The driver is the one part that runs on the target, because it plays the user who creates the activity. Run it from the kit (copy `eval/` there), on a VM snapshot with Hermes configured:

```bash
# target: generate activity and record ground truth (written to the kit)
python3 <kit>/eval/driver.py <kit>/eval/scenarios/prompt_injection.json --out <kit>/runs/injection
# collect with 1a or 1b, then on the workstation:
python3 -m alibitrace parse <evidence> -o ~/cases/injection
python3 "Linux Solution/eval/score.py" <kit>/runs/injection/ground_truth.jsonl ~/cases/injection/records.jsonl --json score.json
```

Revert the snapshot between scenarios. The scenarios are `benign`, `autonomous_task`, `prompt_injection` (a file with hidden instructions) and `deletion` (delete the session and clear history after the task).

- `driver.py` runs each prompt with `hermes chat --query-file … --oneshot`, reads the ground truth from a copy of `state.db`, then performs the scenario's deletions.
- `score.py` reports, separately for kept and deleted data: prompt recall, tool-call recall, attribution accuracy, unattributed rate and prompt-injection detection.

If Hermes asks for approval before running commands, pass `--hermes-arg=--yolo` to the driver.

Execution check scenarios:
- `autonomous_task_logging_full`, `autonomous_task_logging_minimal`, `deletion_logging_full` and `deletion_logging_minimal` repeat the base scenarios on a VM prepared as each file's `logging_setup` says.
- `execution_controls` holds the negative controls: a downloaded script never run, the same script read but not run, a failing command, a connection that transfers nothing, and one positive control.

The driver takes the truth of whether each terminal/code call ran from Hermes' own tool result (its exit code). It writes the VM's logging state (read-only probes) to `run.json` in the kit, never into the evidence. Score with the summary to include the download controls:

```bash
python3 "Linux Solution/eval/score.py" runs/controls/ground_truth.jsonl out/records.jsonl --summary out/summary.json
```

`execution` in the report gives, per logging variant: precision, recall, false positives, false negatives, the indeterminate (`not_checked`) rate and the strength of matches. `agent_downloads` scores `must_run` / `must_not_run` paths; `possible_access` and `unknown` count as indeterminate, never as ran.

## Sample data

`hermes project/` (a copy of a real `~/.hermes`) is git-ignored because it contains live credentials. It is useful for development; parse it on the workstation like any copied home:

```bash
python -m alibitrace parse "../Linux Solution/hermes project/.hermes" -o out/
```
