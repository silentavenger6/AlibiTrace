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
| UAC built-ins | Shell history, `/var/log` (apt/dpkg), the journal, systemd units, `/etc`, users, processes, sockets, and a system-wide bodyfile (`bodyfile/bodyfile.txt`, timestamps of every file, no copies) for the effects of the agent's commands outside its home. |

UAC does not collect unallocated space. Take it from a disk image as in 1b (`blkls -A`) and pass it with `--unallocated`.

## 2. Parse (on the workstation, Linux or Windows)

The simplest way is the web interface. It opens in the browser; upload the `uac-*.tar.gz` with the **Upload collection** button and browse the conversations, actions and timeline when parsing finishes:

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
#   Ollama run as the system service: add --ollama-home /usr/share/ollama/.ollama
```

The output is:

- `out/records.jsonl`: one record per line, in the shared schema (`parser/record.schema.json`);
- `out/records.csv`: the same records, flattened for Timeline Explorer or Excel;
- `out/summary.json`: counts, recovery and WAL statistics, the time-zone decision and how it was made, carving statistics, integrity checks against UAC hashes, and warnings.
- `out/README.md`: a plain-language guide to that run. It covers what was found, what each field means and where to start looking.

`INPUT` can also be an extracted UAC directory, a mounted filesystem root, or a copied `~/.hermes` folder (the original path is worked out from the copy's own files). Credentials such as bot tokens and API keys are redacted to `[REDACTED:<type>]` unless `--show-secrets` is given.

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

## Sample data

`hermes project/` (a copy of a real `~/.hermes`) is git-ignored because it contains live credentials. It is useful for development; parse it on the workstation like any copied home:

```bash
python -m alibitrace parse "../Linux Solution/hermes project/.hermes" -o out/
```
