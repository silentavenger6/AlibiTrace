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

It also has no exclusions, so it copies about 2.5 GB of bundled source code and runtimes. `uac/artifacts/alibitrace/hermes.yaml` replaces it.

## 1. Collect (on the Ubuntu machine, as root)

```bash
git clone https://github.com/tclahr/uac.git ~/uac
"AlibiTrace/Linux Solution/uac/install.sh" ~/uac     # copies the AlibiTrace artifacts into UAC
cd ~/uac && sudo ./uac -p alibitrace /media/evidence
```

`install.sh` copies `artifacts/alibitrace/` and `profiles/alibitrace.yaml` into the UAC checkout. Check `./uac --help` for artifact/profile validation and for collecting from a mounted image instead of the live system.

What the `alibitrace` profile collects:

| Artifact | Contents |
|---|---|
| `alibitrace/hermes.yaml` | Every Hermes home (`~/.hermes`, profiles): databases with `-wal`/`-shm`, rotated logs, prompt history, memories, persona, config and backups, cron, kanban, session routing, gateway/runtime state. Also a bodyfile with original MACB times, file hashes, and a search for relocated homes (`HERMES_HOME`). |
| `alibitrace/hermes_execution.yaml` | Launchers, desktop entries, journal entries of the `hermes-gateway` service and of `hermes` processes (JSON), running processes, connections to the model backend (e.g. Ollama on :11434). |
| `alibitrace/swap.yaml` | `/swap.img`, `/swapfile`, other active swap files, swap partitions (`dd`, gzip). |
| `alibitrace/system_context.yaml` | `date -R`, time zone and host name: Hermes logs are in local time, `state.db` in UTC. |
| UAC built-ins | Shell history, `/var/log` (apt/dpkg), the journal, systemd units, `/etc`, users, processes, sockets. |

Unallocated space is not collected by UAC. To carve it, image the disk (for a VM: `VBoxManage clonemedium disk.vdi disk.raw --format RAW` or `qemu-img convert -O raw`), extract the free blocks of the ext4 partition with `blkls -A -o <offset> disk.raw > unalloc.bin` (The Sleuth Kit), and pass the result with `--unallocated`.

## 2. Parse (on any analysis machine, Linux or Windows)

```bash
cd parser
python -m alibitrace parse /media/evidence/uac-ubuntu-linux-20261021130000.tar.gz -o out/ \
    [--unallocated unalloc.bin] [--tz Asia/Singapore] [--show-secrets]
```

The output is:

- `out/records.jsonl`: one record per line, in the shared schema (`parser/record.schema.json`);
- `out/records.csv`: the same records, flattened for Timeline Explorer or Excel;
- `out/summary.json`: counts, recovery and WAL statistics, the time-zone decision and how it was made, carving statistics, integrity checks against UAC hashes, and warnings.
- `out/README.md`: a plain-language guide to that run. It covers what was found, what each field means and where to start looking.

`INPUT` can also be an extracted UAC directory, a mounted filesystem root, or a copied `~/.hermes` folder (the original path is worked out from the copy's own files). Credentials such as bot tokens and API keys are redacted to `[REDACTED:<type>]` unless `--show-secrets` is given.

## 3. Evaluate

On a VM snapshot with Hermes configured:

```bash
python3 eval/driver.py eval/scenarios/prompt_injection.json --out eval/runs/injection
sudo ~/uac/uac -p alibitrace /media/evidence
python -m alibitrace parse /media/evidence/uac-*.tar.gz -o out/
python3 eval/score.py eval/runs/injection/ground_truth.jsonl out/records.jsonl --json score.json
```

Revert the snapshot between scenarios. The scenarios are `benign`, `autonomous_task`, `prompt_injection` (a file with hidden instructions) and `deletion` (delete the session and clear history after the task).

- `driver.py` runs each prompt with `hermes chat --query-file … --oneshot`, reads the ground truth from a copy of `state.db`, then performs the scenario's deletions.
- `score.py` reports, separately for kept and deleted data: prompt recall, tool-call recall, attribution accuracy, unattributed rate and prompt-injection detection.

If Hermes asks for approval before running commands, pass `--hermes-arg=--yolo` to the driver.

## Sample data

`hermes project/` (a copy of a real `~/.hermes`) is git-ignored because it contains live credentials. Parse it directly:

```bash
python -m alibitrace parse "../Linux Solution/hermes project/.hermes" -o out/
```
