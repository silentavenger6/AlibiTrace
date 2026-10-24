# AlibiTrace handover

Snapshot: **2026-10-24, Asia/Singapore**. Read actual Git/source state on resumption.
This is a continuation reference, not a request to execute the entire backlog.

## Start here

1. Read this document and root AGENTS.md; inspect `git status --short` and recent history.
2. Apply the user's current request. If asked to resume viewer work, the suggested
   first implementation is existing-report import (acceptance below).
3. Verify the affected behavior and update this document. No commit or push is
   implied by a handover task.

## Implemented architecture

- Shared Python package in `parser/alibitrace/`, version **0.2.0**, record schema
  **1.0**. Reused by Linux/UAC and Windows/KAPE; do not fork a Windows-only parser.
- CLI: parse, carve, schema, ui, scan and validate. Application selection is
  `--app hermes|ollama|openclaw|all`, default all. Adapter registry: `apps/registry.py`.
- KAPE drive-folder reader: `inputs/kape.py`; Windows collection definitions,
  executable build scripts and tests: `Windows Solution/`.
- SQLite recovery: shared `parser/alibitrace/sqlite/`. Existing provenance labels
  distinguish intact, WAL, stale-page, freelist/freeblock and carving origins.
- Reports: records.jsonl, records.csv, timeline.csv, summary.json,
  evidence_manifest.json, errors.jsonl, generated README.md and parser.log.
  Ollama additionally produces metadata_requests.json and correlations.jsonl.
- Local web UI: `parser/alibitrace/ui/server.py` and `static/`. Evidence archive
  upload, background parsing, case browsing, conversations/timeline and downloads.
  Packaged UI contains static assets and invokes the frozen executable correctly.
  **Direct import of existing module reports is not implemented.**

## Application coverage and boundaries

**Hermes:** Windows home/profile discovery; state.db plus sidecars; sessions,
messages, native tool calls/results; supported logs, memories, config and metadata.
Skills can be retained/hashed, not executed. Existing SQLite recovery is available.
Synthetic schema 31 tested; no pinned native Hermes installation or genuine
Hermes KAPE acquisition has been validated.

**Ollama:** desktop chats/messages/settings/tool relations and bounded attachments;
experimental SQLite/WAL historical recovery for schema 19; CLI input history;
logs and redacted config; model manifests and bounded referenced metadata.
Model weights are excluded from implicit acquisition/analysis. CLI history does
not establish responses or times. Candidate prompt/runtime associations remain
unconfirmed. Linux-specific Ollama collection profiles are outside this milestone.

Registered adapters are **Hermes, Ollama and the initial OpenClaw adapter**.
OpenClaw coverage and limits are recorded below; it is not full log/recovery
support. LM Studio, Windows execution corroboration, RAM/VRAM analysis and
confirmed cloud-use attribution remain unimplemented. Never infer OS execution
from tool output.

## Verified results and remaining gates

| Evidence | Observed result | Boundary |
|---|---|---|
| Combined post-merge suite | 51 parser/UI + 36 Windows tests = 87 passed | Synthetic/regression coverage |
| Packaged UI smoke | Synthetic upload parsed to 47 records; assets and manifest download passed | Not full Ollama UX validation |
| Synthetic Ollama exe smoke | 38 records; validation passed; JSONL matched Python source | Not general recovery accuracy |
| Local installed Ollama capture, 2026-10-23 | 4 chats, 17 current messages; all titles/content/roles/chat links independently matched | Captured schema 19; installed application version not established |
| Same local capture | 128 historical message candidates: 126 WAL, 2 freeblock | Not 128 proven deletions; no manual recovery adjudication |
| Same local capture | 1,561 total records; 8 copied files matched per-file before/copy/after hashes; parsing preserved copies | Live sequential copy is not atomic; 800 server-log lines retained without interpretation |
| KAPE execution | Agent session refused: administrator privileges required | Local extraction used direct copies, not KAPE |
| User's KAPE run | 0 target files; module double-quoting failed argument parsing | No successful end-to-end KAPE run established |
| Quoting fix regression | All 36 Windows tests passed | Actual elevated KAPE re-run still needed |

Detailed references: `Windows Solution/docs/validation_results.md`,
`ollama_validation_results.md`, `merge_validation_results.md`,
`artifact_inventory.md`, `ollama_artifact_inventory.md`, `limitations.md` and
`kape_validation.md` in that same docs directory. Earlier reports are historical;
their blanket real-Ollama-pending statements predate the local capture above.
The older native-Hermes gate wording does not prohibit user-authorized Ollama work.

## Local paths and operational setup

Repository: `C:/Users/stargazing/Downloads/Projects/DFIR/AlibiTrace`.
KAPE: `C:/Users/stargazing/Downloads/kape/KAPE`, CLI version observed **1.3.0.2**.
Use `kape.exe` for CLI, `gkape.exe` for the GUI. This build requires Windows admin
privileges; tool sandbox escalation alone did not provide Windows elevation.

Executable: `Windows Solution/dist/AlibiTrace.exe` (ignored, not on GitHub).
Last built SHA-256:
`3438e23cc8c0e2a4f9594bd5878331e73a51d2a2dfe777502fe8ac24988caf95`.
Recheck if rebuilt. Deploy to `KAPE/Modules/bin/AlibiTrace/AlibiTrace.exe`.
Targets go in `KAPE/Targets/`, modules in `KAPE/Modules/`.

- `AlibiTrace.mkape` processes both applications (default all); its formerly
  Hermes-only description was corrected.
- `AlibiTrace_Ollama.mkape` explicitly selects Ollama.
- KAPE 1.3.0.2 supplies quotes around module path substitutions. Correct command:
  `parse %sourceDirectory% --out %destinationDirectory% --input-format kape --app ollama --no-carve`.
  The quotes belong on real paths in a standalone shell command, not again on
  these KAPE placeholders. Both deployed modules were updated with backups.
- Existing collection: disable targets; module source is the root containing
  `C/Users/...`; use a separate module destination.
- Fresh collection: target source is the original volume, e.g. `C:\`; use separate
  target/module destinations. Restrict profile scope when only one user is authorized.
- Avoid flush options on directories containing reports/evidence to preserve.

Private case under ignored `Windows Solution/build/local-ollama-20261023-225836/`:
`direct-collection/`, `direct-reports/`, `TEST-RESULTS.md`, `copy-receipt.json`,
`verification-summary.json` and separate verification-work copies. Helpers and
last-case pointer are in ignored build storage. Reinspect before use: users may
have changed or moved evidence since this snapshot. User-generated KAPE outputs
are under `Windows Solution/build/KAPE/`; do not assume a present summary proves
success (earlier runs produced empty reports).

## OpenClaw continuation — 2026-10-24

User selected Windows OpenClaw implementation; no evidence collection is
available yet. Initial shared adapter implemented in `apps/openclaw.py`, wired
through registry, CLI (`--app openclaw`, repeatable `--openclaw-home`), pipeline
and default all-mode. Linux attribution excludes OpenClaw so Hermes heuristics
cannot label its tool actions. KAPE target/module added; existing edits preserved.

Parses compatible per-agent SQLite nodes/windows/text transcript events and
legacy/archive JSONL across every discovered agent/profile. Native graph/tool
links are scoped to physical source and session; ambiguous/missing IDs stay
explicit. Tool actions remain unattributed/application claims. Committed WAL is
read on working copies with database/WAL hashes; source bytes preserved.
Compressed events produce placeholders and warnings. Other config/shared-state/
gateway-log/session-index files are inventoried only, with explicit warnings.
No deleted-row recovery, external workspace traversal or OS execution proof.

Source basis: official `v2026.10.6`, commit
`fe06181dc5ecc01cf8904abbfc26925925efefbc`. Tests use relevant synthetic columns,
not a native full-schema database. 51 parser/UI + 48 Windows tests = **99 passed**,
including 12 OpenClaw tests. Windows suite needed TEMP/TMP in `parser/.test-tmp`
to avoid an unrelated existing Ollama short/long-path assertion.

Existing `dist/AlibiTrace.exe` replacement failed with WinError 5 (possibly in
use). Built separately at `Windows Solution/build/openclaw-release/AlibiTrace.exe`.
SHA-256: `a4584556453d2001f70c4d7f27a2d60e853292b6a2835f970964f75e8d6ee643`.
Packaged CLI: 16 synthetic records, byte-for-byte matching source JSONL; validate
passed. Packaged local UI: synthetic ZIP upload, parse/browse 16 records and
manifest download passed with spaces in paths. The standard dist and deployed
KAPE binaries retain their earlier state; deploy the new build before using the
OpenClaw module. No live acquisition, KAPE elevation run, commit or push done.

Full coverage/commands: `Windows Solution/docs/openclaw_implementation.md`.
Next: bounded zstd/cold archives, broader logs/config/session-index interpretation,
then controlled real Windows evidence and elevated KAPE validation. Existing-report
UI import remains pending independently. Session totals include separate legacy
surfaces/windows and must not be presented as active-chat counts.

## Immediate next task: view existing reports in the UI

The user wants a readable analysis of **KAPE module output**. Currently the UI
requires an evidence ZIP and reparses it. Add an explicit existing-report import
path so the exact completed analysis can be browsed without reacquisition/recovery.

Suggested acceptance criteria:

- Accept a report folder through an appropriate local flow or a ZIP of reports;
  validate required records/summary and handle optional reports. Treat uploads as
  untrusted data, prevent traversal and avoid evidence/report-directory overlap.
- Copy into a managed case with explicit imported-report origin and hashes;
  preserve original report bytes. Do not pretend imported reports are an acquisition.
- Browse current Ollama conversations, roles/model/time/source details and filter
  intact vs historical candidates. Recovered versions must not inflate live-chat
  counts or gain unsupported current relationships.
- Expose missing-field warnings and downloadable original reports. Maintain
  offline/local operation and safe rendering of evidence as text.
- Verify a synthetic report import first, then user-authorized local reports;
  no private conversation strings in tests or committed screenshots.
- Rebuild exe only after source checks pass; smoke-test imported-report browsing
  with spaces in paths. Record what was actually verified.

## Dashboard reference and later backlog

User supplied a dashboard mockup (saved as
`Windows Solution/docs/design/dashboard-reference.png`). It suggests overview,
conversations, timeline, models, artifacts, findings, search, deleted-data review,
Windows correlation and exports, with source/provenance details next to messages.
Its DEMO counts, version 0.3.0, other application support and flagged findings are
**illustrative, not implemented facts or real test results**. Preserve the existing
viewer where useful; do not hard-code mock data or invent suspiciousness labels.

Other pending work, selected only when requested:

1. Elevated KAPE module-only run on the existing collection; verify 4/17 intact
   counts and report validation. Then genuine scoped acquisition from C: with
   source/sidecar/layout checks; compare acquisition and standalone parsing.
2. Pin installed Ollama version and test controlled known activity, deleted rows,
   streaming updates, checkpoint/cleanup and missing sidecars. Measure false
   positives and recovery separately from intact parsing.
3. Native Hermes VM/release testing remains held; follow its validation document
   when the user resumes it.
4. FQLite is **not integrated or required**. Before integrating, benchmark added
   correct recovery and false positives on the same evidence. Official upstream
   documentation consulted says CLI support ended in 2.0; verify a pinned version
   rather than inventing command flags. Candidate approach: GUI exports plus an
   AlibiTrace importer, with source hashes/engine/version/offsets where available,
   duplicate/conflict handling. A headless adapter is a separate research task.
5. Broader dashboard features, LM Studio, remaining OpenClaw coverage and Windows execution
   correlation need their own scoped designs and evidence-backed acceptance tests.

## Git and development checkpoint

Latest observed commit: `f04b184` (Windows Implementation for Ollama and Hermes),
following team UI commit chain through `045833c`. The earlier merge has been
committed by the user; do not assume a pending merge. A previous successful fetch
matched 045833c; inspect current refs before integrating newer work. An old
recovery stash `7181ef9870500cbe1202648e7cfa2669742bd4b3` was retained; do not drop it
as incidental cleanup. No secret/passphrase belongs in this documentation.

At handover creation, **uncommitted** work includes README guidance, both KAPE
module quote fixes/description and corresponding Windows tests. Preserve them.
This handover, root AGENTS.md, repository skill and design reference are new files.

Run from repository root with Python 3.10+ and dev dependencies:

```powershell
python -m pip install -r 'Windows Solution/requirements-dev.txt'
python -m unittest discover -s parser/tests -v
python -m unittest discover -s 'Windows Solution/tests' -v
python -m pip install -r 'Windows Solution/requirements-build.txt'
& './Windows Solution/scripts/package_windows.ps1' -Python python
```

Original machine's bundled Python:
`C:/Users/stargazing/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe`.
Build dependencies may already exist under ignored `Windows Solution/.build-deps`
(set PYTHONPATH for that process). If default temp access fails, point TEMP and TMP
at an existing workspace `parser/.test-tmp` outside evidence/output. Loopback and
NTFS hard-link fixture tests previously required execution outside sandbox limits.
Use relevant checks; do not rerun live acquisition merely to validate documentation.
