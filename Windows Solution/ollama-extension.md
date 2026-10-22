# AlibiTrace — Ollama investigation and implementation plan

Prepared: 2026-10-23. Status: **implementation under synthetic validation; real-VM gates pending**.
Scope: Windows KAPE collection with the existing shared Python parser.
Project basis: `../Project Report.md` and `kape-extension.md`.
Execution authorized by the user after drafting this plan. Shared adapters,
KAPE definitions and controlled fixture tests are implemented; see
`docs/ollama_artifact_inventory.md` and `docs/ollama_validation.md`.
Source basis is now pinned to v0.40.8 / `f580b5484a58c8370c35d669555bf887783a3f68`.
Hermes VM validation remains on hold. No Ollama application installation or
real KAPE acquisition has been performed; those acceptance gates remain pending.

## 1. Research objective and correction to the earlier roadmap

Investigate Ollama through three separately identified surfaces: its desktop
conversation store, interactive CLI history, and inference/model runtime.
Determine what each preserves, how deletion affects it, and which links can be
supported across surfaces and external clients.

The earlier roadmap's runtime-only characterization is incomplete. Upstream
desktop code contains SQLite chats/messages and related data. Its database
implementation uses WAL; its current initialization/migration code is more
recent than the baseline `schema.sql` fixture. Treat both as discovery evidence,
not as a pinned release contract. [Desktop database source](https://github.com/ollama/ollama/blob/main/app/store/database.go),
[baseline schema](https://github.com/ollama/ollama/blob/main/app/store/schema.sql).

Interactive CLI input history has a separate implementation at `.ollama/history`.
It is not automatically a transcript of API requests or model responses.
[CLI history source](https://github.com/ollama/ollama/blob/main/readline/history.go).

**Research questions**

1. Which prompts, responses, attachments and tool-related records survive in
   each tested usage mode?
2. Can deleted desktop conversations be recovered, with reproducible provenance?
3. Can a conversation's recorded model be tied to a particular stored model
   identity rather than just a mutable tag?
4. What evidence distinguishes an external client's requests from desktop or
   CLI activity, and local inference from configured cloud/remote use?

## 2. Difference from LM Studio

LM Studio documents conversation JSON files under
`%USERPROFILE%/.lmstudio/conversations` and warns that their structure is not a
stable interface. [LM Studio conversation documentation](https://lmstudio.ai/docs/app/basics/chat).

| Dimension | LM Studio conversation work | Proposed Ollama work |
|---|---|---|
| First content source | Version-specific conversation JSON | Desktop SQLite; separately, CLI input history |
| Parsing emphasis | JSON nesting, message order, references and variants | Relational identity, sidecars, history lines and heterogeneous logs |
| Deleted-content research | Surviving copies/backups; separately acquired deleted-file evidence | Desktop SQLite/WAL/free-space experiments; history overwrite/retention experiments |
| Runtime/model research | Can be a separate LM Studio workstream | Explicit second Ollama workstream alongside conversation parsing |
| External application usage | Client-specific retention must be tested | API usage must be tested independently of desktop/CLI history |
| Attribution | Preserve relationships actually recorded | Preserve native relations; separate inferred prompt candidates from execution proof |

This compares proposed investigation paths, not every capability of either
product. Neither a model runtime nor the presence of tool fields alone proves
that an autonomous agent performed an OS action.

## 3. Acquisition inventory

Documented Windows roots include `%LOCALAPPDATA%/Ollama` for logs,
`%LOCALAPPDATA%/Programs/Ollama` for binaries, and the user's `.ollama` directory
for models/configuration. `OLLAMA_MODELS` can change model storage.
[Ollama Windows guide](https://docs.ollama.com/windows).

All paths below are **examined-host paths**, resolved per collected user profile.
Candidate artifacts must be checked against a pinned installation before claiming
coverage. Record discovery basis, version, hashes, original paths and exclusions.

| Candidate artifact | Collection policy | Intended analysis |
|---|---|---|
| `%LOCALAPPDATA%/Ollama/db.sqlite` and matching WAL/SHM/journal | Acquire as a related set; verify path in the pinned build | Desktop chats/messages and recorded relationships |
| Desktop settings and legacy configuration where present | Scoped files, not the whole installation | Storage overrides and configuration context |
| `%USERPROFILE%/.ollama/history`, temporary history file if present | Preserve exact bytes and line offsets | CLI input history; do not invent response/session/time fields |
| `%LOCALAPPDATA%/Ollama/app.log*`, `server.log*`, `upgrade.log*` | Acquire observed rotations and record naming | Startup, errors, requests/model-loading indications where actually logged |
| `%USERPROFILE%/.ollama/server.json`, other observed root configuration | Scoped configuration; protect credentials | Effective-setting candidates and local/cloud configuration context |
| Model-store manifests and referenced metadata | Metadata-focused collection, including supported layouts | Names/tags, digests, declared layers and missing dependencies |
| Model-weight blobs | Excluded by default; explicit size/cost-aware mode later | Content verification only when actually acquired and hashed |
| Relevant execution/configuration evidence outside these roots | Separate targeted KAPE dependencies | Corroboration and offline override discovery |

The desktop database path is a discovery candidate supported by upstream Windows
reports; confirm it from the pinned build and observed artifacts.
[Upstream Windows database report](https://github.com/ollama/ollama/issues/16543).

Do not assume every named blob contains model weights. Investigate referenced
configuration/template/parameter data as well. Current upstream source includes
legacy and newer manifest layouts and manifest references; design fixtures for
the layouts actually selected for support. [Manifest implementation](https://github.com/ollama/ollama/blob/main/manifest/manifest.go),
[manifest paths](https://github.com/ollama/ollama/blob/main/manifest/paths.go).

Static KAPE targets cannot select blobs by interpreting manifest JSON. Start
with scoped manifests/configuration. If essential metadata is stored in blobs,
define a documented second acquisition pass for validated references or a bounded
metadata collection policy; record omitted dependencies. Never silently collect
the entire model store to solve this problem.

Test how KAPE preserves links/reparse points. The generic reader rejects links;
the Ollama adapter now has a tested opt-in resolver limited to acquired,
digest-named blobs inside the same model store. It retains stored link targets
and verifies content digests. Actual KAPE link preservation remains a VM gate.

## 4. Implementation stages and deliverables

### O0 — pin and discover

- [ ] Choose one native Windows desktop release and record its exact version,
  installer hash, executable version, source commit when available, and OS build.
- [ ] Test desktop, CLI and API usage as separate scenarios on snapshots.
- [ ] Inventory before/after artifacts, SQLite DDL/migrations, settings and logs.
- [ ] Establish whether default/debug logging differs; debug-only artifacts must
  not be counted as ordinary default retention.
- [ ] Resolve custom model roots using acquired configuration evidence. Record
  conflicting settings and unresolved overrides rather than selecting a guess.

Deliverable: versioned inventory, sanitization recipe and ground-truth cases.

### O1 — desktop intact-conversation integration

- [ ] Add scoped desktop KAPE target definitions and verify resulting paths.
- [ ] Parse only working copies; never use Ollama's own database initializer,
  migrations or cleanup functions on evidence.
- [ ] Extract supported conversations/messages and preserve native identifiers,
  stored roles, timestamps, model references and relationships.
- [ ] Where present, handle stored tool records and attachments with explicit
  byte limits, safe output names, hashes and source-row provenance.
- [ ] Preserve separately stored thinking-labelled content as application data;
  it is not independent proof of motive or a complete account of reasoning.
- [ ] Emit the shared records/reports, diagnostics and database-set inventory.

Deliverable: one real acquired desktop fixture and passing intact parsing tests.

### O2 — CLI, runtime and model context

- [ ] Parse history as `prompt_history`, preserving byte/line positions. Keep
  timestamp/session/model null unless independently recorded for that entry.
- [ ] Parse supported log signatures and retain unmatched lines as diagnostics
  or explicit unsupported formats. Do not manufacture prompts from access logs.
- [ ] Parse model manifests/metadata without loading model binaries or making
  network requests. Keep reported digest and independently verified hash separate.
- [ ] Distinguish a model being present from evidence that it was used.
- [ ] Test external API requests with unique markers and determine experimentally
  whether any content is retained in the desktop store, CLI history or logs.

Deliverable: evidence matrix showing what each usage mode does and does not retain.

### O3 — desktop deletion/recovery experiments

- [ ] Start after intact parsing is correct. Preserve before/after database sets.
- [ ] Reuse the shared SQLite engine with **Ollama-specific** table mappings and
  validators; do not reuse Hermes row signatures or assume recovery coverage.
- [ ] Exercise chat deletion, restart, subsequent writes and maintenance in
  disposable lab copies. Measure active rows versus historical/partial remnants.
- [ ] Test captured WAL before/after application shutdown and deletion. Current
  upstream code attempts WAL truncation on close and chat deletion, so acquisition
  timing is an experimental variable. [Database lifecycle source](https://github.com/ollama/ollama/blob/main/app/store/database.go).
- [ ] Record observed secure-deletion settings and cleanup behavior per build;
  upstream issue reports are hypotheses, not guaranteed recovery rates.
- [ ] Preserve competing historical versions and distinguish fragments from
  reconstructed messages. Keep recovery confidence separate from attribution.

Deliverable: measured recovery precision/recall with eligible denominators,
including cases where nothing is recoverable. NTFS carving remains separate.

### O4 — cross-source correlation and evaluation

- [ ] Compare a supported client/agent's retained requests with runtime evidence.
- [ ] Separate native ID links, content/digest matches, contextual candidates,
  ambiguous matches and unsupported claims.
- [ ] Test two concurrent clients, repeated prompts, reused model names and clock
  offsets so close timing cannot silently become a confident match.
- [ ] Publish coverage and limitations before calling the integration supported.

## 5. Shared-parser implementation

Reuse `../parser/alibitrace/` for parsing, recovery, records and output; keep
Windows-only targets/tests/docs here. Implemented additions:

```text
parser/alibitrace/apps/ollama.py          # orchestrates Ollama surfaces
parser/alibitrace/apps/ollama_desktop.py  # pinned SQLite mappings
parser/alibitrace/apps/ollama_runtime.py  # logs, CLI history, model metadata
Windows Solution/kape/Targets/AlibiTrace_Ollama_Desktop.tkape
Windows Solution/kape/Targets/AlibiTrace_Ollama_Runtime.tkape
Windows Solution/tests/fixtures/ollama/
Windows Solution/tests/test_ollama.py
Windows Solution/docs/ollama_artifact_inventory.md
Windows Solution/docs/ollama_validation.md
```

The pipeline now uses a small explicit adapter registry with app-aware scan
inventory, summaries and diagnostics. `--app hermes|ollama|all` is available in
version 0.2.0, with `all` as the default. Existing Hermes commands are covered by
regression tests. Refer to the validation guide for actual command examples.

Reuse shared artifact types initially: `session`, `message`, `tool_call`,
`tool_result`, `prompt_history`, `config`, `execution`, `log_event`. Represent
model inventory as `config` with `extra.kind=model_inventory` until a coordinated
schema revision is justified. Do not invent execution timestamps for inventory.

Namespace by application, user, source store and native session ID. Retain
`extra.surface=desktop|cli|runtime` and native IDs/relations. An Ollama numeric
tool-row ID must not be mistaken for an API call ID or an originating prompt ID.

Update generic inventory handling for both collectors. Reuse platform-neutral
parsers where storage matches; Linux/UAC discovery is a later separate task.
Do not assume the Windows desktop database exists on a Linux server installation.

## 6. Correlation and interpretation rules

| Evidence | Permitted interpretation | Interpretation to avoid |
|---|---|---|
| Stored desktop message | Content recorded in that application/store | Proof of a particular person typing it |
| Native chat/message/tool relation | The specific stored parent relationship | Automatic linkage to the initiating user instruction |
| CLI history line | Retained interactive input | A complete transcript or successful generation |
| API access log | A request was logged, subject to log semantics | Recovery of request/response content absent from that log |
| Model tag/digest reference | Recorded model identity/reference | Proof the same weights were used without corroboration |
| Model files present | Model artifacts existed at collection | Proof of execution or download time |
| Matching model name and close time | Contextual candidate | Unique client/session attribution |
| Tool-call request | Application-recorded requested action | Proof a tool executed or succeeded on the OS |
| Cloud/remote setting | Configuration evidence | Proof a particular request executed remotely |

Example: an agent request naming a model and a nearby Ollama request log may
support a candidate relationship. A second concurrent client prevents a unique
link without stronger identifiers. Preserve the ambiguity and both sources.

Any optional live diagnostic capture must be a separately labelled acquisition
mode. Do not start the suspect's Ollama service, query its API, or load a model
inside the offline parser. Research-driver API traces are ground truth, not
artifacts that the production collector can assume exist.

## 7. Controlled scenario matrix

| Scenario | Ground truth and comparison |
|---|---|
| Desktop simple chat, multiple turns, two chats | Expected rows/content/order and native IDs |
| Desktop restart and incomplete generation | Retained state, timestamp meaning and partial content |
| Desktop attachment/tool use, if supported | Stored references/bytes and reported actions; no execution assumption |
| CLI single/multiline input; history disabled | Exact history representation and retention boundaries |
| Direct API generate/chat; streaming/non-streaming | Unique request markers versus all acquired surfaces |
| Two concurrent external clients | Ambiguity handling and false confident matches |
| Model pull, alias/copy, update and removal | Manifest identity, tag changes and shared dependencies |
| Custom model root and second Windows user | Scoped acquisition and isolation |
| Local-only versus configured remote/cloud mode | Evidence strength for configuration versus actual use |
| Delete chat; immediate/live/stopped/post-write acquisition | Per-scenario recovery yield and false positives |
| Missing WAL, truncated log, malformed manifest and corrupt DB | Partial output, diagnostics and unaffected adapters |
| Legacy/newer manifest layouts and missing referenced blobs | Explicit supported/unsupported coverage and link boundaries |

## 8. Acceptance gate and practical order

**First Ollama milestone:** desktop acquisition and intact parsing, plus enough
runtime/model inventory to contextualize the conversation. Then extend CLI/API
coverage, recovery experiments and correlation in that order.

- [ ] Pinned real release, observed schema and reproducible lab recipe.
- [ ] KAPE coverage measured against an inventory, including sidecars/omissions.
- [ ] Expected intact records accounted for; unsupported variants diagnosed.
- [ ] Native relationships preserved and no unsupported authorization claims.
- [ ] Original hashes unchanged; repeated logical output deterministic.
- [ ] Existing Hermes and Linux/UAC tests still pass.
- [ ] Recovery and correlation rates reported separately when those stages begin.
- [ ] Reports distinguish desktop content, CLI history, runtime events and model
  inventory; absent content is never reported as proof of absent activity.

Recommendation: finish the held Hermes acceptance gate first. LM Studio remains
useful for JSON-format generality. Ollama Desktop can be prioritized after Hermes
if SQLite deleted-conversation recovery is the next research priority; that is a
sequencing choice, not a prerequisite for drafting this plan.

## 9. Source verification limits

Sources above were consulted on 2026-10-23. The implementation now uses the pinned
source commit and file hashes in `tests/fixtures/ollama/source_pin.json` rather
than an assumed mutable `main` checkout. The schema-19 DDL was extracted from
that release's database initialization code, not the baseline schema fixture.
Compare actual installed artifacts before declaring release compatibility. No
real application recovery rate is certified by this document.

## 10. Execution status

| Stage | Implemented and checked | Remaining acceptance work |
|---|---|---|
| O0 | Source pin v0.40.8/commit and extracted schema-19 DDL with provenance | Install/build inventory, executable hash and observed storage in a clean VM |
| O1 | Shared registry, scoped targets/module, intact desktop parser, native relations and bounded attachments | Actual KAPE acquisition and real desktop fixture |
| O2 | CLI/log/config/legacy-v2 manifest parsing, bounded linked metadata, dependency requests and second-pass target generator | Default/debug and external-API retention measurements |
| O3 | Ollama-specific row validators, experimental recovery, synthetic scoring with deleted/superseded separation and cleanup negative control | Measured real-application deletion/checkpoint/overwrite cases |
| O4 | Unconfirmed model/time/profile candidates, ambiguity tests and full regression coverage | Real concurrent clients, clock-offset and model lifecycle experiments |

Production parser execution remains offline. `scripts/ollama_lab_driver.py` is a
separate lab-only ground-truth helper; it has not been run against a live service.
See `docs/ollama_validation.md` for the exact remaining VM procedure.
