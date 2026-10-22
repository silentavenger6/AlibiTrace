# AlibiTrace — Windows Solution Development Plan

> **Implementation amendment (2026-10-23):** The user selected foundation plus
> Hermes integration and reuse of the existing `../parser/` for Linux/UAC and
> Windows/KAPE. Windows-only collection definitions, packaging, tests and docs
> remain in `Windows Solution/`; do not duplicate the shared parser here. This
> supersedes the separate `src/alibitrace` tree proposed below. KAPE VM testing
> and validation against an installed, pinned Hermes version are **on hold**.
> The project specification is `../Project Report.md`; references below to
> `../DFIR.md` mean that supplied report. This plan is `kape-extension.md`, not
> `plan.md`. See `README.md` and `docs/limitations.md` for implemented scope.

**Project:** AlibiTrace: Investigating Local LLM and Agent Forensic Artifacts  
**Document:** `Windows Solution/plan.md`  
**Status:** Proposed implementation roadmap  
**Prepared:** 2026-10-23  
**Primary platform:** Windows 10/11  
**Project root:** `Windows Solution/` (all Windows implementation files live here)  
**Upstream specification:** `../DFIR.md` (especially Sections 1 and 3)

## Folder ownership and project boundaries

**Mandatory directory convention:** The **entire Windows KAPE solution** must be developed inside a folder named **`Windows Solution`** (with the space and capitalization shown). This includes `plan.md`, the Python source package, KAPE targets/modules, tests, fixture definitions, documentation, packaging scripts and build configuration. **Do not create a parallel `AlibiTrace/` codebase at the repository root.**

`DFIR.md` is the overarching research/project specification and stays **outside** `Windows Solution/`, at its parent level. A future Linux/UAC implementation should be a **separate sibling solution**, not mixed into this Windows source tree. Avoid creating that sibling until Linux work actually begins.

All relative paths in this document (such as `src/alibitrace/` and `kape/Targets/`) are relative to **`Windows Solution/`**, unless they explicitly begin with `../`. Windows evidence paths such as `%LOCALAPPDATA%` describe the **examined host**; they are not repository paths.

---

## 1. Decision: implement one application at a time

**Recommendation: yes.** Build **one end-to-end, testable application integration before starting the next**. Develop the reusable forensic infrastructure once, then add independent adapters. Avoid implementing all collection targets first, followed by all parsers: that postpones the discovery of format and acquisition problems.

### Recommended order

| Order | Application | Role in project | Why this order | Principal evidence | Exit condition |
|---|---|---|---|---|---|
| **1** | **Hermes Agent** | Primary agent-forensics proof of concept | Directly tests the project's distinguishing requirement: linking instructions to agent tool calls; Windows-native data location and documented SQLite session schema | `state.db`, matching SQLite sidecars, sessions, logs, skills, memory/configuration | Working KAPE acquisition → normalized conversations/tool calls → basic run attribution, verified against controlled sessions |
| **2** | **LM Studio** | Local LLM-client proof of generality | Exercises a **different storage format** (JSON conversations), tests parsing beyond SQLite, and provides a relatively bounded non-agent use case | Conversation JSON, configuration presets, associated metadata/files when available | Extract multiple chats and messages, preserve provenance, distinguish client conversation evidence from agent actions |
| **3** | **OpenClaw** | Advanced agent-forensics integration | Adds multi-agent identity, runtime/session relations, workspace instructions, archived history, and more complicated attribution | Per-agent SQLite, shared state, legacy sessions, workspace/memory/skills, logs | Reconstruct tool-call chains by agent/session, preserve ambiguous attribution, support more than one agent |
| **4** | **Ollama** | Backend/runtime correlation | Adds model acquisition, manifests, configuration and execution logs; a runtime is **not automatically a conversation-history store** | `.ollama` model/config data, `%LOCALAPPDATA%\Ollama` logs, optional configured model root | Produce model/runtime events and correlate with a client/agent only where evidenced; do not fabricate conversation records |
| **5 (optional)** | Additional clients/agents | Coverage expansion | Add only after testing shows sufficient depth and time remain | Version-specific discovered artifacts | Reuse unchanged common interfaces and regression suite |

**Why not LM Studio first?** If the goal were the quickest possible JSON parser demonstration, LM Studio would be the simpler starting point. But `DFIR.md` emphasizes **agent action attribution** as a principal research contribution, so Hermes is the better first *research* vertical slice. If Hermes installation, fixture generation, or schema stability blocks progress, **swap phases 1 and 2 without redesigning the shared core**.

**Why not Ollama before OpenClaw?** Ollama may provide important evidence that a model was installed or served, but prompt/response retention depends on the application using it and what logging was enabled. It should not displace agent attribution work.

### Working rule for every application

Complete this cycle before considering the application supported:

`Discover artifacts → generate controlled activity → collect with KAPE → hash/preserve → parse → normalize → reconstruct timeline → compare with ground truth → document limitations → regression tests`.

A functioning `.tkape` file **alone does not count** as a completed integration.

---

## 2. Research objective and boundaries

### Windows deliverable

Produce a **KAPE-compatible Windows acquisition and processing extension** that:

1. Acquires local LLM-client, backend-runtime, and autonomous-agent artifacts.
2. Parses intact conversation histories, prompts, responses, session identifiers, tool invocations/results, configuration, model metadata and relevant generated-file references.
3. Implements **format-aware recovery** of potentially deleted records, beginning with SQLite WAL and unused database areas, and treating broader deleted-file recovery as an optional disk-image workflow.
4. Reconstructs chronological, provenance-rich activity; for agents, associates actions with initiating prompts where evidence justifies the link.
5. Distinguishes **observed activity, claimed execution, recovered artifacts and inferred attribution**.
6. Exports records suitable for investigator review and objective evaluation.

### Kept outside the initial Windows milestones

- Linux collection through UAC (specified separately in `DFIR.md`): **deferred**, but share parsers and schemas where practical.
- GPU VRAM acquisition: **experimental, separate workstream**, not a prerequisite for the KAPE extension.
- General NTFS unallocated-space/file-system carving: **optional later workstream requiring an appropriate disk image/acquisition**; not a capability of ordinary KAPE file targets.
- Full GUI, SIEM deployment, cloud-service disclosure requests, or AI-generated forensic conclusions: not required for the first deliverable.

### Forensic discipline

- Analyze only authorized systems, evidence images and reproducible test VMs.
- Treat agent-supplied text, prompts, skill definitions, URLs and tool-call commands as **untrusted data**. Never execute them during parsing.
- Do not alter source artifacts; operate on separate working copies as needed for SQLite reconstruction.
- Keep chain-of-custody metadata, original path, file hashes, extraction logs, application version and parser version.
- Sensitive session databases can include credentials and private communications. Restrict access; exclude secrets from general reports by default while preserving the original evidence in a controlled location.

---

## 3. Technical design: reusable core + application adapters

```text
<Project repository>/
├── DFIR.md                         # overarching research specification
└── Windows Solution/               # ROOT of the Windows implementation
    ├── plan.md                     # this development plan
    ├── README.md
    ├── pyproject.toml
    ├── .gitignore
    ├── kape/
    │   ├── Targets/
    │   │   ├── AlibiTrace_Hermes.tkape
    │   │   ├── AlibiTrace_LMStudio.tkape
    │   │   ├── AlibiTrace_OpenClaw.tkape
    │   │   ├── AlibiTrace_Ollama.tkape
    │   │   └── AlibiTrace_Windows_Context.tkape
    │   └── Modules/
    │       └── AlibiTrace.mkape
    ├── src/
    │   └── alibitrace/
    │       ├── __init__.py
    │       ├── cli.py
    │       ├── discovery/
    │       │   ├── windows_paths.py
    │       │   └── manifest.py
    │       ├── parsers/
    │       │   ├── base.py
    │       │   ├── hermes.py
    │       │   ├── lmstudio.py
    │       │   ├── openclaw.py
    │       │   └── ollama.py
    │       ├── normalise/
    │       │   ├── records.py
    │       │   └── timestamps.py
    │       ├── recovery/
    │       │   ├── sqlite_wal.py
    │       │   ├── sqlite_deleted.py
    │       │   └── recovered_record_matching.py
    │       ├── attribution/
    │       │   ├── session_graph.py
    │       │   └── correlation.py
    │       ├── reporting/
    │       │   ├── jsonl.py
    │       │   ├── csv.py
    │       │   └── summary.py
    │       └── evidence/
    │           ├── hashing.py
    │           └── provenance.py
    ├── tests/
    │   ├── fixtures/               # sanitized/synthetic, versioned
    │   ├── unit/
    │   ├── integration/
    │   └── ground_truth/
    ├── docs/
    │   ├── artifact_inventory.md
    │   ├── evidence_schema.md
    │   ├── kape_validation.md
    │   └── limitations.md
    ├── scripts/
    │   └── package_windows.ps1
    └── dist/                       # generated Windows binary; ignored by Git
        └── AlibiTrace.exe
```

**Deployment distinction:** Files in `Windows Solution/kape/Targets/` and `Windows Solution/kape/Modules/` are the **source-controlled definitions**. When testing on a workstation, copy or deploy them to that workstation’s actual KAPE `Targets`/`Modules` directories. The executable built into `Windows Solution/dist/` likewise has to be deployed to the path referenced by the `.mkape` file. Keep executable/target/module versions in sync. Neither KAPE installation nor case evidence should be committed into the solution folder.

**Design rules**

- Each application adapter implements discovery validation and parsing against **already collected files**, not the suspect's running application.
- Core record schema, recovery provenance, timestamp handling and output format are shared.
- Each adapter declares supported application versions/storage layouts and records unsupported/unknown versions without pretending to parse them.
- Preserve native IDs, parent relationships, role metadata and raw record locations. Normalization must not erase evidence needed for attribution.
- A parser that cannot identify a field should emit `null`/`unknown`, not guess.
- If one application's artifacts are missing/corrupt, other applications should still be processed.

### Proposed CLI contract

Run development commands from the Windows solution root, not from the parent directory:

```powershell
Set-Location '.\Windows Solution'
python -m pip install -e .
python -m alibitrace.cli --help
```

```powershell
AlibiTrace.exe scan  --input "C:\Evidence\KapeCollection" --output "C:\Cases\Case001\AlibiTrace"
AlibiTrace.exe parse --input "C:\Evidence\KapeCollection" --output "C:\Cases\Case001\AlibiTrace" --app hermes
AlibiTrace.exe parse --input "C:\Evidence\KapeCollection" --output "C:\Cases\Case001\AlibiTrace" --app all
AlibiTrace.exe validate --input "C:\Cases\Case001\AlibiTrace"
```

The CLI examples above assume the packaged `AlibiTrace.exe` has been deployed to the tester's PATH; in the source workspace it will be produced under `Windows Solution/dist/`. These are **planned commands**, not existing AlibiTrace binaries. Define the CLI first; the KAPE `.mkape` wrapper should invoke the same CLI. Start with Python in development; package a Windows executable only after the parser's tests pass.

---

## 4. Prerequisite / Phase 0 — environment, schema and test harness

**Goal:** Establish a small common foundation before the first application; do not build a speculative enterprise-scale framework.

### Tasks

- [ ] Create **`Windows Solution/`** and keep `plan.md`, `README.md`, `pyproject.toml`, `src/alibitrace/`, `kape/`, `tests/` and `scripts/` inside it; add the minimal CLI and logging conventions.
- [ ] Prepare Windows 10/11 test VM(s) with snapshots and a separate analysis/output directory.
- [ ] Obtain a KAPE build under appropriate usage terms; verify installed gKAPE/KAPE supports the tested `.tkape` and `.mkape` format.
- [ ] Establish acquisition from both a **live test VM** and an **offline/mounted test volume**; document differences and inaccessible files.
- [ ] Define ground-truth script format: case ID, application version, action ID, prompt, tool call, expected file/record, test timestamp and expected links.
- [ ] Establish SHA-256 manifesting, source relative paths, artifact timestamps and parser diagnostics.
- [ ] Define a minimal common schema and export `records.jsonl`, `timeline.csv`, `evidence_manifest.json`, `errors.jsonl`.
- [ ] Create a test case with no supported apps installed; return a valid empty result rather than an exception.

### Minimum common record fields

| Group | Fields |
|---|---|
| Identity | `record_id`, `case_id`, `application`, `application_version`, `parser_version`, `event_type` |
| Time | `timestamp_utc`, `timestamp_original`, `timestamp_precision`, `timestamp_basis` |
| Conversation | `user_or_account`, `agent_id`, `session_id`, `run_id`, `native_event_id`, `parent_event_id`, `role` |
| Content/action | `message_text_or_ref`, `tool_name`, `tool_arguments_or_ref`, `tool_result_or_ref`, `model_id` |
| Attribution | `originating_instruction_id`, `attribution_method`, `attribution_status`, `attribution_evidence` |
| Source | `source_path`, `source_sha256`, `native_table_or_json_path`, `row_id_or_offset`, `acquisition_method` |
| Recovery | `record_state` (active/recovered/inferred), `recovery_method`, `recovery_location`, `recovery_confidence` |
| Quality | `parse_warnings`, `missing_fields`, `schema_version` |

**Important:** `record_state` and `attribution_status` are different axes. A recovered message can be confidently linked to a session, while an intact tool call can remain unattributed. Preserve null fields and timestamp uncertainty.

**Phase 0 exit:** From `Windows Solution/`, the CLI reads a dummy fixture, validates schema, generates the four output files and reproduces the same logical records on repeated runs. No Windows code or KAPE configurations exist outside this folder.

---

## 5. Phase 1 — Hermes Agent: first complete vertical slice

### 5.1 Artifact discovery (Windows)

**Documented native default:** `%LOCALAPPDATA%\hermes\`; a `HERMES_HOME` override or named profile can change the home. WSL installations have **Linux** state and are not covered by merely searching the Windows-native path.

Investigate and acquire, where present:

- Canonical `state.db` plus `state.db-wal` and `state.db-shm` **as a related database set**.
- Profile-specific state databases (do not assume only one home/profile).
- Configuration, timestamps, session metadata, gateway routing/index data.
- Legacy sessions and JSONL, saved session exports, logs, persistent memory, installed skills and tool-related artifacts.
- Referenced/generated files when within the authorized collection scope; do not recursively copy arbitrary user files without a documented need.
- Evidence of the configured `HERMES_HOME` from reliable offline sources if feasible; record unresolved custom paths.

**Do not hardcode database table layouts from memory.** Confirm observed schema from the pinned Hermes version and construct fixture tests before implementing SQL queries. Current Hermes documentation identifies `sessions`, `messages`, and full tool-call/result history in its SQLite session store.

### 5.2 Required controlled scenarios

- [ ] One user prompt → one agent answer.
- [ ] Multiple turns in the same session.
- [ ] One prompt → a single tool call and result (safe command in isolated test VM).
- [ ] One prompt → several sequential tool calls, including a failure.
- [ ] New/reset/restarted session and distinct session IDs.
- [ ] Skills/memory update and a referenced file operation.
- [ ] An agent action without an unambiguously matchable user message (must remain `unattributed` or `ambiguous`).
- [ ] A deleted session/message in a **disposable fixture**; preserve before/after images for the later recovery phase.

### 5.3 Implementation sequence

1. Implement Hermes `.tkape` collection; test actual resulting directory structure against source inventory.
2. Build Hermes parser to read existing records and preserve raw role, session, tool and identifier fields.
3. Normalize into shared schema and assemble chronological session views.
4. Implement **basic direct-ID or explicit parent-chain attribution**. Do not infer causality from close timestamps alone.
5. Package the parser and wire KAPE `.mkape` invocation; test standalone and end-to-end runs.
6. Compare output with scripted ground truth. Fix missed records before adding the next app.

### 5.4 Definition of done

- [ ] KAPE acquires all scoped Hermes fixture artifacts, including SQLite WAL sidecars when present.
- [ ] Parser extracts all **expected intact** fixture prompts, responses, tool calls and tool results (or documents a version-specific limitation).
- [ ] Session/run ordering and explicit parent relationships match ground truth.
- [ ] Every event references original artifact path and cryptographic file hash.
- [ ] An ambiguous action is **not** reported as definitely user-authorized.
- [ ] Repeated test runs are deterministic; no agent-supplied command is executed.
- [ ] Corpus includes at least a normal session, multi-tool session, and reset/deletion scenario.

**Milestone artifact:** `AlibiTrace v0.1-Hermes` with KAPE target, module, parser, fixtures, outputs and a coverage/limitations report.

---

## 6. Phase 2 — LM Studio: non-agent JSON conversations

**Documented Windows conversation directory:** `%USERPROFILE%\.lmstudio\conversations\`; chats are stored as JSON, and LM Studio's documentation warns that the internal JSON structure should not be assumed stable. Configuration presets are under `%USERPROFILE%\.lmstudio\config-presets\`.

### Tasks

- [ ] Discover actual LM Studio version and conversation JSON variants with a small fixture corpus.
- [ ] Build `.tkape` target for conversations and relevant configuration/artifact locations.
- [ ] Parse multiple chats, role/message order, model references, system prompts, timestamps when actually recorded, and attachments/references.
- [ ] Include deleted/duplicated/renamed chat test cases where observable; avoid claiming recovered records before the recovery phase.
- [ ] Reuse Hermes schema, CLI, manifest and reporting; add **only an LM Studio parser/target**.
- [ ] Demonstrate the same `records.jsonl`/`timeline.csv` format from both applications.

**Definition of done:** Multiple intact LM Studio conversations parse correctly; version/schema deviations surface explicit warnings; no fabricated tool calls or agent attribution fields.

**Milestone artifact:** `AlibiTrace v0.2-Hermes-LMStudio`.

---

## 7. Phase 3 — OpenClaw: advanced agent reconstruction

**Documented default:** `%USERPROFILE%\.openclaw\` (the Windows expansion of OpenClaw's `~/.openclaw`), subject to `OPENCLAW_STATE_DIR`, profiles, configurable per-agent directories and workspace paths.

Current documentation distinguishes:

- `state/openclaw.sqlite`: shared state;
- `agents/<agentId>/agent/openclaw-agent.sqlite`: **per-agent SQLite runtime/session/transcript state**;
- `agents/<agentId>/sessions/`: legacy session JSONL and archives;
- `openclaw.json` and configured workspace directories: policy, instructions, memories, skills and configuration.

**Version warning:** Do not assume OpenClaw transcripts are always JSONL. Current documentation describes SQLite as canonical for active per-agent sessions, with JSONL/`sessions.json` as legacy or archived material.

### Tasks

- [ ] Acquire per-agent SQLite databases, sidecars, legacy archives and configured workspace artifacts.
- [ ] Enumerate **every discovered agent**, not only the default `main` agent.
- [ ] Parse conversation turns, tool invocations/results, native event IDs/parent IDs and session metadata.
- [ ] Reconstruct a parent-linked event graph without collapsing parallel, branched or reset sessions.
- [ ] Distinguish user instructions, system/skill instructions, agent-initiated tool calls and untrusted external/tool-output content.
- [ ] Create a controlled prompt-injection fixture: an external document instructs an action not authorized by the user's original task.
- [ ] Correlate agent logs with Windows OS execution/network/file artifacts when available; label actual execution as **corroborated** only when evidence supports it.
- [ ] Document embedded secrets and minimize sensitive output in default CSV reports.

### Definition of done

- [ ] Two distinct agents do not have their sessions accidentally merged.
- [ ] An agent tool call can be linked by preserved native identifiers where the links exist.
- [ ] Ambiguous/missing originating instructions are explicitly reported as such.
- [ ] Prompt-injection evidence is displayed as a possible influence, **not** automatically characterized as proven causation.
- [ ] Recovered and active records can later share the same attribution engine.

**Milestone artifact:** `AlibiTrace v0.3-AgentAttribution`.

---

## 8. Phase 4 — Ollama: runtime and model acquisition context

> **Planning correction (2026-10-23):** Ollama Desktop also has a SQLite
> conversation store; CLI input history is a separate surface. The runtime-only
> description below is incomplete. See `ollama-extension.md` for the revised
> desktop/CLI/runtime inventory, recovery experiments and acceptance gates.
> No Ollama implementation or deployment is started by that draft.

> **Execution update:** The user subsequently authorized implementation. Tool
> version 0.2.0 includes Ollama adapters and synthetic tests; see
> `docs/ollama_artifact_inventory.md` and `docs/ollama_validation.md`. Actual VM
> acquisition and installed-release acceptance remain pending.

**Documented Windows defaults:** `%USERPROFILE%\.ollama\` for models/configuration, `%LOCALAPPDATA%\Ollama\` for application/server logs; `OLLAMA_MODELS` may redirect model storage.

### Tasks

- [ ] Collect and describe model manifests/configuration (prefer metadata/hashes over automatically copying enormous model weight blobs).
- [ ] Parse server/application logs without assuming they contain full prompts and responses.
- [ ] Extract install/runtime/model metadata and log-derived events with sources and timestamps where available.
- [ ] Correlate a client/agent's recorded model name or invocation with Ollama evidence **only if identifiers, host, time and other evidence justify it**.
- [ ] Test use through LM Studio or an agent separately from Ollama invoked directly.
- [ ] Handle missing logging explicitly; lack of prompts in runtime logs is not proof that no inference occurred.

**Definition of done:** Investigators can tell what model/runtime artifacts exist, when logged events happened, and what links to client/agent activity are supported versus unknown.

**Milestone artifact:** `AlibiTrace v0.4-WindowsCoverage`.

---

## 9. Phase 5 — deleted-artifact recovery (cross-application)

Start after the intact-artifact parsers are reliable: otherwise it is difficult to tell recovery errors from parsing errors.

### Stage A: SQLite and WAL

- [ ] Preserve original `.db`/`.sqlite`, `-wal`, `-shm` and relevant journals, with acquisition metadata.
- [ ] Create forensic working copies for SQLite access; test with/without WAL and during stopped/live application states.
- [ ] Identify historical/uncheckpointed records where possible and label the extraction method accurately.
- [ ] Examine SQLite freelists, freeblocks, unused pages and WAL frames with a validated recovery tool/library; do not claim that every deleted row is recoverable.
- [ ] Map partial recovered rows into application-specific schemas, leaving missing fields explicit.
- [ ] Deduplicate active and recovered records by source identity/content and context without suppressing competing historical versions.

### Stage B: JSON and file deletion

- [ ] Test whether deleted LM Studio/legacy JSONL files are recoverable from separately acquired NTFS disk images or other documented sources.
- [ ] Add image-based carving **only** through a separate, explicitly identified input mode; ordinary KAPE file collection cannot directly acquire arbitrary unallocated clusters.
- [ ] Record offsets, carving methods, fragmentation limits and possible false positives.
- [ ] Evaluate SSD/TRIM, WAL checkpointing, VACUUM, overwrite and time-since-deletion as limitations.

### Stage C: attribution replay

- [ ] Feed recovered messages back through the **same** timeline/attribution engine.
- [ ] Compare how many previously unattributed actions obtain a defensible parent-instruction match.
- [ ] Preserve separate recovery confidence and attribution confidence.

**Definition of done:** Each recovered record has repeatable physical/logical provenance; reported recovery rates are measured against known deleted ground-truth objects, not assumed.

---

## 10. Phase 6 — Windows corroboration, integration and evaluation

### Corroborating Windows artifacts (targeted, optional)

Depending on scope and availability, add targeted collection/correlation for Prefetch, Amcache, relevant Event Logs, PowerShell operational logs/history, Scheduled Tasks, execution/file timestamps and network evidence. These are **corroboration sources**, not proof by themselves that a logged agent command succeeded. Evaluate each for availability, permissions, privacy and collection cost.

Keep `pagefile.sys`/`hiberfil.sys` and RAM/VRAM acquisition in distinct, explicitly scoped modes; ordinary collection can be incomplete or infeasible, and results are not guaranteed.

### Scenario matrix

| Test scenario | Hermes | LM Studio | OpenClaw | Ollama |
|---|:---:|:---:|:---:|:---:|
| Simple prompt/response | Yes | Yes | Yes | Only if logged/observable |
| Multi-turn session | Yes | Yes | Yes | Not guaranteed |
| Tool invocation and result | Yes | If present | Yes | Not guaranteed |
| Multiple sessions or agents | Yes | Multiple chats | Yes | Not a native session assumption |
| Deleted record/file | SQLite | JSON/file | SQLite/legacy | Logs/metadata if applicable |
| External prompt-injection influence | Yes | N/A for basic chat | Yes | N/A for runtime alone |
| Application stop/restart | Yes | Yes | Yes | Yes |
| Custom storage directory/profile | Yes | Where supported | Yes | Yes |
| Live vs offline acquisition | Yes | Yes | Yes | Yes |

### Metrics to publish

- **Acquisition coverage:** collected expected relevant source artifacts / expected relevant source artifacts in ground truth.
- **Parsing precision and recall:** correct extracted active event records vs emitted/ground-truth records.
- **Recovery precision and recall:** valid recovered deleted objects vs recovered/known deleted recoverable objects; report eligible denominators clearly.
- **Attribution accuracy:** correct instruction-action links over evaluated, linkable actions; separately report **unattributed and ambiguous** cases and false confident matches.
- **Temporal accuracy:** event-order correctness and timestamp differences with original precision/clock basis.
- **Reproducibility:** same evidence + parser version => same normalized logical output (ignore nondeterministic report-generation metadata).
- **Performance:** elapsed time, memory footprint, KAPE acquisition size and parser failures for representative datasets.

Publish per-version artifact inventory, test fixture identifiers, exact evaluation environment and limitations. Retain expected output files for regression checks.

---

## 11. Practical engineering checklist

### KAPE targets (`.tkape`)

Keep editable definitions in `Windows Solution/kape/Targets/`, then deploy copies to the test KAPE installation.

- [ ] Prefer documented KAPE `%user%` expansion for discovered Windows user profiles rather than the current process's `%USERPROFILE%`.
- [ ] Test path wildcard behavior, `Recursive`, `FileMask`, copied directory recreation and handling of locked/in-use files.
- [ ] Account for non-default paths (Hermes `HERMES_HOME`, OpenClaw `OPENCLAW_STATE_DIR`, Ollama `OLLAMA_MODELS`, configured workspaces).
- [ ] Avoid sweeping all of `AppData` or user home without scoping/explanation.
- [ ] Acquire SQLite sidecars and record missing/partial sets rather than silently accepting them.
- [ ] Use separate targets by application; provide a compound/combined target only when individual targets are stable.

### KAPE module (`.mkape`) and parser

Keep editable module definitions in `Windows Solution/kape/Modules/` and the CLI source in `Windows Solution/src/alibitrace/`; package into `Windows Solution/dist/` before deployment.

- [ ] Invoke exactly the documented AlibiTrace CLI over collected evidence; do not run the suspect's agent/client to export data.
- [ ] Check module syntax against the official KAPE guides and installed release; `.mkape` examples are not a substitute for runtime validation.
- [ ] Preserve stdout/stderr/exit codes, errors and module/tool version.
- [ ] Make source/input path and output path explicit; prevent output-directory traversal or input modification.
- [ ] Handle SQLite consistently on copies; ensure evidence parsing never checkpoints/vacuums the source.
- [ ] Validate that reports opened in Excel or a browser cannot unintentionally execute formula/content injection; escape CSV formula-leading cells where appropriate.
- [ ] Reject or safely handle malformed/untrusted JSON, SQLite and oversized files.

### Documentation to maintain per application

1. Pinned app version + OS/build + execution mode (native Windows vs WSL).
2. Observed artifact inventory: exact paths, file types, timestamps, source of path discovery.
3. Collection coverage matrix and failed/missing files.
4. Parser mapping from native fields to AlibiTrace schema.
5. Ground-truth generation recipe and sanitization policy.
6. Known limitations: retention, deletion, WAL lifecycle, optional logging, encryption/secrets.
7. Expected output examples and repeatable test command.

---

## 12. Priorities and decision gates

**Non-negotiable for the first demonstrable release**

1. Hermes collection using KAPE.
2. Hermes intact-artifact parsing and correct prompt ↔ tool-call relationship for known IDs.
3. Normalized JSONL/timeline, file hashes and useful errors.
4. Scripted fixtures and measured correctness.

**Next in order:** LM Studio JSON adapter → OpenClaw advanced agent adapter → Ollama runtime adapter.

**Once multiple intact parsers work:** robust deleted-data recovery → recovered-prompt reinsertion → formal comparative evaluations.

**Stretch goals:** NTFS image carving, system pagefile analysis, richer Windows event correlation, more applications, GUI, Linux/UAC compatibility, and the separate experimental VRAM study.

### Stop/go gate after each application

Do **not** begin the next adapter until:

- [ ] At least one saved, versioned, end-to-end test fixture is processed from KAPE output.
- [ ] All expected intact fixture records are accounted for or explicitly documented as unsupported.
- [ ] Schema and provenance validation pass, with no unverified attributed links.
- [ ] Re-running the same fixture does not change the logical result.
- [ ] Coverage and limitations documentation is updated.

If a phase blocks on unstable storage formats, reduce scope **within that application**, document the version limitation, and move on; do not silently replace measurements with assumptions.

---

## 13. Source basis and verification notes

### From `../DFIR.md` (project specification)

This `Windows Solution/plan.md` retains your proposal's Windows KAPE targets + companion parser, structured active/deleted artifacts, agent action/instruction attribution, and evaluation using scripted ground truth. Linux/UAC and RAM/VRAM remain named workstreams but are not mixed into the Windows MVP.

### Externally verified implementation references (checked 2026-10-23)

- KAPE community Targets/Modules and target guide: <https://github.com/EricZimmerman/KapeFiles> and <https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/TargetGuide.guide>
- Hermes native Windows data location: <https://hermes-agent.nousresearch.com/docs/user-guide/windows-native>
- Hermes session state and SQLite/WAL: <https://hermes-agent.nousresearch.com/docs/user-guide/sessions> and <https://hermes-agent.nousresearch.com/docs/developer-guide/session-storage>
- LM Studio chat storage (JSON; version-dependent structure): <https://beta.lmstudio.ai/docs/app/basics/chat>
- LM Studio presets: <https://lmstudio.ai/docs/app/presets>
- OpenClaw locations, configurable state/workspaces: <https://docs.openclaw.ai/help/faq/where-things-live-on-disk>
- OpenClaw runtime session storage and legacy artifacts: <https://docs.openclaw.ai/reference/session-management-compaction/store>
- Ollama Windows paths and model-root override: <https://github.com/ollama/ollama/blob/main/docs/windows.mdx>

**Caveat:** These documentation pages can change. Pin software releases and verify every storage assumption against actual observed artifacts before writing a parser. Source-code schemas and your own controlled evidence are the authority for a tested integration.

---

## 14. Immediate first actions

1. Create the complete **`Windows Solution/`** skeleton shown in Section 3 (leave `DFIR.md` one directory above) and decide the first pinned **native Windows** Hermes version.
2. Install Hermes in a Windows test VM and snapshot the clean installation.
3. Script three controlled tests: simple chat, one tool call, and multi-tool session.
4. Inventory `%LOCALAPPDATA%\hermes` plus any configured `HERMES_HOME` and capture a clean copy of `state.db`/sidecars.
5. Implement `Windows Solution/kape/Targets/AlibiTrace_Hermes.tkape` and **actually test** its deployed copy against that inventory.
6. Write the Hermes parser against observed database tables, export normalized JSONL and verify against ground truth.
7. Create `Windows Solution/kape/Modules/AlibiTrace.mkape`, package the parser from `Windows Solution/src/`, test KAPE acquisition → parsing, and publish the first fixture and known limitations under `Windows Solution/tests/` and `Windows Solution/docs/`.
8. **Only then** begin LM Studio.

> **Core principle:** Keep the entire Windows project inside `Windows Solution/`. Deep, provable forensic support for one application at a time is more valuable than superficial support for many. Keep a small stable cross-application data model from day one so each completed integration becomes reusable evidence-processing capability.
