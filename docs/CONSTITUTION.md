# The AlibiTrace Constitution

*The founding document of the AlibiTrace project: This documents what the forefathers of this project have discovered and built. How it works and what its used for.*

- **Project:** AlibiTrace: Investigating Local LLM and Agent Forensic Artifacts
- **Team:** Jun Kai Tan, Keng Hean Lim, Kendrick Tan, Jun Yu Yeo, Zhi Xian Tay
- **Specification:** [Project Proposal.md](Project%20Proposal.md)
- **Setup guide:** [README.md](../README.md)

---

## Article I: Mission

Locally hosted LLMs and agent frameworks leave no server-side trail. The suspect's device is the only witness. AlibiTrace exists to make that witness speak:

1. **Collect and parse** local LLM and agent artifacts (conversations, prompts, tool calls, configuration, model metadata) into structured records.
2. **Recover deleted data** using techniques suited to each storage format: SQLite WAL, stale and freed pages, freeblocks, swap and unallocated space.
3. **Attribute agent actions.** For every tool call, establish whether the user asked for it, the agent chose it, or a scheduler started it, and which instruction it traces back to.
4. **Extend to Linux,** which LangurTrace and KAPE do not cover.
5. *(Experimental)* **Assess VRAM** as an evidence source. This is an open research question, not a promised feature.

We build on LangurTrace. We do not replace KAPE or UAC; we extend them.

---

## Article II: Architecture

AlibiTrace has **three components**: two collection extensions and one platform that both feed into.

```
          Target Machines                                          ANALYSIS WORKSTATION
 ┌───────────────────────────────────────┐
 │ Linux target                          │
 │  UAC  +  AlibiTrace UAC extension     │──► uac-<host>-linux-<time>.tar.gz ──┐
 │                                       │                                     │
 └───────────────────────────────────────┘                                     │
                                                                               ▼
 ┌───────────────────────────────────────┐                    ┌──────────────────────────────────┐
 │ Windows target                        │                    │   AlibiTrace Platform            │
 │  KAPE +  AlibiTrace KAPE extension    │──► Collection\C\.. │                                  │
 │                                       │                 ──►│  inputs from KAPE & UAC          │
 └───────────────────────────────────────┘                    │     │                            │
                                                              │     ▼                            │
                                                              │  Web UI. Details on how          │
                                                              │  the local llm was used by the   │
                                                              │  suspect. What was done with the |
                                                              |  local llm.                      |
                                                              |                                  │
                                                              │  - The prompts made by user.     │
                                                              |  - The context given to the LLM. |
                                                              │                                  │
                                                              │                                  │
                                                              │                                  │
                                                              └──────────────────────────────────┘
```

### Component 1: Linux extension (UAC): [Linux Solution/](Linux%20Solution/)

| Piece | Role |
|---|---|
| `uac/artifacts/alibitrace/*.yaml` | Hermes homes (including `-wal`/`-shm`, logs, history, memories, config backups), execution evidence, swap, system context |
| `uac/profiles/alibitrace.yaml` | Combines our artifacts with UAC's built-ins (shell history, journal, systemd, bodyfile, live response) |
| `uac/install.sh` | Copies the above into a UAC checkout. UAC itself is never modified. |
| `eval/` | Scenario driver, ground truth and scoring |

### Component 2: Windows extension (KAPE): [Windows Solution/](Windows%20Solution/)

| Piece | Role |
|---|---|
| `kape/Targets/*.tkape` | `AlibiTrace_Hermes`, `AlibiTrace_Ollama_Runtime`, `AlibiTrace_Ollama_Desktop`, all with recreated directories |
| `kape/Modules/*.mkape` | Run `AlibiTrace.exe parse … --input-format kape` |
| `scripts/package_windows.ps1` | Builds the single-file `AlibiTrace.exe` (PyInstaller) from the shared parser |
| `tests/`, `docs/` | Windows fixtures, validation procedures and limitations |

### Component 3: The AlibiTrace platform: [parser/](parser/)

the platform will convert the raw data retrieved from the extensions into interpretable insights.

---
