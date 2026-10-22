# Ollama implementation results — 2026-10-23

Tool version: **0.2.0**. Shared record schema: **1.0**.
Source basis: Ollama v0.40.8, commit
`f580b5484a58c8370c35d669555bf887783a3f68`; source-derived desktop schema 19.
Actual installed-release compatibility and KAPE VM execution remain **pending**.
No live Ollama API calls were made.

| Check | Result |
|---|---|
| Shared parser/Linux-UAC regressions | 42 passed |
| Windows Hermes/foundation regressions | 13 passed |
| Ollama integration/robustness tests | 23 passed |
| Total | 78 passed; no skips |
| Executable | Built; version, parse and validate smoke tests passed |
| Executable versus Python source | Identical records.jsonl bytes for the same evidence |
| Synthetic output | 38 records: 35 intact, 2 stale-page candidates, 1 historical WAL version |
| Report validation | Passed, including source hashes and native/candidate references |
| Source preservation | Fixture hashes unchanged after parsing |
| KAPE definitions | YAML/ID/module arguments checked; one exact-file, 2 MiB-capped second-pass target generated |

The Windows suite ran in the ordinary local execution environment after the
sandbox denied creation of a disposable NTFS hard link. Test files stayed inside
the workspace. No VM or administrative configuration was changed.

## Synthetic scoring

| Unit | Expected | Correct emitted | Precision | Recall |
|---|---:|---:|---:|---:|
| Intact logical desktop events | 20 | 20 | 1.0 | 1.0 |
| Known deleted logical row candidates | 2 | 2 | 1.0 | 1.0 |
| Known superseded logical message versions | 1 | 1 | 1.0 | 1.0 |

These are checks of a small constructed corpus, **not real Ollama recovery rates
or general accuracy claims**. The fixture checkpoints before chat deletion;
actual application deletion may truncate WAL differently. The superseded row
comes from a separately recorded field update and is not counted as deleted.
The cleanup negative control yielded no deleted canary. One intentionally unknown
log continuation is retained with a warning.

Tests also cover Windows-user isolation, multiple turns, native relationships,
unconfirmed prompt candidates, history limitations, log timezone uncertainty,
concurrent ambiguity, corrupt/unknown inputs, manifest links/digests/traversal,
attachment limits and integrity, hard-linked output, retained-workspace sidecars,
weight exclusion, and absence of process/network execution during parsing.

## Generated artifacts

- Executable: `../dist/AlibiTrace.exe`
- Original pre-UI-merge executable SHA-256: `4596ba71b219c1c7771dfd8cd0296dc8c6d7db001208f5931dd68814fb5e44cd`
- Evidence: `../build/ollama validation evidence/`
- Source output: `../build/ollama validation source reports/`
- Binary output: `../build/ollama validation binary reports/`
- Tests: `../build/all-windows-tests.txt`
- Scoring: `../build/ollama-synthetic-evaluation.json`

Generated build/dist artifacts are ignored by Git. The source pin, DDL fixture,
generator, tests, KAPE definitions and documentation are retained as reviewable
source. See `ollama_validation.md` for remaining real-release/VM gates.

The executable was subsequently rebuilt with the team's UI integration. See
`merge_validation_results.md` for the current build hash and combined checks.
