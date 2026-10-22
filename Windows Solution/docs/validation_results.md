# Foundation and Hermes validation — 2026-10-23

Implementation status: shared-parser reuse and Windows integration implemented;
real KAPE/Hermes release validation remains **ON HOLD**.

| Check | Result |
|---|---|
| Shared parser/UAC regression suite | 42 tests passed, no skips with PyYAML installed |
| Windows integration suite | 13 tests passed |
| Target/module YAML | PyYAML syntax, required keys/GUIDs and quoted arguments checked |
| Synthetic default target scope | staged default-home/profile paths match the target in a test model |
| Windows executable | built with Python 3.12.14 and PyInstaller 6.16.0; version/parse/validate passed |
| Packaged parser vs Python source | identical records.jsonl bytes from the same staged evidence |
| Synthetic staged evidence | 3 databases, 9 sessions, 27 messages; 42 normalized records |
| Native linkage | 6 unique call/result links; 0 confirmed instruction links |
| Preservation/repeatability | evidence hashes unchanged; repeated logical JSONL identical |
| Input robustness | empty input, corrupt DB isolation, unknown schema warning, incompatible-layout skip |
| Attribution boundaries | user/profile/session isolation, second turn, missing prompt, duplicate call IDs |
| Output protection | input/output overlap rejected before logging; CSV formula escaping tested |
| Report validation | schema/types/enums/IDs, source hashes, references and malformed record handling |

The synthetic DB uses the repository's schema-31 DDL, not a pinned application
release. Target matching is a static test model, not KAPE execution. Build-host
execution does not validate the VM's installed KAPE version.

Generated smoke-test outputs are under `../build/binary reports/` and evidence
under `../build/staged collection/`; both are ignored by Git. The executable is
`../dist/AlibiTrace.exe`, also ignored. Regenerate the synthetic input using the
fixture generator documented in the README.

The full regression run exposed pre-existing YAML values starting with `%` in
three UAC definitions. They are now quoted without changing the path strings.
Two older parser tests now place reports outside evidence to meet the new
isolation requirement. Some existing SQLite/carving tests emit ResourceWarnings
for unclosed fixture files; all tests pass.

Follow `kape_validation.md` when VM work resumes. Establish actual KAPE path
recreation, wildcard behavior, sidecar collection, module execution and logged
failures, then validate controlled activity from a pinned native Hermes release.
The overall Phase 1 end-to-end release gate remains pending those checks.
