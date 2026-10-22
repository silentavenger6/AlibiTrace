# VM validation — ON HOLD at the user's request

Having KAPE available permits staged acquisition and module compatibility tests
without installing Hermes. A full supported integration additionally requires a
pinned Hermes version, controlled actual activity and saved acquisition output.

## Staged-fixture gate (can run when VM access resumes)

1. Record Windows build, KAPE version, target/module versions and executable hash.
2. Generate the synthetic fixture with `tests/fixtures/build_windows_fixture.py`.
   Use its `C` folder as target source so it represents a mounted volume root.
3. Deploy `AlibiTrace_Hermes.tkape` and acquire to a separate destination. Compare
   file paths and SHA-256 values to the generated ground truth. Confirm root
   state.db, WAL/SHM/journal when staged, profiles, skills, memory, logs and config.
4. Inspect KAPE acquisition logs for skips, denied paths and copied directory
   layout. Confirm the resulting destination has drive-letter folders; if it
   differs, document and add that real layout as a regression fixture first.
5. Deploy the packaged binary and `.mkape`. Run the module with the acquisition
   destination as source and a separate module destination. Paths should include
   spaces to test quoting. Retain KAPE stdout/stderr/logs and process exit codes.
6. Run `AlibiTrace.exe validate <module-output>` and compare JSONL to standalone
   parsing. Re-run and compare logical records; verify source hashes unchanged.

## Native-Hermes gate

Pin a release or commit and record installation mode/version/schema/OS build.
Snapshot a clean Windows VM. Record case/action IDs, prompts, actual UTC times,
model, session/message/call IDs and expected artifacts in ground truth.
Exercise chat, multiple turns, single tool, several tools including failure,
restart/reset, second user/profile, custom home, missing-parent action,
skills/memory and referenced-file activity. Keep deletion before/after snapshots
for later recovery evaluation. Acquire stopped-state and live-state separately.
Measure collection coverage, parsing correctness and false confident attribution.
Do not start the next application until this held gate is passed or its remaining
limitations have been explicitly accepted.

## Definition references

- https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/TargetGuide.guide
- https://github.com/EricZimmerman/KapeFiles/blob/master/Modules/ModuleGuide.guide
- https://hermes-agent.nousresearch.com/docs/user-guide/windows-native

These sources were consulted during implementation; the VM runtime remains the
authority for the installed KAPE build's behavior.
