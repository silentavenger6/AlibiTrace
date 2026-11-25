# Current limits

Ollama 0.2.0 implementation status, source pin, resource limits and pending real
VM checks are detailed in `ollama_artifact_inventory.md` and
`ollama_validation.md`. Synthetic recovery results are not application recovery
rates. Ollama source schema 19 is regression-tested; no installed release has yet
been certified. The items below describe the Hermes foundation's existing limits.

- No pinned Hermes application release or real VM collection is available.
  Synthetic schema 31 is a regression fixture, not proof of release support.
  Unknown schema versions warn; missing essential columns skip database parsing.
- KAPE YAML and executable wiring need validation with the installed VM build.
  File-copy layout assumptions are tested with staged drive folders only.
- Live copying of SQLite files is not atomic. Hashes establish the collected
  bytes, not that a database/WAL set represents one transaction-consistent moment.
  Missing sidecars and acquisition failures must be reviewed against KAPE logs.
- HERMES_HOME and nonstandard user-profile roots require scoped custom targets
  and explicit collected paths. Environment variables from the analysis machine
  are never used as evidence. WSL files require Linux acquisition.
- Existing recovery code remains available but this phase makes no new recovery
  accuracy claims. Recovered rows do not restore confirmed Windows attribution.
- No OS execution corroboration (Prefetch, Amcache), NTFS image recovery, pagefile,
  RAM or VRAM acquisition is implemented here. Tool outcomes are application claims.
- The file check reads MFTECmd CSV output of `$MFT` and `$J`; it does not parse raw
  NTFS. A confirmed write shows the file changed while the call ran, not which
  process changed it. `$J` overwrites its oldest entries, so older calls fall back
  to `$MFT` times (latest only). Timestamps can be altered; the timestomping flag
  is a hint, not proof. Paths under WSL, UNC shares and unexpanded variables other
  than the user profile are not checked. The KAPE compound module's ordering and
  output folder still need checking on the VM build.
- Large databases and application files can consume substantial memory in the
  shared parser. Analyze resource-limited copies; no hard parser memory ceiling
  or comprehensive malicious-format fuzzing is claimed in this milestone.
- Redaction covers known credential patterns, not every sensitive conversation.
  Protect source evidence and JSONL. CSV escaping affects only presentation.
- Logs, skills and memories are evidence. The parser does not execute their text.
- Linux retains its existing attribution policy for compatibility; its heuristic
  classifications should not be interpreted as proof of authorization either.
