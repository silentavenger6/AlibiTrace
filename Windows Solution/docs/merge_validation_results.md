# Team integration validation — 2026-10-23

Integrated `origin/main` commit
`045833c2f4decfb0acc4bdb816749b21cace52af` with the local Windows/KAPE,
Hermes and Ollama implementation, starting from `ca23301`.
The initial fetch failed with SSH `Permission denied (publickey)`. A subsequent
fetch succeeded using the user's Ed25519 key with the Windows OpenSSH client.
`FETCH_HEAD`, `origin/main` and the pending merge's `MERGE_HEAD` all match the
commit above; no additional remote changes required reconciliation.

The merge retains the team's web UI, Hermes system-prompt links, package-data
settings and upstream repository changes, together with the shared parser,
Windows collection definitions, Ollama adapters and safety checks. The CLI
conflict was resolved by retaining UI dispatch alongside parse, scan and validate.
The UI worker now invokes the frozen executable directly when packaged, and the
Windows build includes the UI's static files. The UI exposes the added reports
and counts sessions using the shared artifact counts.

| Check | Result |
|---|---|
| Shared parser and UI suite | 51 passed |
| Windows Hermes/foundation and Ollama suite | 36 passed |
| Total | 87 passed |
| Packaged UI | HTML, JavaScript and CSS served successfully |
| Packaged UI parser worker | Synthetic UAC ZIP parsed; 47 records; manifest download passed |
| Rebuilt executable Ollama parse | 38 synthetic records; report validation passed |
| Ollama output preservation | records.jsonl identical to the pre-merge Python-source output |
| Untracked source preservation | All 40 stashed files restored; only the packaging script intentionally adapted |

Some checks required execution outside the sandbox because its loopback,
temporary-directory or NTFS hard-link restrictions prevented fixture operations.
Fixtures and generated reports stayed in ignored workspace directories. Actual
KAPE VM and installed-release compatibility testing remains pending.

Current `dist/AlibiTrace.exe` SHA-256:
`3438e23cc8c0e2a4f9594bd5878331e73a51d2a2dfe777502fe8ac24988caf95`.
The binary and build reports are ignored; the packaging source is retained.
Logs are in `build/merge-parser-tests.txt`, `build/merge-windows-tests.txt`,
and `build/merge-package-log.txt`. The preservation audit is
`build/merge-preservation-audit.json`; the packaged UI smoke result is
`build/merge-ui-smoke-uuxync1_/result.json`.

The merge is intentionally left uncommitted for review. The pre-merge stash
`7181ef9870500cbe1202648e7cfa2669742bd4b3` is retained as a recovery point,
including the original untracked files. The pre-existing `Project Report.md`
remains untracked and is not included in the staged implementation.
