# Hermes Windows inventory (provisional)

Native default: `C:/Users/<user>/AppData/Local/hermes`, suffixed homes, and
`profiles/<name>` below each. Collection uses KAPE's `%user%` expansion. Custom
HERMES_HOME paths need separate scoped collection definitions and `--hermes-home`.

| Artifact | Acquisition | Parser coverage |
|---|---|---|
| state.db and -wal/-shm/-journal | home-root files, including profiles | sessions/messages/calls/results; sidecar inventory; working-copy SQLite |
| config.yaml, .env, auth.json, root metadata | home-root files | existing shared settings/credential redaction and metadata readers |
| logs | recursive scoped directory | existing shared Hermes log formats; actual Windows variants pending |
| sessions | recursive scoped directory | existing shared session/routing formats; not every export variant is supported |
| memories and skills | recursive scoped directories | memories parsed; skills retained and hashed, not interpreted or executed |
| state, cron, backups/config | recursive scoped directories | existing shared metadata/scheduling/config readers |
| generated/referenced arbitrary user files | not automatically collected | references only; explicit scope required |
| installed source, managed tools, runtime stores | not recursively collected | outside this target's scope |

The manifest hashes every scoped collected file whether or not its contents are
parsed. A target acquiring a file does not imply parser coverage for its format.
The fixture's custom D:/AgentData is tested as an explicit parser input only;
the default target does not acquire it. No application release is pinned yet.
