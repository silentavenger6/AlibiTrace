# Ollama fixtures

`source_pin.json` records release v0.40.8, commit
`f580b5484a58c8370c35d669555bf887783a3f68` and SHA-256 hashes of consulted source
files. `desktop_schema_v19.sql` is the DDL extracted from that commit's
`app/store/database.go` initialization string with schema version 19 substituted.
It is not the older baseline `schema.sql`. The upstream license is retained in
`UPSTREAM_LICENSE`.

`build_fixture.py` creates synthetic Windows stores with two users, matching
chat IDs, multiple chats/turns, a native tool relation/result, an attachment,
history, logs, model metadata, a missing metadata dependency and dummy weight
bytes. It never runs Ollama or a stored tool command.

The deleted-row scenario checkpoints **before** deletion and preserves the
subsequent WAL. It deliberately tests recoverable SQLite bytes. Ollama's own
checkpointing/cleanup behavior is not reproduced by calling a SQLite DELETE;
therefore this is not an application recovery-rate measurement. Tests also cover
a cleanup negative control. No real user content or credentials are included.

From the repository root:

```powershell
python 'Windows Solution/tests/fixtures/ollama/build_fixture.py' C:\Lab\OllamaFixture
```

The destination must not already exist. The generated ground truth labels its
synthetic origin and includes source-file hashes. Private real-world fixtures
should remain outside Git.
