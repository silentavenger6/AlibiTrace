"""Synthetic source-derived Ollama stores; does not install or execute Ollama."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile

SCHEMA = Path(__file__).with_name("desktop_schema_v19.sql")
STAMP = "2026-10-23T04:00:00+00:00"
MODEL = "fixture-model:tiny"


def snapshot(db, destination):
    destination.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        source = Path(str(db) + suffix)
        if source.exists():
            shutil.copyfile(source, destination / ("db.sqlite" + suffix))


def desktop(destination, user, deleted=True):
    with tempfile.TemporaryDirectory() as work:
        db = Path(work) / "db.sqlite"
        conn = sqlite3.connect(db, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA wal_autocheckpoint=0")
            conn.execute("PRAGMA secure_delete=OFF")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.executescript(SCHEMA.read_text(encoding="utf-8"))
            conn.execute("UPDATE settings SET selected_model=?, models=?", (MODEL, "D:/OllamaModels"))
            conn.executemany("INSERT INTO chats(id,title,created_at) VALUES(?,?,?)",
                             [("chat-same-id", f"{user} first chat", STAMP), ("chat-second", "Other chat", STAMP)])
            messages = [(1, "chat-same-id", "user", f"{user} list fixture files", "2026-10-23T04:00:00+00:00"),
                        (2, "chat-same-id", "assistant", "", "2026-10-23T04:00:01+00:00"),
                        (3, "chat-same-id", "user", f"{user} second instruction", "2026-10-23T04:00:03+00:00"),
                        (4, "chat-same-id", "assistant", "Second answer", "2026-10-23T04:00:04+00:00"),
                        (5, "chat-second", "user", "Hello", "2026-10-23T04:01:00+00:00"),
                        (6, "chat-second", "assistant", "Hello back", "2026-10-23T04:01:01+00:00")]
            conn.executemany("INSERT INTO messages(id,chat_id,role,content,created_at,updated_at,model_name) VALUES(?,?,?,?,?,?,?)",
                             [(*row, row[-1], MODEL) for row in messages])
            conn.execute("UPDATE messages SET thinking='Stored thinking field' WHERE id=4")
            conn.execute("INSERT INTO tool_calls(id,message_id,type,function_name,function_arguments,function_result) "
                         "VALUES(1,2,'function','terminal',?,?)", ('{"command":"echo fixture"}', '{"exit_code":0}'))
            conn.execute("INSERT INTO attachments(id,message_id,filename,data) VALUES(1,1,?,?)",
                         ("../../outside.txt", b"synthetic attachment"))
            if deleted:
                conn.execute("INSERT INTO chats(id,title,created_at) VALUES('deleted-chat','Deleted fixture',?)", (STAMP,))
                conn.execute("INSERT INTO messages(id,chat_id,role,content,created_at,updated_at,model_name) "
                             "VALUES(7,'deleted-chat','user','DELETED_OLLAMA_CANARY',?,?,?)", (STAMP, STAMP, MODEL))
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("DELETE FROM chats WHERE id='deleted-chat'")
            snapshot(db, destination)
        finally:
            conn.close()


def write_blob(root, data):
    if not isinstance(data, bytes):
        data = json.dumps(data, separators=(",", ":")).encode()
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    path = root / "blobs" / digest.replace(":", "-")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return digest


def build(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    for user in ("Alice", "Bob"):
        desktop(root / f"C/Users/{user}/AppData/Local/Ollama", user, deleted=user == "Alice")
    home = root / "C/Users/Alice/.ollama"
    home.mkdir(parents=True)
    (home / "history").write_bytes(b"=CSV_FORMULA_INPUT\nline one\nline two\n")
    (home / "server.json").write_text(json.dumps({"disable_ollama_cloud": True, "api_key": "plain-fixture-secret"}), encoding="utf-8")
    logs = root / "C/Users/Alice/AppData/Local/Ollama"
    (logs / "server.log").write_text(
        'time=2026-10-23T04:00:02Z level=INFO source=runner.go:1 msg="runner loaded" model=fixture-model:tiny\n'
        '[GIN] 2026/10/23 - 12:00:02 | 200 | 1ms | 127.0.0.1 | POST "/api/chat"\n'
        'unrecognized fixture continuation\n', encoding="utf-8")
    models = root / "D/OllamaModels"
    config_digest = write_blob(models, {"model_format": "gguf", "model_family": "fixture"})
    weight_digest = write_blob(models, b"DUMMY_WEIGHT_BYTES_NEVER_READ_BY_DEFAULT")
    manifest = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "digest": config_digest, "size": 1},
                "layers": [{"mediaType": "application/vnd.ollama.image.model", "digest": weight_digest, "size": 1},
                           {"mediaType": "application/vnd.ollama.image.template", "digest": "sha256:" + "a" * 64, "size": 1}]}
    old = models / "manifests/registry.ollama.ai/library/fixture-model/tiny"
    old.parent.mkdir(parents=True)
    old.write_text(json.dumps(manifest), encoding="utf-8")
    child = write_blob(models, manifest)
    current = models / "manifests-v2/ollama.com/library/fixture-model/tiny"
    current.parent.mkdir(parents=True)
    current.write_text(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.ollama.manifest.list.v2+json",
                                   "manifests": [{"mediaType": manifest["mediaType"], "digest": child,
                                                   "runner": "llamacpp"}]}), encoding="utf-8")
    files = [{"path": p.relative_to(root).as_posix(), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
             for p in sorted(root.rglob("*")) if p.is_file()]
    facts = {"synthetic": True, "source_release": "v0.40.8", "desktop_schema": 19,
             "live_messages": 12, "live_chats": 4, "live_calls": 2, "live_results": 2,
             "deleted_canary": "DELETED_OLLAMA_CANARY", "weight_digest": weight_digest,
             "recovery_scenario": "controlled SQLite checkpoint-before-delete; not Ollama application deletion behavior",
             "files": files}
    expected = []
    for user in ("Alice", "Bob"):
        source = f"C:/Users/{user}/AppData/Local/Ollama/db.sqlite"
        for rowid, content in ((1, f"{user} list fixture files"), (2, ""), (3, f"{user} second instruction"),
                               (4, "Second answer"), (5, "Hello"), (6, "Hello back")):
            expected.append({"source": source, "type": "message", "table": "messages", "rowid": rowid,
                             "content": content, "thinking": "Stored thinking field" if rowid == 4 else ""})
        for rowid, content in ((1, f"{user} first chat"), (2, "Other chat")):
            expected.append({"source": source, "type": "session", "table": "chats", "rowid": rowid, "content": content})
        for kind in ("tool_call", "tool_result"):
            expected.append({"source": source, "type": kind, "table": "tool_calls", "rowid": 1, "content": None})
    facts["expected_intact"] = expected
    source = "C:/Users/Alice/AppData/Local/Ollama/db.sqlite"
    facts["expected_recovered"] = [
        {"source": source, "type": "session", "table": "chats", "rowid": 3, "content": "Deleted fixture"},
        {"source": source, "type": "message", "table": "messages", "rowid": 7, "content": "DELETED_OLLAMA_CANARY", "thinking": ""}]
    # Bob's pre-update row 4 remains in earlier WAL frames: historical, not deleted.
    facts["expected_superseded"] = [{"source": "C:/Users/Bob/AppData/Local/Ollama/db.sqlite",
        "type": "message", "table": "messages", "rowid": 4, "content": "Second answer", "thinking": ""}]
    (root / "ground_truth.json").write_text(json.dumps(facts, indent=2), encoding="utf-8")
    return facts


if __name__ == "__main__":
    import sys
    build(sys.argv[1])
