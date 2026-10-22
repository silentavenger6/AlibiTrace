"""Controlled loopback API experiments for a disposable Ollama lab VM.

Not an evidence collector. Requests intentionally change server logs/state.
Never pulls a model, starts Ollama, or executes a model's tool suggestions.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request
import uuid


def now():
    return datetime.now(timezone.utc).isoformat()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        raise ValueError("lab driver refuses HTTP redirects")


def run(model, output, base_url="http://127.0.0.1:11434"):
    parsed = urllib.parse.urlsplit(base_url)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1") \
            or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("lab driver permits only a plain loopback HTTP base URL")
    root = Path(output)
    root.mkdir(parents=True, exist_ok=False)
    session = str(uuid.uuid4())
    facts = {"case_id": session, "started_utc": now(), "model_requested": model,
             "endpoint": base_url, "lab_generated_ground_truth": True, "cases": []}
    cases = [("generate", "/api/generate", {"model": model, "prompt": f"Reply with marker ALIBITRACE_{session}_GENERATE", "stream": False}),
             ("chat", "/api/chat", {"model": model, "messages": [{"role": "user", "content": f"Reply with marker ALIBITRACE_{session}_CHAT"}], "stream": False}),
             ("stream", "/api/chat", {"model": model, "messages": [{"role": "user", "content": f"Reply with marker ALIBITRACE_{session}_STREAM"}], "stream": True})]
    # Disable proxies so loopback requests cannot be redirected through an environment proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    errors = 0
    for action, endpoint, payload in cases:
        payload.update(keep_alive=0, options={"num_predict": 32, "temperature": 0})
        item = {"action_id": action, "request_utc": now(), "endpoint": endpoint, "request": payload}
        try:
            request = urllib.request.Request(base_url.rstrip("/") + endpoint,
                                             data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
            with opener.open(request, timeout=120) as response:
                data = response.read(8 * 1024 * 1024 + 1)
                if len(data) > 8 * 1024 * 1024:
                    raise ValueError("lab response exceeds 8 MiB limit")
                item.update(status=response.status, response=data.decode("utf-8", errors="replace"))
        except (OSError, ValueError, urllib.error.URLError) as exc:
            item["error"] = str(exc)
            errors += 1
        item["finished_utc"] = now()
        facts["cases"].append(item)
        (root / "ground_truth.json").write_text(json.dumps(facts, indent=2), encoding="utf-8")
    return 1 if errors else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", required=True, help="an already installed lab model; do not select a cloud model")
    parser.add_argument("--output", required=True, help="new ground-truth directory")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    args = parser.parse_args()
    raise SystemExit(run(args.model, args.output, args.base_url))
