"""Hermes logs, journal, CLI history and time-zone resolution."""
from __future__ import annotations

import gzip
import posixpath
from datetime import datetime, timezone
from typing import Optional

from ..timeutil import LocalTime, epoch_to_iso, format_offset, iso, majority_offset
from . import hermes_formats as fmt
from .hermes_common import (LOG_CONTENT_LIMIT, _json)


class LogsMixin:
    def _log_files(self) -> list:
        logs = self.p("logs")
        names = set(self.src.listdir(logs))
        out = []
        for base in ("agent.log", "gateway.log", "errors.log"):
            rotated = sorted((n for n in names if n.startswith(base + ".") and n[len(base) + 1:].isdigit()),
                             key=lambda n: -int(n.rsplit(".", 1)[1]))
            out += [posixpath.join(logs, n) for n in rotated]
            if base in names:
                out.append(posixpath.join(logs, base))
        return out

    def _logs(self) -> None:
        seen = set()
        files = self._log_files()
        counts = {}
        for path in files:
            data = self.src.read_bytes(path)
            offset = 0
            last = None
            n = 0
            for raw in data.splitlines(keepends=True):
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                ev = fmt.parse_log_line(line)
                if ev is None:
                    if last is not None and line.strip():
                        last["continuation"].append(line)
                    offset += len(raw)
                    continue
                key = (ev["ts_text"], ev["level"], ev["sid"], ev["logger"], ev["msg"])
                if key in seen:
                    last = None
                    offset += len(raw)
                    continue
                seen.add(key)
                ev.update(file=path, offset=offset, continuation=[])
                self.log_events.append(ev)
                last = ev
                n += 1
                offset += len(raw)
            counts[posixpath.basename(path)] = n
        self.log_seen |= seen
        self.summary["log_lines"] = counts

    def _journal(self) -> None:
        """Hermes log lines that reached the systemd journal (gateway under systemd).
        They survive in the journal even if logs/ is deleted, and each one has a
        UTC timestamp that confirms the local-time offset."""
        for rel in self.src.collection_files("alibitrace/hermes_execution/"):
            if "journal" not in rel:
                continue
            local = self.src.collection_local(rel)
            opener = gzip.open if rel.endswith(".gz") else open
            try:
                with opener(local, "rt", encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()
            except OSError:
                continue
            for i, line in enumerate(lines):
                entry = _json(line)
                if not isinstance(entry, dict):
                    continue
                msg = entry.get("MESSAGE")
                if isinstance(msg, list):
                    msg = bytes(msg).decode("utf-8", errors="replace")
                if not isinstance(msg, str):
                    continue
                utc = epoch_to_iso(entry.get("__REALTIME_TIMESTAMP"))
                ev = fmt.parse_log_line(msg)
                if ev is None:
                    self.add("execution", timestamp_utc=utc, timestamp_origin="journal __REALTIME_TIMESTAMP",
                             content=self.red.text(msg[:LOG_CONTENT_LIMIT]),
                             extra={"unit": entry.get("_SYSTEMD_UNIT") or entry.get("_SYSTEMD_USER_UNIT"),
                                    "pid": entry.get("_PID"), "comm": entry.get("_COMM"),
                                    "uid": entry.get("_UID"), "journal_line": i},
                             source_file=rel, source_offset=None)
                    continue
                if entry.get("__REALTIME_TIMESTAMP"):
                    real = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6, tz=timezone.utc)
                    self.journal_samples.append(ev["dt"] - real.replace(tzinfo=None))
                key = (ev["ts_text"], ev["level"], ev["sid"], ev["logger"], ev["msg"])
                if key in self.log_seen:
                    continue
                self.log_seen.add(key)
                ev.update(file=None, journal=rel, offset=i, continuation=[], journal_utc=utc)
                self.log_events.append(ev)

    def _history(self) -> None:
        path = self.p(".hermes_history")
        text = self.read_text(path)
        if text is None:
            return
        self.history = [(dt, prompt, off) for dt, prompt, off in fmt.parse_history(text)]
        self.summary["history_entries"] = len(self.history)

    # -- time zone ---------------------------------------------------------------------------
    def _resolve_timezone(self) -> None:
        """Compare local log/history times with the UTC database times of the same prompts."""
        by_session: dict = {}
        for sid, ts, text in self.db_user_msgs:
            by_session.setdefault(sid, []).append((ts, fmt.normalise_for_preview(text)))
        samples = list(self.journal_samples)
        for ev in self.log_events:
            if ev["kind"] != "turn_start" or not ev["sid"]:
                continue
            prefix = fmt.preview_prefix(ev["fields"]["preview"])
            for ts, text in by_session.get(ev["sid"], []):
                if prefix and text.startswith(prefix):
                    utc = datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
                    samples.append(ev["dt"] - utc)
        all_user = [(ts, fmt.normalise_for_preview(t)) for v in by_session.values() for ts, t in v]
        for dt, prompt, _off in self.history:
            if dt is None:
                continue
            norm = fmt.normalise_for_preview(prompt)
            for ts, text in all_user:
                if norm and text == norm:
                    samples.append(dt - datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None))
        offset, support, total = majority_offset(samples)
        info = {"configured": self.ctx.tz.description if self.ctx.tz else None,
                "configured_method": self.ctx.tz.method if self.ctx.tz else None,
                "aligned_offset": format_offset(offset) if offset is not None else None,
                "aligned_support": f"{support}/{total}"}
        tz = self.ctx.tz
        if offset is not None and support >= 1:
            if tz is None:
                tz = LocalTime(timezone(offset), format_offset(offset),
                               "aligned state.db UTC times with local log/history times")
                if self.ctx.tz is None and support >= 2:
                    self.ctx.tz = tz
            else:
                ref = next((ev["dt"] for ev in self.log_events), datetime(2026, 1, 1))
                agree = tz.offset_at(ref) == offset
                info["agreement"] = agree
                if not agree and support >= 3:
                    self.ctx.warn(f"{self.home}: configured time zone {tz.description} disagrees with the "
                                  f"offset {format_offset(offset)} observed in {support} prompt(s)")
        if tz is None:
            tz = self.ctx.local_tz()
            if self.log_events or self.history:
                self.ctx.warn(f"{self.home}: no time zone evidence; local log times treated as UTC")
        self.tz = tz
        info["used"] = tz.description
        info["method"] = tz.method
        self.summary["timezone"] = info

    def _local_iso(self, dt: Optional[datetime]) -> Optional[str]:
        return iso(self.tz.to_utc(dt)) if dt else None

    def _naive_or_aware(self, text) -> Optional[str]:
        """ISO text without an offset is Hermes local time; with one, it is absolute."""
        if not isinstance(text, str) or not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return iso(dt) if dt.tzinfo else self._local_iso(dt)

    # -- emit log and history records --------------------------------------------------------
    def _emit_logs(self) -> None:
        interesting_loggers = ("gateway.run", "cron.", "run_agent", "hermes_plugins.platforms", "plugins.platforms",
                               "hermes_cli.main", "agent.tool_executor", "tools.terminal_tool")
        emitted = 0
        for ev in self.log_events:
            if not (ev["sid"] or ev["kind"] != "other" or ev["logger"].startswith(interesting_loggers)
                    or ev["level"] in ("ERROR", "CRITICAL")):
                continue
            msg = ev["msg"]
            if ev["continuation"]:
                msg += "\n" + "\n".join(ev["continuation"][:50])
            content, cut = self.clip(msg, LOG_CONTENT_LIMIT)
            extra = {"level": ev["level"], "logger": ev["logger"], "log_kind": ev["kind"], **ev["fields"]}
            if ev.get("journal"):
                where = {"source_file": ev["journal"], "source_offset": ev["offset"]}
                origin = "systemd journal copy of Hermes log line (local time)"
                extra["journal_utc"] = ev.get("journal_utc")
            else:
                where = self.where(ev["file"], ev["offset"])
                origin = f"{posixpath.basename(ev['file'])} local time ({self.tz.description})"
            rec = self.add("log_event", session_id=ev["sid"], timestamp_utc=self._local_iso(ev["dt"]),
                           timestamp_origin=origin, content=content, content_truncated=cut, extra=extra, **where)
            if ev["kind"] == "turn_start":
                rec.channel = ev["fields"].get("platform")
                rec.model = ev["fields"].get("model")
                rec.extra["preview"] = self.red.text(ev["fields"].get("preview"))
            elif ev["kind"] == "tool":
                rec.tool_name = ev["fields"].get("tool")
                rec.tool_status = ev["fields"].get("status")
            elif ev["kind"] == "api_call":
                rec.model = ev["fields"].get("model")
            emitted += 1
        self.summary["log_events_emitted"] = emitted

    def _emit_history(self) -> None:
        path = self.p(".hermes_history")
        for dt, prompt, off in self.history:
            content, cut = self.clip(prompt)
            self.add("prompt_history", role="user", channel="cli", content=content, content_truncated=cut,
                     timestamp_utc=self._local_iso(dt),
                     timestamp_origin=f".hermes_history local time ({self.tz.description})",
                     **self.where(path, off))
