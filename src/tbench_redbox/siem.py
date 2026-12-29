"""OpenTelemetry / SIEM JSONL alert sink and fail-closed lockfile hot-reload helper."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from . import __version__
from .pins import load_lockfile
from .redact import redact_secrets_in_obj


class SiemAlertSink:
    """Zero-dependency structured SIEM JSONL and OpenTelemetry-compatible log record emitter."""

    def __init__(
        self,
        *,
        jsonl_path: Path | None = None,
        otel_stream: IO[str] | None = None,
        redact: bool = True,
    ) -> None:
        self.jsonl_path = jsonl_path
        self.otel_stream = otel_stream
        self.redact = redact
        self._lock = threading.Lock()
        self.records: list[dict[str, Any]] = []

    def emit(
        self,
        event_type: str,
        *,
        severity: str = "HIGH",
        server: str = "",
        tool: str = "",
        rule_id: str = "",
        message: str = "",
        attributes: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Emit a structured SIEM event and optional OTel-compatible LogRecord JSON line."""
        now_ns = time.time_ns()
        ts_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        attrs = dict(attributes or {})
        if server:
            attrs["mcp.server"] = server
        if tool:
            attrs["mcp.tool"] = tool
        if rule_id:
            attrs["redbox.rule_id"] = rule_id

        siem_record: dict[str, Any] = {
            "schema": "redbox.siem/1",
            "timestamp": ts_iso,
            "event_type": event_type,
            "severity": severity,
            "server": server,
            "tool": tool,
            "rule_id": rule_id,
            "message": message,
            "attributes": attrs,
        }
        otel_record: dict[str, Any] = {
            "timeUnixNano": str(now_ns),
            "severityText": severity,
            "body": {"stringValue": f"{event_type}: {message}" if message else event_type},
            "attributes": [
                {"key": "event.name", "value": {"stringValue": event_type}},
                *[
                    {"key": str(k), "value": {"stringValue": str(v)}}
                    for k, v in sorted(attrs.items())
                ],
            ],
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "tbench-redbox"}},
                    {"key": "service.version", "value": {"stringValue": __version__}},
                ]
            },
        }
        if self.redact:
            siem_record = redact_secrets_in_obj(siem_record)
            otel_record = redact_secrets_in_obj(otel_record)

        with self._lock:
            self.records.append(siem_record)
            if self.jsonl_path is not None:
                self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(siem_record, ensure_ascii=False) + "\n")
            if self.otel_stream is not None:
                try:
                    self.otel_stream.write(json.dumps(otel_record, ensure_ascii=False) + "\n")
                    self.otel_stream.flush()
                except OSError:
                    pass
        return siem_record


class LockfileReloader:
    """Fail-closed mtime/SIGHUP hot-reloader for `redbox.lock`."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._last_mtime_ns: int = -1
        self._lock = threading.Lock()
        self.last_error: str = ""
        self.failed_closed: bool = False
        if lock_path.is_file():
            self._last_mtime_ns = lock_path.stat().st_mtime_ns

    def reload_if_changed(self, *, force: bool = False) -> tuple[bool, dict[str, Any] | None, str]:
        """Check file mtime (or forced SIGHUP); fail closed on malformed or missing lockfile.

        Returns ``(changed_or_failed, new_lockfile_or_None, error_message)``.
        """
        with self._lock:
            try:
                st = self.lock_path.stat()
            except OSError as exc:
                self.failed_closed = True
                self.last_error = f"Lockfile missing or unreadable during reload: {exc}"
                return True, None, self.last_error
            if not force and st.st_mtime_ns == self._last_mtime_ns:
                return False, None, ""
            try:
                loaded = load_lockfile(self.lock_path)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                self._last_mtime_ns = st.st_mtime_ns
                self.failed_closed = True
                self.last_error = f"Malformed lockfile on reload (failing closed): {exc}"
                return True, None, self.last_error
            self._last_mtime_ns = st.st_mtime_ns
            self.failed_closed = False
            self.last_error = ""
            return True, loaded, ""
