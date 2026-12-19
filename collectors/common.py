from __future__ import annotations

import json
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class ServerResponseError(RuntimeError):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body}")
        self.status = status
        self.body = body


class CollectorClient:
    def __init__(self, config: dict[str, Any], state_dir: Path):
        self.server_url = str(config["server_url"]).rstrip("/")
        self.collector_uuid = str(config["collector_uuid"])
        self.api_key = str(config["api_key"])
        self.source_uuid = str(config.get("source_uuid", ""))
        self.timeout = int(config.get("timeout_seconds", 15))
        self.max_buffer_events = int(config.get("max_buffer_events", 100000))
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.buffer = EventBuffer(self.state_dir / "event_buffer.sqlite3")

    @property
    def headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json; charset=utf-8",
            "X-Collector-UUID": self.collector_uuid,
            "X-Collector-Key": self.api_key,
        }

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.server_url}/api/v1{path}",
            data=data,
            headers=self.headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise ServerResponseError(exc.code, body) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ConnectionError(str(exc)) from exc

    def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", path, payload)

    def get(self, path: str) -> Any:
        return self._request("GET", path)

    def send_or_buffer(self, event: dict[str, Any]) -> bool:
        try:
            self.post("/ingest/events", event)
            return True
        except ConnectionError:
            self._buffer_event(event)
            return False
        except ServerResponseError as exc:
            # Server overload/timeouts and 5xx are transient from the connector's perspective.
            # Preserve the exact event locally and retry with the same event_uuid.
            if exc.status in {408, 429} or exc.status >= 500:
                self._buffer_event(event)
                return False
            raise


    def _buffer_event(self, event: dict[str, Any]):
        if self.buffer.count() >= self.max_buffer_events:
            raise RuntimeError(
                f"Offline evidence buffer reached its configured limit ({self.max_buffer_events}). "
                "Collection state is not advanced so the event can be retried after operator action."
            )
        self.buffer.enqueue(event)

    def flush_buffer(self, max_items: int = 250) -> tuple[int, int]:
        sent = 0
        failed = 0
        for row_id, payload in self.buffer.pending(max_items):
            try:
                self.post("/ingest/events", payload)
                self.buffer.remove(row_id)
                sent += 1
            except (ConnectionError, ServerResponseError):
                # Preserve the record for operator review/retry. Never silently drop it.
                failed += 1
                break
        return sent, failed

    def heartbeat(
        self,
        *,
        events_per_minute: int | None = None,
        status: str = "ONLINE",
        hostname: str | None = None,
        ip_address: str | None = None,
        operating_system: str | None = None,
        version: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> bool:
        payload = {
            "status": status,
            "events_per_minute": events_per_minute,
            "queue_size": self.buffer.count(),
            "hostname": hostname,
            "ip_address": ip_address,
            "operating_system": operating_system,
            "version": version,
            "details": details or {},
        }
        try:
            self.post("/ingest/heartbeat", payload)
            return True
        except Exception:
            return False


class EventBuffer:
    def __init__(self, path: Path):
        self.path = path
        self._init()

    def connect(self):
        return sqlite3.connect(self.path)

    def _init(self):
        with self.connect() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_uuid TEXT NOT NULL UNIQUE,
                    payload TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )

    def enqueue(self, payload: dict[str, Any]):
        event_uuid = str(payload["event_uuid"])
        with self.connect() as con:
            con.execute(
                "INSERT OR IGNORE INTO pending_events(event_uuid,payload,created_at) VALUES(?,?,?)",
                (event_uuid, json.dumps(payload, ensure_ascii=False), int(time.time())),
            )

    def pending(self, limit: int = 250):
        with self.connect() as con:
            rows = con.execute("SELECT id,payload FROM pending_events ORDER BY id LIMIT ?", (limit,)).fetchall()
        return [(row[0], json.loads(row[1])) for row in rows]

    def remove(self, row_id: int):
        with self.connect() as con:
            con.execute("DELETE FROM pending_events WHERE id=?", (row_id,))

    def count(self) -> int:
        with self.connect() as con:
            return int(con.execute("SELECT COUNT(*) FROM pending_events").fetchone()[0])


def load_config(path: Path, required: list[str] | None = None) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    required = required or ["server_url", "collector_uuid", "api_key", "source_uuid"]
    missing = [key for key in required if not str(value.get(key, "")).strip()]
    if missing:
        raise ValueError(f"Collector config is missing: {', '.join(missing)}")
    return value


def load_state(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        return dict(default)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return dict(default)


def save_state(path: Path, value: dict[str, Any]):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
