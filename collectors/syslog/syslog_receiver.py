from __future__ import annotations

import argparse
import json
import queue
import re
import signal
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common import CollectorClient, ServerResponseError, load_config  # noqa: E402

RFC5424 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d)\s+(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+"
    r"(?P<msgid>\S+)\s+(?P<rest>.*)$"
)
RFC3164 = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+(?P<rest>.*)$"
)

SEVERITY_NAMES = {
    0: "CRITICAL",  # Emergency
    1: "CRITICAL",  # Alert
    2: "CRITICAL",  # Critical
    3: "HIGH",      # Error
    4: "MEDIUM",    # Warning
    5: "LOW",       # Notice
    6: "INFO",      # Informational
    7: "INFO",      # Debug
}


def _parse_pri(value: str | None) -> tuple[int | None, int | None, str]:
    try:
        pri = int(value) if value is not None else None
    except (TypeError, ValueError):
        pri = None
    if pri is None or pri < 0 or pri > 191:
        return None, None, "INFO"
    facility = pri // 8
    severity = pri % 8
    return facility, severity, SEVERITY_NAMES.get(severity, "INFO")


def _rfc3164_time(value: str) -> str | None:
    try:
        now = datetime.now(timezone.utc)
        parsed = datetime.strptime(f"{now.year} {value}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        # Around New Year, avoid accidentally placing a December message in the future.
        if (parsed - now).days > 180:
            parsed = parsed.replace(year=now.year - 1)
        return parsed.isoformat()
    except ValueError:
        return None


def parse_syslog(raw: str) -> dict[str, Any]:
    """Parse enough RFC3164/RFC5424 metadata for normalization while preserving raw text."""
    raw = raw.rstrip("\r\n")
    result: dict[str, Any] = {
        "raw": raw,
        "hostname": None,
        "app_name": None,
        "process_id": None,
        "message": raw,
        "original_timestamp": None,
        "facility": None,
        "syslog_severity": None,
        "severity": "INFO",
        "format": "UNKNOWN",
    }

    match = RFC5424.match(raw)
    if match:
        facility, sev, normalized_severity = _parse_pri(match.group("pri"))
        stamp = match.group("timestamp")
        result.update({
            "format": "RFC5424",
            "facility": facility,
            "syslog_severity": sev,
            "severity": normalized_severity,
            "hostname": None if match.group("hostname") == "-" else match.group("hostname"),
            "app_name": None if match.group("app") == "-" else match.group("app"),
            "process_id": None if match.group("procid") == "-" else match.group("procid"),
            "message": match.group("rest"),
            "original_timestamp": None if stamp == "-" else stamp,
        })
        return result

    match = RFC3164.match(raw)
    if match:
        facility, sev, normalized_severity = _parse_pri(match.group("pri"))
        rest = match.group("rest")
        app_name = None
        process_id = None
        # Common TAG formats: sshd[123]: message or kernel: message
        tag = re.match(r"^(?P<app>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$", rest)
        if tag:
            app_name = tag.group("app").strip() or None
            process_id = tag.group("pid")
            rest = tag.group("msg")
        result.update({
            "format": "RFC3164",
            "facility": facility,
            "syslog_severity": sev,
            "severity": normalized_severity,
            "hostname": match.group("hostname"),
            "app_name": app_name,
            "process_id": process_id,
            "message": rest,
            "original_timestamp": _rfc3164_time(match.group("timestamp")),
        })
        return result

    # Some appliances omit PRI. Keep the complete message as evidence.
    return result


class SourceResolver:
    def __init__(self, client: CollectorClient, refresh_seconds: int = 60, allow_single_source_fallback: bool = False):
        self.client = client
        self.refresh_seconds = max(10, refresh_seconds)
        self.allow_single_source_fallback = allow_single_source_fallback
        self._lock = threading.Lock()
        self._last_refresh = 0.0
        self._sources: list[dict[str, Any]] = []

    def refresh(self, force: bool = False) -> None:
        if not force and time.time() - self._last_refresh < self.refresh_seconds:
            return
        data = self.client.get("/ingest/sources")
        if not isinstance(data, list):
            raise RuntimeError("Server returned an invalid linked-source list")
        with self._lock:
            self._sources = [item for item in data if item.get("is_active")]
            self._last_refresh = time.time()

    def resolve(self, remote_ip: str) -> dict[str, Any] | None:
        try:
            self.refresh()
        except Exception:
            # Continue with the last known mapping during a temporary server outage.
            pass
        with self._lock:
            exact = [item for item in self._sources if item.get("ip_address") == remote_ip]
            if len(exact) == 1:
                return exact[0]
            if self.allow_single_source_fallback and len(self._sources) == 1:
                return self._sources[0]
        return None

    @property
    def source_count(self) -> int:
        with self._lock:
            return len(self._sources)


class SyslogReceiver:
    def __init__(self, config: dict[str, Any], config_path: Path):
        self.config = config
        self.client = CollectorClient(config, config_path.parent / "state")
        self.listen_host = str(config.get("listen_host", "0.0.0.0"))
        self.udp_port = int(config.get("udp_port", 5514) or 0)
        self.tcp_port = int(config.get("tcp_port", 5514) or 0)
        self.max_message_bytes = int(config.get("max_message_bytes", 65535))
        self.queue: queue.Queue[tuple[str, str, str]] = queue.Queue(maxsize=int(config.get("memory_queue_size", 10000)))
        self.stop_event = threading.Event()
        self.resolver = SourceResolver(
            self.client,
            refresh_seconds=int(config.get("source_refresh_seconds", 60)),
            allow_single_source_fallback=bool(config.get("allow_single_source_fallback", False)),
        )
        self._last_heartbeat = 0.0
        self._accepted_since_heartbeat = 0

    def log(self, message: str) -> None:
        print(f"{datetime.now(timezone.utc).isoformat()} {message}", flush=True)

    def start(self) -> None:
        self.resolver.refresh(force=True)
        self.log(f"Loaded {self.resolver.source_count} linked source(s)")
        threads: list[threading.Thread] = []
        if self.udp_port:
            threads.append(threading.Thread(target=self._udp_loop, name="syslog-udp", daemon=True))
        if self.tcp_port:
            threads.append(threading.Thread(target=self._tcp_loop, name="syslog-tcp", daemon=True))
        if not threads:
            raise ValueError("At least one of udp_port or tcp_port must be non-zero")
        threads.append(threading.Thread(target=self._worker_loop, name="syslog-worker", daemon=True))
        for thread in threads:
            thread.start()
        self.log(f"SYSLOG receiver listening on {self.listen_host} UDP:{self.udp_port or '-'} TCP:{self.tcp_port or '-'}")
        while not self.stop_event.wait(1):
            pass
        self.log("SYSLOG receiver stopping")

    def stop(self, *_: Any) -> None:
        self.stop_event.set()

    def _udp_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen_host, self.udp_port))
        sock.settimeout(1)
        try:
            while not self.stop_event.is_set():
                try:
                    data, address = sock.recvfrom(self.max_message_bytes)
                except socket.timeout:
                    continue
                raw = data.decode("utf-8", errors="replace")
                self._queue_message(raw, address[0], "UDP")
        finally:
            sock.close()

    def _tcp_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.listen_host, self.tcp_port))
        sock.listen(64)
        sock.settimeout(1)
        try:
            while not self.stop_event.is_set():
                try:
                    conn, address = sock.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self._tcp_client, args=(conn, address[0]), daemon=True).start()
        finally:
            sock.close()

    def _tcp_client(self, conn: socket.socket, remote_ip: str) -> None:
        conn.settimeout(10)
        buffer = b""
        try:
            while not self.stop_event.is_set():
                chunk = conn.recv(min(8192, self.max_message_bytes))
                if not chunk:
                    break
                buffer += chunk
                if len(buffer) > self.max_message_bytes * 4:
                    self.log(f"Dropped oversized TCP syslog stream from {remote_ip}")
                    return
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if line:
                        self._queue_message(line.decode("utf-8", errors="replace"), remote_ip, "TCP")
            if buffer.strip():
                self._queue_message(buffer.decode("utf-8", errors="replace"), remote_ip, "TCP")
        except (socket.timeout, OSError):
            return
        finally:
            conn.close()

    def _queue_message(self, raw: str, remote_ip: str, transport: str) -> None:
        try:
            self.queue.put((raw, remote_ip, transport), timeout=1)
        except queue.Full:
            # Never pretend a dropped in-memory message was preserved. Surface it loudly.
            self.log(f"WARNING memory queue full; syslog message from {remote_ip} was not accepted")

    def _worker_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.client.flush_buffer(max_items=500)
            except Exception as exc:
                self.log(f"Buffer flush warning: {exc}")
            try:
                raw, remote_ip, transport = self.queue.get(timeout=1)
            except queue.Empty:
                self._maybe_heartbeat()
                continue
            try:
                source = self.resolver.resolve(remote_ip)
                if not source:
                    self.log(
                        f"Unmapped SYSLOG sender {remote_ip}; add that IP to a linked external Log Source "
                        "or enable single-source fallback explicitly"
                    )
                    continue
                parsed = parse_syslog(raw)
                pid = parsed.get("process_id")
                payload = {
                    "source_uuid": source["source_uuid"],
                    "event_uuid": str(uuid.uuid4()),
                    "event_type": "SYSLOG_EVENT",
                    "category": source.get("source_type") or "NETWORK",
                    "severity": parsed["severity"],
                    "hostname": parsed.get("hostname") or source.get("hostname"),
                    "source_ip": remote_ip,
                    "process_name": parsed.get("app_name"),
                    "process_id": int(pid) if str(pid or "").isdigit() else None,
                    "original_timestamp": parsed.get("original_timestamp"),
                    "raw_event": parsed["raw"],
                    "normalized_data": {
                        "transport": transport,
                        "remote_ip": remote_ip,
                        "syslog_format": parsed.get("format"),
                        "facility": parsed.get("facility"),
                        "syslog_severity": parsed.get("syslog_severity"),
                        "message": parsed.get("message"),
                    },
                    "parser_name": "dbb-syslog",
                    "parser_version": "1.0",
                }
                self.client.send_or_buffer(payload)
                self._accepted_since_heartbeat += 1
            except ServerResponseError as exc:
                self.log(f"Server rejected SYSLOG event: {exc}")
            except Exception as exc:
                self.log(f"SYSLOG processing warning: {exc}")
            finally:
                self.queue.task_done()
                self._maybe_heartbeat()

    def _maybe_heartbeat(self) -> None:
        now = time.time()
        if now - self._last_heartbeat < 60:
            return
        self.client.heartbeat(
            events_per_minute=self._accepted_since_heartbeat,
            version="syslog-receiver-1.0",
            details={
                "receiver": "syslog",
                "udp_port": self.udp_port,
                "tcp_port": self.tcp_port,
                "linked_sources": self.resolver.source_count,
                "memory_queue": self.queue.qsize(),
            },
        )
        self._accepted_since_heartbeat = 0
        self._last_heartbeat = now


def main() -> int:
    parser = argparse.ArgumentParser(description="Digital Black Box SYSLOG receiver")
    parser.add_argument("--config", default="config.json", help="Path to receiver configuration")
    parser.add_argument("--test-message", help="Parse one message and print the normalized result without opening sockets")
    args = parser.parse_args()

    if args.test_message is not None:
        print(json.dumps(parse_syslog(args.test_message), ensure_ascii=False, indent=2))
        return 0

    config_path = Path(args.config).resolve()
    config = load_config(config_path, ["server_url", "collector_uuid", "api_key"])
    receiver = SyslogReceiver(config, config_path)
    signal.signal(signal.SIGINT, receiver.stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, receiver.stop)
    receiver.start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
