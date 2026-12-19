import json
import platform
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common import CollectorClient, load_config, load_state, save_state  # noqa: E402


def journal_events(cursor: str | None, max_events: int):
    max_events = max(1, min(int(max_events), 5000))
    if cursor:
        # journalctl is chronological by default. Do not use -n here: -n selects
        # the newest records and can skip older events after the saved cursor.
        cmd = ["journalctl", "--no-pager", "-o", "json", "--after-cursor", cursor]
        proc = subprocess.Popen(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        lines = []
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if line.strip():
                    lines.append(line)
                if len(lines) >= max_events:
                    proc.terminate()
                    break
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            stderr = proc.stderr.read() if proc.stderr is not None else ""
            if proc.returncode not in (0, -15) and not lines:
                raise RuntimeError(stderr.strip() or "journalctl failed")
        finally:
            if proc.poll() is None:
                proc.kill()
        raw_lines = lines
    else:
        # On first start we intentionally take only a small recent window rather
        # than silently importing the host's entire historic journal.
        cmd = ["journalctl", "--no-pager", "-o", "json", "--since", "1 minute ago", "-n", str(max_events)]
        completed = subprocess.run(cmd, text=True, capture_output=True, timeout=45)
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or "journalctl failed")
        raw_lines = completed.stdout.splitlines()

    result = []
    for line in raw_lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    result.sort(key=lambda x: int(x.get("__REALTIME_TIMESTAMP", "0") or 0))
    return result


def priority_severity(priority):
    try: p = int(priority)
    except Exception: return "INFO"
    if p <= 2: return "CRITICAL"
    if p == 3: return "HIGH"
    if p == 4: return "MEDIUM"
    if p == 5: return "LOW"
    return "INFO"


def local_ipv4() -> str | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            value = sock.getsockname()[0]
            return value if value and not value.startswith("127.") else None
        finally:
            sock.close()
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def main():
    config_path = Path(sys.argv[1] if len(sys.argv) > 1 else "config.json").resolve()
    config = load_config(config_path)
    state_dir = config_path.parent / "state"
    state_dir.mkdir(exist_ok=True)
    state_path = state_dir / "linux_state.json"
    state = load_state(state_path, {"cursor": None})
    client = CollectorClient(config, state_dir)
    poll_seconds = max(5, int(config.get("poll_seconds", 15)))
    heartbeat_seconds = max(30, int(config.get("heartbeat_seconds", 60)))
    last_heartbeat = 0.0

    print("Digital Black Box Linux Collector started")
    while True:
        cycle_sent = 0
        try:
            client.flush_buffer()
            entries = journal_events(state.get("cursor"), int(config.get("max_events_per_poll", 100)))
            for item in entries:
                cursor = item.get("__CURSOR")
                message = str(item.get("MESSAGE", ""))
                unique = cursor or f"{item.get('__REALTIME_TIMESTAMP')}:{item.get('_PID')}:{message}"
                event_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"dbb:{config['source_uuid']}:journal:{unique}"))
                realtime = item.get("__REALTIME_TIMESTAMP")
                original_timestamp = None
                if realtime:
                    from datetime import datetime, timezone
                    original_timestamp = datetime.fromtimestamp(int(realtime) / 1_000_000, tz=timezone.utc).isoformat()
                payload = {
                    "source_uuid": config["source_uuid"],
                    "event_uuid": event_uuid,
                    "severity": priority_severity(item.get("PRIORITY")),
                    "original_timestamp": original_timestamp,
                    "hostname": item.get("_HOSTNAME"),
                    "process_name": item.get("SYSLOG_IDENTIFIER") or item.get("_COMM"),
                    "process_id": int(item.get("_PID")) if str(item.get("_PID", "")).isdigit() else None,
                    "raw_event": json.dumps(item, ensure_ascii=False, sort_keys=True),
                    "normalized_data": {
                        "message": message,
                        "priority": item.get("PRIORITY"),
                        "identifier": item.get("SYSLOG_IDENTIFIER"),
                        "unit": item.get("_SYSTEMD_UNIT"),
                        "cursor": cursor,
                    },
                    "parser_name": "linux-journald",
                    "parser_version": "1.0",
                }
                client.send_or_buffer(payload)
                if cursor:
                    state["cursor"] = cursor
                    save_state(state_path, state)
                cycle_sent += 1
            now_monotonic = time.monotonic()
            if now_monotonic - last_heartbeat >= heartbeat_seconds:
                client.heartbeat(
                    events_per_minute=int(cycle_sent * 60 / max(poll_seconds, 1)),
                    hostname=socket.gethostname(),
                    ip_address=local_ipv4(),
                    operating_system=platform.platform(),
                    version="1.1.0",
                    details={"journal_cursor": state.get("cursor"), "collector": "linux-journald"},
                )
                last_heartbeat = now_monotonic
        except KeyboardInterrupt:
            print("Stopping collector")
            break
        except Exception as exc:
            print(f"Collector warning: {exc}", file=sys.stderr)
            now_monotonic = time.monotonic()
            if now_monotonic - last_heartbeat >= heartbeat_seconds:
                try:
                    client.heartbeat(
                        status="DEGRADED",
                        hostname=socket.gethostname(),
                        ip_address=local_ipv4(),
                        operating_system=platform.platform(),
                        version="1.1.0",
                        details={"error": str(exc)[:500], "collector": "linux-journald"},
                    )
                    last_heartbeat = now_monotonic
                except Exception:
                    pass
        time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
