from __future__ import annotations

import argparse
import json
import platform
import socket
import urllib.error
import urllib.request
from pathlib import Path


def local_ipv4() -> str | None:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None


def enroll(server_url: str, token: str, config_path: Path) -> dict:
    server_url = server_url.rstrip("/")
    payload = {
        "enrollment_token": token.strip(),
        "hostname": socket.gethostname(),
        "ip_address": local_ipv4(),
        "operating_system": platform.platform(),
        "version": "1.1.0",
    }
    request = urllib.request.Request(
        server_url + "/api/v1/ingest/enroll",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Enrollment failed (HTTP {exc.code}): {body}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Cannot reach Digital Black Box: {exc}") from exc

    config = {
        "server_url": server_url,
        "collector_uuid": result["collector_uuid"],
        "source_uuid": result["source_uuid"],
        "api_key": result["api_key"],
        "poll_seconds": 15,
        "max_events_per_poll": 250,
        "max_buffer_events": 100000,
        "timeout_seconds": 15,
    }
    config_path.parent.mkdir(parents=True, exist_ok=True)
    temp = config_path.with_suffix(config_path.suffix + ".tmp")
    temp.write_text(json.dumps(config, indent=2), encoding="utf-8")
    temp.chmod(0o600)
    temp.replace(config_path)
    config_path.chmod(0o600)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Enroll the Digital Black Box Linux agent")
    parser.add_argument("--server-url", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    result = enroll(args.server_url, args.token, Path(args.config).resolve())
    print(f"Enrollment completed for {result['collector_name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
