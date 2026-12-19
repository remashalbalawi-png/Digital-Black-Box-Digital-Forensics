import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common import CollectorClient, load_config  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Send an API event to Digital Black Box")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--file", help="Optional JSON file containing event fields")
    args = parser.parse_args()

    config_path = Path(args.config).resolve()
    config = load_config(config_path)
    client = CollectorClient(config, config_path.parent / "state")

    if args.file:
        payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
    else:
        payload = {
            "event_type": "API_TEST_EVENT",
            "category": "APPLICATION",
            "severity": "LOW",
            "hostname": "api-demo",
            "username": "demo-user",
            "source_ip": "127.0.0.1",
            "action": "TEST",
            "raw_event": "Digital Black Box API collector test event",
            "normalized_data": {"demo": True, "message": "API ingestion path verified"},
            "parser_name": "api-demo",
            "parser_version": "1.0",
        }

    payload["source_uuid"] = config["source_uuid"]
    payload.setdefault("event_uuid", str(uuid.uuid4()))
    payload.setdefault("original_timestamp", datetime.now(timezone.utc).isoformat())

    client.flush_buffer()
    if client.send_or_buffer(payload):
        print("Event accepted by Digital Black Box")
    else:
        print("Server unavailable. Event stored in local offline buffer.")
    client.heartbeat(events_per_minute=1, details={"collector": "api"})


if __name__ == "__main__":
    main()
