"""Command-line entry point for the SentinelLite demo."""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from sentinellite.detector import detect_brute_force, detect_password_spray
from sentinellite.parser import load_auth_events


def main() -> int:
    parser = argparse.ArgumentParser(description="Detect common authentication attacks in a JSONL file.")
    parser.add_argument("log_file", type=Path, help="Path to a newline-delimited JSON log file")
    args = parser.parse_args()

    try:
        events = load_auth_events(args.log_file)
        alerts = detect_brute_force(events) + detect_password_spray(events)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    result = {
        "event_count": len(events),
        "alert_count": len(alerts),
        "alerts": [asdict(alert) for alert in alerts],
    }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
