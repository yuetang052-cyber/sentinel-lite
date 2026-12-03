"""Read newline-delimited JSON authentication events."""

import json
from pathlib import Path

from sentinellite.models import AuthEvent


def load_auth_events(path: Path) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    with path.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("each JSON line must contain an object")
                events.append(AuthEvent.from_dict(record))
            except (json.JSONDecodeError, ValueError) as exc:
                raise ValueError(f"{path}:{line_number}: {exc}") from exc
    return events
