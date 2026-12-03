"""Typed data objects used by the first SentinelLite milestone."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    username: str
    source_ip: str
    status: str

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "AuthEvent":
        required = ("timestamp", "username", "source_ip", "status")
        missing = [key for key in required if key not in value]
        if missing:
            raise ValueError(f"missing required field(s): {', '.join(missing)}")

        try:
            timestamp = datetime.fromisoformat(str(value["timestamp"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be ISO 8601, for example 2026-12-03T10:00:00Z") from exc
        if timestamp.tzinfo is None:
            raise ValueError("timestamp must include a timezone, such as Z or +00:00")

        username = value["username"]
        source_ip = value["source_ip"]
        status = value["status"]
        for field_name, field_value in (("username", username), ("source_ip", source_ip), ("status", status)):
            if not isinstance(field_value, str) or not field_value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")

        status = status.lower()
        if status not in {"failed", "success"}:
            raise ValueError("status must be 'failed' or 'success'")

        return cls(timestamp, username.strip(), source_ip.strip(), status)


@dataclass(frozen=True)
class Alert:
    rule_id: str
    severity: str
    summary: str
    username: Optional[str]
    source_ip: str
    first_seen: str
    last_seen: str
    evidence_count: int
    targeted_usernames: list[str]
    mitre_technique: str
    recommendation: str
