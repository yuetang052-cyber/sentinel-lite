"""Explainable authentication detections for synthetic event data."""

from collections import defaultdict
from datetime import timedelta
from typing import Optional

from sentinellite.models import Alert, AuthEvent


def detect_brute_force(
    events: list[AuthEvent], threshold: int = 5, window_minutes: int = 10
) -> list[Alert]:
    """Flag a username/IP pair with at least `threshold` failures in a time window."""
    if threshold < 2:
        raise ValueError("threshold must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    failures: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.status == "failed":
            failures[(event.username, event.source_ip)].append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    for (username, source_ip), attempts in sorted(failures.items()):
        attempts.sort(key=lambda event: event.timestamp)
        left = 0
        active_start = -1
        active_end = -1

        def add_alert(evidence: list[AuthEvent]) -> None:
            alerts.append(
                Alert(
                    rule_id="AUTH-BRUTE-FORCE-001",
                    severity="high",
                    summary=f"Repeated failed logins for account '{username}'",
                    username=username,
                    source_ip=source_ip,
                    first_seen=evidence[0].timestamp.isoformat(),
                    last_seen=evidence[-1].timestamp.isoformat(),
                    evidence_count=len(evidence),
                    targeted_usernames=[username],
                    mitre_technique="T1110 - Brute Force",
                    recommendation="Review the source and account activity; confirm whether the attempts were authorised.",
                )
            )

        for right, current in enumerate(attempts):
            while current.timestamp - attempts[left].timestamp > window:
                left += 1
            count = right - left + 1
            if count >= threshold:
                if active_start < 0:
                    active_start = left
                active_end = right
            elif active_start >= 0:
                add_alert(attempts[active_start : active_end + 1])
                active_start = -1
        if active_start >= 0:
            add_alert(attempts[active_start : active_end + 1])
    return alerts


def detect_password_spray(
    events: list[AuthEvent],
    min_accounts: int = 5,
    window_minutes: int = 10,
    shared_source_ips: Optional[set[str]] = None,
) -> list[Alert]:
    """Flag a spray pattern, with optional context for known shared egress IPs."""
    if min_accounts < 2:
        raise ValueError("min_accounts must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    failures: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in events:
        if event.status == "failed":
            failures[event.source_ip].append(event)

    alerts: list[Alert] = []
    window = timedelta(minutes=window_minutes)
    for source_ip, attempts in sorted(failures.items()):
        attempts.sort(key=lambda event: event.timestamp)
        left = 0
        active_start = -1
        active_end = -1

        def add_alert(evidence: list[AuthEvent]) -> None:
            usernames = sorted({event.username for event in evidence})
            known_shared_egress = shared_source_ips is not None and source_ip in shared_source_ips
            alerts.append(
                Alert(
                    rule_id="AUTH-PASSWORD-SPRAY-001",
                    severity="medium" if known_shared_egress else "high",
                    summary=(
                        "Spray-like failures from a known shared egress source"
                        if known_shared_egress
                        else "One source attempted authentication against several accounts"
                    ),
                    username=None,
                    source_ip=source_ip,
                    first_seen=evidence[0].timestamp.isoformat(),
                    last_seen=evidence[-1].timestamp.isoformat(),
                    evidence_count=len(evidence),
                    targeted_usernames=usernames,
                    mitre_technique="T1110.003 - Password Spraying",
                    recommendation=(
                        "This source is configured as a shared egress IP. Keep the alert and correlate per-account sign-ins, devices, and MFA; shared egress does not rule out abuse."
                        if known_shared_egress
                        else "Review activity from this source and check whether any targeted account later signed in successfully."
                    ),
                )
            )

        for right, current in enumerate(attempts):
            while current.timestamp - attempts[left].timestamp > window:
                left += 1
            evidence = attempts[left : right + 1]
            usernames = sorted({event.username for event in evidence})
            if len(usernames) >= min_accounts:
                if active_start < 0:
                    active_start = left
                active_end = right
            elif active_start >= 0:
                add_alert(attempts[active_start : active_end + 1])
                active_start = -1
        if active_start >= 0:
            add_alert(attempts[active_start : active_end + 1])
    return alerts
