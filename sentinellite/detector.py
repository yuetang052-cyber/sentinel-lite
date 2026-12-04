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


def detect_success_after_failures(
    events: list[AuthEvent],
    failure_threshold: int = 5,
    min_accounts: int = 5,
    window_minutes: int = 10,
) -> list[Alert]:
    """Flag a successful sign-in that follows a credential attack pattern.

    A success is suspicious when, inside the preceding window, either:
    - the same account had at least `failure_threshold` failures from any source
      (brute force, including attempts spread across several IPs), or
    - the same source IP failed against at least `min_accounts` distinct accounts,
      including this one (password spray that found a valid password).
    """
    if failure_threshold < 2:
        raise ValueError("failure_threshold must be at least 2")
    if min_accounts < 2:
        raise ValueError("min_accounts must be at least 2")
    if window_minutes < 1:
        raise ValueError("window_minutes must be at least 1")

    window = timedelta(minutes=window_minutes)
    ordered = sorted(events, key=lambda event: event.timestamp)
    failures = [event for event in ordered if event.status == "failed"]

    alerts: list[Alert] = []
    for success in ordered:
        if success.status != "success":
            continue
        recent = [
            event
            for event in failures
            if success.timestamp - window <= event.timestamp <= success.timestamp
        ]
        account_failures = [event for event in recent if event.username == success.username]
        source_failures = [event for event in recent if event.source_ip == success.source_ip]
        sprayed_accounts = {event.username for event in source_failures}

        reasons = []
        evidence: list[AuthEvent] = []
        if len(account_failures) >= failure_threshold:
            reasons.append(f"{len(account_failures)} failed logins for this account")
            evidence.extend(account_failures)
        if len(sprayed_accounts) >= min_accounts and success.username in sprayed_accounts:
            reasons.append(f"this source failed against {len(sprayed_accounts)} accounts")
            evidence.extend(event for event in source_failures if event not in evidence)
        if not reasons:
            continue

        evidence = sorted(evidence, key=lambda event: event.timestamp) + [success]
        alerts.append(
            Alert(
                rule_id="AUTH-SUCCESS-AFTER-FAILURES-001",
                severity="critical",
                summary=f"Account '{success.username}' signed in after a credential attack pattern",
                username=success.username,
                source_ip=success.source_ip,
                first_seen=evidence[0].timestamp.isoformat(),
                last_seen=success.timestamp.isoformat(),
                evidence_count=len(evidence),
                targeted_usernames=sorted({event.username for event in evidence}),
                mitre_technique="T1078 - Valid Accounts",
                recommendation=(
                    "Treat as a possible account compromise: "
                    + "; ".join(reasons)
                    + " before this success. Confirm with the user, revoke active sessions, reset the password, and review MFA and post-login activity."
                ),
            )
        )
    return alerts


def run_all_rules(
    events: list[AuthEvent], shared_source_ips: Optional[set[str]] = None
) -> list[Alert]:
    """Run every detection rule with its default settings."""
    return (
        detect_brute_force(events)
        + detect_password_spray(events, shared_source_ips=shared_source_ips)
        + detect_success_after_failures(events)
    )
