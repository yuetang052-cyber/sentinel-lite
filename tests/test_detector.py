"""Boundary checks for alert evidence and incident grouping."""

import unittest
from datetime import datetime, timedelta, timezone

from sentinellite.detector import detect_brute_force, detect_password_spray
from sentinellite.models import AuthEvent


def event_at(minutes: int, username: str, source_ip: str) -> AuthEvent:
    timestamp = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc) + timedelta(minutes=minutes)
    return AuthEvent(timestamp, username, source_ip, "failed")


class DetectorBoundaryTests(unittest.TestCase):
    def test_brute_force_above_threshold_keeps_all_evidence_in_one_alert(self) -> None:
        events = [event_at(minute, "alex", "203.0.113.10") for minute in range(7)]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence_count, 7)
        self.assertEqual(alerts[0].last_seen, "2026-12-03T10:06:00+00:00")

    def test_separated_brute_force_bursts_create_separate_alerts(self) -> None:
        events = [event_at(minute, "alex", "203.0.113.10") for minute in range(5)]
        events += [event_at(minute, "alex", "203.0.113.10") for minute in range(20, 25)]

        alerts = detect_brute_force(events)

        self.assertEqual([alert.evidence_count for alert in alerts], [5, 5])

    def test_password_spray_above_threshold_keeps_all_accounts_in_one_alert(self) -> None:
        names = ["casey", "jordan", "morgan", "riley", "taylor", "jamie"]
        events = [event_at(minute, name, "203.0.113.20") for minute, name in enumerate(names)]

        alerts = detect_password_spray(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence_count, 6)
        self.assertEqual(alerts[0].targeted_usernames, sorted(names))
        self.assertEqual(alerts[0].severity, "high")

    def test_configured_shared_egress_is_contextualized_but_not_suppressed(self) -> None:
        source_ip = "198.51.100.50"
        names = ["casey", "jordan", "morgan", "riley", "taylor"]
        events = [event_at(minute, name, source_ip) for minute, name in enumerate(names)]

        alerts = detect_password_spray(events, shared_source_ips={source_ip})

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, "medium")
        self.assertEqual(alerts[0].evidence_count, 5)
        self.assertIn("shared egress", alerts[0].summary)
        self.assertIn("does not rule out abuse", alerts[0].recommendation)

    def test_separated_password_spray_bursts_create_separate_alerts(self) -> None:
        first_names = ["casey", "jordan", "morgan", "riley", "taylor"]
        second_names = ["alex", "blair", "devon", "lee", "sam"]
        events = [event_at(minute, name, "203.0.113.20") for minute, name in enumerate(first_names)]
        events += [event_at(minute + 20, name, "203.0.113.20") for minute, name in enumerate(second_names)]

        alerts = detect_password_spray(events)

        self.assertEqual(len(alerts), 2)
        self.assertEqual([alert.evidence_count for alert in alerts], [5, 5])
        self.assertEqual(alerts[0].targeted_usernames, sorted(first_names))
        self.assertEqual(alerts[1].targeted_usernames, sorted(second_names))


if __name__ == "__main__":
    unittest.main()
