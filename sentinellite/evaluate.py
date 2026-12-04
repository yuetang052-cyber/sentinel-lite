"""Evaluate detection rules against small, labelled synthetic scenarios."""

import argparse
import json
import sys
from pathlib import Path
from typing import Callable, Optional, Union

from sentinellite.detector import (
    detect_brute_force,
    detect_password_spray,
    detect_success_after_failures,
)
from sentinellite.models import Alert, AuthEvent


RULES: dict[str, Callable[[list[AuthEvent]], list[Alert]]] = {
    "AUTH-BRUTE-FORCE-001": detect_brute_force,
    "AUTH-PASSWORD-SPRAY-001": detect_password_spray,
    "AUTH-SUCCESS-AFTER-FAILURES-001": detect_success_after_failures,
}


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    return round(numerator / denominator, 3) if denominator else None


def _metrics(counts: dict[str, int]) -> dict[str, Union[int, float, None]]:
    precision = _ratio(counts["tp"], counts["tp"] + counts["fp"])
    recall = _ratio(counts["tp"], counts["tp"] + counts["fn"])
    if precision is None or recall is None or precision + recall == 0:
        f1 = None
    else:
        f1 = round(2 * precision * recall / (precision + recall), 3)
    return {**counts, "precision": precision, "recall": recall, "f1": f1}


def evaluate_scenarios(path: Path) -> dict[str, object]:
    scenarios = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(scenarios, list) or not scenarios:
        raise ValueError("scenario file must contain a non-empty JSON array")

    per_rule = {rule_id: {key: 0 for key in ("tp", "fp", "fn", "tn")} for rule_id in RULES}
    overall = {key: 0 for key in ("tp", "fp", "fn", "tn")}
    results = []

    for scenario in scenarios:
        if not isinstance(scenario, dict):
            raise ValueError("each scenario must be a JSON object")
        scenario_id = scenario.get("scenario_id")
        events_data = scenario.get("events")
        expected = scenario.get("expected_alerts")
        if not isinstance(scenario_id, str) or not scenario_id.strip():
            raise ValueError("each scenario needs a non-empty scenario_id")
        if not isinstance(events_data, list):
            raise ValueError(f"{scenario_id}: events must be a JSON array")
        if not isinstance(expected, list) or any(not isinstance(item, str) for item in expected):
            raise ValueError(f"{scenario_id}: expected_alerts must be an array of rule IDs")
        unknown_rules = set(expected) - set(RULES)
        if unknown_rules:
            raise ValueError(f"{scenario_id}: unknown expected rule ID(s): {', '.join(sorted(unknown_rules))}")

        events = [AuthEvent.from_dict(item) for item in events_data]
        actual = {
            rule_id
            for rule_id, detector in RULES.items()
            if detector(events)
        }
        expected_set = set(expected)
        for rule_id in RULES:
            expected_alert = rule_id in expected_set
            detected_alert = rule_id in actual
            if expected_alert and detected_alert:
                outcome = "tp"
            elif detected_alert:
                outcome = "fp"
            elif expected_alert:
                outcome = "fn"
            else:
                outcome = "tn"
            per_rule[rule_id][outcome] += 1
            overall[outcome] += 1

        results.append(
            {
                "scenario_id": scenario_id,
                "expected_alerts": sorted(expected_set),
                "detected_alerts": sorted(actual),
                "correct": expected_set == actual,
            }
        )

    return {
        "scenario_count": len(scenarios),
        "evaluation_unit": "one rule evaluated against one scenario",
        "overall": _metrics(overall),
        "per_rule": {rule_id: _metrics(counts) for rule_id, counts in per_rule.items()},
        "scenarios": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Score detection rules against labelled synthetic scenarios.")
    parser.add_argument("scenario_file", type=Path, help="Path to the labelled JSON scenario file")
    args = parser.parse_args()

    try:
        result = evaluate_scenarios(args.scenario_file)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
