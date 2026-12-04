"""Regression checks for the labelled synthetic detection scenarios."""

import unittest
from pathlib import Path

from sentinellite.evaluate import evaluate_scenarios


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_FILE = REPOSITORY_ROOT / "data" / "evaluation" / "scenarios.json"


class EvaluateScenariosTests(unittest.TestCase):
    def test_baseline_metrics_are_stable(self) -> None:
        report = evaluate_scenarios(SCENARIO_FILE)

        self.assertEqual(report["scenario_count"], 10)
        self.assertEqual(
            report["overall"],
            {
                "tp": 8,
                "fp": 1,
                "fn": 0,
                "tn": 21,
                "precision": 0.889,
                "recall": 1.0,
                "f1": 0.941,
            },
        )

    def test_shared_network_scenario_keeps_known_false_positive_visible(self) -> None:
        report = evaluate_scenarios(SCENARIO_FILE)
        shared_network = next(
            scenario
            for scenario in report["scenarios"]
            if scenario["scenario_id"] == "benign_shared_network"
        )

        self.assertEqual(shared_network["expected_alerts"], [])
        self.assertEqual(shared_network["detected_alerts"], ["AUTH-PASSWORD-SPRAY-001"])
        self.assertFalse(shared_network["correct"])

    def test_above_threshold_scenarios_are_classified_as_attacks(self) -> None:
        report = evaluate_scenarios(SCENARIO_FILE)
        scenarios = {scenario["scenario_id"]: scenario for scenario in report["scenarios"]}

        self.assertTrue(scenarios["brute_force_above_threshold"]["correct"])
        self.assertTrue(scenarios["password_spray_above_threshold"]["correct"])

    def test_attack_followed_by_success_raises_compromise_alert(self) -> None:
        report = evaluate_scenarios(SCENARIO_FILE)
        scenarios = {scenario["scenario_id"]: scenario for scenario in report["scenarios"]}

        for scenario_id in ("brute_force_then_success", "password_spray_then_success"):
            self.assertIn("AUTH-SUCCESS-AFTER-FAILURES-001", scenarios[scenario_id]["detected_alerts"])
            self.assertTrue(scenarios[scenario_id]["correct"])

    def test_brief_user_mistake_followed_by_success_is_not_flagged(self) -> None:
        report = evaluate_scenarios(SCENARIO_FILE)
        scenario = next(
            scenario
            for scenario in report["scenarios"]
            if scenario["scenario_id"] == "benign_user_mistypes_then_signs_in"
        )

        self.assertEqual(scenario["expected_alerts"], [])
        self.assertEqual(scenario["detected_alerts"], [])
        self.assertTrue(scenario["correct"])


if __name__ == "__main__":
    unittest.main()
