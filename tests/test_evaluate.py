"""Regression checks for the labelled synthetic detection scenarios."""

import unittest
from pathlib import Path

from sentinellite.evaluate import evaluate_scenarios


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_FILE = REPOSITORY_ROOT / "data" / "evaluation" / "scenarios.json"


class EvaluateScenariosTests(unittest.TestCase):
    def test_baseline_metrics_are_stable(self) -> None:
        report = evaluate_scenarios(SCENARIO_FILE)

        self.assertEqual(report["scenario_count"], 5)
        self.assertEqual(
            report["overall"],
            {
                "tp": 2,
                "fp": 1,
                "fn": 0,
                "tn": 7,
                "precision": 0.667,
                "recall": 1.0,
                "f1": 0.8,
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


if __name__ == "__main__":
    unittest.main()
