# Detection evaluation

Run the labelled synthetic scenarios from the repository root:

```bash
python3 -m sentinellite.evaluate data/evaluation/scenarios.json
```

Each scenario lists the alert rule IDs expected from a human-authored label. The evaluator runs both detection rules and compares whether each rule fired in each scenario. It reports true positives, false positives, false negatives, true negatives, precision, recall, and F1. A metric is `null` when its denominator is zero.

The current dataset has eight small scenarios: brute force and password spraying at and above their thresholds, successful sign-ins, activity below the brute-force threshold, benign failures behind a shared network address, and one user mistyping a password twice before signing in successfully. The shared-network case is intentionally labelled benign to make the password-spray rule's false-positive trade-off visible. The evaluator does not assume a trusted-network inventory; when an operator configures known shared egress IPs in the CLI or dashboard, those alerts remain visible with medium severity and contextual guidance, so the binary rule metrics still count the benign pattern as a false positive.

## Current baseline

Scores from the eight bundled scenarios:

| Rule | Precision | Recall | F1 | What it shows |
| --- | ---: | ---: | ---: | --- |
| Brute force | 1.000 | 1.000 | 1.000 | Two positive and six negative scenarios were classified as labelled. |
| Password spraying | 0.667 | 1.000 | 0.800 | Both attack cases were detected, with one false positive on the shared network. |
| Overall, rule-scenario pairs | 0.800 | 1.000 | 0.889 | Four true positives, one false positive, no false negatives, and eleven true negatives. |

These scores describe only this tiny synthetic dataset. They are useful for explaining and comparing rule behavior; they do not estimate production performance. Real evaluation would need a larger, representative dataset, independently reviewed labels, and a defined measurement unit.
