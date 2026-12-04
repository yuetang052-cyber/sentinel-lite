# SentinelLite

A small security log detection and triage lab built as a cybersecurity portfolio project. It reads synthetic authentication events and detects repeated failed logins against one account, password spraying across several accounts, and successful sign-ins that follow either pattern (a likely account compromise).

![SentinelLite recent detections with severity and rule filters](screenshots/dashboard-filters.png)

![Brute-force and password-spraying alert details with severity, evidence, and triage guidance](screenshots/dashboard-alerts.png)

## What it demonstrates

- Python event parsing and validation
- Three transparent, explainable authentication detection rules
- JSON output suitable for later API and dashboard work
- A safe workflow using synthetic logs only

## Run the first demo

From this folder, run:

```bash
python3 -m sentinellite.cli data/samples/auth_events.jsonl
```

The demo should report a brute-force alert, a password-spraying alert, and a critical success-after-failures alert, with the source IP, time window, evidence, MITRE ATT&CK technique, and suggested investigation action.

## Measure detection quality

Run the labelled synthetic scenarios and print precision, recall, F1, and the confusion counts:

```bash
python3 -m sentinellite.evaluate data/evaluation/scenarios.json
```

The dataset includes a benign shared-network case to demonstrate a possible password-spray false positive. These small synthetic scores explain rule behavior; they are not a claim about production accuracy. See [the evaluation notes](docs/evaluation.md) for the method and limitations.

## Continuous integration

GitHub Actions runs regression checks and the scenario evaluation on pushes and pull requests to `main`, using Python 3.9 and 3.12. Open the repository's **Actions** tab to see the run history.

## Detection rules

- **Brute force:** at least 5 failed logins for one username from one source IP within 10 minutes.
- **Password spraying:** failed logins against at least 5 distinct usernames from one source IP within 10 minutes. This is a heuristic: the sample logs do not contain passwords, and shared networks can produce false positives.
- **Success after failures (critical, T1078):** a successful sign-in where, in the previous 10 minutes, the same account had at least 5 failures from any source, or the same source IP failed against at least 5 accounts including this one. Counting failures per account across all IPs also catches brute force spread over many addresses, which the per-IP rule misses.

## Security engineering notes

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Credential attack triage runbook](docs/runbooks/credential-attacks.md)

## Start the local dashboard

Create a virtual environment and install the project dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Start the local web app:

```bash
python -m uvicorn sentinellite.web:app --reload
```

Then open `http://127.0.0.1:8000` in a browser. The dashboard can filter alerts by severity and detection rule. The JSON alert endpoint is available at `http://127.0.0.1:8000/api/alerts`, and `http://127.0.0.1:8000/docs` shows the interactive API documentation.

For a known shared NAT or VPN egress address, set `SENTINELLITE_SHARED_SOURCE_IPS` to a comma-separated list before starting the dashboard. Spray-pattern alerts from those sources remain visible with medium severity and a context note; they are not suppressed because a shared IP does not rule out abuse.

```bash
SENTINELLITE_SHARED_SOURCE_IPS="198.51.100.50,203.0.113.50" python -m uvicorn sentinellite.web:app --reload
```

The command-line detector accepts the same context with repeated `--shared-source-ip` options.

## Current scope

This is a local learning and portfolio lab. It does not connect to real systems, block accounts, or perform network activity. The sample addresses are reserved documentation addresses.

## Project status

- Parse and validate synthetic authentication logs.
- Detect brute force, password spraying, and successful sign-ins after either attack with explainable rules.
- Review labelled scenarios and report detection metrics.
- Expose alerts through a local API and dashboard.
- Document the architecture, threat model, and analyst runbook.
