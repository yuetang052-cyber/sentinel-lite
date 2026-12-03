# SentinelLite

A small security log detection and triage lab built as a cybersecurity portfolio project. The first milestone reads synthetic authentication events and flags repeated failed logins from the same source address against the same account.

## What it demonstrates

- Python event parsing and validation
- A transparent, explainable detection rule
- JSON output suitable for later API and dashboard work
- A safe workflow using synthetic logs only

## Run the first demo

From this folder, run:

```bash
python3 -m sentinellite.cli data/samples/auth_events.jsonl
```

The demo should report one high-severity brute-force alert and include the username, source IP, time window, evidence count, and a suggested investigation action.

## Current scope

This is a local learning and portfolio lab. It does not connect to real systems, block accounts, or perform network activity. The sample addresses are reserved documentation addresses.

## Planned milestones

1. Parse and validate synthetic authentication logs.
2. Add explainable detection rules and severity levels.
3. Add labeled scenarios and measure precision and recall.
4. Expose alerts through a small API and demo interface.
5. Add CI, a threat model, an architecture diagram, and an analyst runbook.
