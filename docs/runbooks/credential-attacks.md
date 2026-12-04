# Triage runbook: brute force and password spraying

## Purpose

Use this checklist to investigate SentinelLite authentication alerts in a lab or portfolio demonstration. It follows the prepare, detect, respond, recover, and improve approach in [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). The project itself does not take response actions.

## 1. Validate the alert

Record the rule ID, severity, time window, source IP, affected username or usernames, and evidence count. Check that the event timestamps include the expected timezone and that the events fall inside the rule window.

- **Brute force:** repeated failures against one username from one source.
- **Password spraying:** failures against several distinct usernames from one source.

Treat the detection as a hypothesis. Shared office networks, VPN gateways, automated clients, and synthetic data can all affect interpretation.

If an administrator has identified a source as a shared NAT or VPN egress address, configure it with `SENTINELLITE_SHARED_SOURCE_IPS` for the dashboard or `--shared-source-ip` for the CLI. SentinelLite keeps the spray alert visible and marks it medium severity with context. This is a triage aid only: a shared address can still carry malicious activity, so correlate per-account sign-ins, devices, and MFA before closing the alert.

## 2. Enrich with approved sources

For a real investigation, use only data sources and access approved by the organization. Correlate with identity-provider or SIEM records for:

- A successful sign-in from the same source after the failures
- MFA challenges, denials, or unexpected approval prompts
- New devices, sessions, tokens, locations, or unusual access patterns
- Other accounts contacted by the source during the same period
- Known VPN, proxy, NAT, monitoring, or service-account activity

This demo contains none of those integrations, so its sample alerts cannot establish compromise on their own.

## 3. Assess and escalate

Escalate promptly through the organization's incident process if a targeted account has a suspicious successful sign-in, several accounts are affected, privileged accounts are involved, or activity is continuing. Preserve the original events and document the reason for the severity decision.

If the evidence is consistent with expected automation or a shared network, document why, mark the alert as benign for the exercise, and propose a rule-tuning change. Do not silently discard it.

## 4. Contain and recover (authorized responders only)

When an incident is confirmed, follow the organization's approved identity and incident-response procedures. Possible actions for the authorized response team include blocking a confirmed malicious source, disabling or protecting affected accounts, resetting credentials, revoking sessions or tokens, and requiring MFA. Confirm scope and business impact before taking action.

SentinelLite does not perform these actions. Do not use this demo to test against real accounts or systems.

## 5. Close out and improve

Capture what happened, what evidence supported the decision, actions taken by the authorized team, recovery status, and any detection gaps. Review false positives and missed scenarios; update thresholds only with a documented rationale and rerun the labeled synthetic scenarios after changes.

## Exercise notes template

```text
Date/time and timezone:
Alert rule and severity:
Source and affected account(s):
Evidence reviewed:
Was a successful sign-in correlated? (yes/no/unknown):
Assessment (true positive / benign / inconclusive):
Escalation or containment owner:
Actions and outcome:
Detection improvement or lesson learned:
```
