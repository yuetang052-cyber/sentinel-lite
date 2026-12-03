# SentinelLite threat model

## Purpose and assumptions

This model covers the current local demo: a FastAPI app reads a bundled synthetic log file, applies two authentication detections, and returns results to a browser. It is intended for learning and portfolio demonstration, not for production security monitoring.

Assumptions:

- The developer controls the local machine and project files.
- The app is started with the documented loopback command.
- The bundled sample data is synthetic.
- An alert is a lead for investigation, not proof that an account is compromised.

## Assets

- Detection rule code and configured thresholds
- Synthetic source events and generated alert evidence
- The integrity and availability of the local development environment
- The analyst's interpretation of the alert

## Threats and controls

| STRIDE area | Example threat | Current control or limitation |
|---|---|---|
| Spoofing | Forged or misleading authentication events cause a false alert | Events are synthetic; a future live connector must verify source, timestamp, and event provenance |
| Tampering | A modified sample or rule changes the result | Keep changes under version control and review rule changes; the demo does not sign or attest log files |
| Repudiation | An analyst cannot reconstruct actions taken after seeing an alert | The demo is stateless and has no case audit trail; record investigation decisions in the runbook template for exercises |
| Information disclosure | Real usernames, IPs, or account activity are exposed in a screenshot or public repository | Use synthetic data only; scrub screenshots and issue descriptions before publishing |
| Denial of service | Very large or malformed input consumes memory or processing time | The current parser loads the selected file into memory; only use the small bundled sample. Add file-size and event-count limits before supporting uploads |
| Elevation of privilege | A remote user reaches a development service without authorization | The documented server binds to loopback and offers no authentication; never expose this demo to an untrusted network |

## Existing security measures

- The server command binds to `127.0.0.1` rather than all network interfaces.
- The web API reads a fixed sample path instead of accepting a caller-supplied filesystem path.
- The parser rejects missing fields, malformed timestamps, naive timestamps, and unsupported login statuses with line-specific errors.
- Dashboard values are inserted with `textContent` or text nodes, not interpolated into HTML markup.
- The data file contains no passwords, tokens, or real user records.

## Residual risks and next controls

1. **Large input:** enforce maximum file size, line length, and event count before adding uploads or external data connectors.
2. **Detection quality:** shared IPs, VPNs, and NAT can cause false positives. Tune thresholds against labeled benign and malicious synthetic scenarios and publish measured precision and recall.
3. **Data integrity:** production connectors should preserve source metadata and ingestion timestamps, and should not silently discard parse failures.
4. **Remote deployment:** add authentication, authorization, HTTPS termination, rate limiting, structured audit logging, dependency review, and deployment-specific threat analysis before any non-local use.
5. **Response actions:** this application only produces advice. Any blocking, account disabling, credential reset, or token revocation must be performed by an authorized responder using the organization's approved process.

## Review trigger

Revisit this model before adding uploaded logs, persistent case storage, remote access, integrations with identity providers, or automated response actions.
