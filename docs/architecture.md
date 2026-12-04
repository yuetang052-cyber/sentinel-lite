# SentinelLite architecture

## Scope

SentinelLite is a local demonstration of a small detection pipeline. The current version reads a bundled synthetic JSONL file, applies three deterministic rules, and returns explainable alerts through a JSON API and a browser dashboard. It does not ingest live telemetry, retain cases, block traffic, or modify accounts.

## Component flow

```mermaid
flowchart LR
    B[Analyst browser\n127.0.0.1:8000] -->|GET /| H[FastAPI web app]
    B -->|GET /api/alerts\noptional filters| A[Alert API]
    H --> D[web/index.html\nHTML CSS JavaScript]
    A --> L[data/samples/auth_events.jsonl\nsynthetic only]
    L --> P[JSONL parser and validation]
    P --> E[AuthEvent objects]
    E --> R1[Brute-force rule]
    E --> R2[Password-spraying rule]
    E --> R3[Success-after-failures rule]
    R1 --> O[Alert objects]
    R2 --> O
    R3 --> O
    O -->|JSON response| B
```

## Request and detection flow

1. The browser requests `/` and receives the static dashboard from `web/index.html`.
2. The dashboard requests `/api/alerts`; optional `severity` and `rule_id` query parameters narrow the returned alerts.
3. The API reads the fixed sample file, parses each JSON line, and validates required authentication fields.
4. The detector runs the brute-force, password-spraying, and success-after-failures rules against normalized events.
5. The API serializes the alert objects. The dashboard renders the returned data with DOM text nodes.

## Trust boundaries and data

| Boundary | Data crossing it | Current control |
|---|---|---|
| Browser ↔ local web server | Filter values, HTML, alert JSON | Server is started on loopback; no remote client is intended |
| Web API ↔ sample file | Synthetic authentication events | Fixed file path; JSON parsing and field validation |
| Detection rules ↔ alert output | Account names, source addresses, timestamps, evidence | Rules are deterministic and include their evidence window |

The sample uses reserved documentation IP addresses and invented usernames. Do not replace it with real personal or company logs for a public portfolio demo.

## Runtime and dependencies

- Python 3.9 or later
- FastAPI for the API and page response
- Uvicorn for local development serving
- Standard-library JSON parsing and detection logic

The development command binds Uvicorn to `127.0.0.1`. The dashboard has no authentication because it is a local-only portfolio demo. Exposing it to another device or the public internet would require a separate security design, authentication, authorization, request limits, deployment hardening, and operational monitoring.
