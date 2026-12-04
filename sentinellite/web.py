"""Local dashboard and JSON API for the SentinelLite sample detections."""

from dataclasses import asdict
import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from sentinellite.detector import detect_brute_force, detect_password_spray
from sentinellite.parser import load_auth_events


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_LOG = PROJECT_ROOT / "data" / "samples" / "auth_events.jsonl"
DASHBOARD_FILE = PROJECT_ROOT / "web" / "index.html"
SHARED_SOURCE_IPS = {
    value.strip()
    for value in os.environ.get("SENTINELLITE_SHARED_SOURCE_IPS", "").split(",")
    if value.strip()
}

app = FastAPI(
    title="SentinelLite API",
    description="A local demonstration of explainable authentication detections.",
    version="0.2.0",
)


def get_detection_result() -> dict:
    """Analyze the bundled synthetic sample and return JSON-ready results."""
    events = load_auth_events(SAMPLE_LOG)
    alerts = detect_brute_force(events) + detect_password_spray(
        events, shared_source_ips=SHARED_SOURCE_IPS
    )
    return {
        "event_count": len(events),
        "alert_count": len(alerts),
        "alerts": [asdict(alert) for alert in alerts],
    }


@app.get("/api/alerts")
def list_alerts(severity: Optional[str] = None, rule_id: Optional[str] = None) -> dict:
    """Return alerts, optionally filtered by severity or detection rule."""
    result = get_detection_result()
    alerts = result["alerts"]
    if severity:
        alerts = [alert for alert in alerts if alert["severity"].lower() == severity.lower()]
    if rule_id:
        alerts = [alert for alert in alerts if alert["rule_id"].lower() == rule_id.lower()]
    return {
        "event_count": result["event_count"],
        "alert_count": len(alerts),
        "alerts": alerts,
    }


@app.get("/health")
def health() -> dict:
    """Simple health endpoint for the local demo."""
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    """Serve the static, local-only dashboard."""
    return HTMLResponse(DASHBOARD_FILE.read_text(encoding="utf-8"))
