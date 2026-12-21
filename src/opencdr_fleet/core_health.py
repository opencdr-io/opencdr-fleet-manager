"""Validate optional Core Lambda summaries independently of Fleet connectivity."""

from datetime import datetime
from decimal import Decimal

from .agent import verify_status
from .models import FleetError

_METRICS = ("healthy", "idle", "degraded", "unknown")
_KEYS = {"schema", "state", "observed_at", "window_minutes", "total", *_METRICS}
_MAX_AGE_MS = 12 * 60 * 1000


def _count(value, stored):
    # DynamoDB returns numeric attributes as Decimal. Never coerce JSON floats or bools.
    if stored and isinstance(value, Decimal) and value.as_tuple().exponent == 0:
        value = int(value)
    return type(value) is int and 0 <= value <= 500


def current_summary(value, now_ms, *, received_ms=None):
    """Whitelist only the complete v1 summary. Missing evidence is never healthy."""
    stored = received_ms is not None
    if (
        not isinstance(value, dict)
        or value.keys() != _KEYS
        or value["schema"] != "opencdr.lambda-health/v1"
        or not all(_count(value[k], stored) for k in ("window_minutes", "total", *_METRICS))
        or value["window_minutes"] != 15
        or not 1 <= value["total"] == sum(value[k] for k in _METRICS)
    ):
        return None
    stamp = value["observed_at"]
    if not isinstance(stamp, str) or len(stamp) != 20 or not stamp.endswith("Z"):
        return None
    try:
        observed = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    observed_ms = int(observed.timestamp()) * 1000
    if (
        observed.isoformat().replace("+00:00", "Z") != stamp
        or not 0 <= now_ms - observed_ms <= _MAX_AGE_MS
        or (stored and not observed_ms <= received_ms <= now_ms)
    ):
        return None
    if value["degraded"]:
        state = "degraded"
    elif value["unknown"] or not value["healthy"]:
        state = "unknown"
    else:
        state = "healthy"
    return value if value["state"] == state else None


def project_observation(state, registration, now_ms, status_stale):
    """Never serve expired evidence, including summaries saved by older Fleet builds."""
    report = state.get("report")
    if not isinstance(report, dict) or "lambda_health" not in report:
        return state
    clean = dict(report)
    summary = clean.pop("lambda_health")
    received = state.get("status_success_ms", 0)
    if (
        not status_stale
        and state.get("agent_id") == registration["agent_id"]
        and state.get("health") in ("healthy", "degraded")
        and current_summary(summary, now_ms, received_ms=received) is not None
    ):
        try:
            verify_status(report, registration)
            # Prior releases kept the last report across a failed status read.
            attempted = datetime.fromisoformat(state["last_attempt_at"])
            verified = datetime.fromisoformat(state["status_verified_at"])
            if attempted <= verified:
                clean["lambda_health"] = summary
        except (FleetError, KeyError, TypeError, ValueError):
            pass
    return {**state, "report": clean}
