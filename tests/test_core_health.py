"""A reachable Core and a healthy set of Lambda functions are separate observations."""

import json
import time
from datetime import UTC, datetime
from decimal import Decimal
from types import SimpleNamespace

import pytest
from test_api import event
from test_polling import factory, message

from opencdr_fleet import handlers
from opencdr_fleet.core_health import current_summary, project_observation
from opencdr_fleet.polling import poll


def summary(at=None, **changes):
    stamp = datetime.fromtimestamp(at if at is not None else time.time(), UTC)
    return {
        "schema": "opencdr.lambda-health/v1",
        "state": "healthy",
        "observed_at": stamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window_minutes": 15,
        "total": 3,
        "healthy": 1,
        "idle": 2,
        "degraded": 0,
        "unknown": 0,
        **changes,
    }


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"healthy": 500, "idle": 0, "total": 500},
        {"healthy": 0, "idle": 3, "state": "unknown"},
        {"idle": 1, "unknown": 1, "state": "unknown"},
        {"idle": 0, "degraded": 1, "unknown": 1, "state": "degraded"},
    ],
)
def test_only_current_consistent_summaries_are_accepted(changes):
    at = 1_800_000_000
    value = summary(at, **changes)
    assert current_summary(value, at * 1000) == value
    assert current_summary(value, (at + 720) * 1000) == value
    assert current_summary(value, (at + 720) * 1000 + 1) is None
    assert current_summary(value, at * 1000 - 1) is None


@pytest.mark.parametrize(
    "changes",
    [
        {"schema": "opencdr.lambda-health/v2"},
        {"state": "degraded"},
        {"state": "healthy", "healthy": 0, "idle": 3},
        {"idle": 1, "unknown": 1},
        {"idle": 1, "degraded": 1},
        {"idle": 0, "degraded": 1, "unknown": 1, "state": "unknown"},
        {"state": "unknown", "total": 0, "healthy": 0, "idle": 0},
        {"total": 501, "idle": 500},
        {"total": 4},
        {"healthy": -1, "idle": 4},
        {"healthy": True},
        {"healthy": 1.0},
        {"healthy": "1"},
        {"healthy": Decimal("1")},
        {"window_minutes": 10},
        {"window_minutes": 15.0},
        {"observed_at": "2026-13-04T12:02:10Z"},
        {"observed_at": "2026-01-01 00:00:00Z"},
        {"observed_at": None},
        {"functions": [{"name": "private-function"}]},
    ],
)
def test_reject_forged_or_unbounded_summary(changes):
    value = summary(1767225600, **changes)
    assert current_summary(value, 1767225600000) is None


def test_dynamodb_numbers_are_accepted_only_for_cached_integer_counts():
    for count in [Decimal("1.0"), Decimal("1.4"), Decimal("NaN")]:
        assert current_summary(summary(1000, healthy=count), 1000000, received_ms=1000000) is None
    value = summary(1000, healthy=Decimal("1"))
    assert current_summary(value, 1000000, received_ms=1000000) == value
    assert current_summary(value, 1000010, received_ms=999999) is None
    assert current_summary(value, 1000010, received_ms=1000020) is None


def test_fleet_observer_reports_degraded_lambdas_independently_of_reporting(
    store, agent_record, report, monkeypatch
):
    monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", "observer")
    monkeypatch.setattr(handlers, "Store", lambda: store)
    context = SimpleNamespace(
        invoked_function_arn="arn:aws:lambda:us-east-1:123456789012:function:observer",
        aws_request_id="observer-health",
    )
    seq = int(time.time() * 1000)
    report["configuration"] = {"supported": True, "generation": "current"}
    report["lambda_health"] = summary()
    assert poll(store, message(seq), factory(report)) == "published"
    first = store.get_status("account-a")
    report["lambda_health"] = summary(state="degraded", idle=1, degraded=1)
    assert poll(store, message(seq + 1), factory(report)) == "published"
    result = handlers.api(event("GET", "/management/observer/v1/agents"), context)
    assert result["statusCode"] == 200
    (item,) = json.loads(result["body"])["items"]
    assert item["agent"]["agent_id"] == "account-a"
    assert not item["status_stale"] and not item["runtime_stale"]
    observation = item["observation"]
    assert observation["health"] == "healthy"
    assert observation["report"]["status"] == "ok"
    assert observation["report"]["lambda_health"] == report["lambda_health"]
    assert observation["snapshot_generation"] == first["snapshot_generation"]
    assert observation["poll_request_count"] == 2
    status = handlers.api(event("GET", "/management/observer/v1/status"), context)
    assert json.loads(status["body"])["capabilities"]["core_lambda_health"] == "1.0.0"


def test_invalid_or_missing_health_never_reuses_a_good_sample(store, agent_record, report):
    seq = int(time.time() * 1000)
    for i, payload in enumerate(
        [summary(functions=[{"name": "private-function"}]), None, summary(1000), {}]
    ):
        report["lambda_health"] = summary()
        poll(store, message(seq + 2 * i), factory(report))
        report.pop("lambda_health")
        if payload is not None:
            report["lambda_health"] = payload
        poll(store, message(seq + 2 * i + 1), factory(report))
        state = store.get_status("account-a")
        assert state["health"] == "healthy"
        assert "lambda_health" not in state["report"]
        assert "private-function" not in str(state)


def test_invalid_summary_cannot_bypass_full_report_size_limit(store, agent_record, report):
    report["lambda_health"] = {"payload": "x" * 64000}
    poll(store, message(), factory(report))
    state = store.get_status("account-a")
    assert state["error_code"] == "agent_status_too_large"
    assert "report" not in state


def test_observation_fences_registration_identity_and_expiry(store, agent_record, report):
    stamp = int(time.time()) - 700
    report["lambda_health"] = summary(stamp)
    poll(store, message(), factory(report))
    state = store.get_status("account-a")
    assert store.view_status(agent_record)["observation"]["report"]["lambda_health"]
    for item in [
        {**agent_record, "enabled": False},
        {**agent_record, "rev": 2},
        {**agent_record, "stage": "another-stage"},
    ]:
        assert "lambda_health" not in store.view_status(item)["observation"]["report"]
    view = project_observation(state, agent_record, (stamp + 721) * 1000, False)
    assert "lambda_health" not in view["report"]
    assert "lambda_health" in state["report"]
    state.update(health="degraded", status_verified_at="2025-01-01T00:00:00+00:00")
    view = project_observation(state, agent_record, int(time.time() * 1000), False)
    assert "lambda_health" not in view["report"]


def test_failed_status_check_withholds_evidence_but_snapshot_error_keeps_verified_core(
    store, agent_record, report
):
    seq = int(time.time() * 1000)
    report["lambda_health"] = summary()
    poll(store, message(seq), factory(report, "list"))
    state = store.view_status(agent_record)
    assert state["configuration_stale"]
    assert state["observation"]["report"]["lambda_health"] == report["lambda_health"]
    poll(store, message(seq + 1), factory(report, "identity"))
    state = store.view_status(agent_record)
    assert state["status_stale"]
    assert "lambda_health" not in state["observation"]["report"]
