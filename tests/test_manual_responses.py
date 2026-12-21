"""Exercise the real management handler with synthetic SigV4 and no network."""

import io
import json
import time
from http.client import IncompleteRead
from pathlib import Path
from string import Template
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml
from botocore.exceptions import ClientError
from test_infrastructure import Loader

from opencdr_fleet import agent, handlers
from opencdr_fleet import manual_responses as relay
from opencdr_fleet.models import FleetError

ROOT = Path(__file__).resolve().parents[1]
FLEET = "123456789012"
ROLE = "AROA" + "A" * 17
BASE = {
    "version": 1,
    "workspace_id": "a" * 64,
    "agent_id": "app",
    "account_id": "111122223333",
    "region": "us-east-2",
    "stage": "prod",
}
CONTEXT = SimpleNamespace(
    invoked_function_arn=f"arn:aws:lambda:us-east-1:{FLEET}:function:fleet",
    aws_request_id="test",
)
URL = "https://core123456.execute-api.us-east-2.amazonaws.com/prod"
RECORD = {
    **{k: BASE[k] for k in ("account_id", "region", "stage", "agent_id")},
    "api_url": URL,
    "enabled": True,
    "auth_mode": "iam",
    "rev": 3,
    "allow_writes": False,
}
CAPABILITY = {
    **BASE,
    "operations": ["disable-access-key", "rollback"],
    "require_peer": True,
}


def command(operation="execute"):
    return {
        **BASE,
        "request_id": "b" * 64 if operation == "execute" else "e" * 64,
        "original_request_id": None if operation == "execute" else "b" * 64,
        "detection_id": "source-event",
        "choice": "created-key",
        "access_key_id": "AKIA" + "Z" * 16,
        "user_name": "test-user",
        "actor_id": "c" * 64,
        "approver_id": "d" * 64,
        "expires_at": int(time.time()) + 180,
    }


def event(operation, payload=None, access="responder"):
    return {
        "path": f"/management/{access}/v1/agents/app/manual-responses/{operation}",
        "requestContext": {
            "identity": {
                "userArn": f"arn:aws:sts::{FLEET}:assumed-role/test/session",
                "caller": ROLE + ":session",
            },
            "apiId": "test123456",
            "stage": "dev",
            "accountId": FLEET,
        },
        "body": json.dumps(BASE if payload is None else payload),
        "httpMethod": "POST",
    }


def receipt(operation="execute"):
    return {
        **BASE,
        "operation": operation,
        "request_id": command(operation)["request_id"],
        "state": "succeeded",
        "verified": True,
        "reversible": operation == "execute",
    }


def response(data):
    result = io.BytesIO(json.dumps(data).encode())
    result.code = 200
    return result


@pytest.fixture
def service(monkeypatch):
    monkeypatch.setenv("SECURITY_ACCOUNT_ID", FLEET)
    monkeypatch.setenv("FLEET_STAGE", "dev")
    monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", "responder")
    monkeypatch.delenv("CASE_TABLE_NAME", raising=False)
    store, sts, client = MagicMock(), MagicMock(), MagicMock()
    store.get_agent.return_value = RECORD.copy()
    sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "synthetic",
            "SecretAccessKey": "test",
            "SessionToken": "test",
        }
    }
    monkeypatch.setattr(handlers, "Store", lambda: store)
    monkeypatch.setattr(relay.boto3, "client", lambda *a, **kw: sts)
    monkeypatch.setattr(relay, "build_opener", lambda policy: client)
    return store, sts, client


def test_opt_in_template_pins_exact_routes_and_sts_binding(service):
    store, sts, client = service
    doc = yaml.load((ROOT / "infra/manual-response-grant.yml").read_text(), Loader=Loader)
    assert set(doc["Resources"]) == {"PlatformResponder", "FleetManualResponse"}
    assert doc["Parameters"]["ResponderExternalId"]["NoEcho"]
    binding = {
        "PlatformResponder.RoleId": ROLE,
        "WorkspaceId": BASE["workspace_id"],
        "FleetApiId": "test123456",
        "FleetStage": "dev",
        "AgentId": "app",
        "RegistrationRevision": "3",
        "CoreAccountId": BASE["account_id"],
        "CoreApiId": "core123456",
        "CoreRegion": BASE["region"],
        "CoreStage": BASE["stage"],
    }
    client.open.return_value = response(CAPABILITY)
    result = handlers.api(event("capabilities"), CONTEXT)
    assert result["statusCode"] == 200
    assert json.loads(result["body"]) == CAPABILITY
    assume = sts.assume_role.call_args.kwargs
    for target, prefix in (
        (
            "PlatformResponder",
            "arn:aws:execute-api:us-east-1:123456789012:test123456/dev/POST/management/responder/v1/agents/app/manual-responses/",
        ),
        (
            "FleetManualResponse",
            "arn:aws:execute-api:us-east-2:111122223333:core123456/prod/POST/management/responder/v1/manual-responses/",
        ),
    ):
        item = doc["Resources"][target]["Properties"]
        [trust] = item["AssumeRolePolicyDocument"]["Statement"]
        [policy] = item["Policies"]
        [allow] = policy["PolicyDocument"]["Statement"]
        assert allow["Action"] == "execute-api:Invoke"
        assert trust["Action"] == "sts:AssumeRole"
        assert set(allow) == {"Action", "Effect", "Resource"}
        assert allow["Effect"] == trust["Effect"] == "Allow"
        paths = {
            Template(
                r["Sub"]
                .replace("${AWS::Region}", "us-east-1")
                .replace("${AWS::AccountId}", FLEET)
                .replace("PlatformResponder.RoleId", "RoleId")
            ).substitute(binding)
            for r in allow["Resource"]
        }
        assert paths == {prefix + op for op in relay.OPERATIONS}
        audience = trust["Condition"]["StringEquals"]["sts:ExternalId"]
        if target == "PlatformResponder":
            assert trust["Principal"]["AWS"] == {"Ref": "ResponderBootstrapRoleArn"}
            assert audience == {"Ref": "ResponderExternalId"}
        else:
            assert trust["Principal"]["AWS"] == {"Ref": "FleetResponderLambdaRoleArn"}
            assert assume["RoleArn"] == f"arn:aws:iam::{FLEET}:role/" + item["RoleName"][
                "Sub"
            ].replace("${PlatformResponder.RoleId}", ROLE)
            assert assume["ExternalId"] == Template(
                audience["Sub"].replace("${PlatformResponder.RoleId}", ROLE)
            ).substitute(binding)
    for field, change in (("rev", 4), ("api_url", URL.replace("core123456", "core654321"))):
        assert (
            relay._grant(event("capabilities"), BASE, {**RECORD, field: change})[1]
            != assume["ExternalId"]
        )
    assert (
        relay._grant(event("capabilities"), {**BASE, "workspace_id": "e" * 64}, RECORD)[1]
        != assume["ExternalId"]
    )
    store.credentials.assert_not_called()


@pytest.mark.parametrize("operation", ["execute", "rollback"])
@pytest.mark.parametrize("choice", ["actor-key", "created-key"])
def test_signed_single_agent_command_and_reconciliation(service, operation, choice):
    store, _, client = service
    data = {**command(operation), "choice": choice}
    client.open.side_effect = [
        response(CAPABILITY),
        response(receipt(operation)),
        response(receipt(operation)),
    ]
    result = handlers.api(event(operation, data), CONTEXT)
    assert result["statusCode"] == 200
    assert json.loads(result["body"]) == receipt(operation)
    status = {**BASE, "request_id": data["request_id"]}
    assert json.loads(handlers.api(event("status", status), CONTEXT)["body"]) == receipt(operation)
    calls = client.open.call_args_list
    assert len(calls) == 3
    for call, verb, expected in zip(
        calls, ["capabilities", operation, "status"], [BASE, data, status], strict=True
    ):
        sent = call.args[0]
        assert sent.full_url == URL + "/management/responder/v1/manual-responses/" + verb
        assert sent.get_method() == "POST"
        assert "Credential=synthetic/" in sent.headers["Authorization"]
        assert json.loads(sent.data) == expected
    store.credentials.assert_not_called()
    store.enqueue.assert_not_called()


@pytest.mark.parametrize("tier", ["administrator", "operator", "observer", "triage", "integration"])
def test_only_responder_management_entrypoint(service, monkeypatch, tier):
    store, sts, client = service
    monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", tier)
    result = handlers.api(event("execute", command(), tier), CONTEXT)
    assert result["statusCode"] == 403
    store.get_agent.assert_not_called()
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


def test_legacy_proxy_and_delegation_cannot_submit(service, monkeypatch):
    _, sts, client = service
    for op in relay.OPERATIONS:
        with pytest.raises(FleetError, match="unsupported_core_route"):
            agent.route("POST", "/v1/manual-responses/" + op)
    direct = event("execute", command())
    token = relay.CURRENT.set(object())
    try:
        assert handlers.api(direct, CONTEXT)["statusCode"] == 403
    finally:
        relay.CURRENT.reset(token)
    monkeypatch.delenv("FLEET_MANAGEMENT_ACCESS")
    direct["path"] = direct["path"].removeprefix("/management/responder")
    assert handlers.api(direct, CONTEXT)["statusCode"] == 403
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


def test_identity_transport_cannot_bypass_signed_grant(service, monkeypatch):
    store, sts, client = service
    monkeypatch.setenv("CASE_TABLE_NAME", "cases")
    store.client.get_item.return_value = {"Item": {"pk": {"S": "IDENTITY_TRANSPORT"}}}
    result = handlers.api(event("execute", command()), CONTEXT)
    assert result["statusCode"] == 403
    assert json.loads(result["body"])["code"] == "delegation_assertion_required"
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()
    store.client.get_item.return_value = {}
    client.open.return_value = response(CAPABILITY)
    assert handlers.api(event("capabilities"), CONTEXT)["statusCode"] == 200


def test_grant_denied_or_revoked_does_not_reach_core(service):
    _, sts, client = service
    sts.assume_role.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "private"}}, "AssumeRole"
    )
    result = handlers.api(event("execute", command()), CONTEXT)
    assert result["statusCode"] == 403
    assert "private" not in result["body"]
    client.open.assert_not_called()


@pytest.mark.parametrize(
    "patch",
    [
        {"enabled": False},
        {"auth_mode": "legacy-api-key"},
        {"agent_id": "other"},
        {"rev": None},
        {"account_id": "999999999999"},
        {"stage": "test"},
        {"region": "us-east-1"},
        {"api_url": "https://custom.example.test/prod"},
        {"api_url": URL + "/more"},
    ],
)
def test_only_exact_pinned_iam_registration(service, patch):
    store, sts, client = service
    store.get_agent.return_value.update(patch)
    assert handlers.api(event("execute", command()), CONTEXT)["statusCode"] == 409
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"version": True},
        {"access_key_id": "ASIA" + "X" * 16},
        {"choice": "user"},
        {"actor_id": None},
        {"approver_id": "c" * 64},
        {"detection_id": ""},
        {"expires_at": 0},
        {"expires_at": 9999999999},
        {"original_request_id": "d" * 64},
        {"agent_id": "other"},
        {"extra": "not allowed"},
        {"request_id": None},
    ],
)
def test_invalid_request_fails_before_assume(service, change):
    _, sts, client = service
    assert handlers.api(event("execute", {**command(), **change}), CONTEXT)["statusCode"] == 400
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


def test_rollback_requires_distinct_original_and_no_query_or_duplicate_fields(service):
    _, sts, client = service
    bad = command("rollback")
    bad["original_request_id"] = bad["request_id"]
    assert handlers.api(event("rollback", bad), CONTEXT)["statusCode"] == 400
    assert handlers.api(event("rollback", command()), CONTEXT)["statusCode"] == 400
    duplicate = event("capabilities")
    duplicate["body"] = duplicate["body"].replace('{"version":', '{"version":1,"version":')
    assert handlers.api(duplicate, CONTEXT)["statusCode"] == 400
    assert (
        handlers.api(
            {**event("capabilities"), "multiValueQueryStringParameters": {"x": ["y"]}}, CONTEXT
        )["statusCode"]
        == 400
    )
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


def test_recheck_peer_capabilities_and_revision_immediately_before_effect(service):
    store, _, client = service
    client.open.side_effect = [response(CAPABILITY), response(CAPABILITY)]
    result = handlers.api(event("execute", {**command(), "approver_id": None}), CONTEXT)
    assert result["statusCode"] == 403
    assert client.open.call_count == 1
    store.get_agent.side_effect = [RECORD, {**RECORD, "rev": 4}]
    assert handlers.api(event("execute", command()), CONTEXT)["statusCode"] == 409
    assert client.open.call_count == 2


@pytest.mark.parametrize(
    "changes",
    [
        {"request_id": "8" * 64},
        {"workspace_id": "a" * 63},
        {"operation": "rollback"},
        {"extra": "secret"},
        {"verified": False},
        {"state": "unknown"},
        {"state": "pending"},
        {"verified": 1},
        {"reversible": 1},
    ],
)
def test_return_only_strictly_bound_receipts(service, changes):
    _, _, client = service
    client.open.side_effect = [response(CAPABILITY), response({**receipt(), **changes})]
    result = handlers.api(event("execute", command()), CONTEXT)
    assert result["statusCode"] == 502
    assert "secret" not in result["body"]


@pytest.mark.parametrize("error", [TimeoutError("private"), IncompleteRead(b"private")])
def test_lost_ack_does_not_retry_and_status_recovers_without_resending(service, error):
    _, _, client = service
    client.open.side_effect = [response(CAPABILITY), error, response(receipt())]
    data = command()
    result = handlers.api(event("execute", data), CONTEXT)
    assert result["statusCode"] == 502 and "private" not in result["body"]
    status = event("status", {**BASE, "request_id": data["request_id"]})
    assert json.loads(handlers.api(status, CONTEXT)["body"]) == receipt()
    assert [call.args[0].full_url.rsplit("/", 1)[-1] for call in client.open.call_args_list] == [
        "capabilities",
        "execute",
        "status",
    ]


def test_revocation_after_effect_does_not_claim_success_or_reject_as_unsent(service):
    store, _, client = service
    store.get_agent.side_effect = [RECORD, RECORD, {**RECORD, "enabled": False}]
    client.open.side_effect = [response(CAPABILITY), response(receipt())]
    result = handlers.api(event("execute", command()), CONTEXT)
    assert result["statusCode"] == 502
    assert json.loads(result["body"])["error_code"] == "manual_result_unconfirmed"
    assert client.open.call_count == 2


@pytest.mark.parametrize("state", ["pending", "unknown", "failed"])
def test_direct_command_preserves_unverified_result(service, state):
    _, _, client = service
    result = {**receipt(), "state": state, "verified": False, "reversible": False}
    client.open.side_effect = [response({**CAPABILITY, "require_peer": False}), response(result)]
    answer = handlers.api(event("execute", {**command(), "approver_id": None}), CONTEXT)
    assert answer["statusCode"] == 200
    assert json.loads(answer["body"]) == result


@pytest.mark.parametrize(
    "change",
    [
        {"require_peer": 0},
        {"operations": ["disable-access-key"]},
        {"workspace_id": "e" * 64},
        {"agent_id": "second"},
    ],
)
def test_mismatched_capabilities_prevent_rollback(service, change):
    _, _, client = service
    client.open.return_value = response({**CAPABILITY, **change})
    result = handlers.api(event("rollback", command("rollback")), CONTEXT)
    assert result["statusCode"] == 502
    assert client.open.call_count == 1
