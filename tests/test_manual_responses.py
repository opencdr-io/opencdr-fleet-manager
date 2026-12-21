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


def operator_event(verb, data, access="responder"):
    item = event(verb, data, access)
    item["path"] = item["path"].replace("/manual-responses/", "/manual-requests/")
    return item


LOOKUP = {**BASE, "request_id": "a" * 64}
PREPARE = {
    **LOOKUP,
    "operation": "execute",
    "original_request_id": None,
    "detection_id": "event",
    "choice": "created-key",
}
REVIEWED = {**LOOKUP, "review_digest": "c" * 64}
REVIEW = {
    **PREPARE,
    **REVIEWED,
    "user_name": "test-user",
    "key_suffix": "ZZZZ",
    "require_peer": True,
    "expires_at": 1900000000,
    "state": "awaiting_approval",
    "verified": False,
    "reversible": False,
}


def grant_template(filename):
    return yaml.load((ROOT / "infra" / filename).read_text(), Loader=Loader)


@pytest.mark.parametrize(
    "filename,caller,relay_name",
    [
        ("manual-response-grant.yml", "PlatformResponder", "FleetManualResponse"),
        ("manual-operator-grant.yml", "OperatorCaller", "OperatorRelay"),
    ],
)
def test_grant_repin_replaces_caller_and_relay(filename, caller, relay_name):
    template = grant_template(filename)
    source = template["Resources"][caller]["Properties"]
    target = template["Resources"][relay_name]["Properties"]
    assert "RoleName" not in source
    path = source["Path"]["Sub"]
    fields = {
        "WorkspaceId": 64,
        "FleetApiId": 10,
        "FleetStage": 96,
        "AgentId": 63,
        "RegistrationRevision": 19,
        "CoreAccountId": 12,
        "CoreApiId": 10,
        "CoreRegion": 20,
        "CoreStage": 96,
    }
    if caller == "OperatorCaller":
        fields.update(Purpose=9, OperatorRoleId=21)
    for name, size in fields.items():
        assert "$" + "{" + name + "}" in path
        if name in ("CoreStage", "FleetStage", "CoreRegion"):
            assert template["Parameters"][name]["MaxLength"] <= size
    assert len(Template(path).substitute({k: "x" * n for k, n in fields.items()})) + 64 <= 512
    assert "$" + "{" + caller + ".RoleId}" in target["RoleName"]["Sub"]


def test_operator_grant_is_single_principal_and_enforces_purpose_on_both_hops():
    template = grant_template("manual-operator-grant.yml")
    assert template["Parameters"]["Purpose"]["AllowedValues"] == ["requester", "peer"]
    assert template["Conditions"]["IsRequester"] == {"Equals": [{"Ref": "Purpose"}, "requester"]}
    resources = template["Resources"]
    assert set(resources) == {"OperatorCaller", "OperatorRelay"}
    for role, path in [
        (
            "OperatorCaller",
            "arn:aws:execute-api:${AWS::Region}:${AWS::AccountId}:${FleetApiId}/${FleetStage}"
            "/POST/management/responder/v1/agents/${AgentId}/manual-requests/",
        ),
        (
            "OperatorRelay",
            "arn:aws:execute-api:${CoreRegion}:${CoreAccountId}:${CoreApiId}/${CoreStage}"
            "/POST/management/responder/v1/manual-requests/",
        ),
    ]:
        props = resources[role]["Properties"]
        [trust] = props["AssumeRolePolicyDocument"]["Statement"]
        assert trust["Action"] == "sts:AssumeRole" and trust["Effect"] == "Allow"
        if role == "OperatorCaller":
            assert trust["Principal"] == {"AWS": {"Ref": "OperatorRoleArn"}}
            assert trust["Condition"] == {
                "StringLike": {"aws:userid": {"Sub": "${OperatorRoleId}:*"}}
            }
        else:
            assert trust["Principal"] == {"AWS": {"Ref": "FleetResponderLambdaRoleArn"}}
            conditions = trust["Condition"]["StringEquals"]
            assert conditions["aws:PrincipalAccount"] == {"Ref": "AWS::AccountId"}
            assert conditions["sts:ExternalId"]["Sub"] == (
                "ocdr-operator-v1:${OperatorCaller.RoleId}:${WorkspaceId}:${FleetApiId}:"
                "${FleetStage}:${AgentId}:${RegistrationRevision}:${CoreAccountId}:"
                "${CoreApiId}:${CoreRegion}:${CoreStage}"
            )
        assert "ManagedPolicyArns" not in props
        [policy] = props["Policies"]
        [allow] = policy["PolicyDocument"]["Statement"]
        assert set(allow) == {"Effect", "Action", "Resource"}
        assert allow["Effect"] == "Allow" and allow["Action"] == "execute-api:Invoke"
        condition, requester, peer = allow["Resource"]["If"]
        assert condition == "IsRequester"
        assert requester == [{"Sub": path + word} for word in ("prepare", "execute", "status")]
        assert peer == [{"Sub": path + word} for word in ("approve", "status")]


@pytest.mark.parametrize("verb", ["prepare", "approve", "execute", "status"])
def test_operator_rejects_proxy_delegation_and_other_tiers(service, monkeypatch, verb):
    store, sts, client = service
    with pytest.raises(FleetError, match="unsupported_core_route"):
        agent.route("POST", "/v1/manual-requests/" + verb)
    data = {"prepare": PREPARE, "status": LOOKUP}.get(verb, REVIEWED)
    token = relay.CURRENT.set(object())
    try:
        assert handlers.api(operator_event(verb, data), CONTEXT)["statusCode"] == 403
    finally:
        relay.CURRENT.reset(token)
    for tier in ("observer", "integration", "operator", "administrator", "triage"):
        monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", tier)
        assert handlers.api(operator_event(verb, data, tier), CONTEXT)["statusCode"] == 403
    store.get_agent.assert_not_called()
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


@pytest.mark.parametrize(
    "verb,data",
    [
        ("prepare", {**PREPARE, "actor_id": "c" * 64}),
        ("prepare", {**PREPARE, "approver_id": "d" * 64}),
        ("prepare", {**PREPARE, "access_key_id": "AKIA" + "Z" * 16}),
        ("prepare", {**PREPARE, "user_name": "someone"}),
        ("prepare", {**PREPARE, "operation": "rollback"}),
        ("prepare", {**PREPARE, "operation": "rollback", "original_request_id": "a" * 64}),
        ("prepare", {**PREPARE, "choice": "unknown"}),
        ("prepare", {**PREPARE, "agent_id": "another"}),
        ("approve", {**REVIEWED, "approver_id": "c" * 64}),
        ("approve", LOOKUP),
        ("execute", command()),
        ("execute", {**REVIEWED, "review_digest": "other"}),
        ("status", REVIEWED),
    ],
)
def test_operator_rejects_asserted_identity_or_target(service, verb, data):
    _, sts, client = service
    assert handlers.api(operator_event(verb, data), CONTEXT)["statusCode"] == 400
    sts.assume_role.assert_not_called()
    client.open.assert_not_called()


@pytest.mark.parametrize("operation", ["execute", "rollback"])
def test_operator_pins_requester_and_peer_independently(service, operation):
    store, sts, client = service
    original = None if operation == "execute" else "b" * 64
    data = {**PREPARE, "operation": operation, "original_request_id": original}
    peer = "AROA" + "B" * 17
    for verb, payload, caller, state in (
        ("prepare", data, ROLE, "awaiting_approval"),
        ("status", LOOKUP, peer, "awaiting_approval"),
        ("approve", REVIEWED, peer, "ready"),
        ("execute", REVIEWED, ROLE, "succeeded"),
        ("status", LOOKUP, ROLE, "succeeded"),
    ):
        item = operator_event(verb, payload)
        item["requestContext"]["identity"]["caller"] = caller + ":session"
        expected = {
            **REVIEW,
            **data,
            "state": state,
            "verified": state == "succeeded",
            "reversible": state == "succeeded" and operation == "execute",
        }
        client.open.return_value = response(expected)
        result = handlers.api(item, CONTEXT)
        assert result["statusCode"] == 200
        assert json.loads(result["body"]) == expected
        grant = sts.assume_role.call_args.kwargs
        assert grant["RoleArn"] == f"arn:aws:iam::{FLEET}:role/ocdr-fleet-operator-{caller}"
        assert grant["ExternalId"] == (
            f"ocdr-operator-v1:{caller}:{BASE['workspace_id']}:test123456:dev:"
            "app:3:111122223333:core123456:us-east-2:prod"
        )
        sent = client.open.call_args.args[0]
        assert sent.full_url == URL + "/management/responder/v1/manual-requests/" + verb
        assert (
            sent.get_method() == "POST" and "Credential=synthetic/" in sent.headers["Authorization"]
        )
        assert json.loads(sent.data) == payload
    assert client.open.call_count == 5
    store.credentials.assert_not_called()
    store.enqueue.assert_not_called()


def test_operator_fails_closed_on_revocation_and_lost_ack(service):
    store, sts, client = service
    item = operator_event("execute", REVIEWED)
    store.get_agent.side_effect = [{**RECORD, "enabled": False}]
    assert handlers.api(item, CONTEXT)["statusCode"] == 409
    sts.assume_role.assert_not_called()
    store.get_agent.side_effect = [RECORD, {**RECORD, "rev": 4}]
    assert handlers.api(item, CONTEXT)["statusCode"] == 409
    client.open.assert_not_called()
    store.get_agent.side_effect = None
    client.open.side_effect = [TimeoutError("private"), response({**REVIEW, "state": "pending"})]
    result = handlers.api(item, CONTEXT)
    assert result["statusCode"] == 502 and "private" not in result["body"]
    status = handlers.api(operator_event("status", LOOKUP), CONTEXT)
    assert json.loads(status["body"])["state"] == "pending"
    assert [call.args[0].full_url.rsplit("/", 1)[-1] for call in client.open.call_args_list] == [
        "execute",
        "status",
    ]


@pytest.mark.parametrize(
    "patch",
    [
        {"request_id": "f" * 64},
        {"review_digest": "d" * 64},
        {"workspace_id": "0" * 64},
        {"access_key_id": "secret"},
        {"state": "succeeded"},
        {"verified": True},
        {"state": "unknown", "reversible": True},
        {"key_suffix": "ABC"},
        {"require_peer": 1},
    ],
)
def test_operator_receipts_are_strict_and_redacted(service, patch):
    _, _, client = service
    client.open.return_value = response({**REVIEW, **patch})
    result = handlers.api(operator_event("execute", REVIEWED), CONTEXT)
    assert result["statusCode"] == 502 and "secret" not in result["body"]


def test_operator_schema_matches_routes_and_closed_request_shapes():
    doc = yaml.safe_load((ROOT / "openapi.yml").read_text())
    path = "/management/responder/v1/agents/{agent_id}/manual-requests/{operation}"
    [verb] = doc["paths"][path]
    assert verb == "post"
    _, op = doc["paths"][path][verb]["parameters"]
    assert op["schema"]["enum"] == list(relay.REQUEST_OPERATIONS)
    for name, example in (
        ("ManualRequestPrepare", PREPARE),
        ("ManualRequestDecision", REVIEWED),
        ("ManualResponseLookup", LOOKUP),
        ("ManualRequestReceipt", REVIEW),
    ):
        schema = doc["components"]["schemas"][name]
        assert set(schema["required"]) == set(schema["properties"]) == set(example)
        assert schema["additionalProperties"] is False


def test_operator_denied_grant_never_falls_back_to_trusted_workspace(service):
    store, sts, client = service
    sts.assume_role.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "private"}}, "AssumeRole"
    )
    result = handlers.api(operator_event("approve", REVIEWED), CONTEXT)
    assert result["statusCode"] == 403 and "private" not in result["body"]
    sts.assume_role.assert_called_once()
    assert sts.assume_role.call_args.kwargs["RoleArn"].endswith("/ocdr-fleet-operator-" + ROLE)
    store.credentials.assert_not_called()
    client.open.assert_not_called()


def test_operator_does_not_claim_success_after_revision_changed(service):
    store, _, client = service
    store.get_agent.side_effect = [RECORD, RECORD, {**RECORD, "rev": 4}]
    client.open.return_value = response(
        {**REVIEW, "require_peer": False, "state": "succeeded", "verified": True}
    )
    result = handlers.api(operator_event("execute", REVIEWED), CONTEXT)
    assert result["statusCode"] == 502
    assert json.loads(result["body"])["error_code"] == "manual_result_unconfirmed"
    client.open.assert_called_once()
