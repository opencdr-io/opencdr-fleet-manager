"""Single-agent manual responses. Only an explicit per-registration grant can relay them."""

from __future__ import annotations

import json
import os
import re
import time
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials
from botocore.exceptions import BotoCoreError, ClientError

from ._contracts.case_contract import iam_principal
from ._contracts.delegation import CURRENT
from .agent import NoRedirect
from .models import FleetError, agent_id, json_text

OPERATIONS = ("capabilities", "execute", "status", "rollback")
BASE = {"version", "workspace_id", "agent_id", "account_id", "region", "stage"}
COMMAND = {
    "request_id",
    "original_request_id",
    "detection_id",
    "choice",
    "access_key_id",
    "user_name",
    "actor_id",
    "approver_id",
    "expires_at",
}
RECEIPT = {"request_id", "operation", "state", "verified", "reversible"}
HEX = r"[0-9a-f]{64}"
MAX_BYTES = 4096


def _matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _strict_object(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("duplicate field")
    return dict(pairs)


def _payload(event, name, operation):
    raw = event.get("body")
    if (
        event.get("queryStringParameters")
        or event.get("multiValueQueryStringParameters")
        or event.get("isBase64Encoded")
        or not isinstance(raw, str)
        or len(raw) > MAX_BYTES
    ):
        raise FleetError("invalid_manual_request")
    try:
        data = json.loads(raw, object_pairs_hook=_strict_object)
    except (ValueError, RecursionError):
        raise FleetError("invalid_manual_request") from None
    fields = BASE
    if operation == "status":
        fields = BASE | {"request_id"}
    elif operation in ("execute", "rollback"):
        fields = BASE | COMMAND
    if (
        not isinstance(data, dict)
        or set(data) != fields
        or type(data["version"]) is not int
        or data["version"] != 1
        or not _matches(data["workspace_id"], HEX)
        or data["agent_id"] != name
        or not _matches(data["account_id"], r"[0-9]{12}")
        or not _matches(data["region"], r"[a-z]{2}-[a-z]+-[0-9]")
        or not _matches(data["stage"], r"[A-Za-z0-9_-]{1,128}")
        or (operation != "capabilities" and not _matches(data["request_id"], HEX))
    ):
        raise FleetError("invalid_manual_request")
    if operation in ("execute", "rollback"):
        original, peer = data["original_request_id"], data["approver_id"]
        if (
            not _matches(data["detection_id"], r"[!-~]{1,512}")
            or data["choice"] not in ("created-key", "actor-key")
            or not _matches(data["access_key_id"], r"AKIA[A-Z0-9]{16}")
            or not _matches(data["user_name"], r"[a-zA-Z0-9_+=,.@-]{1,64}")
            or not _matches(data["actor_id"], HEX)
            or (peer is not None and (not _matches(peer, HEX) or peer == data["actor_id"]))
            or (operation == "execute" and original is not None)
            or (operation == "rollback" and not _matches(original, HEX))
            or original == data["request_id"]
            or type(data["expires_at"]) is not int
            or not time.time() < data["expires_at"] <= int(time.time()) + 300
        ):
            raise FleetError("invalid_manual_command")
    return data


def _grant(event, data, record):
    """Derive the exact STS audience in infra/manual-response-grant.yml. No caller role input."""
    context = event.get("requestContext") or {}
    principal = iam_principal(context.get("identity") or {})
    account = os.environ["SECURITY_ACCOUNT_ID"]
    api_id = context.get("apiId")
    stage = os.environ["FLEET_STAGE"]
    if (
        not _matches(principal, rf"aws:{account}:AROA[A-Z0-9]+")
        or not _matches(api_id, r"[a-z0-9]{10}")
        or context.get("accountId") != account
        or context.get("stage") != stage
        or not _matches(stage, r"[A-Za-z0-9_-]{1,128}")
    ):
        raise FleetError("manual_grant_required", 403)
    role_id = principal.split(":")[-1]
    if (
        record.get("enabled") is not True
        or record.get("auth_mode") != "iam"
        or any(
            data[key] != record.get(key) for key in ("agent_id", "account_id", "region", "stage")
        )
        or not _matches(str(record.get("rev")), r"[1-9][0-9]{0,18}")
    ):
        raise FleetError("manual_registration_changed", 409)
    url = record.get("api_url")
    expected = (
        r"https://([a-z0-9]{10})\.execute-api\."
        + re.escape(data["region"])
        + r"\.amazonaws\.com/"
        + re.escape(data["stage"])
    )
    match = isinstance(url, str) and re.fullmatch(expected, url)
    if not match:
        raise FleetError("invalid_manual_endpoint", 409)
    audience = ":".join(
        (
            "ocdr-v1",
            role_id,
            data["workspace_id"],
            api_id,
            stage,
            data["agent_id"],
            str(record["rev"]),
            data["account_id"],
            match[1],
            data["region"],
            data["stage"],
        )
    )
    return f"arn:aws:iam::{account}:role/ocdr-fleet-response-{role_id}", audience


def _assume(role, audience):
    # Trust on this separately provisioned role checks the exact Fleet Lambda principal
    # and binds the API caller's immutable role ID to one workspace and Core revision.
    try:
        sts = boto3.client(
            "sts",
            config=Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1}),
        )
        result = sts.assume_role(
            RoleArn=role, ExternalId=audience, RoleSessionName="fleet-manual", DurationSeconds=900
        )["Credentials"]
        return Credentials(result["AccessKeyId"], result["SecretAccessKey"], result["SessionToken"])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in ("AccessDenied", "NoSuchEntity"):
            raise FleetError("manual_grant_required", 403) from None
        raise FleetError("manual_grant_unavailable", 503) from None
    except BotoCoreError:
        raise FleetError("manual_grant_unavailable", 503) from None


def _post(record, credentials, operation, data):
    url = record["api_url"] + "/management/responder/v1/manual-responses/" + operation
    raw = json_text(data).encode()
    signed = AWSRequest(
        method="POST", url=url, data=raw, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(credentials, "execute-api", record["region"]).add_auth(signed)
    request = Request(url, data=raw, headers=dict(signed.headers), method="POST")
    timeout = 4 if operation == "capabilities" else 12
    try:
        # One bounded attempt. A lost write response must be reconciled with status.
        with build_opener(NoRedirect()).open(request, timeout=timeout) as result:
            if result.code != 200:
                raise FleetError("manual_result_unconfirmed", 502)
            payload = result.read(MAX_BYTES + 1)
            if len(payload) > MAX_BYTES:
                raise FleetError("invalid_manual_receipt", 502)
            return json.loads(payload, object_pairs_hook=_strict_object)
    except HTTPError as exc:
        exc.close()
        if exc.code in (400, 403, 404, 409, 422, 428):
            raise FleetError("manual_core_rejected", exc.code) from None
        raise FleetError("manual_result_unconfirmed", 502) from None
    except (URLError, HTTPException, TimeoutError, OSError, ValueError, RecursionError):
        raise FleetError("manual_result_unconfirmed", 502) from None


def _receipt(data, operation, value):
    error = FleetError("invalid_manual_receipt", 502)
    if (
        not isinstance(value, dict)
        or type(value.get("version")) is not int
        or any(value.get(key) != data[key] for key in BASE)
    ):
        raise error
    if operation == "capabilities":
        if (
            type(value.get("require_peer")) is not bool
            or set(value) != BASE | {"operations", "require_peer"}
            or value["operations"] != ["disable-access-key", "rollback"]
        ):
            raise error
    elif (
        set(value) != BASE | RECEIPT
        or value["request_id"] != data["request_id"]
        or value["operation"] not in ("execute", "rollback")
        or (operation != "status" and value["operation"] != operation)
        or value["state"] not in ("succeeded", "failed", "unknown", "pending")
        or value["verified"] is not (value["state"] == "succeeded")
        or type(value["reversible"]) is not bool
        or (value["reversible"] and (not value["verified"] or value["operation"] != "execute"))
    ):
        raise error
    return value


def handle(store, event, name, operation):
    if (
        os.getenv("FLEET_MANAGEMENT_ACCESS") != "responder"
        or CURRENT.get() is not None
        or event.get("httpMethod") != "POST"
        or operation not in OPERATIONS
    ):
        raise FleetError("manual_responder_only", 403)
    data = _payload(event, agent_id(name), operation)
    record = store.get_agent(name)
    grant = _grant(event, data, record)
    credentials = _assume(*grant)
    if operation in ("execute", "rollback"):
        identity = {key: data[key] for key in BASE}
        capabilities = _receipt(
            identity, "capabilities", _post(record, credentials, "capabilities", identity)
        )
        if capabilities["require_peer"] and not data["approver_id"]:
            raise FleetError("manual_peer_required", 403)
    # Use strongly consistent registry reads before acting and before reporting.
    if _grant(event, data, store.get_agent(name)) != grant:
        raise FleetError("manual_registration_changed", 409)
    if "expires_at" in data and data["expires_at"] <= time.time():
        raise FleetError("manual_command_expired", 409)
    result = _receipt(data, operation, _post(record, credentials, operation, data))
    try:
        current = _grant(event, data, store.get_agent(name))
    except (FleetError, ClientError, BotoCoreError):
        raise FleetError("manual_result_unconfirmed", 502) from None
    if current != grant:
        raise FleetError("manual_result_unconfirmed", 502)
    return 200, result
