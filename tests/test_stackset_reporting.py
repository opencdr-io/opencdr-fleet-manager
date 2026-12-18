"""Offline contracts for the isolated StackSet reporting stack."""

import json
from pathlib import Path

import pytest

from infra.stackset_reporting import build

HOST = "111111111111"
ADMIN = "222222222222"
BOOTSTRAP = "arn:aws:iam::333333333333:role/platform/Bootstrap"
OBSERVER = f"arn:aws:iam::{HOST}:role/FleetObserver"
KEY = "fleet/stacksets.json"
BUCKET = {"Fn::GetAtt": ["ReportBucket", "Arn"]}
OBJECT = {"Fn::Join": ["/", [BUCKET, KEY]]}


def _manifest(admin=ADMIN):
    return {
        "deployment": {"account_id": HOST, "home_region": "us-east-1", "stage": "test"},
        "sets": [
            {
                "arn": f"arn:aws:cloudformation:us-east-1:{admin}:stackset/"
                f"Fixture{i}:00000000-0000-4000-8000-{i:012}",
                "accounts": [f"{400000000000 + i:012}"],
                "region": "us-west-2",
                "version": "1.2.3",
                "release_sha256": "a" * 64,
                "template_sha256": "b" * 64,
            }
            for i in range(3)
        ],
    }


def _grants(resources, role_name):
    role = resources[role_name]["Properties"]
    assert set(role) == {"AssumeRolePolicyDocument", "Policies"}
    (policy,) = role["Policies"]
    return policy["PolicyDocument"]["Statement"]


@pytest.mark.parametrize("admin", [HOST, ADMIN])
def test_reporting_defaults_to_inventory_without_drift_permissions(admin):
    resources = build(_manifest(admin), BOOTSTRAP, OBSERVER)["Resources"]
    assert {"Drift", "DriftPermission"}.isdisjoint(resources)
    assert resources["Inventory"]["Properties"]["State"] == "ENABLED"
    env = resources["Collector"]["Properties"]["Environment"]["Variables"]
    assert env["DRIFT_ENABLED"] == "false"
    assert _grants(resources, "CollectorRole")[0]["Action"] == [
        "cloudformation:DescribeStackSet",
        "cloudformation:ListStackInstances",
    ]


def test_one_reader_and_one_private_object():
    stack = build(_manifest(), BOOTSTRAP, OBSERVER)
    resources = stack["Resources"]
    assert stack["Parameters"] == {
        "ExternalId": {
            "Type": "String",
            "NoEcho": True,
            "AllowedPattern": "^opencdr-v1-[0-9a-f]{64}$",
        }
    }
    assert stack["Conditions"] == {
        "IsFleetHost": {
            "Fn::And": [
                {"Fn::Equals": [{"Ref": "AWS::AccountId"}, HOST]},
                {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-1"]},
            ]
        }
    }
    assert all(
        v["Condition"] == "IsFleetHost" for v in (*resources.values(), *stack["Outputs"].values())
    )
    assert {name: out["Value"] for name, out in stack["Outputs"].items()} == {
        "ReaderRoleArn": {"Fn::GetAtt": ["ReaderRole", "Arn"]},
        "BucketName": {"Ref": "ReportBucket"},
        "CollectorName": {"Ref": "Collector"},
        "FleetObserverArn": OBSERVER,
    }
    trust = resources["ReaderRole"]["Properties"]["AssumeRolePolicyDocument"]
    assert trust["Statement"] == [
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"AWS": BOOTSTRAP},
            "Condition": {"StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}},
        }
    ]
    assert _grants(resources, "ReaderRole") == [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": OBJECT}
    ]
    bucket = resources["ReportBucket"]["Properties"]
    assert "BucketName" not in bucket and "AccessControl" not in bucket
    assert bucket["VersioningConfiguration"] == {"Status": "Enabled"}
    assert bucket["PublicAccessBlockConfiguration"] == {
        "BlockPublicAcls": True,
        "BlockPublicPolicy": True,
        "IgnorePublicAcls": True,
        "RestrictPublicBuckets": True,
    }
    assert bucket["OwnershipControls"]["Rules"] == [{"ObjectOwnership": "BucketOwnerEnforced"}]
    assert bucket["BucketEncryption"]["ServerSideEncryptionConfiguration"] == [
        {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
    ]
    policy = resources["ReportBucketPolicy"]["Properties"]
    assert policy["Bucket"] == {"Ref": "ReportBucket"}
    (deny,) = policy["PolicyDocument"]["Statement"]
    assert deny["Effect"] == "Deny" and deny["Action"] == "s3:*"
    assert deny["Principal"] == {"AWS": "*"}
    assert deny["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}
    assert deny["Resource"] == [BUCKET, {"Fn::Join": ["/", [BUCKET, "*"]]}]


@pytest.mark.parametrize(
    ("admin", "call_as", "drift"),
    [
        (ADMIN, "DELEGATED_ADMIN", True),
        (ADMIN, "DELEGATED_ADMIN", False),
        (HOST, "SELF", False),
    ],
)
def test_inline_lambda_permissions_and_schedules(admin, call_as, drift):
    manifest = _manifest(admin)
    stack = build(manifest, BOOTSTRAP, OBSERVER, drift)
    assert len(json.dumps(stack).encode()) <= 51200
    resources = stack["Resources"]
    actions = ["cloudformation:DescribeStackSet", "cloudformation:ListStackInstances"]
    schedules = {"Inventory": ("cron(2/5 * * * ? *)", {})}
    if drift:
        actions.extend(
            ["cloudformation:ListStackSetOperations", "cloudformation:DetectStackSetDrift"]
        )
        schedules["Drift"] = ("cron(10 3 * * ? *)", {"action": "drift"})
    assert set(resources) == {
        "ReportBucket",
        "ReportBucketPolicy",
        "CollectorLogs",
        "Collector",
        "CollectorDelivery",
        "ReaderRole",
        "CollectorRole",
        *schedules,
        *(k + "Permission" for k in schedules),
    }
    trust = resources["CollectorRole"]["Properties"]["AssumeRolePolicyDocument"]
    assert trust["Statement"] == [
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"Service": "lambda.amazonaws.com"},
        }
    ]
    delegated_lookup = []
    if call_as == "DELEGATED_ADMIN":
        # StackSets checks the calling account's delegation through Organizations.
        # This list operation has no resource ARN. Reject direct caller requests.
        principal = "member.org.stacksets.cloudformation.amazonaws.com"
        delegated_lookup.append(
            {
                "Effect": "Allow",
                "Action": "organizations:ListDelegatedAdministrators",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:CalledViaLast": "cloudformation.amazonaws.com"},
                    "StringEqualsIfExists": {"organizations:ServicePrincipal": principal},
                },
            }
        )
    assert _grants(resources, "CollectorRole") == [
        {"Effect": "Allow", "Action": actions, "Resource": [s["arn"] for s in manifest["sets"]]},
        *delegated_lookup,
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": OBJECT},
        {
            "Effect": "Allow",
            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": {"Fn::GetAtt": ["CollectorLogs", "Arn"]},
        },
    ]
    function = resources["Collector"]["Properties"]
    assert function["Handler"] == "index.handler" and function["Runtime"] == "python3.13"
    assert function["Timeout"] == 120
    assert "ReservedConcurrentExecutions" not in function
    assert function["Role"] == {"Fn::GetAtt": ["CollectorRole", "Arn"]}
    source = Path(__file__).resolve().parents[1] / "src/opencdr_fleet/stackset_collector.py"
    assert function["Code"] == {"ZipFile": source.read_text(encoding="utf-8")}
    compile(function["Code"]["ZipFile"], "index.py", "exec")
    variables = function["Environment"]["Variables"]
    assert variables == {
        "MANIFEST_JSON": json.dumps(manifest, separators=(",", ":"), sort_keys=True),
        "CALL_AS": call_as,
        "DRIFT_ENABLED": str(drift).lower(),
        "OBJECT_KEY": KEY,
        "BUCKET_NAME": {"Ref": "ReportBucket"},
    }
    assert resources["CollectorDelivery"]["Properties"]["MaximumRetryAttempts"] == 0
    for name, (when, event) in schedules.items():
        rule = resources[name]["Properties"]
        assert rule["ScheduleExpression"] == when and rule["State"] == "ENABLED"
        (target,) = rule["Targets"]
        assert json.loads(target["Input"]) == event
        assert target["Arn"] == {"Fn::GetAtt": ["Collector", "Arn"]}
        assert target["RetryPolicy"]["MaximumRetryAttempts"] == 0
        assert resources[name + "Permission"]["Properties"] == {
            "Action": "lambda:InvokeFunction",
            "FunctionName": {"Ref": "Collector"},
            "Principal": "events.amazonaws.com",
            "SourceArn": {"Fn::GetAtt": [name, "Arn"]},
        }


def test_reject_invalid_bindings_and_unbounded_scopes():
    for bootstrap, observer in [
        (BOOTSTRAP + "*", OBSERVER),
        (BOOTSTRAP, OBSERVER.replace(HOST, ADMIN)),
        (OBSERVER, OBSERVER),
        (BOOTSTRAP, OBSERVER + "?"),
        ("*", OBSERVER),
    ]:
        with pytest.raises(ValueError):
            build(_manifest(), bootstrap, observer)
    with pytest.raises(ValueError):
        build(_manifest(), BOOTSTRAP, OBSERVER, "false")
    for change in [
        {"arn": "*"},
        {"arn": _manifest()["sets"][1]["arn"]},
        {"arn": _manifest(HOST)["sets"][0]["arn"]},
        {"accounts": _manifest()["sets"][2]["accounts"]},
        {"accounts": []},
        {"accounts": [f"{500000000000 + i:012}" for i in range(300)]},
        {"template_sha256": "invalid"},
        {"release_sha256": None},
        {"version": "v1/invalid"},
        {"foreign_field": 1},
    ]:
        manifest = _manifest()
        manifest["sets"][0].update(change)
        with pytest.raises(ValueError):
            build(manifest, BOOTSTRAP, OBSERVER)
    with pytest.raises(ValueError):
        build({**_manifest(), "sets": []}, BOOTSTRAP, OBSERVER)


def test_installer_artifact_uses_existing_observer_only_and_pins_the_report_key():
    from infra.stackset_reporting import installer_blueprint

    artifact = installer_blueprint()
    r = artifact["Resources"]
    assert "ReaderRole" not in r and "Parameters" not in artifact
    assert r["ReportBucket"]["Properties"]["BucketName"] == "@bucket"
    rule = r["ReportBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"][-1]
    assert rule["Principal"] == {"AWS": "@observer"}
    assert rule["Resource"] == OBJECT and rule["Action"] == "s3:GetObject"
    assert _grants(r, "CollectorRole")[0]["Resource"] == "@stacksets"
    assert "Placeholder" not in json.dumps(artifact)
    collector = r["Collector"]["Properties"]
    assert "MANIFEST_JSON" not in collector["Environment"]["Variables"]
    assert collector["Code"]["ZipFile"].count("_OCDR_MANIFEST_JSON") == 1
