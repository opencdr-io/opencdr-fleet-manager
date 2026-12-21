"""Build an isolated Fleet reporting stack from approved, immutable StackSet receipts."""

import json
import re
from pathlib import Path

_COLLECTOR = Path(__file__).resolve().parents[1] / "src/opencdr_fleet/stackset_collector.py"
_KEY = "fleet/stacksets.json"
_ACCOUNT = r"[0-9]{12}"
_REGION = r"[a-z]{2,5}(?:-[a-z0-9]+)+-[1-9][0-9]{0,2}"
_ROLE = re.compile(rf"arn:aws:iam::({_ACCOUNT}):role/(?:[\w+=,.@-]+/)*[\w+=,.@-]{{1,64}}", re.ASCII)
_STACK = re.compile(
    rf"arn:aws:cloudformation:({_REGION}):({_ACCOUNT}):stackset/"
    r"[A-Za-z][A-Za-z0-9-]{0,127}:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
)


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _validate(manifest, bootstrap, observer):
    if not isinstance(manifest, dict) or manifest.keys() != {"deployment", "sets"}:
        raise ValueError("Expected a Fleet deployment and its StackSet list")
    owner, sets = manifest["deployment"], manifest["sets"]
    if not (
        isinstance(owner, dict)
        and owner.keys() == {"account_id", "home_region", "stage"}
        and _matches(_ACCOUNT, owner["account_id"])
        and _matches(_REGION, owner["home_region"])
        and len(owner["home_region"]) <= 32
        and _matches(r"[a-z][a-z0-9-]{0,31}", owner["stage"])
        and isinstance(sets, list)
        and 1 <= len(sets) <= 50
    ):
        raise ValueError("Invalid Fleet owner or number of StackSets")
    if not (
        _matches(_ROLE, bootstrap)
        and _matches(_ROLE, observer)
        and observer.split(":")[4] == owner["account_id"]
        and bootstrap != observer
        and max(len(bootstrap), len(observer)) <= 600
    ):
        raise ValueError("Expected distinct bootstrap and Fleet observer role ARNs")
    administrators, targets, arns = set(), set(), []
    for spec in sets:
        if not isinstance(spec, dict) or spec.keys() - {"stage"} != {
            "arn",
            "accounts",
            "region",
            "version",
            "release_sha256",
            "template_sha256",
        }:
            raise ValueError("Unexpected StackSet fields")
        if "stage" in spec and (
            spec["stage"] == owner["stage"] or not _matches(r"[a-z][a-z0-9-]{0,31}", spec["stage"])
        ):
            raise ValueError("Invalid alternate Core stage")
        arn, region = spec["arn"], spec["region"]
        if not (
            _matches(_STACK, arn)
            and len(arn) <= 256
            and len(arn.split(":")[3]) <= 32
            and arn not in arns
            and _matches(_REGION, region)
            and len(region) <= 32
            and _matches(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", spec["version"])
            and all(
                _matches(r"[a-f0-9]{64}", spec[k]) for k in ("release_sha256", "template_sha256")
            )
            and isinstance(spec["accounts"], list)
            and spec["accounts"]
        ):
            raise ValueError("Invalid StackSet identifier, target or release")
        arns.append(arn)
        administrators.add(arn.split(":")[4])
        for account in spec["accounts"]:
            if (
                not _matches(_ACCOUNT, account)
                or (account, region) in targets
                or len(targets) >= 1000
            ):
                raise ValueError("Invalid or overlapping StackSet targets")
            targets.add((account, region))
    if len(administrators) != 1:
        raise ValueError("Expected a single StackSet administration account")
    return arns, "SELF" if owner["account_id"] in administrators else "DELEGATED_ADMIN"


def _role(trust, name, statements):
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", **trust}],
            },
            "Policies": [
                {
                    "PolicyName": name,
                    "PolicyDocument": {"Version": "2012-10-17", "Statement": statements},
                }
            ],
        },
    }


def _schedule(resources, name, expression, payload):
    resources[name] = {
        "Type": "AWS::Events::Rule",
        "Properties": {
            "ScheduleExpression": expression,
            "State": "ENABLED",
            "Targets": [
                {
                    "Id": "Collector",
                    "Arn": {"Fn::GetAtt": ["Collector", "Arn"]},
                    "Input": json.dumps(payload, separators=(",", ":")),
                    "RetryPolicy": {"MaximumEventAgeInSeconds": 120, "MaximumRetryAttempts": 0},
                }
            ],
        },
    }
    resources[name + "Permission"] = {
        "Type": "AWS::Lambda::Permission",
        "Properties": {
            "Action": "lambda:InvokeFunction",
            "FunctionName": {"Ref": "Collector"},
            "Principal": "events.amazonaws.com",
            "SourceArn": {"Fn::GetAtt": [name, "Arn"]},
        },
    }


def build(manifest, bootstrap_arn, observer_arn, drift_enabled=False):
    """Return a CloudFormation template. Pass ExternalId separately at deployment."""
    if not isinstance(drift_enabled, bool):
        raise ValueError("drift_enabled must be a boolean")
    arns, call_as = _validate(manifest, bootstrap_arn, observer_arn)
    owner = manifest["deployment"]
    config = {
        "MANIFEST_JSON": json.dumps(manifest, separators=(",", ":"), sort_keys=True),
        "OBJECT_KEY": _KEY,
        "CALL_AS": call_as,
        "DRIFT_ENABLED": "true" if drift_enabled else "false",
    }
    # Reserve space for the generated bucket name and the Lambda environment encoding.
    if len(json.dumps({**config, "BUCKET_NAME": "x" * 63}).encode()) > 4096:
        raise ValueError("Manifest exceeds the Lambda environment limit")

    bucket_arn = {"Fn::GetAtt": ["ReportBucket", "Arn"]}
    report_arn = {"Fn::Join": ["/", [bucket_arn, _KEY]]}
    # These actions authorize on the StackSet ARN, including the management
    # account in delegated mode. None requires a stackset-target or type grant.
    actions = ["cloudformation:DescribeStackSet", "cloudformation:ListStackInstances"]
    if drift_enabled:
        actions.extend(
            ["cloudformation:ListStackSetOperations", "cloudformation:DetectStackSetDrift"]
        )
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
    resources = {
        "ReportBucket": {
            "Type": "AWS::S3::Bucket",
            "DeletionPolicy": "Retain",
            "UpdateReplacePolicy": "Retain",
            "Properties": {
                "BucketEncryption": {
                    "ServerSideEncryptionConfiguration": [
                        {"ServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                    ]
                },
                "OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "BlockPublicPolicy": True,
                    "IgnorePublicAcls": True,
                    "RestrictPublicBuckets": True,
                },
                "VersioningConfiguration": {"Status": "Enabled"},
                "LifecycleConfiguration": {
                    "Rules": [
                        {
                            "Id": "ExpireOldReports",
                            "Status": "Enabled",
                            "NoncurrentVersionExpiration": {"NoncurrentDays": 7},
                        }
                    ]
                },
            },
        },
        "ReportBucketPolicy": {
            "Type": "AWS::S3::BucketPolicy",
            "Properties": {
                "Bucket": {"Ref": "ReportBucket"},
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "DenyNonTLS",
                            "Effect": "Deny",
                            "Principal": {"AWS": "*"},
                            "Action": "s3:*",
                            "Resource": [bucket_arn, {"Fn::Join": ["/", [bucket_arn, "*"]]}],
                            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                        }
                    ],
                },
            },
        },
        "ReaderRole": _role(
            {
                "Principal": {"AWS": bootstrap_arn},
                "Condition": {"StringEquals": {"sts:ExternalId": {"Ref": "ExternalId"}}},
            },
            "ReadReport",
            [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": report_arn}],
        ),
        "CollectorLogs": {
            "Type": "AWS::Logs::LogGroup",
            "Properties": {"RetentionInDays": 7},
        },
        "CollectorRole": _role(
            {"Principal": {"Service": "lambda.amazonaws.com"}},
            "CollectReports",
            [
                {"Effect": "Allow", "Action": actions, "Resource": arns},
                *delegated_lookup,
                {"Effect": "Allow", "Action": "s3:PutObject", "Resource": report_arn},
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": {"Fn::GetAtt": ["CollectorLogs", "Arn"]},
                },
            ],
        ),
        "Collector": {
            "Type": "AWS::Lambda::Function",
            "DependsOn": "ReportBucketPolicy",
            "Properties": {
                "Code": {"ZipFile": _COLLECTOR.read_text(encoding="utf-8")},
                "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["CollectorRole", "Arn"]},
                "Runtime": "python3.13",
                "Timeout": 120,
                "Environment": {"Variables": {**config, "BUCKET_NAME": {"Ref": "ReportBucket"}}},
                "LoggingConfig": {
                    "LogGroup": {"Ref": "CollectorLogs"},
                    "LogFormat": "JSON",
                    "SystemLogLevel": "WARN",
                    "ApplicationLogLevel": "ERROR",
                },
            },
        },
        "CollectorDelivery": {
            "Type": "AWS::Lambda::EventInvokeConfig",
            "Properties": {
                "FunctionName": {"Ref": "Collector"},
                "Qualifier": "$LATEST",
                "MaximumEventAgeInSeconds": 120,
                "MaximumRetryAttempts": 0,
            },
        },
    }
    # Offset inventory ticks from the daily UTC drift check.
    _schedule(resources, "Inventory", "cron(2/5 * * * ? *)", {})
    if drift_enabled:
        _schedule(resources, "Drift", "cron(10 3 * * ? *)", {"action": "drift"})
    outputs = {
        "ReaderRoleArn": {"Value": {"Fn::GetAtt": ["ReaderRole", "Arn"]}},
        "BucketName": {"Value": {"Ref": "ReportBucket"}},
        "CollectorName": {"Value": {"Ref": "Collector"}},
        "FleetObserverArn": {"Value": observer_arn},
    }
    for resource in (*resources.values(), *outputs.values()):
        resource["Condition"] = "IsFleetHost"
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Description": "Read scoped OpenCDR StackSet reports for one Fleet workspace.",
        "Parameters": {
            "ExternalId": {
                "Type": "String",
                "NoEcho": True,
                "AllowedPattern": "^opencdr-v1-[0-9a-f]{64}$",
            }
        },
        "Conditions": {
            "IsFleetHost": {
                "Fn::And": [
                    {"Fn::Equals": [{"Ref": "AWS::AccountId"}, owner["account_id"]]},
                    {"Fn::Equals": [{"Ref": "AWS::Region"}, owner["home_region"]]},
                ]
            }
        },
        "Resources": resources,
        "Outputs": outputs,
    }
    if len(json.dumps(template).encode()) > 51200:
        raise ValueError("Template exceeds the direct CloudFormation size limit")
    return template


def installer_blueprint():
    """Export the portable CloudFormation artifact included in ocdr wheels.

    The installer supplies the approved StackSets and workspace-specific bucket.
    An existing same-account observer reads only the object for its workspace.
    This avoids provisioning another platform credential for each new Fleet.
    """
    fixture = {
        "deployment": {"account_id": "111111111111", "home_region": "us-east-1", "stage": "prod"},
        "sets": [
            {
                "arn": (
                    "arn:aws:cloudformation:us-east-1:222222222222:stackset/"
                    "Placeholder:00000000-0000-4000-a000-000000000000"
                ),
                "accounts": ["333333333333"],
                "region": "us-east-1",
                "version": "0",
                "release_sha256": "0" * 64,
                "template_sha256": "0" * 64,
            }
        ],
    }
    result = build(
        fixture,
        "arn:aws:iam::444444444444:role/Bootstrap",
        "arn:aws:iam::111111111111:role/Observer",
        # The portable blueprint must still recognize older, approved reporting stacks.
        # ocdr strips the drift rule, its invocation permission and IAM grant by default.
        drift_enabled=True,
    )
    del result["Parameters"]
    result["Conditions"]["IsFleetHost"]["Fn::And"][0]["Fn::Equals"][1] = "@account"
    result["Conditions"]["IsFleetHost"]["Fn::And"][1]["Fn::Equals"][1] = "@region"
    resources = result["Resources"]
    del resources["ReaderRole"], result["Outputs"]["ReaderRoleArn"]
    result["Outputs"]["FleetObserverArn"]["Value"] = "@observer"
    resources["ReportBucket"]["Properties"]["BucketName"] = "@bucket"
    grants = resources["CollectorRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    grants[0]["Resource"] = "@stacksets"
    resources["ReportBucketPolicy"]["Properties"]["PolicyDocument"]["Statement"].append(
        {
            "Sid": "WorkspaceReportReader",
            "Effect": "Allow",
            "Principal": {"AWS": "@observer"},
            "Action": "s3:GetObject",
            "Resource": grants[2]["Resource"],
        }
    )
    env = resources["Collector"]["Properties"]["Environment"]["Variables"]
    # The installer binds a reviewed constant to the packaged source. A large
    # organization can exceed Lambda's 4 KiB environment well before 50 sets.
    del env["MANIFEST_JSON"]
    env.update(CALL_AS="@caller", DRIFT_ENABLED="@drift")
    code = resources["Collector"]["Properties"]["Code"]
    marker = 'os.environ["MANIFEST_JSON"]'
    if code["ZipFile"].count(marker) != 1 or "from __future__" in code["ZipFile"]:
        raise ValueError("Unexpected collector configuration")
    code["ZipFile"] = code["ZipFile"].replace(marker, "_OCDR_MANIFEST_JSON")
    return result
