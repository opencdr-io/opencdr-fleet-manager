# Access setup

For a hosted workspace, start with [Connect the hosted platform](#connect-the-hosted-platform).
Read [what OpenCDR can access](https://opencdr.io/docs/security/access-and-data/)
before approving AWS changes. The general Fleet API policies below cover
other callers. Keep them separate from the dedicated workspace observer.

Use AWS roles or IAM Identity Center profiles. No IAM user is required. These
permissions are distinct:

1. **Deployment operator:** creates/updates this Serverless stack in the security
   account, including its Lambda roles, API Gateway, DynamoDB, queues, logs and
   schedule. Your existing infrastructure deployment role may need its resource
   naming restrictions expanded to include `opencdr-fleet-manager-*`.
2. **Credential onboarding operator:** manages API Gateway scoped keys/usage-plan
   bindings in each agent account and writes SecureStrings under this fleet's SSM
   prefix in the security account. These permissions stay on the operator's local
   profiles; normal Fleet polling does not assume member-account roles.
3. **API caller:** invokes specified fleet API paths using temporary AWS credentials.
   It needs no DynamoDB access, no SSM GetParameter and no deployment permissions.

Replace `REGION`, `SECURITY_ACCOUNT`, `API_ID` and `STAGE` in the policies below
with deployment outputs. Attach the resulting policy to your workload or operator
role using your organization's existing IAM process.

## Read-only fleet caller

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "execute-api:Invoke",
    "Resource": [
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/GET/v1/*",
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/POST/v1/fleet/read"
    ]
  }]
}
```

This grants the organization's full fleet read surface, including cached lists
and notification metadata. For access to one agent only, grant that agent's
specific paths instead of global inventory, statuses or bulk endpoints.

## Agent operator

Add explicitly authorized mutation paths to the read policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "execute-api:Invoke",
    "Resource": [
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/POST/v1/agents/*/api/*",
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/PUT/v1/agents/*/api/*",
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/DELETE/v1/agents/*/api/*",
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/POST/v1/fleet/invoke",
      "arn:aws:execute-api:REGION:SECURITY_ACCOUNT:API_ID/STAGE/POST/v1/agents/*/refresh"
    ]
  }]
}
```

Core scopes and the registration's `allow_writes` still apply. This includes
potentially destructive rule/list deletes and response rollback; narrow paths
further for your operators. It does not grant registration changes.

## Fleet registry administrator

An administrator additionally needs POST `/v1/agents` and PUT
`/v1/agents/*`, and permission for the credential provisioning process if they
manage credentials. IAM paths do not inspect JSON bodies; do not grant bulk
invoke to a caller expected to control only one member account.

For a hosted Web/MCP application, use its supported workload identity to obtain
short-lived credentials for an invoke-only role. Signing an operational request
does not authorize infrastructure deployment. Do not copy local AWS profiles or
permanent AWS access keys into the browser. Cross-account caller access also
requires the security account's API resource policy to allow the intended caller,
configured through your existing AWS access process. Client connectors are a
separate integration step; this service does not configure Vercel/OIDC for you.

## Connect the hosted platform

### Guided connection with ocdr 0.16.4

Use the workstation with the saved Fleet installation. See the
[workspace connection guide](https://opencdr.io/docs/fleet/connect/) for prerequisites.

1. **Control Plane** — In the intended workspace, open **Fleet → Setup**.
   Copy the Role ARN and the full External ID for that workspace.
2. **Terminal** — Run `ocdr install connect`. Select the saved manager and
   enter the two values. To add another workspace, choose **Connect another
   workspace**. Review the AWS account, Region, stage and observer permissions
   before approving. A new workspace stack can incur AWS charges.
3. **Control Plane** — Once the installer verifies the connection, paste the
   full private `*.fleet.connection.json` into **Paste Fleet connection JSON**
   in the same workspace. Select **Connect Fleet Manager**. Keep the file out
   of chat, logs and tickets. The installation file is for Core setup.

Check the Fleet identity, then the sync result. A successful sync with zero
accounts means the current inventory returned no accounts. Check Core
registration. For a listed account, verify its latest Core report and
[test detection delivery](https://opencdr.io/docs/troubleshoot/no-detections/) separately.

If you see `FLEET-02`, ask the platform administrator to check whether this
workspace can assume the exact observer role using the matching External ID.
Reinstalling Fleet does not fix a missing grant. The observer cannot execute
[response actions](https://opencdr.io/docs/respond/).

### Manual CloudFormation connection

Choose this path when an administrator manages the Fleet stack directly
and its template supports the parameters below. Leave both parameters
blank to omit the role and secret. Skip this procedure after a successful
guided connection.

1. Start a Fleet connection in the hosted platform and copy the platform bootstrap
   role ARN and the external ID it issues for the connection.
2. In your Fleet security account and region, provide those two values as the
   stack's `PlatformBootstrapRoleArn` and `PlatformExternalId` parameters. Use
   the exact ARN and external ID shown by the platform.
3. Open the stack output named `PlatformConnectionSecretArn`. Retrieve the secret
   in Secrets Manager using your AWS identity and paste the JSON into the hosted
   platform's connection bundle field. Verify the deployment and then sync
   inventory.

### Observer permissions

The role lets the specified bootstrap role use `sts:AssumeRole` with the issued
external ID. The platform bootstrap role also needs permission to assume the
resulting customer role. The role can invoke these routes on this Fleet API and stage:

- `GET /management/observer/v1/status` for Fleet health.
- `GET /management/observer/v1/agents` for registered Core inventory.
- `GET /management/observer/v1/detections` for retained detection summaries and pagination.
- `GET /management/observer/v1/detections/detail` for evidence for one retained detection.
- `GET /management/observer/v1/deployments/stackset` for the customer-published
  deployment report when `StackSetEvidenceObject` is configured.

The role has no operational or AWS infrastructure permissions. Fleet-to-Core
authentication is configured separately.

Only the secret ARN appears in the stack outputs. Treat its contents as private
connection configuration. An authorized operator needs `secretsmanager:GetSecretValue`
on that ARN to retrieve the JSON. The hosted platform receives the bundle and uses
its own AWS workload identity to obtain short-lived credentials.

### Connect StackSet deployment reporting

Use a Fleet release that supports `StackSetEvidenceObject`. Set it to one exact
`bucket/key.json` in the Fleet security account, or leave it blank to disable reporting.
Use a private, versioned S3 bucket and restrict writes to the exact report key for the
customer's GitOps publisher or authorized CLI operator. Use SSE-S3 with this template.
The Fleet observer receives `s3:GetObject` for that object in the Fleet account.

Publish the sanitized `opencdr.stackset-inventory/v1` report generated by OpenCDR
Deploy in this exact envelope. Give `deployment` the account, home Region, and stage
of the Fleet API that will read it.

```sh
jq -n --arg account "$FLEET_ACCOUNT" --arg region "$FLEET_REGION" \
  --arg stage "$FLEET_STAGE" --slurpfile report stackset-report.json \
  '{deployment:{account_id:$account,home_region:$region,stage:$stage},report:$report[0]}' \
  > fleet-stackset-report.json
```

Publish with the protected GitOps publisher or the authorized CLI operator. For the
CLI, set the bucket and key to the two parts of `StackSetEvidenceObject` and publish
the reviewed output using the Fleet security account's report publisher profile.

```sh
aws s3api put-object --profile "$FLEET_PUBLISHER_PROFILE" \
  --bucket "$FLEET_REPORT_BUCKET" --key "$FLEET_REPORT_KEY" \
  --body fleet-stackset-report.json --expected-bucket-owner "$FLEET_ACCOUNT" \
  --content-type application/json --server-side-encryption AES256
```

Keep the source manifest and approval receipt in customer-controlled storage. Refresh
the report after rollout and on the customer's reporting schedule. The reporting
reader preserves the observation time and partial outcomes. Use the customer's AWS
workflow to start drift checks or deploy changes. OpenCDR rejects other deployment
identities, undeclared fields, duplicate targets, and reports over 256 KiB.

### Add the role and bundle to an installed stack

Export the stack's **original** CloudFormation template as JSON. The merge
script adds only the platform-connection parameters, rules, condition, resources
and output to that template:

```sh
python3 scripts/merge_platform_connection.py \
  --template current-fleet-template.json \
  --stage prod \
  --output fleet-template-with-platform-connection.json
```

Use the exact existing API stage in place of the example. When the source template
uses a CloudFormation `Stage` parameter, the new resources reference that same
parameter. Review an update change set that retains existing parameter values,
supplies both new parameters, and acknowledges the IAM capabilities required by
the template. The resource changes should create only the invoke role and the
Secrets Manager secret.

The default `npm run deploy` workflow packages the optional resources with blank
CloudFormation defaults. Its Serverless `--param` inputs are build configuration.
To enable or change the bundle, use a CloudFormation update change set and enter
the two values as stack parameters. For later upgrades of a connected stack, use a
reviewed template containing the connection fragment, keep the current values of
both connection parameters, and confirm CloudFormation will retain the role and
secret. Supply the external ID through the CloudFormation parameter field so it
stays out of the source and packaged artifacts.

## Read-only review visibility

The original-environment P10 candidate supports `read` in an owner review grant. It permits visibility of reviews and groups only within the grant's target IDs and operation scopes, while the grant and delegated identity remain enabled and unexpired. It does not satisfy `mutate`, `approve`, `response`, `policy_admin` or `emergency`, and cannot propose or execute a change.

For a read-only web reviewer, bind only the observer transport and grant the subject `review` delegation plus a scoped owner review grant with `permissions: ["read"]`. Keep the existing issuer, tenant, subject and connection-revision checks. Older runtimes without this permission reject the grant; upgrade through the reviewed release before configuring it. Never substitute a mutation grant just to make a read-only review screen load.
