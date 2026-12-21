# Manual responses and rollback

A workspace can request that Core disable one IAM user's long-term access key
identified by a detection. The responder must choose the key created by the
event or the key used to perform the action. A separate rollback request can
reactivate the same key after a verified disablement. Reactivating a compromised
key restores its access. Review the reason and the current risk first.

Fleet relays a command to one registered Core. Core checks the evidence and
authorization, owns the request record and verifies the IAM result. The
Control Plane's Fleet observer remains read-only. An older saved request
does not become executable when a grant is added.

## Configure one workspace and Core

1. Upgrade Fleet and Core to versions supporting manual responses. Check the
   Core's enabled IAM registration using an authorized Fleet management
   `GET /v1/agents/{agent_id}`. Record the exact `agent.rev` and confirm the
   account, Region, stage and regional API Gateway URL with the Core owner.
   Custom endpoints and legacy API keys are unsupported. Leave generic
   `allow_writes` and `write_access` settings unchanged.
2. Obtain the dedicated responder bootstrap role ARN, responder external ID
   and workspace binding from the Control Plane administrator. Keep observer
   credentials separate. Review [the grant template](../infra/manual-response-grant.yml)
   with the Fleet owner and deploy it as a separate CloudFormation stack in
   the Fleet account and Region with `CAPABILITY_NAMED_IAM`.

   | Parameter | Value |
   | --- | --- |
   | `ResponderBootstrapRoleArn`, `ResponderExternalId`, `WorkspaceId` | The three responder values from step 2. The workspace binding is 64 lowercase hexadecimal characters. |
   | `FleetApiId`, `FleetStage` | Fleet stack output `FleetManagerApiId` and the API stage |
   | `FleetResponderLambdaRoleArn` | Fleet stack output `ManagementResponderRoleArn` |
   | `AgentId`, `RegistrationRevision` | The selected registration's `agent_id` and `rev` |
   | `CoreAccountId`, `CoreRegion`, `CoreStage`, `CoreApiId` | Registered Core account and values from `https://{CoreApiId}.execute-api.{CoreRegion}.amazonaws.com/{CoreStage}` |

3. Give the Core owner the stack outputs `FleetManualResponseRoleArn` and
   `FleetManualResponsePrincipal`. Add the ARN to the Core build's
   `managementPrincipalArns`, preserving existing entries. Configure the Core
   stack with `ManualResponsePrincipal` equal to the principal output,
   `ManualResponseWorkspaceId` equal to `WorkspaceId`, and
   `ManualResponseAgentId` equal to `AgentId`. Core uses the role's unique ID
   (`FleetManualResponseRoleId`) to check the principal.
4. Review the Core execution role and current automated responses with the
   Core owner. Set `ManualResponseEnabled` to `true` only when authorized.
   `ManualResponseRequirePeer` defaults to `true`. Keep it enabled unless
   direct execution is explicitly approved. A dry-run Core cannot execute.
   Changing `DREDGE_DRY_RUN` may affect automated responses and requires a
   separate review.
5. Give the Control Plane administrator the `PlatformResponderRoleArn`
   output. Authorize the dedicated responder bootstrap role to assume that
   exact role using the responder external ID and bind it to this agent.
   Check `capabilities` before enabling the workflow. No live IAM change
   is needed to check capabilities.

The grant pins the Fleet API, caller role ID, workspace, agent revision and
Core endpoint. The two new roles can invoke only the four POST routes on their
respective APIs. Updating an agent registration changes its revision and
requires review of the grant, even if the account stays the same. If a role
is recreated, recheck both trusts and the Core principal binding.

## Request lifecycle

Sign each POST with AWS SigV4 using the dedicated platform responder role.
Use the Fleet stage URL followed by
`/management/responder/v1/agents/{agent_id}/manual-responses/{operation}`.
The [API contract](../openapi.yml) specifies the exact body and response fields.

| Operation | What to do |
| --- | --- |
| `capabilities` | Check the workspace and Core binding and whether Core requires peer approval. |
| `execute` | Submit a newly authorized request for one detection and one key, with its original actor and any distinct approver. Commands expire within five minutes. |
| `status` | Use the same request ID to check a result. A timeout, missing receipt, pending or unknown result requires reconciliation. Never send another command to check a result. |
| `rollback` | Check that the original result is verified and reversible. Review the same target, obtain any required approval, then use a new request ID and include the original request ID. Check the rollback's own status. |

Treat only a matching `succeeded` result with `verified: true` as success.
A successful HTTP response alone does not confirm the IAM change. If the grant
or registration changes mid-request, reconcile with the Core owner before
another action. Keep raw commands, keys and credentials out of logs and support
tickets. Revoke the responder grant when access is no longer needed. Revocation
does not undo completed actions.
