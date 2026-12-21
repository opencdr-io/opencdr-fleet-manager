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

Use the [IAM operator workflow](#iam-operators) for direct API and MCP access.
The Control Plane uses its own trusted responder grant below.

**Upgrading existing grants.** The caller role path now includes the deployment
and registration revision. Applying the new template to an older stack replaces
the caller and its relay. Schedule this as an access change. Remove the old
binding, review the new role outputs, authorize the new caller and pin the new
relay principal in Core. Prepare a fresh request under the new grant.
These templates accept Fleet and Core stages up to 96 characters each.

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
   `FleetManualResponsePrincipal`. On a cross-account Core set
   `ManualResponseRoleArn` to that role ARN. In the same AWS account leave
   the ARN parameter empty and use the role's identity policy. Keep dedicated
   response roles out of `managementPrincipalArns`. Configure the Core
   stack with `ManualResponsePrincipal` equal to the principal output,
   `ManualResponseWorkspaceId` equal to `WorkspaceId`, and
   `ManualResponseAgentId` equal to `AgentId`. Core uses the role's unique ID
   (`FleetManualResponseRoleId`) to check the principal.
4. Review the Core execution role and current automated responses with the
   Core owner. Set `ManualResponseEnabled` to `true` only when authorized.
   `ManualResponseRequirePeer` defaults to `true`. Keep it enabled unless
   direct execution is explicitly approved. To enable only manual actions
   while automated workers stay in dry-run, explicitly select
   `ManualResponseMode=live-manual` and keep `DREDGE_DRY_RUN=true`.
   The default `inherit` mode follows the deployment's dry-run setting.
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

## IAM operators

Each operator gets a dedicated Fleet caller role and a separate relay to Core.
The requester can prepare, execute and check status. A peer can only read
status and approve. Core authorizes the actual relay identities independently.
Do not give the same person access to both roles.

### Configure access

1. Have the Fleet owner verify the enabled IAM registration and deployment
   values as above. Use the same workspace binding for both operators.
2. In Fleet's account and Region, review and deploy the
   [operator grant template](../infra/manual-operator-grant.yml) with
   `CAPABILITY_NAMED_IAM` and `Purpose=requester`. Set `OperatorRoleArn` and
   `OperatorRoleId` to the dedicated source IAM role ARN and immutable role ID.
   A shared sign-in role with different session names cannot establish two
   independent operators. Keep general Fleet writes disabled if unused.
3. For peer approval, deploy a second stack with `Purpose=peer` and a different
   operator role controlled by the reviewer. Check that neither party can
   assume the other's role.
4. Authorize each source role to assume only its own `OperatorCallerArn`.
   Use those credentials only for the signed requests below. Give each
   `OperatorRelayPrincipal` output to the Core owner for the matching
   `ManualRequestPrincipal` or `ManualRequestPeerPrincipal` parameter.
   For cross-account Core, use each `OperatorRelayArn` as the corresponding
   `ManualRequestRoleArn` or `ManualRequestPeerRoleArn`. Leave the ARN
   parameters empty for same-account deployments. Keep these roles out of
   the general management allowlist. Use `ManualRequestRequirePeer` for
   operators and `ManualResponseRequirePeer` for the Control Plane.
   Both paths use the manual enablement and mode settings in step 4 above. Leave peer approval enabled unless direct
   execution is explicitly authorized.
5. Revoke a grant by removing its Core pin and the corresponding Fleet grant.
   A registration revision, deployment, purpose or operator change requires
   a fresh binding and review. A disabled or changed agent cannot use the
   previous grant. Generic proxy access and `allow_writes` do not grant
   operator access. The separate operator grant does not require either.

### Review and execute

Send signed POST requests to the Fleet stage URL followed by
`/management/responder/v1/agents/{agent_id}/manual-requests/{operation}`.
Use the [API schemas](../openapi.yml) for the exact fields. Every call
includes version 1, workspace, agent, Core account, Region, stage and the
same new 64-character lowercase hexadecimal request ID.

1. **Prepare.** The requester sends `prepare` with `operation=execute`,
   `detection_id`, `choice` (`created-key` or `actor-key`) and a null
   `original_request_id`. Check the returned username, key suffix, deployment,
   choice, review digest and expiration. Core resolves the target from evidence.
2. **Approve when required.** If the state is `awaiting_approval`, the peer
   reads `status` using their own caller role. After reviewing the target,
   the peer sends `approve` with the matching `review_digest`. This records
   approval only.
3. **Execute.** The requester verifies the review is `ready` and sends
   `execute` with the same digest. A successful HTTP response can still
   indicate an unverified result. Only `succeeded` with `verified=true`
   confirms the change.
4. **Check status.** After an interruption or uncertain result, use `status`
   with the original request ID. Never retry a command to check its result.
   Reconcile any unknown outcome with the Core owner.
5. **Roll back.** Confirm the disable result is verified and reversible.
   Review the risk of restoring access. Start at step 1 with a fresh ID,
   `operation=rollback`, the same detection and choice, and the verified
   disable request ID as `original_request_id`. Review and execute the
   rollback separately, then check its result.
