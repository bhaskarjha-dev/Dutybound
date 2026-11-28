# ADR-0004: A2A v1.0 `working` State for Human Approval Waits

- **Status:** Accepted (verified in `K3` & `SUITE=a2a`)
- **Modules:** [executor.py](../../src/dutybound/a2a/executor.py), [agent-card.json](../../contracts/c4/agent-card.json), [test_a2a_and_adk.py](../../tests/stage3/test_a2a_and_adk.py)

## Context

In A2A v1.0 delegations (including Google ADK 2.x `RemoteA2aAgent`), `TASK_STATE_INPUT_REQUIRED` instructs the calling coordinator agent to answer a question or supply additional input synchronously on behalf of the requester. However, Dutybound's regulatory write approval gate must NEVER be answered by the upstream AI caller — it requires an out-of-band human compliance officer authenticating with `dutybound:approve` and `approver_sub != initiator_sub`.

## Decision

1. Surface both `running` and `awaiting_approval` internal states strictly as A2A **`TASK_STATE_WORKING`** alongside structured pending-action preview artifacts (`pending_approvals`).
2. Reserve `TASK_STATE_INPUT_REQUIRED` solely for caller-answerable business-unit disambiguation queries (none triggered during standard circular runs).
3. Enforce maker-checker separation inside the Approval API (`POST /v1/approvals/{approval_id}/decide`): caller self-approval (`caller_sub == initiator_sub`) or missing `dutybound:approve` scope fails immediately with HTTP `403` (`unauthorized_approval_attempt`) and writes to `security_audit_log`.

## Verified Outcome (`K3`)

Executed `a2a-sdk 1.3.1` + Google ADK `2.15.1` `RemoteA2aAgent` end-to-end (`1056.16 ms` in `K3`): observed `TASK_STATE_WORKING = true`, `TASK_STATE_INPUT_REQUIRED = false`, `self_approval_403 = true`, `completed = true` after out-of-band authorized approver decision.
