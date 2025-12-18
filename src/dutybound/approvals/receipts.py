"""Ed25519 write_grant receipt signing, maker-checker policy, and verification."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from dutybound.models import ApprovalDecisionPayload, ProposedAction


class UnauthorizedApprovalError(PermissionError):
    """Raised when an approval request fails scope, maker-checker, or signature checks."""


@dataclass
class WriteGrantSigner:
    """Mints and verifies Ed25519 cryptographic write_grant receipts."""

    private_key: Ed25519PrivateKey = field(default_factory=Ed25519PrivateKey.generate)
    issuer: str = "dutybound-approvals"

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    def mint_receipt(
        self,
        *,
        approval_id: str,
        run_id: str,
        tenant_id: str,
        tool_name: str,
        action_hash: str,
        approver_sub: str,
        ttl_seconds: int = 3600,
    ) -> tuple[str, str]:
        """Sign an Ed25519 receipt bound to exact action_hash, run, tenant, and tool."""
        jti = f"rcpt-{uuid.uuid4().hex[:16]}"
        now = int(time.time())
        payload = {
            "iss": self.issuer,
            "jti": jti,
            "approval_id": approval_id,
            "run_id": run_id,
            "tenant_id": tenant_id,
            "tool_name": tool_name,
            "action_hash": action_hash,
            "approver_sub": approver_sub,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        token = jwt.encode(payload, self.private_key, algorithm="EdDSA")
        return jti, token


class WriteGrantVerifier:
    """Verifies Ed25519 write_grant receipts on the Actions MCP server."""

    def __init__(self, public_key: Ed25519PublicKey, issuer: str = "dutybound-approvals") -> None:
        self.public_key = public_key
        self.issuer = issuer

    def verify(
        self,
        receipt_token: str,
        *,
        expected_run_id: str,
        expected_tenant_id: str,
        expected_tool_name: str,
        expected_action_hash: str,
    ) -> dict[str, object]:
        try:
            claims = jwt.decode(
                receipt_token,
                self.public_key,
                algorithms=["EdDSA"],
                issuer=self.issuer,
            )
        except jwt.PyJWTError as exc:
            raise UnauthorizedApprovalError(f"Invalid write_grant signature/expiry: {exc}") from exc

        checks = (
            ("run_id", expected_run_id),
            ("tenant_id", expected_tenant_id),
            ("tool_name", expected_tool_name),
            ("action_hash", expected_action_hash),
        )
        for field_name, expected in checks:
            if claims.get(field_name) != expected:
                raise UnauthorizedApprovalError(
                    f"write_grant mismatch on {field_name}: "
                    f"expected={expected} got={claims.get(field_name)}"
                )
        return dict(claims)


def decide_with_maker_checker(
    *,
    signer: WriteGrantSigner,
    approval_id: str,
    run_id: str,
    tenant_id: str,
    initiator_sub: str,
    caller_sub: str,
    caller_scopes: set[str],
    action: ProposedAction,
    decision: str,
    reason: str = "",
) -> ApprovalDecisionPayload:
    """Enforce dutybound:approve scope + distinct approver before minting receipt."""
    if "dutybound:approve" not in caller_scopes:
        raise UnauthorizedApprovalError("Caller lacks required scope 'dutybound:approve'")
    if decision == "approved" and caller_sub == initiator_sub:
        raise UnauthorizedApprovalError(
            f"Maker-checker violation: initiator '{initiator_sub}' cannot self-approve"
        )
    if decision == "approved":
        jti, token = signer.mint_receipt(
            approval_id=approval_id,
            run_id=run_id,
            tenant_id=tenant_id,
            tool_name=action.tool_name,
            action_hash=action.action_hash,
            approver_sub=caller_sub,
        )
        return ApprovalDecisionPayload(
            approval_id=approval_id,
            action_hash=action.action_hash,
            decision="approved",
            approver_sub=caller_sub,
            reason=reason or "Approved",
            receipt_jti=jti,
            receipt_token=token,
        )
    normalized = decision if decision in {"rejected", "expired"} else "rejected"
    return ApprovalDecisionPayload(
        approval_id=approval_id,
        action_hash=action.action_hash,
        decision=normalized,  # type: ignore[arg-type]
        approver_sub=caller_sub,
        reason=reason or normalized,
    )
