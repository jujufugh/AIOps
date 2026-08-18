from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Callable

from .models import EvaluationDecision, RemediationPlan


class ApprovalError(ValueError):
    pass


@dataclass(frozen=True)
class ApprovalGrant:
    incident_id: str
    plan_digest: str
    action_type: str
    resource_id: str
    policy_version: str
    approver: str
    expires_at: str
    nonce: str
    signature: str


@dataclass(frozen=True)
class ExecutionAuthorization:
    approval_id: str
    incident_id: str
    plan_digest: str
    action_type: str
    resource_id: str
    policy_version: str
    approver: str
    expires_at: str
    nonce: str
    signature: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _plan_digest(
    plan: RemediationPlan,
    *,
    incident_id: str,
    resource_id: str,
    policy_version: str,
) -> str:
    payload = {
        "incident_id": incident_id,
        "plan": asdict(plan),
        "policy_version": policy_version,
        "resource_id": resource_id,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalService:
    """Signs and validates the local approval-resume contract.

    Production callbacks must obtain this secret from OCI Vault and persist
    nonce consumption with an atomic transactional update.
    """

    def __init__(
        self,
        secret: bytes,
        *,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        if len(secret) < 32:
            raise ValueError("approval secret must contain at least 32 bytes")
        self._secret = secret
        self._now = now
        self._used_nonces: set[str] = set()
        self._nonce_lock = Lock()
        self._execution_authorizations: dict[str, ExecutionAuthorization] = {}
        self._authorization_lock = Lock()

    def sign_approval(
        self,
        *,
        decision: EvaluationDecision,
        plan: RemediationPlan,
        incident_id: str,
        resource_id: str,
        approver: str,
        expires_at: datetime,
        nonce: str,
    ) -> ApprovalGrant:
        if decision.status != "PENDING_APPROVAL":
            raise ApprovalError("only pending decisions can be approved")
        if not incident_id or not resource_id or not approver or not nonce:
            raise ApprovalError("incident, resource, approver, and nonce are required")
        if not resource_id.startswith("ocid1."):
            raise ApprovalError("approval resource must be an OCI OCID")
        if expires_at.tzinfo is None:
            raise ApprovalError("approval expiry must be timezone-aware")

        grant_fields = {
            "incident_id": incident_id,
            "plan_digest": _plan_digest(
                plan,
                incident_id=incident_id,
                resource_id=resource_id,
                policy_version=decision.policy_version,
            ),
            "action_type": plan.action_type,
            "resource_id": resource_id,
            "policy_version": decision.policy_version,
            "approver": approver,
            "expires_at": expires_at.astimezone(timezone.utc).isoformat(),
            "nonce": nonce,
        }
        signature = self._signature(grant_fields, purpose="approval")
        return ApprovalGrant(signature=signature, **grant_fields)

    def apply_approval(
        self,
        *,
        grant: ApprovalGrant,
        decision: EvaluationDecision,
        plan: RemediationPlan,
        incident_id: str,
        resource_id: str,
    ) -> EvaluationDecision:
        if decision.status != "PENDING_APPROVAL":
            raise ApprovalError("decision is not pending approval")
        if not incident_id or not resource_id:
            raise ApprovalError("incident and resource are required")
        if not resource_id.startswith("ocid1."):
            raise ApprovalError("approval resource must be an OCI OCID")
        expected_digest = _plan_digest(
            plan,
            incident_id=incident_id,
            resource_id=resource_id,
            policy_version=decision.policy_version,
        )
        if (
            grant.incident_id != incident_id
            or grant.plan_digest != expected_digest
            or grant.action_type != plan.action_type
            or grant.resource_id != resource_id
            or grant.policy_version != decision.policy_version
        ):
            raise ApprovalError("approval grant does not match the evaluated plan")

        expires_at = datetime.fromisoformat(grant.expires_at.replace("Z", "+00:00"))
        if expires_at <= self._now():
            raise ApprovalError("approval grant has expired")

        fields = asdict(grant)
        signature = fields.pop("signature")
        if not hmac.compare_digest(
            signature,
            self._signature(fields, purpose="approval"),
        ):
            raise ApprovalError("approval signature is invalid")

        with self._nonce_lock:
            if grant.nonce in self._used_nonces:
                raise ApprovalError("approval grant was already consumed")
            self._used_nonces.add(grant.nonce)
        approval_id = hashlib.sha256(grant.nonce.encode("utf-8")).hexdigest()[:16]
        approved = EvaluationDecision(
            status="APPROVED",
            requires_human=False,
            reasons=decision.reasons + ["Validated single-use human approval grant."],
            policy_version=decision.policy_version,
            approval_id=approval_id,
            approved_by=grant.approver,
        )

        authorization_fields = {
            "approval_id": approval_id,
            "incident_id": incident_id,
            "plan_digest": expected_digest,
            "action_type": plan.action_type,
            "resource_id": resource_id,
            "policy_version": decision.policy_version,
            "approver": grant.approver,
            "expires_at": grant.expires_at,
            "nonce": grant.nonce,
        }
        authorization = ExecutionAuthorization(
            signature=self._signature(authorization_fields, purpose="execution"),
            **authorization_fields,
        )
        with self._authorization_lock:
            if approval_id in self._execution_authorizations:
                raise ApprovalError("execution authorization already exists")
            self._execution_authorizations[approval_id] = authorization
        return approved

    def validate_execution_authorization(
        self,
        decision: EvaluationDecision,
        plan: RemediationPlan,
        resource_id: str,
    ) -> bool:
        if (
            decision.status != "APPROVED"
            or not decision.approval_id
            or not decision.approved_by
            or not resource_id
        ):
            return False

        with self._authorization_lock:
            authorization = self._execution_authorizations.get(decision.approval_id)
            if authorization is None:
                return False
            expected_digest = _plan_digest(
                plan,
                incident_id=authorization.incident_id,
                resource_id=resource_id,
                policy_version=decision.policy_version,
            )
            fields = asdict(authorization)
            signature = fields.pop("signature")
            expires_at = datetime.fromisoformat(
                authorization.expires_at.replace("Z", "+00:00")
            )
            valid = (
                authorization.approval_id == decision.approval_id
                and authorization.approver == decision.approved_by
                and authorization.action_type == plan.action_type
                and authorization.resource_id == resource_id
                and authorization.policy_version == decision.policy_version
                and authorization.plan_digest == expected_digest
                and expires_at > self._now()
                and hmac.compare_digest(
                    signature,
                    self._signature(fields, purpose="execution"),
                )
            )
            if not valid:
                return False
            self._execution_authorizations.pop(decision.approval_id, None)
            return True

    def _signature(self, fields: dict, *, purpose: str) -> str:
        canonical = json.dumps(
            {"purpose": purpose, "claims": fields},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hmac.new(self._secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
