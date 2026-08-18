"""Pure PRD03 exact-scope suppression and immutable evidence profiles."""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
import secrets
from typing import Any, Mapping, Sequence
from .incident_event_contract import IncidentEvent
from .safety import validate_controlled_reference

_CLASSES = frozenset({"required_current", "required_if_eligible", "optional_enrichment", "unavailable"})
_BAD = frozenset({"stale", "missing", "unauthorized", "unsupported", "invalid", "future"})

def _s(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip(): raise ValueError(f"{name} must be non-empty")
    return value
def _t(value: Any, name: str) -> datetime:
    try: parsed = datetime.fromisoformat(_s(value,name).replace("Z","+00:00"))
    except ValueError: raise ValueError(f"{name} must be RFC3339") from None
    if parsed.tzinfo is None: raise ValueError(f"{name} must include timezone")
    return parsed


def _norm(value: Any, name: str) -> str:
    return " ".join(_s(value, name).casefold().split())

@dataclass(frozen=True)
class SuppressionEvidence:
    kind:str; resource_id:str; component:str; action:str; approved:bool; starts_at:str; ends_at:str; evidence_ref:str
    change_id: str | None = None
    @classmethod
    def from_dict(cls,d:Mapping[str,Any])->"SuppressionEvidence":
        kind=_s(d.get("kind"),"kind")
        if kind not in {"maintenance","change","test","user-action"}: raise ValueError("unsupported suppression kind")
        if not isinstance(d.get("approved"),bool): raise ValueError("approved must be boolean")
        start=_t(d.get("startsAt"),"startsAt"); end=_t(d.get("endsAt"),"endsAt")
        if end < start: raise ValueError("suppression interval must be ordered")
        change_id = d.get("changeId")
        if change_id is not None: change_id = _s(change_id, "changeId")
        return cls(kind,_s(d.get("resourceId"),"resourceId"),_s(d.get("component"),"component"),_s(d.get("action"),"action"),d["approved"],_s(d.get("startsAt"),"startsAt"),_s(d.get("endsAt"),"endsAt"),_s(d.get("evidenceRef"),"evidenceRef"),change_id)

@dataclass(frozen=True)
class SuppressionDecision:
    state:str; reason_code:str; evidence_ref:str; requires_triage:bool

@dataclass(frozen=True)
class VerifiedSuppressionAuthorization:
    """Opaque, single-use local authorization retained by its issuer."""
    _issuer: Any
    _nonce: str
    tenancy_id: str
    compartment_id: str
    resource_id: str
    component: str
    action: str
    change_id: str
    starts_at: str
    ends_at: str
    issuer: str
    key_id: str
    policy_version: str
    evidence_ref: str
    issued_at: datetime
    expires_at: datetime
    event_id: str = ""
    event_digest: str = ""
    correlation_id: str = ""
    producer: str = ""
    source: str = ""
    signature: str = ""
    approved: bool = True
    kind: str = "maintenance"
    _attestation: tuple[Any, ...] = ()


def _utc(value: Any, name: str) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{name} must include timezone")
        return value.astimezone(timezone.utc)
    return _t(value, name).astimezone(timezone.utc)


class LocalSuppressionAuthorizer:
    """Explicit LOCAL-ONLY capability issuer for deterministic fixtures."""
    def __init__(self, *, issuers: Mapping[str, str]):
        if not isinstance(issuers, Mapping) or not issuers:
            raise ValueError("issuers must map issuer to key id")
        self._issuers = {str(k): str(v) for k, v in issuers.items() if isinstance(k, str) and isinstance(v, str) and k and v}
        if not self._issuers:
            raise ValueError("issuers must contain non-empty values")
        self._issued: dict[str, VerifiedSuppressionAuthorization] = {}
        self._snapshots: dict[str, tuple[Any, ...]] = {}
        self._lock = RLock()

    def issue(self, claims: Mapping[str, Any], *, trusted_now: datetime) -> VerifiedSuppressionAuthorization:
        if not isinstance(claims, Mapping):
            raise TypeError("suppression claims must be an object")
        required = {"tenancyId", "compartmentId", "resourceId", "component", "action", "changeId", "startsAt", "endsAt", "eventId", "eventDigest", "correlationId", "producer", "source", "signature", "kind", "approved", "issuer", "keyId", "policyVersion", "evidenceRef", "expiresAt"}
        if set(claims) != required:
            raise ValueError("suppression claims must use the exact schema")
        issuer, key_id = _s(claims["issuer"], "issuer"), _s(claims["keyId"], "keyId")
        if self._issuers.get(issuer) != key_id:
            raise PermissionError("issuer/key binding is not trusted")
        evidence_ref = _s(claims["evidenceRef"], "evidenceRef")
        event_id = _s(claims["eventId"], "eventId")
        event_digest = _s(claims["eventDigest"], "eventDigest")
        if event_id == "legacy":
            raise ValueError("legacy suppression event identity is not supported")
        if (
            not event_digest.startswith("sha256:")
            or len(event_digest) != 71
            or any(
                character not in "0123456789abcdef"
                for character in event_digest[7:]
            )
        ):
            raise ValueError("eventDigest must be a full lowercase SHA-256 digest")
        if claims.get("kind") not in {"maintenance", "change", "test", "user-action"} or claims.get("approved") is not True:
            raise PermissionError("suppression approval is not trusted")
        if not validate_controlled_reference(evidence_ref, strict=True):
            raise ValueError("suppression evidence must be immutable")
        starts, ends = (
            _utc(claims["startsAt"], "startsAt"),
            _utc(claims["endsAt"], "endsAt"),
        )
        now = _utc(trusted_now, "trustedNow")
        expires = _utc(claims["expiresAt"], "expiresAt")
        if not starts <= ends or expires <= now:
            raise ValueError("suppression timing is invalid")
        nonce = secrets.token_urlsafe(32)
        cap = VerifiedSuppressionAuthorization(self, nonce,
            *(_s(claims[key], key) for key in ("tenancyId", "compartmentId", "resourceId", "component", "action", "changeId")),
            _s(claims["startsAt"], "startsAt"), _s(claims["endsAt"], "endsAt"), issuer, key_id,
            _s(claims["policyVersion"], "policyVersion"), evidence_ref, now, expires,
            event_id, event_digest,
            _s(claims["correlationId"], "correlationId"), _s(claims["producer"], "producer"),
            _s(claims["source"], "source"), _s(claims["signature"], "signature"), bool(claims["approved"]), _s(claims["kind"], "kind"), ())
        object.__setattr__(cap, "_attestation", tuple(getattr(cap, f) for f in (
                "_nonce", "tenancy_id", "compartment_id", "resource_id", "component", "action", "change_id",
                "starts_at", "ends_at", "issuer", "key_id", "policy_version", "evidence_ref", "issued_at", "expires_at",
                "event_id", "event_digest", "correlation_id", "producer", "source", "signature", "approved", "kind")))
        with self._lock:
            self._issued[nonce] = cap
            self._snapshots[nonce] = cap._attestation
        return cap

    def _validate_locked(
        self,
        cap: VerifiedSuppressionAuthorization,
        *,
        event: IncidentEvent,
        candidate: SuppressionEvidence,
        trusted_now: datetime,
    ) -> None:
        snapshot = tuple(getattr(cap, f) for f in (
            "_nonce", "tenancy_id", "compartment_id", "resource_id", "component", "action", "change_id",
            "starts_at", "ends_at", "issuer", "key_id", "policy_version", "evidence_ref", "issued_at", "expires_at",
            "event_id", "event_digest", "correlation_id", "producer", "source", "signature", "approved", "kind"))
        if (
            snapshot != self._snapshots.get(cap._nonce)
            or cap._attestation != snapshot
            or self._issued.get(cap._nonce) is not cap
        ):
            raise PermissionError("suppression capability is unknown or consumed")
        if not cap.issued_at <= trusted_now <= cap.expires_at:
            raise PermissionError("suppression capability is expired")
        event_tenancy = getattr(event, "tenancy_id", None)
        bindings = (
            event_tenancy,
            event.resource.get("compartmentId"),
            event.resource.get("id"),
            event.dimensions.get("component"),
            event.dimensions.get("action"),
            event.dimensions.get("changeId"),
            candidate.starts_at,
            candidate.ends_at,
            candidate.evidence_ref,
        )
        expected = (
            cap.tenancy_id,
            cap.compartment_id,
            cap.resource_id,
            cap.component,
            cap.action,
            cap.change_id,
            cap.starts_at,
            cap.ends_at,
            cap.evidence_ref,
        )
        if bindings != expected:
            raise PermissionError("suppression capability binding mismatch")
        import hashlib
        from .canonical_json import canonicalize
        IncidentEvent.assert_attested(event)
        actual_event = (
            event.event_id,
            "sha256:" + hashlib.sha256(
                canonicalize(IncidentEvent.to_dict(event))
            ).hexdigest(),
            event.correlation_id,
            event.producer,
            event.source,
            event.signature,
        )
        expected_event = (
            cap.event_id,
            cap.event_digest,
            cap.correlation_id,
            cap.producer,
            cap.source,
            cap.signature,
        )
        if actual_event != expected_event:
            raise PermissionError("suppression event binding mismatch")
        if (candidate.approved, candidate.kind) != (cap.approved, cap.kind):
            raise PermissionError("suppression approval binding mismatch")

    def validate(self, cap: Any, *, event: IncidentEvent, candidate: SuppressionEvidence, trusted_now: datetime) -> None:
        if type(cap) is not VerifiedSuppressionAuthorization or cap._issuer is not self:
            raise PermissionError("a verifier-issued suppression capability is required")
        if type(event) is not IncidentEvent or type(candidate) is not SuppressionEvidence:
            raise PermissionError("typed suppression bindings are required")
        now = _utc(trusted_now, "trustedNow")
        with self._lock:
            LocalSuppressionAuthorizer._validate_locked(
                self,
                cap,
                event=event,
                candidate=candidate,
                trusted_now=now,
            )

    def consume(self, cap: Any, *, event: IncidentEvent, candidate: SuppressionEvidence, trusted_now: datetime) -> None:
        if type(cap) is not VerifiedSuppressionAuthorization or cap._issuer is not self:
            raise PermissionError("a verifier-issued suppression capability is required")
        if type(event) is not IncidentEvent or type(candidate) is not SuppressionEvidence:
            raise PermissionError("typed suppression bindings are required")
        now = _utc(trusted_now, "trustedNow")
        with self._lock:
            LocalSuppressionAuthorizer._validate_locked(
                self,
                cap,
                event=event,
                candidate=candidate,
                trusted_now=now,
            )
            del self._issued[cap._nonce]
            self._snapshots.pop(cap._nonce, None)


def verify_suppression_authorization(claims: Mapping[str, Any], *, trusted_now: datetime,
                                     verifier: LocalSuppressionAuthorizer | None = None) -> VerifiedSuppressionAuthorization:
    """Verification seam; raw claims never become authority without an issuer."""
    if type(verifier) is not LocalSuppressionAuthorizer:
        raise PermissionError("an injected local suppression verifier is required")
    return LocalSuppressionAuthorizer.issue(
        verifier,
        claims,
        trusted_now=trusted_now,
    )


def _evaluate_suppression(
    event: IncidentEvent,
    candidate: SuppressionEvidence,
    *,
    authorization: Any,
    trusted_now: datetime | None,
    consume_authorization: bool,
) -> SuppressionDecision:
    event_action = event.dimensions.get("action")
    event_change = event.dimensions.get("changeId")
    event_component = event.dimensions.get("component")
    # Suppression is an exact, positively-bound authorization.  Missing action,
    # component, or change identity is not equivalent to a wildcard.
    action_match = event_action is not None and _norm(candidate.action, "action") == _norm(event_action, "event.action")
    change_match = event_change is not None and candidate.change_id is not None and _norm(candidate.change_id, "changeId") == _norm(event_change, "event.changeId")
    resource_match = _norm(candidate.resource_id, "resourceId") == _norm(event.resource.get("id"), "event.resource.id")
    component_match = event_component is not None and _norm(candidate.component, "component") == _norm(event_component, "event.component")
    controlled_ref = validate_controlled_reference(candidate.evidence_ref, strict=True)
    matches = resource_match and component_match and action_match and change_match and controlled_ref
    when=_t(event.occurred_at,"occurredAt")
    in_window=_t(candidate.starts_at,"startsAt") <= when <= _t(candidate.ends_at,"endsAt")
    if not isinstance(trusted_now, datetime) or trusted_now.tzinfo is None or trusted_now.utcoffset() is None:
        return SuppressionDecision("not-suppressed", "trusted_time_required", candidate.evidence_ref, True)
    now = _utc(trusted_now, "trustedNow")
    if candidate.kind!="user-action" and matches and in_window:
        try:
            if type(authorization) is not VerifiedSuppressionAuthorization:
                raise PermissionError("capability required")
            if type(authorization._issuer) is not LocalSuppressionAuthorizer:
                raise PermissionError("exact local suppression issuer required")
            operation = (
                LocalSuppressionAuthorizer.consume
                if consume_authorization
                else LocalSuppressionAuthorizer.validate
            )
            operation(
                authorization._issuer,
                authorization,
                event=event,
                candidate=candidate,
                trusted_now=now,
            )
            return SuppressionDecision("suppressed","approved_exact_scope",candidate.evidence_ref,False)
        except (AttributeError, PermissionError):
            pass
    reason="user_action_context_only" if candidate.kind=="user-action" else "scope_or_time_mismatch"
    return SuppressionDecision("not-suppressed",reason,candidate.evidence_ref,True)


def _preview_suppression(
    event: IncidentEvent,
    candidate: SuppressionEvidence,
    *,
    authorization: Any,
    trusted_now: datetime | None,
) -> SuppressionDecision:
    """Validate a capability without consuming it before ledger commitment."""

    return _evaluate_suppression(
        event,
        candidate,
        authorization=authorization,
        trusted_now=trusted_now,
        consume_authorization=False,
    )


def evaluate_suppression(event:IncidentEvent, candidate:SuppressionEvidence, *,
                         authorization: Any = None, trusted_now: datetime | None = None)->SuppressionDecision:
    return _evaluate_suppression(
        event,
        candidate,
        authorization=authorization,
        trusted_now=trusted_now,
        consume_authorization=True,
    )

@dataclass(frozen=True)
class EvidenceSufficiency:
    state:str; blocking_gaps:tuple[str,...]; optional_gaps:tuple[str,...]

@dataclass(frozen=True)
class BoundEvidenceProfile:
    profile_id:str; version:str; target_id:str; journey:str; requirements:tuple[tuple[str,str],...]
    @classmethod
    def from_dict(cls,d:Mapping[str,Any])->"BoundEvidenceProfile":
        rows=d.get("requirements")
        if not isinstance(rows,(list,tuple)) or not rows: raise ValueError("requirements must be non-empty")
        values=[]; seen=set()
        for row in rows:
            if not isinstance(row,Mapping): raise ValueError("requirement must be object")
            source=_s(row.get("source"),"requirement.source"); kind=_s(row.get("classification"),"requirement.classification")
            if kind not in _CLASSES or source in seen: raise ValueError("invalid or duplicate evidence requirement")
            seen.add(source); values.append((source,kind))
        return cls(_s(d.get("id"),"id"),_s(d.get("version"),"version"),_s(d.get("targetId"),"targetId"),_s(d.get("journey"),"journey"),tuple(values))
    def assess(self, observations:Sequence[Mapping[str,Any]])->EvidenceSufficiency:
        states={str(item.get("source")):str(item.get("freshness", "missing")).lower() for item in observations}
        blocking=[]; optional=[]
        for source,kind in self.requirements:
            state=states.get(source,"missing")
            gap=state in _BAD or state!="fresh"
            if kind in {"required_current","required_if_eligible"} and gap: blocking.append(source)
            elif kind=="optional_enrichment" and gap: optional.append(source)
        return EvidenceSufficiency("inconclusive" if blocking else "sufficient",tuple(blocking),tuple(optional))
