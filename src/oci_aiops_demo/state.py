from __future__ import annotations

import json
import hashlib
import inspect
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from threading import Lock
from typing import Callable, Protocol

from .models import WorkflowResult, _redact_sensitive


# A production workflow backend must support the terminal replay/lease methods
# plus the two governed-approval checkpoint operations. This is a shape check,
# not evidence that a live adapter or database connection exists.
CONDITIONAL_WORKFLOW_BACKEND_METHODS = (
    "conditional_reserve",
    "conditional_get",
    "conditional_renew",
    "conditional_put",
    "conditional_release",
    "conditional_pending_checkpoint",
    "conditional_claim_pending",
)


def has_complete_conditional_workflow_backend(backend: object) -> bool:
    """Return whether an injected object exposes the complete workflow port."""

    return all(
        callable(getattr(backend, name, None))
        for name in CONDITIONAL_WORKFLOW_BACKEND_METHODS
    )


class WorkflowInProgress(RuntimeError):
    pass


class ReservationRequiredError(RuntimeError):
    """Raised when a workflow result is written without an owned lease."""


class ResultTooLargeError(ValueError):
    """Raised when a result cannot be committed within the configured bound."""


class ScopeMismatchError(ValueError):
    """Raised before a cache lookup when a key is bound to another scope."""


@dataclass(frozen=True)
class WorkflowScope:
    """Identity tuple supplied by a trusted invocation adapter.

    The local demo may construct this from fixture/configuration metadata, but
    callers must not treat payload fields as authenticated provenance.
    """

    tenant_id: str
    compartment_id: str
    producer: str
    resource_id: str
    event_id: str

    def __post_init__(self) -> None:
        for name in ("tenant_id", "compartment_id", "producer", "resource_id", "event_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} is required for workflow scope")
            # Scope identifiers are serialized into an authenticated hash.  Do
            # not permit controls, including delimiters used by older formats.
            if any(ord(character) < 0x20 or ord(character) == 0x7f for character in value):
                raise ValueError(f"{name} contains an invalid control character")


def derive_scope_digest(scope: WorkflowScope) -> str:
    """Return the canonical full SHA-256 digest for a trusted workflow scope."""

    if not isinstance(scope, WorkflowScope):
        raise TypeError("scope must be a WorkflowScope")
    parts = (
        scope.tenant_id,
        scope.compartment_id,
        scope.producer,
        scope.resource_id,
        scope.event_id,
    )
    # Length-prefixing makes this injective without relying on a delimiter
    # that an identifier could otherwise contain.
    canonical = b"".join(
        len(part.encode("utf-8")).to_bytes(4, "big") + part.encode("utf-8")
        for part in parts
    )
    return hashlib.sha256(canonical).hexdigest()


def derive_idempotency_key(scope: WorkflowScope) -> str:
    """Derive a deterministic, scope-bound replay key."""

    digest = derive_scope_digest(scope)
    # Include tenancy and compartment in the visible key for operator
    # diagnostics; the digest binds all fields without delimiter ambiguity.
    return f"scope:{scope.tenant_id}:{scope.compartment_id}:{digest[:32]}"


@dataclass(frozen=True)
class Reservation:
    acquired: bool
    fencing_token: int | None = None


@dataclass(frozen=True)
class _ScopedCacheEntry:
    scope: WorkflowScope
    result: WorkflowResult
    size_bytes: int
    expires_at: float


def _serialize_result(result: WorkflowResult) -> str:
    return json.dumps(
        result.to_dict(include_raw=False),
        sort_keys=True,
        separators=(",", ":"),
    )


def _serialized_result_size(result: WorkflowResult) -> int:
    return len(_serialize_result(result).encode("utf-8"))


def _copy_result(result: WorkflowResult) -> WorkflowResult:
    return WorkflowResult.from_dict(json.loads(_serialize_result(result)))


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _reject_nonstandard_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


class InMemoryWorkflowBackend:
    """Thread-safe local backend shared by reconstructed scoped stores."""

    local_only = True
    # Version 2 deliberately stores wall-clock expiry values.  Monotonic
    # clocks are process-local and would otherwise let a restarted process
    # revive an already expired record.
    SERIALIZATION_VERSION = 2
    EXPIRY_BASIS = "unix-epoch-seconds"
    MAX_SERIALIZED_SNAPSHOT_BYTES = 8 * 1024 * 1024

    def __init__(self) -> None:
        self.lock = Lock()
        self.results: OrderedDict[str, _ScopedCacheEntry] = OrderedDict()
        self.inflight: dict[str, _Lease] = {}
        self.next_fencing_token = 0
        self.total_bytes = 0

    def to_dict(self) -> dict:
        """Return a versioned restart-safe snapshot of completed state.

        Pending checkpoints live in ``results`` and therefore survive a
        restart, but in-flight leases do not.  A resumer must atomically claim
        a pending checkpoint and receives a *new* fencing generation.
        """
        with self.lock:
            return {
                "schemaVersion": self.SERIALIZATION_VERSION,
                "expiryBasis": self.EXPIRY_BASIS,
                "nextFencingToken": self.next_fencing_token,
                "results": [
                    {
                        "key": key,
                        "scope": {
                            "tenant_id": entry.scope.tenant_id,
                            "compartment_id": entry.scope.compartment_id,
                            "producer": entry.scope.producer,
                            "resource_id": entry.scope.resource_id,
                            "event_id": entry.scope.event_id,
                        },
                        "result": entry.result.to_dict(include_raw=False),
                        "sizeBytes": entry.size_bytes,
                        "expiresAt": entry.expires_at,
                    }
                    for key, entry in self.results.items()
                ],
            }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, payload: dict) -> "InMemoryWorkflowBackend":
        if not isinstance(payload, dict) or payload.get("schemaVersion") != cls.SERIALIZATION_VERSION:
            raise ValueError("unsupported workflow backend schema version")
        if set(payload) != {"schemaVersion", "expiryBasis", "nextFencingToken", "results"}:
            raise ValueError("workflow backend snapshot schema is invalid")
        if payload["expiryBasis"] != cls.EXPIRY_BASIS:
            raise ValueError("workflow backend snapshot expiry basis is invalid")
        token = payload["nextFencingToken"]
        if type(token) is not int or token < 0 or not isinstance(payload["results"], list):
            raise ValueError("workflow backend snapshot values are invalid")
        backend = cls()
        backend.next_fencing_token = token
        seen_keys: set[str] = set()
        for item in payload["results"]:
            if not isinstance(item, dict) or set(item) != {"key", "scope", "result", "sizeBytes", "expiresAt"}:
                raise ValueError("workflow backend result record is invalid")
            scope_data = item["scope"]
            if not isinstance(scope_data, dict) or set(scope_data) != {"tenant_id", "compartment_id", "producer", "resource_id", "event_id"}:
                raise ValueError("workflow backend scope record is invalid")
            scope = WorkflowScope(**scope_data)
            key = item["key"]
            if not isinstance(key, str) or key in seen_keys:
                raise ValueError("workflow backend snapshot contains duplicate or invalid keys")
            seen_keys.add(key)
            expected_key = derive_idempotency_key(scope)
            if key != expected_key:
                raise ScopeMismatchError("serialized result key does not match scope")
            size = item["sizeBytes"]
            expires = item["expiresAt"]
            if (
                type(size) is not int
                or size < 0
                or isinstance(expires, bool)
                or not isinstance(expires, (int, float))
                or not float("-inf") < float(expires) < float("inf")
            ):
                raise ValueError("workflow backend result metadata is invalid")
            result = WorkflowResult.from_dict(item["result"])
            canonical_size = _serialized_result_size(result)
            if size != canonical_size:
                raise ValueError("workflow backend result size does not match canonical payload")
            backend.results[key] = _ScopedCacheEntry(scope, result, canonical_size, float(expires))
            backend.total_bytes += canonical_size
        persisted_generations = [
            entry.result.governed_execution.execution_generation
            for entry in backend.results.values()
            if entry.result.governed_execution is not None
        ]
        if persisted_generations and token < max(persisted_generations):
            raise ValueError(
                "workflow backend fencing token precedes persisted execution state"
            )
        # A corrupt snapshot must not smuggle an unbounded aggregate into a
        # restarted process.  ScopedWorkflowStore applies tighter configured
        # limits again when it attaches this backend.
        backend.validate_limits(max_entries=128, max_bytes=4 * 1024 * 1024)
        return backend

    @classmethod
    def from_json(cls, serialized: str) -> "InMemoryWorkflowBackend":
        if not isinstance(serialized, str):
            raise ValueError("workflow backend snapshot must be a JSON string")
        try:
            serialized_size = len(serialized.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ValueError("workflow backend snapshot is not valid UTF-8 text") from exc
        if serialized_size > cls.MAX_SERIALIZED_SNAPSHOT_BYTES:
            raise ResultTooLargeError(
                "workflow backend serialized snapshot exceeds the configured size limit"
            )
        try:
            payload = json.loads(
                serialized,
                object_pairs_hook=_strict_json_object,
                parse_constant=_reject_nonstandard_json_constant,
            )
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise ValueError("workflow backend snapshot is not valid JSON") from exc
        try:
            return cls.from_dict(payload)
        except ValueError:
            raise
        except (AttributeError, KeyError, OverflowError, RecursionError, TypeError) as exc:
            raise ValueError("workflow backend snapshot structure is invalid") from exc

    def conditional_get(self, key, scope, now):
        with self.lock:
            self._purge(now); entry = self.results.get(key)
            if entry is None: return None
            if entry.scope != scope: raise ScopeMismatchError("stored result scope does not match invocation scope")
            self.results.move_to_end(key)
            # Model a real JSON backend rather than sharing a live Python
            # object across the persistence boundary.
            return _copy_result(entry.result)

    def conditional_reserve(self, key, scope, owner_id, ttl_seconds, now, replace_existing=False):
        with self.lock:
            self._purge(now)
            if key in self.inflight: raise WorkflowInProgress("workflow delivery is already being processed")
            if key in self.results:
                existing = self.results[key]
                # A retained governed checkpoint is resumable workflow state,
                # not an ordinary replay result.  Generic replacement would
                # permit a worker to overwrite human-approval state after its
                # lease expired; only claim_pending may advance its generation.
                if (
                    existing.result.evaluation.status == "PENDING_APPROVAL"
                    and existing.result.governed_execution is not None
                    and existing.expires_at > now
                ):
                    return Reservation(False)
                if not replace_existing: return Reservation(False)
                # Keep the completed replay visible until a replacement has
                # passed serialization and size checks.  This makes a failed
                # replacement atomic with respect to idempotency state.
            self.next_fencing_token += 1; token = self.next_fencing_token
            self.inflight[key] = _Lease(scope, owner_id, token, now + ttl_seconds)
            return Reservation(True, token)

    def conditional_pending_checkpoint(self, key, scope, now):
        """Read a governed checkpoint and its next claim generation only."""
        with self.lock:
            self._purge(now)
            entry = self.results.get(key)
            if entry is None or entry.scope != scope:
                raise ReservationRequiredError("pending workflow checkpoint is unavailable")
            if entry.result.evaluation.status != "PENDING_APPROVAL" or entry.result.governed_execution is None:
                raise ValueError("workflow is not a governed pending checkpoint")
            return _copy_result(entry.result), self.next_fencing_token + 1

    def conditional_claim_pending(
        self, key, scope, owner_id, expected_generation, ttl_seconds, now
    ):
        """Atomically acquire a durable approval checkpoint at a new epoch."""
        with self.lock:
            self._purge(now)
            entry = self.results.get(key)
            if entry is None or entry.scope != scope:
                raise ReservationRequiredError("pending workflow checkpoint is unavailable")
            if entry.result.evaluation.status != "PENDING_APPROVAL" or entry.result.governed_execution is None:
                raise ValueError("workflow is not a governed pending checkpoint")
            # Replacing an old idle lease is intentional: the pending result
            # itself is durable; the lease was only an ephemeral worker claim.
            lease = self.inflight.get(key)
            if (
                lease is not None
                and lease.fencing_token
                != entry.result.governed_execution.execution_generation
            ):
                # The generation on the persisted context identifies the idle
                # issuance lease.  Any newer generation is an active resume
                # and cannot be displaced until it expires or commits.
                raise WorkflowInProgress("pending workflow is already being resumed")
            if (
                type(expected_generation) is not int
                or expected_generation
                <= entry.result.governed_execution.execution_generation
                or expected_generation != self.next_fencing_token + 1
            ):
                raise ScopeMismatchError("pending workflow generation was concurrently claimed")
            self.next_fencing_token = expected_generation
            token = expected_generation
            self.inflight[key] = _Lease(scope, owner_id, token, now + ttl_seconds)
            return _copy_result(entry.result), Reservation(True, token)

    def conditional_renew(self, key, scope, owner_id, fencing_token, ttl_seconds, now):
        with self.lock:
            self._purge(now); lease = self.inflight.get(key)
            if lease is None or (lease.scope, lease.owner_id, lease.fencing_token) != (scope, owner_id, fencing_token):
                raise ScopeMismatchError("lease owner or fencing token is invalid")
            self.inflight[key] = _Lease(scope, owner_id, fencing_token, now + ttl_seconds)
            return Reservation(True, fencing_token)

    def conditional_put(
        self,
        key,
        scope,
        owner_id,
        result,
        fencing_token,
        ttl_seconds,
        max_entries,
        max_bytes,
        now,
        retain_lease=False,
        pending_checkpoint_retention_seconds=None,
    ):
        with self.lock:
            self._purge(now); lease = self.inflight.get(key)
            if lease is None: raise ReservationRequiredError("result write requires an existing scoped reservation")
            if (lease.scope, lease.owner_id, lease.fencing_token) != (scope, owner_id, fencing_token): raise ScopeMismatchError("result owner or scope does not hold the reservation")
            compact = _compact_result(result)
            serialized = _serialize_result(compact)
            size = len(serialized.encode())
            if size > max_bytes:
                # Keep the lease so the caller cannot accidentally treat this
                # as a successful terminal write.  The owner may explicitly
                # release it after recording the failure.
                raise ResultTooLargeError("workflow result exceeds the configured size limit")
            persisted = WorkflowResult.from_dict(json.loads(serialized))
            retention_seconds = ttl_seconds
            if (
                pending_checkpoint_retention_seconds is not None
                and persisted.evaluation.status == "PENDING_APPROVAL"
                and persisted.governed_execution is not None
            ):
                retention_seconds = pending_checkpoint_retention_seconds
            candidate = _ScopedCacheEntry(
                scope,
                persisted,
                size,
                now + retention_seconds,
            )

            # Capacity pressure must never discard a still-retained governed
            # approval checkpoint.  Plan evictions before mutating the live
            # map so a rejected write leaves both the prior result and lease
            # untouched.  Existing terminal entries are evicted oldest first;
            # if only protected checkpoints remain, fail closed instead.
            previous = self.results.get(key)
            prospective = OrderedDict(self.results)
            prospective.pop(key, None)
            prospective[key] = candidate
            prospective_bytes = self.total_bytes - (previous.size_bytes if previous else 0) + size
            evictions: list[str] = []
            while len(prospective) > max_entries or prospective_bytes > max_bytes:
                evictable = next(
                    (
                        entry_key
                        for entry_key, entry in prospective.items()
                        if entry_key != key
                        and not (
                            entry.result.evaluation.status == "PENDING_APPROVAL"
                            and entry.result.governed_execution is not None
                            and entry.expires_at > now
                        )
                    ),
                    None,
                )
                if evictable is None:
                    raise ResultTooLargeError(
                        "workflow cache pressure would evict a retained pending checkpoint"
                    )
                evicted = prospective.pop(evictable)
                evictions.append(evictable)
                prospective_bytes -= evicted.size_bytes

            if not retain_lease:
                del self.inflight[key]
            if previous:
                self.results.pop(key, None)
                self.total_bytes -= previous.size_bytes
            self.results[key] = candidate
            self.total_bytes += size
            for evicted_key in evictions:
                old = self.results.pop(evicted_key)
                self.total_bytes -= old.size_bytes
            return True

    def conditional_release(self, key, scope, owner_id, fencing_token, now):
        with self.lock:
            self._purge(now); lease = self.inflight.get(key)
            if lease is None or (lease.scope, lease.owner_id, lease.fencing_token) != (scope, owner_id, fencing_token): raise ScopeMismatchError("lease owner or fencing token is invalid")
            del self.inflight[key]; return True

    def _purge(self, now):
        for key, lease in list(self.inflight.items()):
            if lease.expires_at <= now: del self.inflight[key]
        for key, entry in list(self.results.items()):
            if entry.expires_at <= now: self.total_bytes -= entry.size_bytes; del self.results[key]

    def validate_limits(self, *, max_entries: int, max_bytes: int) -> None:
        if len(self.results) > max_entries or self.total_bytes > max_bytes:
            raise ResultTooLargeError("workflow backend snapshot exceeds configured aggregate bounds")


@dataclass(frozen=True)
class _Lease:
    scope: WorkflowScope
    owner_id: str
    fencing_token: int
    expires_at: float


class LocalScopeProvider:
    """Bind configured trust metadata to identity from a normalized alarm."""

    def __init__(self, *, tenant_id: str, compartment_id: str, producer: str) -> None:
        for name, value in (("tenant_id", tenant_id), ("compartment_id", compartment_id), ("producer", producer)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} is required for local scope provider")
        self.tenant_id = tenant_id
        self.compartment_id = compartment_id
        self.producer = producer

    def __call__(self, _payload: dict, alarm) -> WorkflowScope:
        return WorkflowScope(
            tenant_id=self.tenant_id,
            compartment_id=self.compartment_id,
            producer=self.producer,
            resource_id=alarm.resource_id or alarm.alarm_id,
            event_id=alarm.event_id or alarm.alarm_id or alarm.idempotency_key,
        )


class ScopedWorkflowStore:
    """Atomic local implementation of the scoped durable-state contract."""

    def __init__(self, *, max_entries: int = 128, max_bytes: int = 4 * 1024 * 1024,
                 ttl_seconds: int = 900,
                 pending_checkpoint_retention_seconds: int | None = None,
                 clock: Callable[[], float] = time.time,
                 backend: InMemoryWorkflowBackend | object | None = None) -> None:
        if max_entries < 1 or max_bytes < 1 or ttl_seconds < 1:
            raise ValueError("cache limits must be positive")
        if pending_checkpoint_retention_seconds is None:
            # Pending approval is a resumable workflow checkpoint, not a
            # terminal replay result.  Keep it for a safe operational window
            # and ensure it outlives the worker lease even when ttl is tuned.
            pending_checkpoint_retention_seconds = max(86_400, ttl_seconds * 2)
        if (
            type(pending_checkpoint_retention_seconds) is not int
            or pending_checkpoint_retention_seconds <= ttl_seconds
        ):
            raise ValueError(
                "pending checkpoint retention must be an integer strictly longer than ttl_seconds"
            )
        self.max_entries, self.max_bytes, self.ttl_seconds = max_entries, max_bytes, ttl_seconds
        self.pending_checkpoint_retention_seconds = pending_checkpoint_retention_seconds
        self._clock = clock
        if backend is None:
            self._backend = InMemoryWorkflowBackend()
        elif isinstance(backend, InMemoryWorkflowBackend):
            self._backend = backend
            backend.validate_limits(max_entries=max_entries, max_bytes=max_bytes)
        else:
            required = ("conditional_reserve", "conditional_get", "conditional_renew", "conditional_put", "conditional_release")
            if any(not callable(getattr(backend, name, None)) for name in required):
                raise TypeError("backend must implement the conditional workflow-state port")
            for name in required:
                try:
                    source = inspect.getsource(getattr(backend, name))
                except (OSError, TypeError):
                    source = ""
                if "NotImplemented" in source:
                    raise TypeError("backend conditional methods must be implemented")
            self._backend = backend

    @property
    def _results(self):
        return self._backend.results

    @property
    def _inflight(self):
        return self._backend.inflight

    @property
    def _total_bytes(self):
        return self._backend.total_bytes

    @_total_bytes.setter
    def _total_bytes(self, value):
        self._backend.total_bytes = value

    def _key(self, scope: WorkflowScope, idempotency_key: str | None = None) -> str:
        expected = derive_idempotency_key(scope)
        if idempotency_key is not None and idempotency_key != expected:
            raise ScopeMismatchError("idempotency key is bound to a different workflow scope")
        return expected

    def reserve(self, scope: WorkflowScope, owner_id: str, *, replace_existing: bool = False) -> Reservation:
        if not owner_id:
            raise ValueError("owner_id is required")
        key = self._key(scope)
        return self._backend.conditional_reserve(key, scope, owner_id, self.ttl_seconds, self._clock(), replace_existing)

    def renew(self, scope: WorkflowScope, owner_id: str, *, fencing_token: int) -> Reservation:
        key = self._key(scope)
        return self._backend.conditional_renew(key, scope, owner_id, fencing_token, self.ttl_seconds, self._clock())

    def claim_pending(
        self,
        scope: WorkflowScope,
        owner_id: str,
        *,
        expected_generation: int,
    ) -> tuple[WorkflowResult, Reservation]:
        """Claim a persisted governed checkpoint with a fresh lease epoch."""
        if not owner_id:
            raise ValueError("owner_id is required")
        key = self._key(scope)
        claim = getattr(self._backend, "conditional_claim_pending", None)
        if not callable(claim):
            raise TypeError("backend must implement atomic governed pending claims")
        return claim(key, scope, owner_id, expected_generation, self.ttl_seconds, self._clock())

    def pending_checkpoint(
        self, scope: WorkflowScope
    ) -> tuple[WorkflowResult, int]:
        """Read a pending checkpoint without reserving or extending a lease."""
        key = self._key(scope)
        read = getattr(self._backend, "conditional_pending_checkpoint", None)
        if not callable(read):
            raise TypeError("backend must implement governed pending checkpoint reads")
        return read(key, scope, self._clock())

    def get(self, scope: WorkflowScope, *, idempotency_key: str | None = None) -> WorkflowResult | None:
        key = self._key(scope, idempotency_key)
        return self._backend.conditional_get(key, scope, self._clock())

    def put(
        self,
        scope: WorkflowScope,
        owner_id: str,
        result: WorkflowResult,
        *,
        fencing_token: int | None = None,
        retain_lease: bool = False,
    ) -> None:
        if not owner_id:
            raise ValueError("owner_id is required")
        key = self._key(scope)
        compact = _compact_result(result)
        if fencing_token is None:
            raise ReservationRequiredError("fencing token is required")
        put = self._backend.conditional_put
        arguments = (
            key,
            scope,
            owner_id,
            compact,
            fencing_token,
            self.ttl_seconds,
            self.max_entries,
            self.max_bytes,
            self._clock(),
        )
        # Keep the established backend port callable for terminal results.
        # Governed pending checkpoints fail closed when an adapter cannot
        # express the distinct retention contract; silently falling back to a
        # worker-lease TTL would make human approval non-resumable.
        try:
            parameters = inspect.signature(put).parameters
            supports_pending_retention = (
                "pending_checkpoint_retention_seconds" in parameters
                or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values())
            )
        except (TypeError, ValueError):
            supports_pending_retention = False
        governed_pending = (
            compact.evaluation.status == "PENDING_APPROVAL"
            and compact.governed_execution is not None
        )
        if governed_pending and not supports_pending_retention:
            raise TypeError(
                "backend must implement distinct governed pending checkpoint retention"
            )
        kwargs = {"retain_lease": retain_lease}
        if supports_pending_retention:
            kwargs["pending_checkpoint_retention_seconds"] = self.pending_checkpoint_retention_seconds
        put(*arguments, **kwargs)

    def release(self, scope: WorkflowScope, owner_id: str, *, fencing_token: int | None = None) -> None:
        key = self._key(scope)
        if fencing_token is None:
            raise ScopeMismatchError("fencing token is required")
        self._backend.conditional_release(key, scope, owner_id, fencing_token, self._clock())

    def _purge_expired(self) -> None:
        now = self._clock()
        for key, lease in list(self._inflight.items()):
            if lease.expires_at <= now:
                del self._inflight[key]
        for key, entry in list(self._results.items()):
            if entry.expires_at <= now:
                self._total_bytes -= entry.size_bytes
                del self._results[key]

    def _evict_to_limits(self) -> None:
        while len(self._results) > self.max_entries or self._total_bytes > self.max_bytes:
            _, entry = self._results.popitem(last=False)
            self._total_bytes -= entry.size_bytes


class WorkflowStore(Protocol):
    def get_or_reserve(
        self,
        idempotency_key: str,
    ) -> tuple[WorkflowResult | None, bool]: ...

    def put(self, idempotency_key: str, result: WorkflowResult) -> None: ...

    def release(self, idempotency_key: str) -> None: ...


@dataclass(frozen=True)
class _CacheEntry:
    result: WorkflowResult
    size_bytes: int
    expires_at: float


def _truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _compact_result(result: WorkflowResult) -> WorkflowResult:
    # Replay state is a persistence boundary, not merely an alarm cache.  Each
    # workflow sub-object can contain operator-facing text supplied by an
    # untrusted signal, so apply the shared recursive sanitizer everywhere.
    dimensions = {}
    for key, value in list(result.alarm.dimensions.items())[:32]:
        if any(part in key.lower() for part in ("password", "secret", "token", "webhook")):
            dimensions[key] = "[REDACTED]"
        elif isinstance(value, str):
            dimensions[key] = _truncate(_redact_sensitive(value), 256)
        elif isinstance(value, (int, float, bool)) or value is None:
            dimensions[key] = value

    alarm = replace(
        result.alarm,
        raw={},
        title=_truncate(_redact_sensitive(result.alarm.title), 512),
        message=_truncate(_redact_sensitive(result.alarm.message), 1024),
        dimensions=dimensions,
    )
    report = replace(
        result.report,
        title=_truncate(_redact_sensitive(result.report.title), 1024),
        summary=_truncate(_redact_sensitive(result.report.summary), 2048),
        root_cause_hypothesis=_truncate(_redact_sensitive(result.report.root_cause_hypothesis), 2048),
        remediation_summary=_truncate(_redact_sensitive(result.report.remediation_summary), 2048),
        problem_management_recommendation=_truncate(
            _redact_sensitive(result.report.problem_management_recommendation),
            2048,
        ),
    )
    detection = replace(
        result.detection,
        rationale=_truncate(_redact_sensitive(result.detection.rationale), 2048),
        evidence=[replace(item, summary=_truncate(_redact_sensitive(item.summary), 2048),
                          attributes=_redact_sensitive(item.attributes))
                  for item in result.detection.evidence],
    )
    plan = replace(
        result.plan,
        summary=_truncate(_redact_sensitive(result.plan.summary), 2048),
        steps=[_truncate(_redact_sensitive(step), 2048) for step in result.plan.steps],
        expected_outcome=_truncate(_redact_sensitive(result.plan.expected_outcome), 2048),
        blast_radius=_truncate(_redact_sensitive(result.plan.blast_radius), 1024),
    )
    evaluation = replace(result.evaluation, reasons=[_truncate(_redact_sensitive(reason), 1024)
                                                      for reason in result.evaluation.reasons])
    execution = replace(result.execution,
                        actions=[_truncate(_redact_sensitive(action), 1024) for action in result.execution.actions],
                        details=_redact_sensitive(result.execution.details))
    verification = replace(result.verification,
                           checks=[_truncate(_redact_sensitive(check), 1024) for check in result.verification.checks],
                           follow_up=[_truncate(_redact_sensitive(item), 1024) for item in result.verification.follow_up])
    return replace(result, alarm=alarm, detection=detection, plan=plan,
                   evaluation=evaluation, execution=execution,
                   verification=verification, report=report)


class InMemoryWorkflowStore:
    """Compact replay guard for local tests and one warm Function container.

    The cache is not a durable workflow store. OCI deployments must replace it
    with a transactional conditional backend and Queue visibility leases.
    """

    def __init__(
        self,
        *,
        max_entries: int = 128,
        max_bytes: int = 4 * 1024 * 1024,
        ttl_seconds: int = 900,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1 or max_bytes < 1 or ttl_seconds < 1:
            raise ValueError("cache limits must be positive")
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._results: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._inflight: set[str] = set()
        self._total_bytes = 0
        self._lock = Lock()

    @property
    def current_bytes(self) -> int:
        with self._lock:
            self._purge_expired()
            return self._total_bytes

    @property
    def entry_count(self) -> int:
        with self._lock:
            self._purge_expired()
            return len(self._results)

    def get(self, idempotency_key: str) -> WorkflowResult | None:
        # Never honor the historical provider-event-only namespace.  A provider
        # event id is not globally unique and must be wrapped by WorkflowScope.
        if idempotency_key.startswith("event:"):
            return None
        with self._lock:
            self._purge_expired()
            entry = self._results.get(idempotency_key)
            if entry is not None:
                self._results.move_to_end(idempotency_key)
                return entry.result
            return None

    def get_or_reserve(
        self,
        idempotency_key: str,
    ) -> tuple[WorkflowResult | None, bool]:
        if idempotency_key.startswith("event:"):
            raise ScopeMismatchError("unscoped event idempotency keys are not accepted")
        with self._lock:
            self._purge_expired()
            entry = self._results.get(idempotency_key)
            if entry is not None:
                self._results.move_to_end(idempotency_key)
                return entry.result, False
            if idempotency_key in self._inflight:
                raise WorkflowInProgress("workflow delivery is already being processed")
            self._inflight.add(idempotency_key)
            return None, True

    def put(self, idempotency_key: str, result: WorkflowResult) -> None:
        if idempotency_key.startswith("event:"):
            # Compatibility boundary: silently discard legacy unscoped writes.
            # They must never become readable replay state.
            return
        compact = _compact_result(result)
        serialized = json.dumps(
            compact.to_dict(include_raw=False),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        size_bytes = len(serialized)

        with self._lock:
            self._inflight.discard(idempotency_key)
            self._purge_expired()
            if size_bytes > self.max_bytes:
                # A failed oversized replacement must not remove a previously
                # committed replay result for the same key.
                return
            previous = self._results.pop(idempotency_key, None)
            if previous is not None:
                self._total_bytes -= previous.size_bytes
            self._results[idempotency_key] = _CacheEntry(
                result=compact,
                size_bytes=size_bytes,
                expires_at=self._clock() + self.ttl_seconds,
            )
            self._total_bytes += size_bytes
            self._evict_to_limits()

    def release(self, idempotency_key: str) -> None:
        if idempotency_key.startswith("event:"):
            return
        with self._lock:
            self._inflight.discard(idempotency_key)

    def clear(self) -> None:
        with self._lock:
            self._results.clear()
            self._inflight.clear()
            self._total_bytes = 0

    def _purge_expired(self) -> None:
        now = self._clock()
        expired = [key for key, entry in self._results.items() if entry.expires_at <= now]
        for key in expired:
            entry = self._results.pop(key)
            self._total_bytes -= entry.size_bytes

    def _evict_to_limits(self) -> None:
        while len(self._results) > self.max_entries or self._total_bytes > self.max_bytes:
            _, entry = self._results.popitem(last=False)
            self._total_bytes -= entry.size_bytes
