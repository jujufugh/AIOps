"""Content-aware handling for untrusted operational signal text.

Provider payloads may put credentials in arbitrary diagnostic fields, so key
name filtering alone is not sufficient. These helpers retain benign
surrounding prose while replacing credential-shaped material.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

_SENSITIVE_NAME = (
    r"(?:[a-z0-9]+(?:[-_.][a-z0-9]+)*[-_.])?"
    r"(?:password|passwd|passcode|passphrase|secret|token|credential|webhook|cookie|"
    r"private[-_ ]?key|api[-_ ]?key|access[-_ ]?key|authorization|"
    r"(?:db|user|admin|account)[-_]?pwd|pwd|customer[-_ ]?(?:note|marker))"
    r"(?:[-_.][a-z0-9]+(?:[-_.][a-z0-9]+)*)?"
)
_QUOTED_ASSIGNMENT = re.compile(
    rf"(?is)(?P<label>\b{_SENSITIVE_NAME}\b\s*[:=]\s*)(?P<quote>[\"'])(?P<value>.*?)(?P=quote)"
)
_ASSIGNMENT = re.compile(
    rf"(?im)(?P<label>\b{_SENSITIVE_NAME}\b\s*[:=]\s*)(?P<value>[^\s,;&]+)"
)
_WHITESPACE_TOKEN = re.compile(
    r"(?i)(?P<label>\b(?:auth[-_ ]?token|authorization|bearer)\b\s+)(?P<value>[^\s,;&]+)"
)
_AUTH_SCHEME = re.compile(
    r"(?im)(\bauthorization\b\s*:\s*(?:\\t|\\n|\s)*(?:basic|bearer|digest)\b)[^\r\n]*"
)
_FLEX_ASSIGNMENT = re.compile(r"(?is)(\baws_secret_access_key\b\s*[:=]\s*)[^\s,;&]+")
_API_KEY = re.compile(r"(?is)(\bapi[-_ ]?key\b\s*(?:\\n|\\t|\s)*[:=]\s*)[^\s,;&]+")
_JSON_CREDENTIAL = re.compile(
    r"""(?i)(["'][a-z0-9_-]*(?:password|passwd|pwd|passcode|passphrase|secret|token|"""
    r"""credential|webhook|cookie|privatekey|apikey|accesskey)[a-z0-9_-]*["']"""
    r"""\s*:\s*["'])[^"']*(["'])"""
)
_NATURAL_CREDENTIAL = re.compile(
    r"(?i)(\b(?:(?:database|db|user|account|admin|oracle)\s+)?"
    r"(?:password|passwd|pwd|passcode|passphrase|secret|api[-_ ]?key|auth[-_ ]?token)"
    r"\s+(?:is|was|equals?)\s+)[^\s,;&]+"
)
# URI userinfo is dangerous regardless of scheme.  Restrict the replacement to
# plausible URI prefixes so ordinary "a:b@c" prose remains intact.
_USERINFO = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)[^\s/@]+(@)")
_JDBC_ORACLE = re.compile(
    r"""(?ix)
    (?P<prefix>
        \bjdbc:oracle:thin:
        (?:"[^"\r\n/]*"|'[^'\r\n/]*'|[^\s/:@'"]+)/
    )
    (?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s@'"]+)
    (?P<suffix>@)
    """
)
_SQLPLUS_EXECUTABLE = re.compile(
    r"""(?ix)
    (?P<prefix>
        \bsqlplus\b[^\r\n]*?\s+["']?
        (?:"[^"\r\n/]*"|'[^'\r\n/]*'|[^\s/'"@]+)/
    )
    (?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s@'"]+)
    (?P<suffix>@|(?=[\s'"]|$))
    """
)
_SQLPLUS_CONNECT = re.compile(
    r"""(?ix)
    (?P<prefix>
        \bconn(?:ect)?\b\s+["']?
        (?:"[^"\r\n/]*"|'[^'\r\n/]*'|[^\s/'"@]+)/
    )
    (?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s@'"]+)
    (?P<suffix>@|(?=[\s'"]|$))
    """
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
# Deliberate security/canary markers are treated as sensitive test/customer
# content.  This is intentionally narrow and does not redact normal OCIDs or
# ordinary hyphenated identifiers.
_CANARY = re.compile(r"(?i)\b(?:security|customer)[-_][a-z0-9_-]*canary[a-z0-9_-]*\b")
_FORBIDDEN_OPERATIONAL_CONTENT = re.compile(
    r"(?is)"
    r"(?:password|passwd|pwd|passphrase|secret|token|auth[_ -]?token|api[_ -]?key|credential|private[_ -]?key|webhook|customer[_ -]?(?:note|marker))"
    r"\s*[:=]"
    r"|(?:(?:database|db|user|account|admin|oracle)\s+)?(?:password|passwd|pwd|passcode|passphrase|secret|api[_ -]?key|auth[_ -]?token)\s+(?:is|was|equals?)\s+\S+"
    r"|(?:bearer|authorization|auth[_ -]?token)\s+[A-Za-z0-9._~+/=-]{1,}"
    r"|\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
    r"|-----BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)\s+KEY-----"
    r"|\bselect\s+.+\s+from\b"
    r"|\b(?:full\s+)?(?:log|trace)\s+(?:body|content)"
    r"|\b(?:diagnostic|support)\s*(?:package|bundle)"
    r"|stack\s+trace"
)


def redact_text(value: str) -> str:
    """Replace credential-shaped substrings without discarding useful text."""

    value = _PRIVATE_KEY.sub("[REDACTED]", value)
    value = _CANARY.sub("[REDACTED]", value)
    value = _JWT.sub("[REDACTED]", value)
    value = _AUTH_SCHEME.sub(r"\1[REDACTED]", value)
    value = _FLEX_ASSIGNMENT.sub(r"\1[REDACTED]", value)
    value = _API_KEY.sub(r"\1[REDACTED]", value)
    value = _JSON_CREDENTIAL.sub(r"\1[REDACTED]\2", value)
    value = _NATURAL_CREDENTIAL.sub(r"\1[REDACTED]", value)
    value = _QUOTED_ASSIGNMENT.sub(r"\g<label>[REDACTED]", value)
    value = _WHITESPACE_TOKEN.sub(r"\g<label>[REDACTED]", value)
    value = _JDBC_ORACLE.sub(r"\g<prefix>[REDACTED]\g<suffix>", value)
    value = _SQLPLUS_EXECUTABLE.sub(r"\g<prefix>[REDACTED]\g<suffix>", value)
    value = _SQLPLUS_CONNECT.sub(r"\g<prefix>[REDACTED]\g<suffix>", value)
    value = _USERINFO.sub(r"\1[REDACTED]\2", value)
    value = _ASSIGNMENT.sub(r"\g<label>[REDACTED]", value)
    return re.sub(
        r"(?i)([?&](?:token|access_token|api[_-]?key|apikey|secret|password|signature)=)[^&#\s]+",
        r"\1[REDACTED]",
        value,
    )


def _is_sensitive_key(key: str) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", key.lower())
    return normalized.endswith("pwd") or any(part in normalized for part in (
        "authorization", "credential", "password", "passcode", "secret",
        "token", "webhook", "cookie", "privatekey", "apikey", "accesskey",
    ))


def redact_value(value: Any, *, sensitive_key: bool = False) -> Any:
    """Recursively sanitize JSON-compatible values."""

    if sensitive_key and value not in (None, ""):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {
            str(key): redact_value(item, sensitive_key=_is_sensitive_key(str(key)))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value


def sanitize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a recursively sanitized copy of an ingress payload."""

    return redact_value(payload)


def contains_forbidden_content(value: str) -> bool:
    """Identify credentials or raw diagnostic content in normalized records."""

    return isinstance(value, str) and bool(_FORBIDDEN_OPERATIONAL_CONTENT.search(value))


def validate_controlled_reference(reference: str, *, strict: bool = True) -> bool:
    """Validate a non-network, immutable operational evidence reference.

    Strict references use the single evidence authority and an exact lowercase
    SHA-256 content address. The non-strict mode exists only while version 1.0
    local fixtures are migrated; it still rejects userinfo, query strings,
    fragments, whitespace, HTTP(S), and mutable aliases.
    """

    if not isinstance(reference, str) or not reference or any(ch.isspace() for ch in reference):
        return False
    parsed = urlsplit(reference)
    if (
        parsed.scheme not in {"object", "loganalytics", "audit"}
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return False
    path = parsed.path.lstrip("/")
    if strict:
        return (
            parsed.scheme == "object"
            and parsed.hostname == "evidence"
            and bool(re.fullmatch(r"sha256:[0-9a-f]{64}", path))
        )
    return bool(path) and not re.search(
        r"(?:/|^)(?:latest|current|mutable)(?:/|$)",
        path,
        re.IGNORECASE,
    )
