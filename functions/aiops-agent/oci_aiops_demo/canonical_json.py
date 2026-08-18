"""Small, strict RFC 8785/JCS subset used by the local governance seam.

This intentionally accepts only I-JSON values needed by the demo.  It does
not attempt to be a general purpose JSON canonicalizer (in particular,
floating point values are rejected rather than normalized).
"""
from __future__ import annotations

import json
import math
from typing import Any

_MAX_SAFE_INTEGER = 2**53 - 1


def _validate(value: Any) -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        # RFC 8785 serializes Unicode scalar values.  A lone UTF-16
        # surrogate cannot be represented in canonical UTF-8 and must never
        # be accepted as an alternate spelling of a signed value.
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("strings must not contain lone surrogates") from exc
        return
    if isinstance(value, int):
        if not -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
            raise ValueError("integer is outside the I-JSON safe range")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non-finite numbers are not permitted")
        raise TypeError("floating point values are not permitted")
    if isinstance(value, list):
        for item in value:
            _validate(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("object keys must be strings")
            _validate(item)
        return
    raise TypeError(f"unsupported JSON value: {type(value).__name__}")


def _utf16_sort_key(value: str) -> bytes:
    # JCS orders object member names by their UTF-16 code units, not Python's
    return value.encode("utf-16be")


def _ordered(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _ordered(value[key]) for key in sorted(value, key=_utf16_sort_key)}
    if isinstance(value, list):
        return [_ordered(item) for item in value]
    return value


def canonicalize(value: Any) -> bytes:
    """Return deterministic UTF-8 canonical JSON for accepted I-JSON values."""
    _validate(value)
    text = json.dumps(_ordered(value), ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return text.encode("utf-8")
