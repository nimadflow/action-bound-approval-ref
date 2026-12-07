# SPDX-License-Identifier: Apache-2.0
"""Published byte layout: RFC 8785 (JCS), UTF-8, no Unicode normalization, SHA-256.

A digest is written as "sha256:" plus lowercase hex. This module never applies
NFC or NFD to anything (RFC R4.3).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

import jcs

_MAX_SAFE_INT = 2**53 - 1


class CanonicalizationError(ValueError):
    pass


def _check(value: Any, path: str = "$") -> None:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise CanonicalizationError(f"{path}: integer outside the IEEE 754 safe range; use a string")
        return
    if isinstance(value, float):
        raise CanonicalizationError(f"{path}: floats are not accepted by this reference; use a decimal string")
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"{path}: object keys must be strings")
            _check(item, f"{path}.{key}")
        return
    raise CanonicalizationError(f"{path}: unsupported type {type(value).__name__}")


def canonical_bytes(obj: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of a JSON-compatible object."""
    _check(obj)
    raw = jcs.canonicalize(obj, utf8=True)
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return raw


def digest_bytes(raw: bytes) -> str:
    """Digest of exact bytes: 'sha256:' + lowercase hex."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def digest(obj: Any) -> str:
    """Digest of the canonical bytes of obj."""
    return digest_bytes(canonical_bytes(obj))


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise CanonicalizationError(f"duplicate member name {key!r}")
        out[key] = value
    return out


def loads_strict(text: str) -> Any:
    """json.loads that rejects duplicate member names and non-finite numbers."""

    def bad_constant(name):
        raise CanonicalizationError(f"non-finite number {name}")

    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=bad_constant)
