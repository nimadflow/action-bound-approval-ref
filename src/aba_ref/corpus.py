# SPDX-License-Identifier: Apache-2.0
"""OPTIONAL adapter for one published AER-1 corpus file: base/unicode-vectors.json.

Why only this file: its format is described inside the file itself (a "spec" string,
a "desc" per vector, and the fields below), so nothing has to be guessed. The
receipt-shaped files in the corpus follow the AER-1 receipt schema and are NOT
handled here (future work). This is not an AER-1 implementation.

Fields used, and only these:
  name, expected ("match" or "mismatch"), payload_utf8_hex, sha256 (bare lowercase hex)
  payload_base64 is cross-checked when present.

Rule applied: SHA-256 of the exact payload bytes, with NO Unicode normalization.
  expected == "match"    -> recomputed digest must equal sha256
  expected == "mismatch" -> recomputed digest must differ from sha256
Anything else about a vector is reported as unsupported, never as a pass.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import Any


@dataclass
class VectorResult:
    name: str
    status: str   # "pass", "fail", or "unsupported"
    detail: str


def check_unicode_vectors(doc: Any) -> list[VectorResult]:
    if not isinstance(doc, dict) or not isinstance(doc.get("vectors"), list):
        return [VectorResult("(document)", "unsupported", "no 'vectors' array")]
    results = []
    for index, vector in enumerate(doc["vectors"]):
        name = vector.get("name", f"#{index}") if isinstance(vector, dict) else f"#{index}"
        if not isinstance(vector, dict):
            results.append(VectorResult(name, "unsupported", "vector is not an object"))
            continue
        expected = vector.get("expected")
        hex_payload = vector.get("payload_utf8_hex")
        committed = vector.get("sha256")
        if expected not in ("match", "mismatch") or not isinstance(hex_payload, str) or not isinstance(committed, str):
            results.append(VectorResult(name, "unsupported", "missing or unknown documented fields"))
            continue
        try:
            payload = bytes.fromhex(hex_payload)
            payload.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            results.append(VectorResult(name, "unsupported", "payload_utf8_hex is not valid UTF-8 hex"))
            continue
        b64 = vector.get("payload_base64")
        if b64 is not None:
            try:
                if base64.b64decode(b64, validate=True) != payload:
                    results.append(VectorResult(name, "fail", "payload_base64 and payload_utf8_hex disagree"))
                    continue
            except (binascii.Error, ValueError):
                results.append(VectorResult(name, "fail", "payload_base64 is not valid base64"))
                continue
        recomputed = hashlib.sha256(payload).hexdigest()
        equal = recomputed == committed
        ok = equal if expected == "match" else not equal
        results.append(VectorResult(name, "pass" if ok else "fail",
                                    f"expected {expected}; recomputed {recomputed[:16]}... {'equals' if equal else 'differs from'} committed"))
    return results
