# SPDX-License-Identifier: Apache-2.0
"""Approval issue, consume-on-attempt, and refusal. RFC #401 v2.1, R1 to R4.

The log is the source of truth. State (is this approval consumed?) is derived
by replaying the log, and the verifier uses the same decision function, so what
the producer does and what the verifier expects cannot drift apart.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass
from typing import Any, Callable

from . import LAYOUT_LABEL
from .canonicalize import CanonicalizationError, digest
from .log import AppendOnlyLog

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

APPROVAL_KEYS = {
    "approval_id", "approver", "approver_channel", "bound_fields", "canonicalization",
    "digest_scope", "excluded_fields", "expires_at", "invocation_digest", "issued_at",
    "job_id", "max_uses", "session_id",
}
ATTEMPT_BASE_KEYS = {
    "approval_id", "attempt_id", "attempted_at", "consumed_at", "job_id",
    "outcome", "presented_digest", "session_id",
}


class ApprovalError(Exception):
    pass


class ToolError(Exception):
    """Raised by an executor to report a failure with a short machine-readable code."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def parse_time(value: str) -> _dt.datetime:
    if not isinstance(value, str) or not TIME_RE.match(value):
        raise ApprovalError(f"timestamp must look like 2026-12-07T10:00:00Z, got {value!r}")
    return _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class Decision:
    proceed: bool          # True: the attempt is live and consumes the approval
    reason: str | None     # refusal reason when proceed is False
    consumes: bool         # True when the attempt spends the approval


def decide(approval: dict | None, consumed: bool, *, job_id: str, session_id: str,
           presented_digest: str | None, attempted_at: str) -> Decision:
    """Pure decision rule shared by the producer and the verifier.

    Choices that go beyond the RFC text (flagged in the README):
    - A wrong job or session never consumes (R3.3), so a stranger cannot burn an approval.
    - An approval that is consumed or expired is not live, so refusing it consumes nothing (R2.2).
    - A wrong digest presented inside the right context DOES consume: it is an attempt
      against a live approval (R2.1, R2.2) and quiet retries live there (R2.5).
    """
    if approval is None:
        return Decision(False, "approval_unknown", False)
    if job_id != approval["job_id"] or session_id != approval["session_id"]:
        return Decision(False, "context_mismatch", False)
    if consumed:
        return Decision(False, "approval_already_consumed", False)
    if parse_time(attempted_at) >= parse_time(approval["expires_at"]):
        return Decision(False, "approval_expired", False)
    if presented_digest is None:
        return Decision(False, "invocation_not_canonicalizable", True)
    if presented_digest != approval["invocation_digest"]:
        return Decision(False, "digest_mismatch", True)
    return Decision(True, None, True)


def replay(entries: list[dict]) -> tuple[dict[str, dict], set[str]]:
    """Return (approvals by id, ids that are consumed) from log entries."""
    approvals: dict[str, dict] = {}
    consumed: set[str] = set()
    for entry in entries:
        record = entry["record"]
        if entry["kind"] == "approval":
            approvals.setdefault(record["approval_id"], record)
        elif record.get("consumed_at") is not None:
            consumed.add(record["approval_id"])
    return approvals, consumed


def issue_approval(log: AppendOnlyLog, *, invocation: dict, approver: str, approver_channel: str,
                   job_id: str, session_id: str, approval_id: str, issued_at: str, expires_at: str,
                   bound_fields: list[str] | None = None, max_uses: int = 1) -> dict:
    """Record a human approval over the digest of the full canonical invocation (R1.1, R3, R4)."""
    if not isinstance(invocation, dict):
        raise ApprovalError("invocation must be a JSON object")
    if max_uses != 1:
        raise ApprovalError("this pattern uses a use count of exactly one (R3.2)")
    if parse_time(expires_at) <= parse_time(issued_at):
        raise ApprovalError("expires_at must be after issued_at")
    fields = list(bound_fields) if bound_fields is not None else sorted(invocation)
    if sorted(fields) != sorted(invocation) or len(set(fields)) != len(fields):
        raise ApprovalError("digest scope is full: bound_fields must name every invocation member exactly once (R4.1, R4.5)")
    record = {
        "approval_id": approval_id,
        "approver": approver,
        "approver_channel": approver_channel,
        "bound_fields": fields,
        "canonicalization": LAYOUT_LABEL,
        "digest_scope": "full",
        "excluded_fields": [],
        "expires_at": expires_at,
        "invocation_digest": digest(invocation),
        "issued_at": issued_at,
        "job_id": job_id,
        "max_uses": max_uses,
        "session_id": session_id,
    }
    with log.transaction() as tx:
        approvals, _ = replay(tx.entries)
        if approval_id in approvals:
            raise ApprovalError(f"approval_id {approval_id!r} already exists")
        tx.append("approval", record)
    return record


def attempt(log: AppendOnlyLog, *, approval_id: str, invocation: Any, job_id: str, session_id: str,
            executor: Callable[[Any], Any], now: str | None = None) -> dict:
    """Present an invocation against an approval. Always leaves a record (R2.2, R2.3).

    A live attempt consumes the approval BEFORE the executor runs, and the outcome
    (succeeded or failed) is recorded together with the consumption (R2.1, R2.2).
    There is no function in this package that re-arms an approval (R2.4).
    """
    now = now or utc_now()
    parse_time(now)
    try:
        presented = digest(invocation)
    except CanonicalizationError:
        presented = None
    with log.transaction() as tx:
        approvals, consumed = replay(tx.entries)
        number = sum(1 for e in tx.entries if e["kind"] == "attempt") + 1
        record: dict[str, Any] = {
            "approval_id": approval_id,
            "attempt_id": f"att-{number:04d}",
            "attempted_at": now,
            "consumed_at": None,
            "job_id": job_id,
            "outcome": "refused",
            "presented_digest": presented,
            "session_id": session_id,
        }
        decision = decide(approvals.get(approval_id), approval_id in consumed, job_id=job_id,
                          session_id=session_id, presented_digest=presented, attempted_at=now)
        if decision.consumes:
            record["consumed_at"] = now
        if not decision.proceed:
            record["reason"] = decision.reason
            tx.append("attempt", record)
            return record
        try:
            executor(invocation)
            record["outcome"] = "succeeded"
        except ToolError as exc:
            record["outcome"] = "failed"
            record["error"] = exc.code
        except Exception:
            record["outcome"] = "failed"
            record["error"] = "executor_exception"
        except BaseException:
            record["outcome"] = "failed"
            record["error"] = "interrupted"
            tx.append("attempt", record)
            raise
        tx.append("attempt", record)
        return record
