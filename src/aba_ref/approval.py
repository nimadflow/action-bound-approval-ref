# SPDX-License-Identifier: Apache-2.0
"""Approval issue, dispatch, refusal, and read-back. RFC #401 v4 record rules.

The log is the source of truth. Whether an approval is consumed, and whether
an unknown outcome still blocks the job, is derived by replaying the log.
The producer and the verifier call the same classify() function.

Consumption happens at dispatch (R2.1). A refusal recorded before send
consumes nothing (R2.4.1). A timeout after send is outcome "unknown" and the
approval stays consumed (R2.4.2). observed_digest is computed here, over the
invocation this function was about to send, and stored inside the record the
log chains (R2.7.1).
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, replace
from typing import Any, Callable

from . import LAYOUT_LABEL
from .canonicalize import CanonicalizationError, digest
from .log import AppendOnlyLog

TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
ATTEMPT_ID_RE = re.compile(r"^att-\d{4}$")
READBACK_ID_RE = re.compile(r"^rb-\d{4}$")

APPROVAL_KEYS = {
    "approval_id", "approver", "approver_channel", "bound_fields", "canonicalization",
    "digest_scope", "excluded_fields", "expires_at", "invocation_digest", "issued_at",
    "job_id", "max_uses", "session_id",
}

# Post-dispatch errors that mean the outcome is not known (R2.4.2).
UNKNOWN_ERRORS = frozenset({"upstream_timeout", "executor_exception", "interrupted"})

EVIDENCE_PLATFORM = "platform_refused_before_send"
EVIDENCE_BLOCKED = "blocked_before_send"
EVIDENCE_DISPATCHER = "dispatcher_refused_before_send"
EVIDENCE_NOT_EXECUTED = "operator_stated_not_executed"

# Sentinel for a record that has no observed_digest member at all.
ABSENT: Any = object()

READBACK_RESULTS = ("inconclusive", "non_execution_confirmed", "version_changed")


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


def digest_text_ok(value: Any) -> bool:
    return value is None or (isinstance(value, str) and DIGEST_RE.fullmatch(value) is not None)


@dataclass(frozen=True)
class Decision:
    """What the dispatcher must record. action "send" means the executor may run."""

    action: str
    reason: str | None = None
    error: str | None = None
    consumes: bool = False
    dispatch: str = "none"
    evidence: str | None = None
    include_observed: bool = False
    # att-0002 omits observed_digest. A matching value is still acceptable.
    # v5 att-0000 carries it: the dispatcher hashed the bytes it was about to send.
    observed_optional: bool = False
    impact: str | None = None
    evidence_operator: str | None = None


def readback_confirms_non_execution(record: dict) -> bool:
    """R2.6.2. An unchanged version or a missing idempotency key does not confirm."""
    if record.get("result") != "non_execution_confirmed":
        return False
    if record.get("late_arrival") == "rejected":
        return True
    return record.get("original_request") == "cannot_land"


@dataclass
class LogState:
    approvals: dict[str, dict]
    consumed: set[str]
    blocked: set[str]
    blocked_jobs: set[str]
    attempt_ids: set[str]
    attempts: dict[str, dict]
    readback_ids: set[str]
    readbacks: list[dict]


def _empty_state() -> LogState:
    return LogState(
        approvals={}, consumed=set(), blocked=set(), blocked_jobs=set(),
        attempt_ids=set(), attempts={}, readback_ids=set(), readbacks=[],
    )


def _record_consumes(record: dict) -> bool:
    if record.get("consumed_at") is not None:
        return True
    if record.get("outcome") == "unknown":
        return True
    return record.get("dispatch") in ("sent", "unshown")


def _attempt_cleared(state: LogState, attempt: dict) -> bool:
    related = [
        item for item in state.readbacks
        if item.get("attempt_id") == attempt.get("attempt_id")
        and item.get("approval_id") == attempt.get("approval_id")
    ]
    # This reference has no reconcile step. A changed version keeps the action blocked (R2.6.3).
    if any(item.get("result") == "version_changed" for item in related):
        return False
    for item in related:
        if not readback_confirms_non_execution(item):
            continue
        try:
            if parse_time(item["recorded_at"]) >= parse_time(attempt["attempted_at"]):
                return True
        except (ApprovalError, KeyError, TypeError):
            continue
    return False


def _refresh_blocked(state: LogState) -> None:
    blocked: set[str] = set()
    jobs: set[str] = set()
    for record in state.attempts.values():
        if record.get("outcome") != "unknown" or _attempt_cleared(state, record):
            continue
        approval_id = record.get("approval_id")
        if isinstance(approval_id, str):
            blocked.add(approval_id)
        job_id = record.get("job_id")
        if isinstance(job_id, str):
            jobs.add(job_id)
        approval = state.approvals.get(approval_id) if isinstance(approval_id, str) else None
        if isinstance(approval, dict) and isinstance(approval.get("job_id"), str):
            jobs.add(approval["job_id"])
    state.blocked = blocked
    state.blocked_jobs = jobs


def replay(entries: list[dict]) -> LogState:
    """Fold log entries into approval, consumption, and unknown-outcome state."""
    state = _empty_state()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        record = entry.get("record")
        if not isinstance(record, dict):
            continue
        kind = entry.get("kind")
        if kind == "approval":
            approval_id = record.get("approval_id")
            if isinstance(approval_id, str):
                state.approvals.setdefault(approval_id, record)
        elif kind == "attempt":
            attempt_id = record.get("attempt_id")
            if isinstance(attempt_id, str):
                state.attempt_ids.add(attempt_id)
                state.attempts[attempt_id] = record
            approval_id = record.get("approval_id")
            if _record_consumes(record) and isinstance(approval_id, str):
                state.consumed.add(approval_id)
        elif kind == "readback":
            readback_id = record.get("readback_id")
            if isinstance(readback_id, str):
                state.readback_ids.add(readback_id)
            state.readbacks.append(record)
    _refresh_blocked(state)
    return state


def _refuse(reason: str, evidence: str, include_observed: bool, *, observed_optional: bool = False) -> Decision:
    return Decision(
        action="refuse", reason=reason, consumes=False, dispatch="none", evidence=evidence,
        include_observed=include_observed, observed_optional=observed_optional,
    )


def _is_digest(value: Any) -> bool:
    return isinstance(value, str)


def classify(approval: dict | None, *, consumed: bool, blocked: bool, job_id: str, session_id: str,
             presented_digest: str | None, observed_digest: Any, attempted_at: str,
             platform_refusal: str | None = None, dispatcher_refusal: str | None = None,
             impact: str | None = None, evidence_operator: str | None = None,
             statement: str | None = None) -> Decision:
    """Decide the attempt from the approval state and the two digests.

    observed_digest is ABSENT when the record has no such member. The producer
    always passes a str or None, because it hashes the invocation itself.

    platform_refusal is the agent host recording a schema refusal on its own
    side. dispatcher_refusal is the dispatching party recording that refusal
    over the bytes it was about to send (R2.7.1, R2.7.4).
    """
    if approval is None:
        return _refuse("approval_unknown", EVIDENCE_BLOCKED, _is_digest(observed_digest))
    if job_id != approval["job_id"] or session_id != approval["session_id"]:
        return _refuse("context_mismatch", EVIDENCE_BLOCKED, _is_digest(observed_digest))
    if blocked:
        # R2.4.4. The worked example records this reason and omits observed_digest.
        return _refuse("outcome_unknown", EVIDENCE_BLOCKED, False, observed_optional=True)
    if consumed:
        return _refuse("approval_already_consumed", EVIDENCE_BLOCKED, _is_digest(observed_digest))
    if parse_time(attempted_at) >= parse_time(approval["expires_at"]):
        return _refuse("approval_expired", EVIDENCE_BLOCKED, _is_digest(observed_digest))

    def finish(decision: Decision) -> Decision:
        # R2.7.5 applies only to a live, in-context approval. Trusting a no-dispatch
        # or not_executed statement there would leave the approval reusable.
        # R2.7.4: the dispatching party must be the one that writes that evidence.
        # A statement the agent host recorded (platform_refused_before_send) is the
        # host's own claim, so it is not positive evidence for a high-impact call
        # even when the caller attaches another operator's label.
        if decision.action == "send":
            return replace(decision, impact=impact, evidence_operator=None)
        operator = evidence_operator if impact == "high" else None
        decision = replace(decision, impact=impact, evidence_operator=operator)
        host_wrote = decision.evidence == EVIDENCE_PLATFORM
        independent = evidence_operator == "other_operator" and not host_wrote
        if impact == "high" and not independent:
            reason = decision.reason
            if decision.action == "not_executed" and reason is None:
                reason = "not_executed"
            recorded_operator = "agent_host" if host_wrote else (evidence_operator or "agent_host")
            return replace(
                decision,
                action="unknown",
                reason=reason,
                error="no_independent_operator",
                consumes=True,
                dispatch="unshown",
                evidence=None,
                evidence_operator=recorded_operator,
                observed_optional=False,
                impact="high",
            )
        return decision

    if _is_digest(presented_digest) and _is_digest(observed_digest) and presented_digest != observed_digest:
        # R2.7.3. This holds even when presented_digest equals the approved digest.
        return finish(_refuse("digest_mismatch", EVIDENCE_DISPATCHER, True))
    if statement == "not_executed":
        return finish(Decision(
            action="not_executed", consumes=False, dispatch="none",
            evidence=EVIDENCE_NOT_EXECUTED, include_observed=True,
        ))
    if dispatcher_refusal == "schema_validation":
        # The dispatcher refuses before send and hashes the bytes it was about to send.
        return finish(_refuse("schema_validation", EVIDENCE_DISPATCHER, True))
    if platform_refusal == "schema_validation":
        return finish(_refuse("schema_validation", EVIDENCE_PLATFORM, False, observed_optional=True))
    if observed_digest is None or (observed_digest is ABSENT and presented_digest is None):
        return finish(_refuse("invocation_not_canonicalizable", EVIDENCE_BLOCKED, True))
    if observed_digest is ABSENT:
        if presented_digest != approval["invocation_digest"]:
            return finish(_refuse("digest_mismatch", EVIDENCE_DISPATCHER, True))
        return finish(Decision(action="send", consumes=True, dispatch="sent", include_observed=True))
    if presented_digest != observed_digest or observed_digest != approval["invocation_digest"]:
        return finish(_refuse("digest_mismatch", EVIDENCE_DISPATCHER, True))
    return finish(Decision(action="send", consumes=True, dispatch="sent", include_observed=True))


def _observed_member(observed_digest: Any) -> str | None:
    return observed_digest if isinstance(observed_digest, str) else None


def presend_record(decision: Decision, *, approval_id: str, attempt_id: str, attempted_at: str,
                   job_id: str, session_id: str, presented_digest: str | None,
                   observed_digest: Any) -> dict:
    """Build the attempt record for a decision that does not call the executor."""
    if decision.action == "send":
        raise ApprovalError("presend_record is only for an attempt that does not send")
    outcome = {"refuse": "refused", "unknown": "unknown", "not_executed": "not_executed"}[decision.action]
    record: dict[str, Any] = {
        "approval_id": approval_id,
        "attempt_id": attempt_id,
        "attempted_at": attempted_at,
        "consumed_at": attempted_at if decision.consumes else None,
        "dispatch": decision.dispatch,
        "job_id": job_id,
        "outcome": outcome,
        "presented_digest": presented_digest,
        "session_id": session_id,
    }
    if decision.evidence is not None:
        record["dispatch_evidence"] = decision.evidence
    if decision.error is not None:
        record["error"] = decision.error
    if decision.impact is not None:
        record["impact"] = decision.impact
    if decision.include_observed:
        record["observed_digest"] = _observed_member(observed_digest)
    if decision.reason is not None:
        record["reason"] = decision.reason
    if decision.evidence_operator is not None:
        record["evidence_operator"] = decision.evidence_operator
    return record


def sent_record(*, approval_id: str, attempt_id: str, attempted_at: str, job_id: str, session_id: str,
                presented_digest: str, observed_digest: str, outcome: str, error: str | None,
                impact: str | None) -> dict:
    record: dict[str, Any] = {
        "approval_id": approval_id,
        "attempt_id": attempt_id,
        "attempted_at": attempted_at,
        "consumed_at": attempted_at,
        "dispatch": "sent",
        "job_id": job_id,
        "observed_digest": observed_digest,
        "outcome": outcome,
        "presented_digest": presented_digest,
        "session_id": session_id,
    }
    if error is not None:
        record["error"] = error
    if impact is not None:
        record["impact"] = impact
    return record


def _fresh_id(prefix: str, used: set[str], start: int) -> str:
    number = start
    while f"{prefix}-{number:04d}" in used:
        number += 1
        if number > 9999:
            raise ApprovalError(f"no free {prefix} id")
    return f"{prefix}-{number:04d}"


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
        state = replay(tx.entries)
        if approval_id in state.approvals:
            raise ApprovalError(f"approval_id {approval_id!r} already exists")
        if job_id in state.blocked_jobs:
            raise ApprovalError("refusing to issue a new approval while an attempt outcome is unknown (R2.4.3)")
        tx.append("approval", record)
    return record


def _hash_invocation(invocation: Any) -> str | None:
    try:
        return digest(invocation)
    except CanonicalizationError:
        return None


def attempt(log: AppendOnlyLog, *, approval_id: str, invocation: Any, job_id: str, session_id: str,
            executor: Callable[[Any], Any], now: str | None = None, attempt_id: str | None = None,
            presented_digest: str | None = None, presented_invocation: Any = None,
            platform_refusal: str | None = None, dispatcher_refusal: str | None = None,
            impact: str | None = None, evidence_operator: str | None = None,
            statement: str | None = None) -> dict:
    """Present an invocation. The dispatcher hashes the bytes it would send (R2.7.1).

    `invocation` is those bytes. `presented_digest` is the caller's own claim, when
    the caller makes one. When the two differ the attempt is refused before send
    with reason digest_mismatch, including when the claim matches the approval
    (R2.7.3). The executor runs only after that check says send.

    `dispatcher_refusal="schema_validation"` is the worked example's pre-send
    refusal: the dispatching party records it, over the bytes it was about to
    send. `platform_refusal="schema_validation"` is the agent host recording that
    refusal on its own side. The evidence string is chosen here, not accepted
    from the caller (R2.7.4).

    `impact="high"` turns on R2.7.5. A no-dispatch or not_executed outcome then
    counts only when the dispatching party wrote it and evidence_operator is
    "other_operator" (a label for an operator other than the agent host).
    Otherwise the attempt is recorded unknown and the approval is consumed.
    The operator value is a label in this illustration. There is no key and no
    signature.
    """
    now = now or utc_now()
    parse_time(now)
    if presented_digest is not None and presented_invocation is not None:
        raise ApprovalError("pass presented_digest or presented_invocation, not both")
    if platform_refusal not in (None, "schema_validation"):
        raise ApprovalError("platform_refusal must be schema_validation")
    if dispatcher_refusal not in (None, "schema_validation"):
        raise ApprovalError("dispatcher_refusal must be schema_validation")
    if platform_refusal is not None and dispatcher_refusal is not None:
        raise ApprovalError("pass platform_refusal or dispatcher_refusal, not both")
    if impact not in (None, "high", "low"):
        raise ApprovalError("impact must be high or low")
    if evidence_operator not in (None, "other_operator", "agent_host"):
        raise ApprovalError("evidence_operator must be other_operator or agent_host")
    if evidence_operator is not None and impact != "high":
        raise ApprovalError("evidence_operator is used when impact is high (R2.7.5)")
    if statement not in (None, "not_executed"):
        raise ApprovalError("statement must be not_executed")
    if presented_digest is not None and DIGEST_RE.fullmatch(presented_digest) is None:
        raise ApprovalError("presented_digest must be sha256: and 64 lowercase hex characters")
    if attempt_id is not None and ATTEMPT_ID_RE.fullmatch(attempt_id) is None:
        raise ApprovalError("attempt_id must look like att-0003")

    observed = _hash_invocation(invocation)
    if presented_digest is not None:
        presented = presented_digest
    elif presented_invocation is not None:
        presented = _hash_invocation(presented_invocation)
    else:
        presented = observed

    with log.transaction() as tx:
        state = replay(tx.entries)
        chosen = attempt_id or _fresh_id("att", state.attempt_ids, 0)
        if chosen in state.attempt_ids:
            raise ApprovalError(f"attempt_id {chosen!r} already exists")
        approval = state.approvals.get(approval_id)
        decision = classify(
            approval, consumed=approval_id in state.consumed, blocked=approval_id in state.blocked,
            job_id=job_id, session_id=session_id, presented_digest=presented, observed_digest=observed,
            attempted_at=now, platform_refusal=platform_refusal, dispatcher_refusal=dispatcher_refusal,
            impact=impact, evidence_operator=evidence_operator, statement=statement,
        )
        common = dict(
            approval_id=approval_id, attempt_id=chosen, attempted_at=now, job_id=job_id,
            session_id=session_id, presented_digest=presented, observed_digest=observed,
        )
        if decision.action != "send":
            record = presend_record(decision, **common)
            tx.append("attempt", record)
            return record
        if not isinstance(observed, str) or not isinstance(presented, str):
            raise ApprovalError("internal: send without digests")
        try:
            executor(invocation)
            outcome, error = "succeeded", None
        except ToolError as exc:
            if exc.code in UNKNOWN_ERRORS:
                outcome, error = "unknown", exc.code
            else:
                outcome, error = "failed", exc.code
        except Exception:
            outcome, error = "unknown", "executor_exception"
        except BaseException:
            outcome, error = "unknown", "interrupted"
            tx.append("attempt", sent_record(
                approval_id=approval_id, attempt_id=chosen, attempted_at=now, job_id=job_id,
                session_id=session_id, presented_digest=presented, observed_digest=observed,
                outcome=outcome, error=error, impact=decision.impact,
            ))
            raise
        record = sent_record(
            approval_id=approval_id, attempt_id=chosen, attempted_at=now, job_id=job_id,
            session_id=session_id, presented_digest=presented, observed_digest=observed,
            outcome=outcome, error=error, impact=decision.impact,
        )
        tx.append("attempt", record)
        return record


def read_back(log: AppendOnlyLog, *, approval_id: str, attempt_id: str, job_id: str, session_id: str,
              method: str, result: str, reason: str, recorded_at: str, readback_id: str | None = None,
              late_arrival: str | None = None, original_request: str | None = None) -> dict:
    """Append a read-back. This never edits the attempt it names (R2.6.1)."""
    parse_time(recorded_at)
    if result not in READBACK_RESULTS:
        raise ApprovalError(f"read-back result must be one of {', '.join(READBACK_RESULTS)}")
    if not isinstance(method, str) or not method or not isinstance(reason, str) or not reason:
        raise ApprovalError("read-back method and reason must be non-empty strings")
    if late_arrival not in (None, "rejected"):
        raise ApprovalError("late_arrival must be rejected")
    if original_request not in (None, "cannot_land"):
        raise ApprovalError("original_request must be cannot_land")
    if result == "non_execution_confirmed" and late_arrival != "rejected" and original_request != "cannot_land":
        raise ApprovalError(
            "a read-back confirms non-execution only when the original request can no longer land "
            "or the target can reject a late arrival (R2.6.2)")
    if result != "non_execution_confirmed" and (late_arrival or original_request):
        raise ApprovalError("late_arrival and original_request belong on a non_execution_confirmed read-back")
    if readback_id is not None and READBACK_ID_RE.fullmatch(readback_id) is None:
        raise ApprovalError("readback_id must look like rb-0001")

    record: dict[str, Any] = {
        "approval_id": approval_id,
        "attempt_id": attempt_id,
        "job_id": job_id,
        "method": method,
        "reason": reason,
        "recorded_at": recorded_at,
        "result": result,
        "session_id": session_id,
    }
    if late_arrival is not None:
        record["late_arrival"] = late_arrival
    if original_request is not None:
        record["original_request"] = original_request

    with log.transaction() as tx:
        state = replay(tx.entries)
        attempt_record = state.attempts.get(attempt_id)
        if attempt_record is None:
            raise ApprovalError(f"no attempt {attempt_id!r} to read back")
        if attempt_record.get("outcome") != "unknown":
            raise ApprovalError("a read-back names an attempt whose outcome is unknown (R2.6)")
        if attempt_record.get("approval_id") != approval_id:
            raise ApprovalError("read-back approval_id does not match the attempt")
        if attempt_record.get("job_id") != job_id or attempt_record.get("session_id") != session_id:
            raise ApprovalError("read-back job_id and session_id must match the attempt")
        if parse_time(recorded_at) < parse_time(attempt_record["attempted_at"]):
            raise ApprovalError("read-back is dated before the attempt")
        chosen = readback_id or _fresh_id("rb", state.readback_ids, 1)
        if chosen in state.readback_ids:
            raise ApprovalError(f"readback_id {chosen!r} already exists")
        record["readback_id"] = chosen
        tx.append("readback", record)
    return record
