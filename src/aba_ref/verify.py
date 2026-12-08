# SPDX-License-Identifier: Apache-2.0
"""Verifier for the v4 record rules.

A dispatched attempt is confirmed only when observed_digest equals the approved
digest. presented_digest alone does not confirm it (R2.7.3). A high-impact
no-dispatch or not_executed record counts only with evidence_operator
"other_operator" (R2.7.5). That value is a label, not a signature.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import LAYOUT_LABEL
from .approval import (
    ABSENT, APPROVAL_KEYS, ATTEMPT_ID_RE, EVIDENCE_DISPATCHER, READBACK_ID_RE, READBACK_RESULTS,
    UNKNOWN_ERRORS, ApprovalError, Decision, classify, digest_text_ok, parse_time, presend_record,
    readback_confirms_non_execution, replay, sent_record,
)
from .canonicalize import CanonicalizationError, digest, digest_bytes
from .log import check_chain, head_of

READBACK_BASE = {
    "approval_id", "attempt_id", "job_id", "method", "readback_id",
    "reason", "recorded_at", "result", "session_id",
}


@dataclass
class Report:
    findings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    length: int = 0
    head: str | None = None
    approvals: dict[str, dict] = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return not self.findings


def check_invocation(invocation: Any, approved_digest: str) -> tuple[bool, str]:
    """Recompute the digest from the object under the published layout and compare."""
    try:
        got = digest(invocation)
    except CanonicalizationError as exc:
        return False, f"not confirmed: cannot canonicalize ({exc})"
    if got == approved_digest:
        return True, got
    return False, got


def check_raw_bytes(raw: bytes, approved_digest: str) -> tuple[bool, str]:
    """Digest of the exact executed bytes (R4.2). Wrong member order or normalization means no match."""
    got = digest_bytes(raw)
    return got == approved_digest, got


def _show(mapping: dict, key: str) -> str:
    if key not in mapping:
        return "absent"
    return repr(mapping[key])


def _diff(got: dict, expected: dict) -> str:
    parts = []
    for key in sorted(set(got) | set(expected)):
        if (key in got) != (key in expected) or got.get(key) != expected.get(key):
            parts.append(f"{key}: record has {_show(got, key)}, rules require {_show(expected, key)}")
    return "; ".join(parts)


def _check_approval_record(record: dict, where: str, findings: list[str]) -> None:
    if not isinstance(record, dict) or set(record) != APPROVAL_KEYS:
        keys = sorted(set(record) ^ APPROVAL_KEYS) if isinstance(record, dict) else "not an object"
        findings.append(f"{where}: approval record has unexpected or missing members ({keys})")
        return
    if record["canonicalization"] != LAYOUT_LABEL:
        findings.append(f"{where}: not confirmed, byte layout {record['canonicalization']!r} is not the layout this verifier implements (R4.2)")
    if record["digest_scope"] != "full" or record["excluded_fields"] != []:
        findings.append(f"{where}: subset digest scopes are not supported by this reference (R4.4 not implemented)")
    if record["max_uses"] != 1:
        findings.append(f"{where}: max_uses must be 1")
    if not (isinstance(record["bound_fields"], list) and all(isinstance(f, str) for f in record["bound_fields"])
            and len(set(record["bound_fields"])) == len(record["bound_fields"])):
        findings.append(f"{where}: bound_fields must be a list of unique strings")
    digest_value = record["invocation_digest"]
    if not (isinstance(digest_value, str) and digest_value.startswith("sha256:") and len(digest_value) == 71):
        findings.append(f"{where}: invocation_digest is not 'sha256:' plus 64 hex characters")
    try:
        if parse_time(record["expires_at"]) <= parse_time(record["issued_at"]):
            findings.append(f"{where}: expires_at is not after issued_at")
    except ApprovalError as exc:
        findings.append(f"{where}: {exc}")


def _policy_match(decision: Decision, record: dict, expected: dict) -> str | None:
    got = dict(record)
    if decision.observed_optional and "observed_digest" in got and "observed_digest" not in expected:
        observed = got.pop("observed_digest")
        if observed != record.get("presented_digest"):
            return "observed_digest differs from presented_digest, so the reason must be digest_mismatch (R2.7.3)"
    if got != expected:
        return _diff(got, expected)
    return None


def _check_sent(decision: Decision, record: dict, approval: dict, where: str, findings: list[str]) -> None:
    outcome = record.get("outcome")
    if outcome not in ("succeeded", "failed", "unknown"):
        findings.append(f"{where}: a live attempt must record succeeded, failed, or unknown, not {outcome!r}")
        return
    error = record["error"] if "error" in record else None
    if outcome == "succeeded" and error is not None:
        findings.append(f"{where}: a succeeded attempt has no error member")
        return
    if outcome in ("failed", "unknown") and not isinstance(error, str):
        findings.append(f"{where}: outcome {outcome!r} needs an error code")
        return
    if error in UNKNOWN_ERRORS and outcome != "unknown":
        findings.append(f"{where}: error {error!r} after dispatch is outcome unknown (R2.4.2)")
    approved = approval.get("invocation_digest")
    if (record.get("observed_digest") != approved or record.get("presented_digest") != approved
            or record.get("observed_digest") != record.get("presented_digest")):
        findings.append(f"{where}: a dispatched attempt must carry observed_digest and presented_digest equal to the approved digest (R2.7.1, R2.7.3)")
    expected = sent_record(
        approval_id=record.get("approval_id"), attempt_id=record.get("attempt_id"),
        attempted_at=record.get("attempted_at"), job_id=record.get("job_id"), session_id=record.get("session_id"),
        presented_digest=record.get("presented_digest"),
        observed_digest=record["observed_digest"] if "observed_digest" in record else None,
        outcome=outcome, error=None if outcome == "succeeded" else error, impact=decision.impact,
    )
    if record != expected:
        findings.append(f"{where}: dispatched record does not match the rules ({_diff(record, expected)})")


def _check_attempt(state, record: dict, where: str, findings: list[str]) -> None:
    if not isinstance(record, dict):
        findings.append(f"{where}: attempt record is not an object")
        return
    base = {"approval_id", "attempt_id", "attempted_at", "consumed_at", "dispatch", "job_id", "outcome", "presented_digest", "session_id"}
    if not base <= set(record):
        findings.append(f"{where}: attempt record is missing {sorted(base - set(record))}")
        return
    if ATTEMPT_ID_RE.fullmatch(str(record.get("attempt_id"))) is None:
        findings.append(f"{where}: attempt_id {record.get('attempt_id')!r} must look like att-0000")
        return
    if record["attempt_id"] in state.attempt_ids:
        findings.append(f"{where}: duplicate attempt_id {record['attempt_id']!r}")
        return
    if not digest_text_ok(record.get("presented_digest")):
        findings.append(f"{where}: presented_digest is not null or sha256: plus 64 hex characters")
        return
    if "observed_digest" in record and not digest_text_ok(record.get("observed_digest")):
        findings.append(f"{where}: observed_digest is not null or sha256: plus 64 hex characters")
        return
    try:
        parse_time(record["attempted_at"])
        if record["consumed_at"] is not None:
            parse_time(record["consumed_at"])
    except ApprovalError as exc:
        findings.append(f"{where}: {exc}")
        return
    approval = state.approvals.get(record["approval_id"])
    if approval is not None:
        try:
            if parse_time(record["attempted_at"]) < parse_time(approval["issued_at"]):
                findings.append(f"{where}: attempt is dated before the approval was issued")
        except ApprovalError as exc:
            findings.append(f"{where}: {exc}")
            return
    observed = record["observed_digest"] if "observed_digest" in record else ABSENT
    reason = record.get("reason")
    evidence_name = record.get("dispatch_evidence")
    platform = None
    dispatcher_refusal = None
    if reason == "schema_validation":
        # A dispatcher refusal carries dispatcher_refused_before_send, or, when
        # R2.7.5 downgrades it, the observed digest and no evidence string.
        # A host refusal omits observed_digest (platform_refused_before_send,
        # or the same downgrade without that digest).
        if evidence_name == EVIDENCE_DISPATCHER or (
            evidence_name is None and record.get("outcome") == "unknown" and "observed_digest" in record
        ):
            dispatcher_refusal = "schema_validation"
        else:
            platform = "schema_validation"
    statement = "not_executed" if record.get("outcome") == "not_executed" or reason == "not_executed" else None
    impact = record["impact"] if "impact" in record else None
    operator = record["evidence_operator"] if "evidence_operator" in record else None
    if impact not in (None, "high", "low"):
        findings.append(f"{where}: impact {impact!r} is not high or low")
        return
    if operator not in (None, "other_operator", "agent_host"):
        findings.append(f"{where}: evidence_operator {operator!r} is not a known label")
        return
    try:
        decision = classify(
            approval, consumed=record["approval_id"] in state.consumed,
            blocked=record["approval_id"] in state.blocked, job_id=record["job_id"],
            session_id=record["session_id"], presented_digest=record["presented_digest"],
            observed_digest=observed, attempted_at=record["attempted_at"],
            platform_refusal=platform, dispatcher_refusal=dispatcher_refusal,
            impact=impact, evidence_operator=operator, statement=statement,
        )
    except (KeyError, TypeError, ApprovalError) as exc:
        findings.append(f"{where}: cannot evaluate this attempt against its approval ({exc!r})")
        return
    if decision.action == "send":
        if approval is None:
            findings.append(f"{where}: cannot dispatch without an approval")
            return
        _check_sent(decision, record, approval, where, findings)
        return
    if (record.get("dispatch") == "sent" and decision.action == "refuse"
            and decision.reason == "digest_mismatch"):
        # A fail-open dispatcher: presented_digest and observed_digest differ, and the call left anyway.
        findings.append(
            f"{where}: dispatched although presented_digest and observed_digest differ; "
            "R2.7.3 requires a refusal with reason digest_mismatch")
        return
    expected = presend_record(
        decision, approval_id=record["approval_id"], attempt_id=record["attempt_id"],
        attempted_at=record["attempted_at"], job_id=record["job_id"], session_id=record["session_id"],
        presented_digest=record["presented_digest"], observed_digest=observed,
    )
    mismatch = _policy_match(decision, record, expected)
    if mismatch:
        findings.append(f"{where}: {mismatch}")


def _check_readback(state, record: dict, where: str, findings: list[str]) -> None:
    if not isinstance(record, dict):
        findings.append(f"{where}: read-back record is not an object")
        return
    unknown = set(record) - READBACK_BASE - {"late_arrival", "original_request"}
    missing = READBACK_BASE - set(record)
    if unknown or missing:
        findings.append(f"{where}: read-back members do not match the record ({sorted(unknown | missing)})")
        return
    if record["result"] not in READBACK_RESULTS:
        findings.append(f"{where}: read-back result {record['result']!r} is not a known result")
        return
    if not isinstance(record["method"], str) or not record["method"] or not isinstance(record["reason"], str) or not record["reason"]:
        findings.append(f"{where}: read-back method and reason must be non-empty strings")
        return
    if READBACK_ID_RE.fullmatch(str(record["readback_id"])) is None:
        findings.append(f"{where}: readback_id {record['readback_id']!r} must look like rb-0001")
        return
    if record["readback_id"] in state.readback_ids:
        findings.append(f"{where}: duplicate readback_id {record['readback_id']!r}")
        return
    if record["result"] != "non_execution_confirmed":
        if "late_arrival" in record or "original_request" in record:
            findings.append(f"{where}: late_arrival and original_request belong on a confirmed non-execution read-back")
            return
    else:
        if "late_arrival" in record and record["late_arrival"] != "rejected":
            findings.append(f"{where}: late_arrival must be rejected")
        if "original_request" in record and record["original_request"] != "cannot_land":
            findings.append(f"{where}: original_request must be cannot_land")
        if not readback_confirms_non_execution(record):
            findings.append(f"{where}: non-execution is confirmed only when a late arrival can be rejected or the original request can no longer land (R2.6.2)")
    attempt = state.attempts.get(record["attempt_id"])
    if attempt is None:
        findings.append(f"{where}: read-back names {record['attempt_id']!r}, which is not an earlier attempt (R2.6.1)")
        return
    if attempt.get("outcome") != "unknown":
        findings.append(f"{where}: read-back names an attempt whose outcome is {attempt.get('outcome')!r}, not unknown")
    if attempt.get("approval_id") != record["approval_id"]:
        findings.append(f"{where}: read-back approval_id does not match the attempt")
    if attempt.get("job_id") != record["job_id"] or attempt.get("session_id") != record["session_id"]:
        findings.append(f"{where}: read-back job or session does not match the attempt")
    try:
        if parse_time(record["recorded_at"]) < parse_time(attempt["attempted_at"]):
            findings.append(f"{where}: read-back is dated before the attempt")
    except ApprovalError as exc:
        findings.append(f"{where}: {exc}")


def verify_log(entries: list[dict], *, expect_head: str | None = None,
               expect_length: int | None = None) -> Report:
    report = Report(length=len(entries), head=head_of(entries))
    findings = report.findings
    findings.extend(check_chain(entries))
    if findings:
        return report  # nothing else is trustworthy on a broken chain

    for index, entry in enumerate(entries):
        where = f"entry {entry['seq']}"
        state = replay(entries[:index])
        record = entry["record"]
        if entry["kind"] == "approval":
            _check_approval_record(record, where, findings)
            if not isinstance(record, dict) or "approval_id" not in record:
                continue
            if record["approval_id"] in state.approvals:
                findings.append(f"{where}: duplicate approval_id {record['approval_id']!r}")
                continue
            if record.get("job_id") in state.blocked_jobs:
                findings.append(f"{where}: new approval issued while an attempt outcome is unknown (R2.4.3)")
            continue
        if entry["kind"] == "attempt":
            _check_attempt(state, record, where, findings)
            continue
        if entry["kind"] == "readback":
            _check_readback(state, record, where, findings)

    if expect_head is not None and report.head != expect_head:
        findings.append("head digest differs from the expected head (log was truncated, extended, or rewritten)")
    if expect_length is not None and report.length != expect_length:
        findings.append(f"log has {report.length} entries, expected {expect_length} (truncated or extended)")
    if expect_head is None and expect_length is None:
        report.notes.append("truncation NOT checked: no external head digest or length was supplied (RFC R1.3, AER-1 §13)")
    report.approvals = replay(entries).approvals
    return report
