# SPDX-License-Identifier: Apache-2.0
"""Verifier. Recompute, compare, check context, check every attempt, else "not confirmed"."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import LAYOUT_LABEL
from .approval import (APPROVAL_KEYS, ATTEMPT_BASE_KEYS, ApprovalError, decide, parse_time)
from .canonicalize import CanonicalizationError, canonical_bytes, digest, digest_bytes
from .log import check_chain, head_of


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


def verify_log(entries: list[dict], *, expect_head: str | None = None,
               expect_length: int | None = None) -> Report:
    report = Report(length=len(entries), head=head_of(entries))
    findings = report.findings
    findings.extend(check_chain(entries))
    if findings:
        return report  # nothing else is trustworthy on a broken chain

    approvals: dict[str, dict] = {}
    consumed: set[str] = set()
    attempt_count = 0
    for entry in entries:
        where = f"entry {entry['seq']}"
        record = entry["record"]
        if entry["kind"] == "approval":
            _check_approval_record(record, where, findings)
            if not isinstance(record, dict) or "approval_id" not in record:
                continue
            if record["approval_id"] in approvals:
                findings.append(f"{where}: duplicate approval_id {record['approval_id']!r}")
                continue
            approvals[record["approval_id"]] = record
            continue

        # attempt
        attempt_count += 1
        if not isinstance(record, dict):
            findings.append(f"{where}: attempt record is not an object")
            continue
        outcome = record.get("outcome")
        expected_keys = set(ATTEMPT_BASE_KEYS)
        if outcome == "failed":
            expected_keys.add("error")
        if outcome == "refused":
            expected_keys.add("reason")
        if set(record) != expected_keys:
            findings.append(f"{where}: attempt record members {sorted(set(record) ^ expected_keys)} do not fit outcome {outcome!r}")
            continue
        if record["attempt_id"] != f"att-{attempt_count:04d}":
            findings.append(f"{where}: attempt_id {record['attempt_id']!r} is out of sequence")
        try:
            parse_time(record["attempted_at"])
            if record["consumed_at"] is not None:
                parse_time(record["consumed_at"])
        except ApprovalError as exc:
            findings.append(f"{where}: {exc}")
            continue
        approval = approvals.get(record["approval_id"])
        if approval is not None and parse_time(record["attempted_at"]) < parse_time(approval["issued_at"]):
            findings.append(f"{where}: attempt is dated before the approval was issued")
        try:
            decision = decide(approval, record["approval_id"] in consumed, job_id=record["job_id"],
                              session_id=record["session_id"], presented_digest=record["presented_digest"],
                              attempted_at=record["attempted_at"])
        except (KeyError, TypeError, ApprovalError) as exc:
            findings.append(f"{where}: cannot evaluate this attempt against its approval ({exc!r})")
            continue
        expected_consumed = record["attempted_at"] if decision.consumes else None
        if record["consumed_at"] != expected_consumed:
            findings.append(f"{where}: consumed_at is {record['consumed_at']!r}, rules require {expected_consumed!r} (R2.1, R2.2)")
        if decision.proceed:
            if outcome not in ("succeeded", "failed"):
                findings.append(f"{where}: attempt was live and must show succeeded or failed, not {outcome!r}")
        else:
            if outcome != "refused":
                findings.append(f"{where}: attempt must be refused ({decision.reason}), recorded as {outcome!r}")
            elif record["reason"] != decision.reason:
                findings.append(f"{where}: refusal reason is {record['reason']!r}, rules require {decision.reason!r}")
        if record["consumed_at"] is not None:
            consumed.add(record["approval_id"])

    if expect_head is not None and report.head != expect_head:
        findings.append("head digest differs from the expected head (log was truncated, extended, or rewritten)")
    if expect_length is not None and report.length != expect_length:
        findings.append(f"log has {report.length} entries, expected {expect_length} (truncated or extended)")
    if expect_head is None and expect_length is None:
        report.notes.append("truncation NOT checked: no external head digest or length was supplied (RFC R1.3, AER-1 §13)")
    report.approvals = approvals
    return report
