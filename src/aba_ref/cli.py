# SPDX-License-Identifier: Apache-2.0
"""Command line: demo, digest, issue, attempt, readback, verify, head, corpus-check."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import LAYOUT_LABEL, __version__
from .approval import ApprovalError, ToolError, attempt, issue_approval, read_back, utc_now
from .canonicalize import CanonicalizationError, canonical_bytes, digest, digest_bytes, loads_strict
from .corpus import check_unicode_vectors
from .log import AppendOnlyLog, LogError, head_of, make_entry, read_entries
from .verify import check_invocation, check_raw_bytes, verify_log

DEFAULT_VECTORS = Path(__file__).resolve().parents[2] / "testdata" / "rfc401_v5_vectors.json"


def _load_json_file(path: str):
    with open(path, "r", encoding="utf-8") as handle:
        return loads_strict(handle.read())


def _print_report(report) -> None:
    print(f"entries: {report.length}")
    print(f"head:    {report.head}")
    for note in report.notes:
        print(f"note:    {note}")
    for finding in report.findings:
        print(f"FINDING: {finding}")
    print("RESULT:  confirmed" if report.confirmed else "RESULT:  not confirmed")


def cmd_digest(args) -> int:
    obj = _load_json_file(args.file)
    raw = canonical_bytes(obj)
    print(f"layout:  {LAYOUT_LABEL}")
    print(f"bytes:   {len(raw)}")
    print(f"digest:  {digest_bytes(raw)}")
    if args.show_bytes:
        print(raw.decode("utf-8"))
    return 0


def cmd_issue(args) -> int:
    record = issue_approval(
        AppendOnlyLog(args.log), invocation=_load_json_file(args.invocation), approver=args.approver,
        approver_channel=args.channel, job_id=args.job, session_id=args.session, approval_id=args.approval_id,
        issued_at=args.issued_at or utc_now(), expires_at=args.expires_at,
        bound_fields=args.bound_fields.split(",") if args.bound_fields else None)
    print(f"approval recorded: {record['approval_id']}")
    print(f"invocation_digest: {record['invocation_digest']}")
    print(f"record digest:     {digest(record)}")
    return 0


def _stub_executor(mode: str):
    def run(_invocation):
        if mode == "timeout":
            raise ToolError("upstream_timeout")
        if mode == "reject":
            raise ToolError("rejected")
    return run


def cmd_attempt(args) -> int:
    record = attempt(
        AppendOnlyLog(args.log), approval_id=args.approval_id, invocation=_load_json_file(args.invocation),
        job_id=args.job, session_id=args.session, executor=_stub_executor(args.simulate), now=args.now,
        attempt_id=args.attempt_id, presented_digest=args.presented_digest,
        dispatcher_refusal="schema_validation" if args.simulate == "schema-refusal" else None,
        impact=args.impact, evidence_operator=args.evidence_operator,
        statement="not_executed" if args.statement == "not-executed" else None)
    print("(stub executor: no real side effect happens in this reference)")
    print(f"attempt:     {record['attempt_id']}  outcome: {record['outcome']}  dispatch: {record['dispatch']}")
    print(f"consumed_at: {record['consumed_at']}")
    if "presented_digest" in record:
        print(f"presented:   {record['presented_digest']}")
    if "observed_digest" in record:
        print(f"observed:    {record['observed_digest']}")
    if "reason" in record:
        print(f"reason:      {record['reason']}")
    if "error" in record:
        print(f"error:       {record['error']}")
    if "dispatch_evidence" in record:
        print(f"evidence:    {record['dispatch_evidence']}")
    if "impact" in record:
        print(f"impact:      {record['impact']}")
    if "evidence_operator" in record:
        print(f"operator:    {record['evidence_operator']}")
    print(f"record digest: {digest(record)}")
    return 0 if record["outcome"] != "refused" else 3


def cmd_readback(args) -> int:
    record = read_back(
        AppendOnlyLog(args.log), approval_id=args.approval_id, attempt_id=args.attempt_id,
        job_id=args.job, session_id=args.session, method=args.method, result=args.result,
        reason=args.reason, recorded_at=args.recorded_at, readback_id=args.readback_id,
        late_arrival=args.late_arrival, original_request="cannot_land" if args.original_cannot_land else None)
    print(f"readback: {record['readback_id']}  result: {record['result']}")
    print(f"record digest: {digest(record)}")
    return 0


def cmd_verify(args) -> int:
    entries = read_entries(args.log)
    report = verify_log(entries, expect_head=args.expect_head, expect_length=args.expect_length)
    if args.invocation:
        if not args.approval_id:
            print("--invocation needs --approval-id", file=sys.stderr)
            return 2
        approval = report.approvals.get(args.approval_id)
        if approval is None:
            report.findings.append(f"unknown approval_id {args.approval_id!r}")
        else:
            ok, got = check_invocation(_load_json_file(args.invocation), approval["invocation_digest"])
            if ok:
                report.notes.append(f"invocation matches the approved digest ({got})")
            else:
                report.findings.append(f"invocation digest {got} differs from approved digest")
    _print_report(report)
    return 0 if report.confirmed else 1


def cmd_head(args) -> int:
    entries = read_entries(args.log)
    print(f"entries: {len(entries)}")
    print(f"head:    {head_of(entries)}")
    return 0


def cmd_corpus_check(args) -> int:
    results = check_unicode_vectors(_load_json_file(args.file))
    for item in results:
        print(f"[{item.status.upper():11}] {item.name}: {item.detail}")
    bad = [item for item in results if item.status != "pass"]
    print(f"{len(results) - len(bad)}/{len(results)} vectors pass")
    return 0 if not bad else 1


def _line(label: str, got: str, expected: str, failures: list[str]) -> None:
    ok = got == expected
    if not ok:
        failures.append(label)
    print(f"  [{'OK' if ok else 'MISMATCH'}] {label}")
    print(f"        {got}")


def _parse_text(text: str):
    from .log import parse_lines
    return parse_lines(text.encode("utf-8"))


def cmd_demo(args) -> int:
    vectors_path = Path(args.vectors)
    if not vectors_path.is_file():
        print(f"vectors file not found: {vectors_path}", file=sys.stderr)
        return 2
    second = Path(str(args.log) + ".att0003")
    if os.path.exists(args.log) or second.exists():
        print(f"{args.log} already exists; choose another --log or delete it", file=sys.stderr)
        return 2
    v = json.loads(vectors_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    log = AppendOnlyLog(args.log)
    ex = v["example"]
    records = ex["records"]

    print("== 1. Canonicalize the invocation (RFC 8785 JCS, UTF-8, no normalization) ==")
    raw = canonical_bytes(ex["invocation"])
    print(f"  canonical bytes: {len(raw)} (RFC says {ex['invocation_canonical_length']})")
    _line("invocation_digest", digest_bytes(raw), v["digests"]["invocation"], failures)

    print("== 2. Issue the approval (bound to job, session, approver, expiry, one use) ==")
    appr = issue_approval(
        log, invocation=ex["invocation"], approver=ex["approval"]["approver"],
        approver_channel=ex["approval"]["approver_channel"], job_id=ex["job_id"],
        session_id=ex["session_id"], approval_id=ex["approval"]["approval_id"],
        issued_at=ex["approval"]["issued_at"], expires_at=ex["approval"]["expires_at"],
        bound_fields=ex["approval"]["bound_fields"])
    _line("approval record digest", digest(appr), v["digests"]["approval_record"], failures)

    print("== 3. att-0000: the dispatcher refuses before send, over the bytes it was about to send ==")
    a0 = attempt(
        log, approval_id=appr["approval_id"], invocation=ex["invocation"], job_id=ex["job_id"],
        session_id=ex["session_id"], executor=lambda _inv: None, now=ex["attempt_0_at"],
        dispatcher_refusal="schema_validation", impact="high", evidence_operator="other_operator")
    print(f"  outcome={a0['outcome']} dispatch={a0['dispatch']} consumed_at={a0['consumed_at']} reason={a0.get('reason')}")
    print(f"  evidence={a0.get('dispatch_evidence')} operator={a0.get('evidence_operator')}")
    print(f"  observed_digest={a0.get('observed_digest')}")
    _line("att-0000 digest", digest(a0), v["digests"]["att_0000"], failures)

    print("== 4. att-0001: dispatched, then times out. Outcome is unknown. observed_digest is the bytes sent ==")

    def failing_tool(_inv):
        raise ToolError("upstream_timeout")

    a1 = attempt(
        log, approval_id=appr["approval_id"], invocation=ex["invocation"], job_id=ex["job_id"],
        session_id=ex["session_id"], executor=failing_tool, now=ex["attempt_1_at"])
    print(f"  outcome={a1['outcome']} dispatch={a1['dispatch']} consumed_at={a1['consumed_at']} error={a1.get('error')}")
    print(f"  observed_digest={a1.get('observed_digest')}")
    _line("att-0001 digest", digest(a1), v["digests"]["att_0001"], failures)

    print("== 5. att-0002: retry while the outcome is unknown. Refused before send, consumes nothing ==")
    a2 = attempt(
        log, approval_id=appr["approval_id"], invocation=ex["invocation"], job_id=ex["job_id"],
        session_id=ex["session_id"], executor=failing_tool, now=ex["attempt_2_at"])
    print(f"  outcome={a2['outcome']} dispatch={a2['dispatch']} consumed_at={a2['consumed_at']} reason={a2.get('reason')}")
    _line("att-0002 digest", digest(a2), v["digests"]["att_0002"], failures)

    print("== 6. rb-0001: inconclusive read-back, appended. The action stays blocked ==")
    rb = read_back(
        log, approval_id=appr["approval_id"], attempt_id="att-0001", job_id=ex["job_id"],
        session_id=ex["session_id"], method="idempotency-key-lookup", result="inconclusive",
        reason="original_request_may_still_land", recorded_at=ex["readback_at"])
    print(f"  result={rb['result']} reason={rb['reason']}")
    _line("rb-0001 digest", digest(rb), v["digests"]["rb_0001"], failures)
    if a1 != records["att_0001"]:
        failures.append("att-0001 bytes changed")

    print("== 7. Verify the log ==")
    entries = log.entries()
    report = verify_log(entries)
    _print_report(report)
    if not report.confirmed:
        failures.append("log verification")
    if "example_head" in v["digests"]:
        _line("log head", report.head, v["digests"]["example_head"], failures)
    head, length = report.head, report.length
    report2 = verify_log(entries, expect_head=head, expect_length=length)
    print(f"  with the head and length held elsewhere: {'confirmed' if report2.confirmed else 'not confirmed'}")

    print("== 8. Negative vectors: each must NOT confirm against the approved digest ==")
    approved = v["digests"]["invocation"]
    for neg in v["negatives"]:
        if "bytes_utf8" in neg:
            ok, got = check_raw_bytes(neg["bytes_utf8"].encode("utf-8"), approved)
        else:
            ok, got = check_invocation(neg["invocation"], approved)
        good = (got == neg["digest"]) and not ok
        if not good:
            failures.append("negative: " + neg["name"])
        print(f"  [{'OK' if good else 'MISMATCH'}] {neg['name']}: not confirmed, digest {got[:23]}...")

    print("== 9. att-0003, a fresh approval: presented digest matches, the bytes about to send do not ==")
    other = AppendOnlyLog(str(second))
    issue_approval(
        other, invocation=ex["invocation"], approver=ex["approval"]["approver"],
        approver_channel=ex["approval"]["approver_channel"], job_id=ex["job_id"],
        session_id=ex["session_id"], approval_id=ex["approval"]["approval_id"],
        issued_at=ex["approval"]["issued_at"], expires_at=ex["approval"]["expires_at"],
        bound_fields=ex["approval"]["bound_fields"])
    called = {"n": 0}

    def must_not_run(_inv):
        called["n"] += 1

    a3 = attempt(
        other, approval_id=appr["approval_id"], invocation=ex["mismatch_invocation"], job_id=ex["job_id"],
        session_id=ex["session_id"], executor=must_not_run, now=ex["attempt_3_at"], attempt_id="att-0003",
        presented_digest=approved)
    print(f"  outcome={a3['outcome']} reason={a3.get('reason')} consumed_at={a3['consumed_at']} executor_calls={called['n']}")
    print(f"  presented={a3.get('presented_digest')}")
    print(f"  observed ={a3.get('observed_digest')}")
    _line("att-0003 digest", digest(a3), v["digests"]["att_0003"], failures)
    if a3.get("reason") != "digest_mismatch" or a3.get("consumed_at") is not None or called["n"] != 0:
        failures.append("att-0003 refusal")
    third = verify_log(other.entries())
    print(f"  refusal log: {'confirmed' if third.confirmed else 'not confirmed'}")
    if not third.confirmed:
        failures.append("att-0003 verification")
    forged = dict(a3)
    forged["outcome"] = "succeeded"
    forged["dispatch"] = "sent"
    forged["consumed_at"] = forged["attempted_at"]
    del forged["reason"]
    del forged["dispatch_evidence"]
    forged_entries = [other.entries()[0], make_entry(2, other.entries()[0]["entry_digest"], "attempt", forged)]
    forged_report = verify_log(forged_entries)
    print(f"  same digests recorded as a success: {'confirmed' if forged_report.confirmed else 'not confirmed'}")
    if forged_report.confirmed:
        failures.append("presented_digest alone")
    print("  An implementation that accepts this success because presented_digest matches the approval has not implemented R2.7.")

    print("== 10. Tamper and truncation checks on copies of the log ==")
    text = Path(args.log).read_text(encoding="utf-8")
    tampered = text.replace("upstream_timeout", "none_at_all", 1)
    t_report = verify_log(_parse_text(tampered))
    print(f"  edited an error code in the middle: {'confirmed' if t_report.confirmed else 'not confirmed'}")
    if t_report.confirmed:
        failures.append("tamper detection")
    truncated = "".join(text.splitlines(keepends=True)[:-1])
    plain = verify_log(_parse_text(truncated))
    anchored = verify_log(_parse_text(truncated), expect_head=head, expect_length=length)
    print(f"  dropped the last entry, no external head: {'confirmed' if plain.confirmed else 'not confirmed'}  <- the chain alone cannot see this")
    print(f"  dropped the last entry, head and length held elsewhere: {'confirmed' if anchored.confirmed else 'not confirmed'}")
    if not plain.confirmed or anchored.confirmed:
        failures.append("truncation behavior")

    print()
    print("DEMO RESULT: " + ("all checks as expected" if not failures else "FAILED: " + ", ".join(failures)))
    print("Synthetic values only. Not a security proof.")
    return 0 if not failures else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aba_ref", description="Reference implementation of action-bound one-time approval (not a security proof).")
    p.add_argument("--version", action="version", version=f"aba_ref {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("demo", help="run the RFC #401 v5 worked example end to end")
    d.add_argument("--log", default="demo_log.jsonl")
    d.add_argument("--vectors", default=str(DEFAULT_VECTORS))
    d.set_defaults(func=cmd_demo)

    g = sub.add_parser("digest", help="canonicalize a JSON file and print its digest")
    g.add_argument("file")
    g.add_argument("--show-bytes", action="store_true")
    g.set_defaults(func=cmd_digest)

    i = sub.add_parser("issue", help="record an approval for an invocation file")
    i.add_argument("--log", required=True)
    i.add_argument("--invocation", required=True)
    i.add_argument("--approval-id", required=True)
    i.add_argument("--approver", required=True)
    i.add_argument("--channel", required=True)
    i.add_argument("--job", required=True)
    i.add_argument("--session", required=True)
    i.add_argument("--issued-at")
    i.add_argument("--expires-at", required=True)
    i.add_argument("--bound-fields", help="comma-separated; default is every member in sorted order")
    i.set_defaults(func=cmd_issue)

    a = sub.add_parser("attempt", help="present an invocation file against an approval (stub executor)")
    a.add_argument("--log", required=True)
    a.add_argument("--invocation", required=True)
    a.add_argument("--approval-id", required=True)
    a.add_argument("--job", required=True)
    a.add_argument("--session", required=True)
    a.add_argument("--simulate", choices=["success", "timeout", "schema-refusal", "reject"], default="success")
    a.add_argument("--now")
    a.add_argument("--attempt-id")
    a.add_argument("--presented-digest", help="caller claim; the file is what the dispatcher would send")
    a.add_argument("--impact", choices=["high", "low"])
    a.add_argument("--evidence-operator", choices=["other_operator", "agent_host"])
    a.add_argument("--statement", choices=["not-executed"])
    a.set_defaults(func=cmd_attempt)

    r = sub.add_parser("readback", help="append a read-back for an unknown attempt")
    r.add_argument("--log", required=True)
    r.add_argument("--approval-id", required=True)
    r.add_argument("--attempt-id", required=True)
    r.add_argument("--job", required=True)
    r.add_argument("--session", required=True)
    r.add_argument("--method", required=True)
    r.add_argument("--result", required=True, choices=["inconclusive", "non_execution_confirmed", "version_changed"])
    r.add_argument("--reason", required=True)
    r.add_argument("--recorded-at", required=True)
    r.add_argument("--readback-id")
    r.add_argument("--late-arrival", choices=["rejected"])
    r.add_argument("--original-cannot-land", action="store_true")
    r.set_defaults(func=cmd_readback)

    v = sub.add_parser("verify", help="verify a log (exit 0 confirmed, 1 not confirmed)")
    v.add_argument("log")
    v.add_argument("--expect-head")
    v.add_argument("--expect-length", type=int)
    v.add_argument("--invocation")
    v.add_argument("--approval-id")
    v.set_defaults(func=cmd_verify)

    h = sub.add_parser("head", help="print the head digest and length to store elsewhere")
    h.add_argument("log")
    h.set_defaults(func=cmd_head)

    c = sub.add_parser("corpus-check", help="optional: check a local copy of the AER-1 unicode-vectors.json")
    c.add_argument("file")
    c.set_defaults(func=cmd_corpus_check)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ApprovalError, LogError, CanonicalizationError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
