# SPDX-License-Identifier: Apache-2.0
"""Command line: demo, digest, issue, attempt, verify, head, corpus-check."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import LAYOUT_LABEL, __version__
from .approval import ApprovalError, ToolError, attempt, issue_approval, replay, utc_now
from .canonicalize import CanonicalizationError, canonical_bytes, digest, digest_bytes, loads_strict
from .corpus import check_unicode_vectors
from .log import AppendOnlyLog, LogError, head_of, read_entries
from .verify import check_invocation, check_raw_bytes, verify_log

DEFAULT_VECTORS = Path(__file__).resolve().parents[2] / "testdata" / "rfc401_v2_1_vectors.json"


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
    return run


def cmd_attempt(args) -> int:
    record = attempt(
        AppendOnlyLog(args.log), approval_id=args.approval_id, invocation=_load_json_file(args.invocation),
        job_id=args.job, session_id=args.session, executor=_stub_executor(args.simulate), now=args.now)
    print("(stub executor: no real side effect happens in this reference)")
    print(f"attempt:     {record['attempt_id']}  outcome: {record['outcome']}")
    print(f"consumed_at: {record['consumed_at']}")
    if "reason" in record:
        print(f"reason:      {record['reason']}")
    if "error" in record:
        print(f"error:       {record['error']}")
    print(f"record digest: {digest(record)}")
    return 0 if record["outcome"] != "refused" else 3


def cmd_verify(args) -> int:
    entries = read_entries(args.log)
    report = verify_log(entries, expect_head=args.expect_head, expect_length=args.expect_length)
    if args.invocation:
        if not args.approval_id:
            print("--invocation needs --approval-id", file=sys.stderr)
            return 2
        approvals, _ = replay(entries) if report.confirmed or not report.findings else ({}, set())
        approval = approvals.get(args.approval_id)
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
    for r in results:
        print(f"[{r.status.upper():11}] {r.name}: {r.detail}")
    bad = [r for r in results if r.status != "pass"]
    print(f"{len(results) - len(bad)}/{len(results)} vectors pass")
    return 0 if not bad else 1


def _line(label: str, got: str, expected: str, failures: list[str]) -> None:
    ok = got == expected
    if not ok:
        failures.append(label)
    print(f"  [{'OK' if ok else 'MISMATCH'}] {label}")
    print(f"        {got}")


def cmd_demo(args) -> int:
    vectors_path = Path(args.vectors)
    if not vectors_path.is_file():
        print(f"vectors file not found: {vectors_path}", file=sys.stderr)
        return 2
    if os.path.exists(args.log):
        print(f"{args.log} already exists; choose another --log or delete it", file=sys.stderr)
        return 2
    v = json.loads(vectors_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    log = AppendOnlyLog(args.log)
    ex = v["example"]

    print("== 1. Canonicalize the invocation (RFC 8785 JCS, UTF-8, no normalization) ==")
    raw = canonical_bytes(ex["invocation"])
    print(f"  canonical bytes: {len(raw)} (RFC says {ex['invocation_canonical_length']})")
    _line("invocation_digest", digest_bytes(raw), v["digests"]["invocation"], failures)

    print("== 2. Issue the approval (bound to job, session, approver, expiry, one use) ==")
    appr = issue_approval(log, invocation=ex["invocation"], approver=ex["approval"]["approver"],
                          approver_channel=ex["approval"]["approver_channel"], job_id=ex["job_id"],
                          session_id=ex["session_id"], approval_id=ex["approval"]["approval_id"],
                          issued_at=ex["approval"]["issued_at"], expires_at=ex["approval"]["expires_at"],
                          bound_fields=ex["approval"]["bound_fields"])
    _line("approval record digest", digest(appr), v["digests"]["approval_record"], failures)

    print("== 3. Attempt 1: live, consumes the approval, tool fails ==")

    def failing_tool(_inv):
        raise ToolError("upstream_timeout")

    a1 = attempt(log, approval_id=appr["approval_id"], invocation=ex["invocation"], job_id=ex["job_id"],
                 session_id=ex["session_id"], executor=failing_tool, now=ex["attempt_1_at"])
    print(f"  outcome={a1['outcome']} consumed_at={a1['consumed_at']} error={a1.get('error')}")
    _line("attempt 1 digest", digest(a1), v["digests"]["attempt_1"], failures)

    print("== 4. Attempt 2: approval already consumed, refused and still recorded ==")
    a2 = attempt(log, approval_id=appr["approval_id"], invocation=ex["invocation"], job_id=ex["job_id"],
                 session_id=ex["session_id"], executor=failing_tool, now=ex["attempt_2_at"])
    print(f"  outcome={a2['outcome']} consumed_at={a2['consumed_at']} reason={a2.get('reason')}")
    _line("attempt 2 digest", digest(a2), v["digests"]["attempt_2"], failures)

    print("== 5. Verify the log ==")
    entries = log.entries()
    report = verify_log(entries)
    _print_report(report)
    if not report.confirmed:
        failures.append("log verification")
    head, length = report.head, report.length
    report2 = verify_log(entries, expect_head=head, expect_length=length)
    print(f"  with the head and length held elsewhere: {'confirmed' if report2.confirmed else 'not confirmed'}")

    print("== 6. Negative vectors: each must NOT confirm against the approved digest ==")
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

    print("== 7. Tamper and truncation checks on copies of the log ==")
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


def _parse_text(text: str):
    from .log import parse_lines
    return parse_lines(text.encode("utf-8"))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aba_ref", description="Reference implementation of action-bound one-time approval (not a security proof).")
    p.add_argument("--version", action="version", version=f"aba_ref {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("demo", help="run the RFC #401 v2.1 worked example end to end")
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
    a.add_argument("--simulate", choices=["success", "timeout"], default="success")
    a.add_argument("--now")
    a.set_defaults(func=cmd_attempt)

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
