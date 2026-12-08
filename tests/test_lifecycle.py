# SPDX-License-Identifier: Apache-2.0
import io
import json
import contextlib
import unittest

from aba_ref.approval import ApprovalError, ToolError
from aba_ref.canonicalize import digest
from aba_ref.cli import main
from aba_ref.log import AppendOnlyLog, LogError, make_entry
from aba_ref.verify import verify_log

from .helpers import EX, VECTORS, LogCase

D = VECTORS["digests"]
INV = EX["invocation"]
RECORDS = EX["records"]


def timeout_tool(_inv):
    raise ToolError("upstream_timeout")


class WorkedExampleFlow(LogCase):
    def run_example(self):
        approval = self.issue()
        a0 = self.attempt(
            now=EX["attempt_0_at"], dispatcher_refusal="schema_validation",
            impact="high", evidence_operator="other_operator")
        a1 = self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        a2 = self.attempt(executor=timeout_tool, now=EX["attempt_2_at"])
        rb = self.read_back()
        return approval, a0, a1, a2, rb

    def test_flow_reproduces_the_published_records_and_digests(self):
        approval, a0, a1, a2, rb = self.run_example()
        self.assertEqual(approval, RECORDS["approval"])
        self.assertEqual(a0, RECORDS["att_0000"])
        self.assertEqual(a1, RECORDS["att_0001"])
        self.assertEqual(a2, RECORDS["att_0002"])
        self.assertEqual(rb, RECORDS["rb_0001"])
        self.assertEqual(
            [e["record_digest"] for e in self.log.entries()],
            [D["approval_record"], D["att_0000"], D["att_0001"], D["att_0002"], D["rb_0001"]],
        )

    def test_timeout_is_unknown_and_the_retry_consumes_nothing(self):
        _approval, a0, a1, a2, rb = self.run_example()
        self.assertEqual((a0["outcome"], a0["consumed_at"], a0["reason"]), ("refused", None, "schema_validation"))
        self.assertEqual((a1["outcome"], a1["dispatch"], a1["consumed_at"], a1["error"]),
                         ("unknown", "sent", EX["attempt_1_at"], "upstream_timeout"))
        self.assertEqual(a1["observed_digest"], D["invocation"])
        self.assertEqual((a2["outcome"], a2["consumed_at"], a2["reason"]), ("refused", None, "outcome_unknown"))
        self.assertEqual(rb["result"], "inconclusive")

    def test_readback_does_not_change_the_unknown_attempt(self):
        _approval, _a0, a1, _a2, _rb = self.run_example()
        stored = self.log.entries()[2]["record"]
        self.assertEqual(stored, a1)
        self.assertEqual(digest(stored), D["att_0001"])

    def test_verifier_confirms_and_reports_truncation_not_checked(self):
        self.run_example()
        report = verify_log(self.log.entries())
        self.assertTrue(report.confirmed, report.findings)
        self.assertTrue(any("truncation NOT checked" in n for n in report.notes))

    def test_worked_example_head_digest(self):
        self.run_example()
        entries = self.log.entries()
        self.assertEqual(entries[-1]["entry_digest"], D["example_head"])
        self.assertEqual(D["entry_rb_0001"], D["example_head"])
        self.assertEqual(len(entries), 5)
        self.assertEqual(
            [entry["entry_digest"] for entry in entries],
            [D["entry_approval"], D["entry_att_0000"], D["entry_att_0001"],
             D["entry_att_0002"], D["entry_rb_0001"]],
        )

    def test_log_is_chained_without_altering_records(self):
        self.run_example()
        entries = self.log.entries()
        self.assertIsNone(entries[0]["prev_entry_digest"])
        for before, after in zip(entries, entries[1:]):
            self.assertEqual(after["prev_entry_digest"], before["entry_digest"])
        self.assertEqual(entries[0]["record"]["invocation_digest"], D["invocation"])
        self.assertIn("observed_digest", json.dumps(entries[2]["record"]))


class Consumption(LogCase):
    def test_success_also_consumes_second_use_is_refused(self):
        self.issue()
        self.assertEqual(self.attempt()["outcome"], "succeeded")
        again = self.attempt(now=EX["attempt_2_at"])
        self.assertEqual((again["outcome"], again["reason"], again["consumed_at"]),
                         ("refused", "approval_already_consumed", None))
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_definite_tool_error_is_failed_and_still_consumes(self):
        self.issue()

        def reject(_inv):
            raise ToolError("rejected")

        rec = self.attempt(executor=reject)
        self.assertEqual((rec["outcome"], rec["error"], rec["dispatch"]), ("failed", "rejected", "sent"))
        self.assertIsNotNone(rec["consumed_at"])
        again = self.attempt(now=EX["attempt_2_at"])
        self.assertEqual(again["reason"], "approval_already_consumed")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_unexpected_executor_exception_is_unknown_and_blocks_a_retry(self):
        self.issue()

        def boom(_inv):
            raise RuntimeError("secret detail that must not be logged")

        rec = self.attempt(executor=boom)
        self.assertEqual((rec["outcome"], rec["error"], rec["dispatch"]), ("unknown", "executor_exception", "sent"))
        self.assertNotIn("secret", json.dumps(self.log.entries()))
        self.assertEqual(self.attempt(now=EX["attempt_2_at"])["reason"], "outcome_unknown")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_interrupt_is_recorded_then_reraised(self):
        self.issue()

        def interrupted(_inv):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.attempt(executor=interrupted)
        last = self.log.entries()[-1]["record"]
        self.assertEqual((last["outcome"], last["error"], last["dispatch"]), ("unknown", "interrupted", "sent"))
        self.assertIsNotNone(last["consumed_at"])

    def test_consumption_is_written_before_the_executor_runs(self):
        self.issue()
        seen = {}

        def probe(_inv):
            seen["entries_during_execution"] = len(self.log.entries())

        self.attempt(executor=probe)
        self.assertEqual(seen["entries_during_execution"], 1)
        self.assertEqual(len(self.log.entries()), 2)

    def test_equal_wrong_digest_is_refused_before_send_and_does_not_consume(self):
        self.issue()
        bad = dict(INV, amount="1250.00")
        rec = self.attempt(invocation=bad)
        self.assertEqual((rec["outcome"], rec["reason"], rec["consumed_at"], rec["dispatch"]),
                         ("refused", "digest_mismatch", None, "none"))
        self.assertEqual(rec["observed_digest"], rec["presented_digest"])
        self.assertEqual(rec["observed_digest"], D["negative_amount"])
        self.assertEqual(self.attempt(now=EX["attempt_2_at"])["outcome"], "succeeded")

    def test_wrong_job_and_wrong_session_are_refused_and_do_not_consume(self):
        self.issue()
        r1 = self.attempt(job_id="job-other")
        r2 = self.attempt(session_id="sess-other", now=EX["attempt_2_at"])
        for rec in (r1, r2):
            self.assertEqual((rec["outcome"], rec["reason"], rec["consumed_at"]), ("refused", "context_mismatch", None))
        self.assertEqual(self.attempt(now="2026-12-07T10:05:00Z")["outcome"], "succeeded")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_expired_is_refused_with_consumed_at_null_boundary_is_exclusive(self):
        self.issue()
        at_expiry = self.attempt(now=EX["approval"]["expires_at"])
        self.assertEqual((at_expiry["reason"], at_expiry["consumed_at"]), ("approval_expired", None))
        self.assertEqual(self.attempt(now="2026-12-07T10:14:59Z")["outcome"], "succeeded")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_unknown_approval_is_refused_and_recorded(self):
        self.issue()
        rec = self.attempt(approval_id="appr-9999")
        self.assertEqual((rec["outcome"], rec["reason"], rec["consumed_at"]), ("refused", "approval_unknown", None))
        self.assertEqual(len(self.log.entries()), 2)
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_uncanonicalizable_invocation_is_still_recorded_and_does_not_consume(self):
        self.issue()
        rec = self.attempt(invocation={"amount": 1.5})
        self.assertEqual((rec["reason"], rec["presented_digest"], rec["consumed_at"]),
                         ("invocation_not_canonicalizable", None, None))
        self.assertIsNone(rec["observed_digest"])
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)
        self.assertEqual(self.attempt(invocation=INV, now=EX["attempt_2_at"])["outcome"], "succeeded")

    def test_every_attempt_leaves_a_record(self):
        self.issue()
        for i in range(5):
            self.attempt(now=f"2026-12-07T10:0{i + 1}:00Z")
        self.assertEqual(sum(1 for e in self.log.entries() if e["kind"] == "attempt"), 5)
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_schema_refusal_does_not_call_the_executor_and_can_be_retried(self):
        self.issue()
        called = {"n": 0}

        def marker(_inv):
            called["n"] += 1

        rec = self.attempt(executor=marker, now=EX["attempt_0_at"], platform_refusal="schema_validation")
        self.assertEqual(called["n"], 0)
        self.assertEqual(rec["consumed_at"], None)
        self.assertEqual(self.attempt(executor=marker, now=EX["attempt_1_at"])["outcome"], "succeeded")
        self.assertEqual(called["n"], 1)


class IssueRules(LogCase):
    def test_use_count_other_than_one_rejected(self):
        with self.assertRaises(ApprovalError):
            self.issue(max_uses=2)

    def test_duplicate_approval_id_rejected(self):
        self.issue()
        with self.assertRaises(ApprovalError):
            self.issue()

    def test_bound_fields_must_cover_the_full_invocation(self):
        with self.assertRaises(ApprovalError):
            self.issue(bound_fields=["tool", "recipient"])

    def test_expiry_must_follow_issue_time(self):
        with self.assertRaises(ApprovalError):
            self.issue(expires_at=EX["approval"]["issued_at"])

    def test_bad_timestamp_format_rejected(self):
        with self.assertRaises(ApprovalError):
            self.issue(issued_at="2026-12-07 10:00:00")


class TamperEvidence(LogCase):
    def setUp(self):
        super().setUp()
        self.issue()
        self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        self.attempt(executor=timeout_tool, now=EX["attempt_2_at"])
        self.head = self.log.entries()[-1]["entry_digest"]

    def verify(self, **kw):
        return verify_log(AppendOnlyLog(self.path).entries(), **kw)

    def test_edit_inside_a_record_is_detected(self):
        lines = self.lines()
        lines[1] = lines[1].replace("upstream_timeout", "all_fine")
        self.write_lines(lines)
        self.assertFalse(self.verify().confirmed)

    def test_edit_that_recomputes_record_digest_still_breaks_the_entry_digest(self):
        entries = self.log.entries()
        entries[1]["record"]["error"] = "all_fine"
        entries[1]["record_digest"] = digest(entries[1]["record"])
        self.assertFalse(verify_log(entries).confirmed)

    def test_deleting_a_middle_entry_is_detected(self):
        lines = self.lines()
        del lines[1]
        self.write_lines(lines)
        self.assertFalse(self.verify().confirmed)

    def test_reordering_is_detected(self):
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.write_lines(lines)
        self.assertFalse(self.verify().confirmed)

    def test_tail_truncation_is_invisible_to_the_chain_alone_but_caught_with_an_anchor(self):
        self.write_lines(self.lines()[:-1])
        plain = self.verify()
        self.assertTrue(plain.confirmed)
        self.assertTrue(any("truncation NOT checked" in n for n in plain.notes))
        self.assertFalse(self.verify(expect_head=self.head).confirmed)
        self.assertFalse(self.verify(expect_length=3).confirmed)

    def test_a_consistently_rehashed_entry_with_a_wrong_prev_link_is_detected(self):
        entries = self.log.entries()
        entries[2] = make_entry(3, "sha256:" + "0" * 64, entries[2]["kind"], entries[2]["record"])
        report = verify_log(entries)
        self.assertFalse(report.confirmed)
        self.assertTrue(any("chain broken" in f for f in report.findings))

    def test_untouched_log_confirms_with_anchor(self):
        self.assertTrue(self.verify(expect_head=self.head, expect_length=3).confirmed)

    def test_partial_last_line_is_an_error(self):
        data = "".join(self.lines())[:-5]
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(data)
        with self.assertRaises(LogError):
            AppendOnlyLog(self.path).entries()

    def test_a_broken_log_is_never_extended(self):
        lines = self.lines()
        lines[1] = lines[1].replace("upstream_timeout", "all_fine")
        self.write_lines(lines)
        with self.assertRaises(LogError):
            self.attempt(now="2026-12-07T10:06:00Z")


def forged_log(*pairs):
    entries, prev = [], None
    for number, (kind, record) in enumerate(pairs, start=1):
        entry = make_entry(number, prev, kind, record)
        entries.append(entry)
        prev = entry["entry_digest"]
    return entries


class VerifierRules(LogCase):
    """Forged logs with valid chains still fail the rules."""

    def approval(self):
        self.issue()
        return self.log.entries()[0]["record"]

    def sent(self, **over):
        rec = {
            "approval_id": "appr-0001",
            "attempt_id": "att-0000",
            "attempted_at": EX["attempt_1_at"],
            "consumed_at": EX["attempt_1_at"],
            "dispatch": "sent",
            "job_id": EX["job_id"],
            "observed_digest": D["invocation"],
            "outcome": "succeeded",
            "presented_digest": D["invocation"],
            "session_id": EX["session_id"],
        }
        rec.update(over)
        return rec

    def test_second_consumption_of_one_approval_is_flagged(self):
        appr = self.approval()
        second = self.sent(attempt_id="att-0001", attempted_at=EX["attempt_2_at"], consumed_at=EX["attempt_2_at"])
        report = verify_log(forged_log(("approval", appr), ("attempt", self.sent()), ("attempt", second)))
        self.assertFalse(report.confirmed)

    def test_refused_retry_that_claims_consumption_is_flagged(self):
        appr = self.approval()
        refused = dict(RECORDS["att_0002"], consumed_at=EX["attempt_2_at"])
        report = verify_log(forged_log(
            ("approval", appr), ("attempt", RECORDS["att_0001"]), ("attempt", refused)))
        self.assertFalse(report.confirmed)

    def test_success_with_wrong_digest_is_flagged(self):
        appr = self.approval()
        forged = self.sent(observed_digest=D["negative_amount"], presented_digest=D["negative_amount"])
        self.assertFalse(verify_log(forged_log(("approval", appr), ("attempt", forged))).confirmed)

    def test_timeout_recorded_as_failed_is_flagged(self):
        appr = self.approval()
        forged = self.sent(outcome="failed", error="upstream_timeout")
        report = verify_log(forged_log(("approval", appr), ("attempt", forged)))
        self.assertFalse(report.confirmed)
        self.assertTrue(any("unknown" in f for f in report.findings))

    def test_success_after_expiry_is_flagged(self):
        appr = self.approval()
        late = self.sent(attempted_at="2026-12-07T11:00:00Z", consumed_at="2026-12-07T11:00:00Z")
        self.assertFalse(verify_log(forged_log(("approval", appr), ("attempt", late))).confirmed)

    def test_success_in_wrong_job_is_flagged(self):
        appr = self.approval()
        wrong = self.sent(job_id="job-other")
        self.assertFalse(verify_log(forged_log(("approval", appr), ("attempt", wrong))).confirmed)

    def test_success_without_observed_digest_is_flagged(self):
        appr = self.approval()
        forged = self.sent()
        del forged["observed_digest"]
        report = verify_log(forged_log(("approval", appr), ("attempt", forged)))
        self.assertFalse(report.confirmed)

    def test_success_with_presented_match_and_observed_mismatch_is_flagged(self):
        appr = self.approval()
        forged = self.sent(observed_digest=D["negative_amount"])
        report = verify_log(forged_log(("approval", appr), ("attempt", forged)))
        self.assertFalse(report.confirmed)
        self.assertTrue(any("digest_mismatch" in f or "observed_digest" in f for f in report.findings))

    def test_unpublished_layout_is_not_confirmed(self):
        appr = dict(self.approval(), canonicalization="insertion-order-json")
        report = verify_log(forged_log(("approval", appr)))
        self.assertFalse(report.confirmed)
        self.assertTrue(any("byte layout" in f for f in report.findings))

    def test_subset_scope_is_not_supported(self):
        appr = dict(self.approval(), digest_scope="subset", excluded_fields=["memo"])
        self.assertFalse(verify_log(forged_log(("approval", appr))).confirmed)

    def test_refused_without_reason_member_is_flagged(self):
        appr = self.approval()
        rec = dict(RECORDS["att_0002"])
        del rec["reason"]
        self.assertFalse(verify_log(forged_log(
            ("approval", appr), ("attempt", RECORDS["att_0001"]), ("attempt", rec))).confirmed)

    def test_duplicate_attempt_id_is_flagged(self):
        appr = self.approval()
        report = verify_log(forged_log(("approval", appr), ("attempt", self.sent()), ("attempt", self.sent(attempt_id="att-0000", attempted_at=EX["attempt_2_at"], consumed_at=EX["attempt_2_at"]))))
        self.assertFalse(report.confirmed)

    def test_malformed_attempt_id_is_flagged(self):
        appr = self.approval()
        self.assertFalse(verify_log(forged_log(("approval", appr), ("attempt", self.sent(attempt_id="attempt-1")))).confirmed)


class CliEndToEnd(LogCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_issue_attempt_readback_verify_digest(self):
        import os
        inv_path = os.path.join(os.path.dirname(self.path), "inv.json")
        with open(inv_path, "w", encoding="utf-8") as handle:
            json.dump(INV, handle)
        code, out, _err = self.run_cli("digest", inv_path)
        self.assertEqual(code, 0)
        self.assertIn(D["invocation"], out)
        common = ["--log", self.path]
        a = EX["approval"]
        code, out, _err = self.run_cli(
            "issue", *common, "--invocation", inv_path, "--approval-id", "appr-0001",
            "--approver", a["approver"], "--channel", a["approver_channel"], "--job", "job-7f3a",
            "--session", "sess-2210", "--issued-at", a["issued_at"], "--expires-at", a["expires_at"],
            "--bound-fields", ",".join(a["bound_fields"]))
        self.assertEqual(code, 0, out)
        self.assertIn(D["approval_record"], out)
        base = ["attempt", *common, "--invocation", inv_path, "--approval-id", "appr-0001",
                "--job", "job-7f3a", "--session", "sess-2210"]
        code, out, _err = self.run_cli(
            *base, "--simulate", "schema-refusal", "--now", EX["attempt_0_at"],
            "--impact", "high", "--evidence-operator", "other_operator")
        self.assertEqual(code, 3, out)
        self.assertIn(D["att_0000"], out)
        code, out, _err = self.run_cli(*base, "--simulate", "timeout", "--now", EX["attempt_1_at"])
        self.assertEqual(code, 0, out)
        self.assertIn(D["att_0001"], out)
        self.assertIn("outcome: unknown", out)
        code, out, _err = self.run_cli(*base, "--now", EX["attempt_2_at"])
        self.assertEqual(code, 3, out)
        self.assertIn(D["att_0002"], out)
        code, out, _err = self.run_cli(
            "readback", *common, "--approval-id", "appr-0001", "--attempt-id", "att-0001",
            "--job", "job-7f3a", "--session", "sess-2210", "--method", "idempotency-key-lookup",
            "--result", "inconclusive", "--reason", "original_request_may_still_land",
            "--recorded-at", EX["readback_at"])
        self.assertEqual(code, 0, out)
        self.assertIn(D["rb_0001"], out)
        code, out, _err = self.run_cli("verify", self.path, "--invocation", inv_path, "--approval-id", "appr-0001")
        self.assertEqual(code, 0, out)
        self.assertIn("RESULT:  confirmed", out)
        _code, head_out, _err = self.run_cli("head", self.path)
        head = [line for line in head_out.splitlines() if line.startswith("head:")][0].split()[1]
        self.assertEqual(self.run_cli("verify", self.path, "--expect-head", head, "--expect-length", "5")[0], 0)
        self.assertEqual(self.run_cli("verify", self.path, "--expect-length", "4")[0], 1)

    def test_presented_digest_flag_refuses_att_0003(self):
        import os
        other = os.path.join(os.path.dirname(self.path), "other.jsonl")
        mismatch = os.path.join(os.path.dirname(self.path), "mismatch.json")
        with open(mismatch, "w", encoding="utf-8") as handle:
            json.dump(EX["mismatch_invocation"], handle)
        inv_path = os.path.join(os.path.dirname(self.path), "inv.json")
        with open(inv_path, "w", encoding="utf-8") as handle:
            json.dump(INV, handle)
        a = EX["approval"]
        code, out, err = self.run_cli(
            "issue", "--log", other, "--invocation", inv_path, "--approval-id", "appr-0001",
            "--approver", a["approver"], "--channel", a["approver_channel"], "--job", "job-7f3a",
            "--session", "sess-2210", "--issued-at", a["issued_at"], "--expires-at", a["expires_at"],
            "--bound-fields", ",".join(a["bound_fields"]))
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(
            "attempt", "--log", other, "--invocation", mismatch, "--approval-id", "appr-0001",
            "--job", "job-7f3a", "--session", "sess-2210", "--now", EX["attempt_3_at"],
            "--attempt-id", "att-0003", "--presented-digest", D["invocation"])
        self.assertEqual(code, 3, err + out)
        self.assertIn(D["att_0003"], out)
        self.assertIn("digest_mismatch", out)
        self.assertEqual(self.run_cli("verify", other)[0], 0)

    def test_verify_with_a_different_invocation_is_not_confirmed(self):
        import os
        self.issue()
        other = os.path.join(os.path.dirname(self.path), "other.json")
        with open(other, "w", encoding="utf-8") as handle:
            json.dump(dict(INV, amount="1250.00"), handle)
        code, out, _err = self.run_cli("verify", self.path, "--invocation", other, "--approval-id", "appr-0001")
        self.assertEqual(code, 1)
        self.assertIn("not confirmed", out)


if __name__ == "__main__":
    unittest.main()
