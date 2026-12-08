# SPDX-License-Identifier: Apache-2.0
"""R2.4, R2.6, and R2.7 beyond the single worked-example timeline."""

import unittest

from aba_ref.approval import ApprovalError, ToolError, classify
from aba_ref.canonicalize import digest
from aba_ref.log import make_entry
from aba_ref.verify import verify_log

from .helpers import EX, VECTORS, LogCase

D = VECTORS["digests"]
INV = EX["invocation"]
RECORDS = EX["records"]


def timeout_tool(_inv):
    raise ToolError("upstream_timeout")


def forged_log(*pairs):
    entries, prev = [], None
    for number, (kind, record) in enumerate(pairs, start=1):
        entry = make_entry(number, prev, kind, record)
        entries.append(entry)
        prev = entry["entry_digest"]
    return entries


class FourthVector(LogCase):
    def test_att_0003_refuses_when_presented_matches_and_observed_bytes_do_not(self):
        self.issue()
        called = {"n": 0}

        def marker(_inv):
            called["n"] += 1

        rec = self.attempt(
            invocation=EX["mismatch_invocation"], presented_digest=D["invocation"],
            attempt_id="att-0003", now=EX["attempt_3_at"], executor=marker)
        self.assertEqual(rec, RECORDS["att_0003"])
        self.assertEqual(digest(rec), D["att_0003"])
        self.assertEqual(called["n"], 0)
        self.assertIsNone(rec["consumed_at"])
        report = verify_log(self.log.entries())
        self.assertTrue(report.confirmed, report.findings)
        # The approval was not consumed, so the real invocation can still be sent.
        self.assertEqual(self.attempt(now="2026-12-07T10:04:00Z")["outcome"], "succeeded")

    def test_classify_refuses_before_send_even_though_presented_equals_the_approval(self):
        approval = RECORDS["approval"]
        decision = classify(
            approval, consumed=False, blocked=False, job_id=EX["job_id"], session_id=EX["session_id"],
            presented_digest=D["invocation"], observed_digest=D["negative_amount"],
            attempted_at=EX["attempt_3_at"])
        self.assertEqual(decision.action, "refuse")
        self.assertEqual(decision.reason, "digest_mismatch")
        self.assertFalse(decision.consumes)

    def test_a_success_record_that_trusts_presented_digest_alone_is_not_confirmed(self):
        approval = self.issue()
        success = {
            "approval_id": "appr-0001",
            "attempt_id": "att-0003",
            "attempted_at": EX["attempt_3_at"],
            "consumed_at": EX["attempt_3_at"],
            "dispatch": "sent",
            "job_id": EX["job_id"],
            "outcome": "succeeded",
            "presented_digest": D["invocation"],
            "session_id": EX["session_id"],
        }
        missing = verify_log(forged_log(("approval", approval), ("attempt", success)))
        self.assertFalse(missing.confirmed)
        mismatched = dict(success, observed_digest=D["negative_amount"])
        report = verify_log(forged_log(("approval", approval), ("attempt", mismatched)))
        self.assertFalse(report.confirmed)
        self.assertTrue(report.findings)

    def test_schema_refusal_cannot_hide_a_digest_mismatch(self):
        self.issue()
        rec = self.attempt(
            invocation=EX["mismatch_invocation"], presented_digest=D["invocation"],
            platform_refusal="schema_validation", now=EX["attempt_3_at"])
        self.assertEqual(rec["reason"], "digest_mismatch")
        self.assertIn("observed_digest", rec)


class ReadBackAndUnknown(LogCase):
    def test_inconclusive_readback_blocks_retry_and_a_new_approval(self):
        self.issue()
        self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        retry = self.attempt(now=EX["attempt_2_at"])
        self.assertEqual((retry["reason"], retry["consumed_at"], retry["dispatch"]),
                         ("outcome_unknown", None, "none"))
        with self.assertRaises(ApprovalError):
            self.issue(approval_id="appr-0002")
        rb = self.read_back(attempt_id="att-0000")
        self.assertEqual(rb, dict(RECORDS["rb_0001"], attempt_id="att-0000"))
        with self.assertRaises(ApprovalError):
            self.issue(approval_id="appr-0002")
        self.assertEqual(self.attempt(now="2026-12-07T10:06:00Z")["reason"], "outcome_unknown")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_confirmed_readback_allows_a_new_approval_and_the_old_one_stays_spent(self):
        self.issue()
        self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        self.read_back(attempt_id="att-0000", result="non_execution_confirmed",
                       reason="target_rejects_late_arrival", late_arrival="rejected",
                       recorded_at="2026-12-07T10:06:00Z")
        self.assertEqual(self.attempt(now="2026-12-07T10:07:00Z")["reason"], "approval_already_consumed")
        fresh = self.issue(approval_id="appr-0002")
        self.assertEqual(fresh["approval_id"], "appr-0002")
        sent = self.attempt(approval_id="appr-0002", now="2026-12-07T10:08:00Z")
        self.assertEqual(sent["outcome"], "succeeded")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_original_request_cannot_land_also_clears_the_block(self):
        self.issue()
        self.attempt(executor=timeout_tool)
        self.read_back(attempt_id="att-0000", result="non_execution_confirmed",
                       reason="request_expired_at_target", original_request="cannot_land",
                       recorded_at="2026-12-07T10:06:00Z")
        self.issue(approval_id="appr-0002")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_confirmation_without_late_arrival_rejection_is_rejected(self):
        self.issue()
        self.attempt(executor=timeout_tool)
        with self.assertRaises(ApprovalError):
            self.read_back(attempt_id="att-0000", result="non_execution_confirmed",
                           reason="etag_unchanged", recorded_at="2026-12-07T10:06:00Z")

    def test_forged_confirmation_without_proof_does_not_clear_and_is_not_confirmed(self):
        self.issue()
        unknown = self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        approval = self.log.entries()[0]["record"]
        fake = {
            "approval_id": "appr-0001", "attempt_id": unknown["attempt_id"], "job_id": EX["job_id"],
            "method": "etag", "readback_id": "rb-0001", "reason": "etag_unchanged",
            "recorded_at": "2026-12-07T10:06:00Z", "result": "non_execution_confirmed",
            "session_id": EX["session_id"],
        }
        report = verify_log(forged_log(("approval", approval), ("attempt", unknown), ("readback", fake)))
        self.assertFalse(report.confirmed)
        with self.assertRaises(ApprovalError):
            self.issue(approval_id="appr-0002")

    def test_version_changed_keeps_the_action_blocked(self):
        self.issue()
        self.attempt(executor=timeout_tool)
        self.read_back(attempt_id="att-0000", result="version_changed", reason="object_version_moved",
                       recorded_at="2026-12-07T10:06:00Z")
        self.read_back(attempt_id="att-0000", result="non_execution_confirmed",
                       reason="target_rejects_late_arrival", late_arrival="rejected",
                       recorded_at="2026-12-07T10:07:00Z", readback_id="rb-0002")
        with self.assertRaises(ApprovalError):
            self.issue(approval_id="appr-0002")
        report = verify_log(self.log.entries())
        self.assertTrue(report.confirmed, report.findings)

    def test_a_new_approval_in_another_job_is_allowed_while_this_job_is_unknown(self):
        self.issue()
        self.attempt(executor=timeout_tool)
        other = self.issue(approval_id="appr-0009", job_id="job-other", session_id="sess-other")
        self.assertEqual(other["job_id"], "job-other")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_forged_approval_while_unknown_is_not_confirmed(self):
        self.issue()
        unknown = self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        approval = dict(self.log.entries()[0]["record"])
        second = dict(approval, approval_id="appr-0002", issued_at="2026-12-07T10:06:00Z")
        report = verify_log(forged_log(
            ("approval", approval), ("attempt", unknown), ("approval", second)))
        self.assertFalse(report.confirmed)
        self.assertTrue(any("R2.4.3" in f for f in report.findings))

    def test_readback_before_the_attempt_is_not_confirmed(self):
        approval = self.issue()
        unknown = self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        rb = dict(RECORDS["rb_0001"])
        report = verify_log(forged_log(("approval", approval), ("readback", rb), ("attempt", unknown)))
        self.assertFalse(report.confirmed)


class HighImpactEvidence(LogCase):
    def test_high_impact_no_dispatch_without_another_operator_is_unknown_and_consumed(self):
        self.issue()
        rec = self.attempt(now=EX["attempt_0_at"], platform_refusal="schema_validation",
                           impact="high", evidence_operator="agent_host")
        self.assertEqual(rec["outcome"], "unknown")
        self.assertEqual(rec["dispatch"], "unshown")
        self.assertEqual(rec["error"], "no_independent_operator")
        self.assertEqual(rec["consumed_at"], EX["attempt_0_at"])
        self.assertEqual(rec["evidence_operator"], "agent_host")
        self.assertEqual(self.attempt(now=EX["attempt_1_at"])["reason"], "outcome_unknown")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_high_impact_no_dispatch_signed_by_another_operator_does_not_consume(self):
        self.issue()
        rec = self.attempt(now=EX["attempt_0_at"], dispatcher_refusal="schema_validation",
                           impact="high", evidence_operator="other_operator")
        self.assertEqual((rec["outcome"], rec["reason"], rec["consumed_at"], rec["evidence_operator"]),
                         ("refused", "schema_validation", None, "other_operator"))
        self.assertEqual(rec["dispatch_evidence"], "dispatcher_refused_before_send")
        self.assertEqual(rec["observed_digest"], D["invocation"])
        self.assertEqual(self.attempt(now=EX["attempt_1_at"])["outcome"], "succeeded")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_host_recorded_high_impact_refusal_consumes_and_dispatcher_recorded_does_not(self):
        """R2.7.4 and R2.7.5. The host's own no-dispatch record is not positive evidence.

        A high-impact refusal the agent host records is outcome unknown and the
        approval stays consumed, so the later attempt is a second use. The same
        refusal recorded by the dispatcher, attributed to another operator,
        consumes nothing and the approval can be reused.
        """
        import os

        from aba_ref.approval import attempt as attempt_call
        from aba_ref.approval import issue_approval
        from aba_ref.log import AppendOnlyLog

        self.issue()
        host = self.attempt(now=EX["attempt_0_at"], platform_refusal="schema_validation",
                            impact="high", evidence_operator="agent_host")
        self.assertEqual(host["outcome"], "unknown")
        self.assertEqual(host["dispatch"], "unshown")
        self.assertEqual(host["error"], "no_independent_operator")
        self.assertEqual(host["consumed_at"], EX["attempt_0_at"])
        self.assertEqual(host["evidence_operator"], "agent_host")
        self.assertNotIn("dispatch_evidence", host)
        self.assertNotIn("observed_digest", host)
        follow = self.attempt(now=EX["attempt_1_at"])
        self.assertEqual(follow["reason"], "outcome_unknown")
        self.assertIsNone(follow["consumed_at"])
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

        # The host wrote the evidence. Another operator's label on that record
        # still does not show that nothing left (R2.7.4).
        labeled = AppendOnlyLog(os.path.join(self._tmp.name, "host-labeled.jsonl"))
        issue_approval(
            labeled, invocation=INV, approver=EX["approval"]["approver"],
            approver_channel=EX["approval"]["approver_channel"], job_id=EX["job_id"],
            session_id=EX["session_id"], approval_id=EX["approval"]["approval_id"],
            issued_at=EX["approval"]["issued_at"], expires_at=EX["approval"]["expires_at"],
            bound_fields=EX["approval"]["bound_fields"])
        host_label = attempt_call(
            labeled, approval_id=EX["approval"]["approval_id"], invocation=INV,
            job_id=EX["job_id"], session_id=EX["session_id"], executor=lambda _inv: None,
            now=EX["attempt_0_at"], platform_refusal="schema_validation",
            impact="high", evidence_operator="other_operator")
        self.assertEqual(host_label["outcome"], "unknown")
        self.assertEqual(host_label["consumed_at"], EX["attempt_0_at"])
        self.assertEqual(host_label["evidence_operator"], "agent_host")

        fresh = AppendOnlyLog(os.path.join(self._tmp.name, "dispatcher.jsonl"))
        issue_approval(
            fresh, invocation=INV, approver=EX["approval"]["approver"],
            approver_channel=EX["approval"]["approver_channel"], job_id=EX["job_id"],
            session_id=EX["session_id"], approval_id=EX["approval"]["approval_id"],
            issued_at=EX["approval"]["issued_at"], expires_at=EX["approval"]["expires_at"],
            bound_fields=EX["approval"]["bound_fields"])
        dispatched = attempt_call(
            fresh, approval_id=EX["approval"]["approval_id"], invocation=INV,
            job_id=EX["job_id"], session_id=EX["session_id"], executor=lambda _inv: None,
            now=EX["attempt_0_at"], dispatcher_refusal="schema_validation",
            impact="high", evidence_operator="other_operator")
        self.assertEqual(dispatched["outcome"], "refused")
        self.assertIsNone(dispatched["consumed_at"])
        self.assertEqual(dispatched["dispatch"], "none")
        self.assertEqual(dispatched["dispatch_evidence"], "dispatcher_refused_before_send")
        self.assertEqual(dispatched["observed_digest"], D["invocation"])
        self.assertEqual(dispatched["presented_digest"], D["invocation"])
        self.assertEqual(dispatched["evidence_operator"], "other_operator")
        self.assertNotEqual(dispatched["evidence_operator"], "agent_host")
        reused = attempt_call(
            fresh, approval_id=EX["approval"]["approval_id"], invocation=INV,
            job_id=EX["job_id"], session_id=EX["session_id"], executor=lambda _inv: None,
            now=EX["attempt_1_at"])
        self.assertEqual(reused["outcome"], "succeeded")
        self.assertTrue(verify_log(fresh.entries()).confirmed, verify_log(fresh.entries()).findings)

    def test_high_impact_not_executed_follows_the_same_split(self):
        self.issue()
        host = self.attempt(statement="not_executed", impact="high", evidence_operator="agent_host",
                            now=EX["attempt_0_at"])
        self.assertEqual((host["outcome"], host["dispatch"], host["reason"]),
                         ("unknown", "unshown", "not_executed"))
        self.assertIsNotNone(host["consumed_at"])
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_high_impact_not_executed_by_another_operator_leaves_the_approval_usable(self):
        self.issue()
        rec = self.attempt(statement="not_executed", impact="high", evidence_operator="other_operator",
                           now=EX["attempt_0_at"])
        self.assertEqual(rec["outcome"], "not_executed")
        self.assertEqual(rec["dispatch"], "none")
        self.assertIsNone(rec["consumed_at"])
        self.assertEqual(rec["observed_digest"], D["invocation"])
        self.assertEqual(self.attempt(now=EX["attempt_1_at"])["outcome"], "succeeded")
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)

    def test_forged_high_impact_refusal_without_another_operator_is_not_confirmed(self):
        approval = self.issue()
        forged = dict(RECORDS["att_0000"], evidence_operator="agent_host")
        report = verify_log(forged_log(("approval", approval), ("attempt", forged)))
        self.assertFalse(report.confirmed)

    def test_worked_example_names_the_dispatcher_operator_only_on_att_0000(self):
        self.issue()
        self.attempt(now=EX["attempt_0_at"], dispatcher_refusal="schema_validation",
                     impact="high", evidence_operator="other_operator")
        self.attempt(executor=timeout_tool, now=EX["attempt_1_at"])
        self.attempt(now=EX["attempt_2_at"])
        self.read_back()
        records = [entry["record"] for entry in self.log.entries()]
        self.assertEqual(records[1]["evidence_operator"], "other_operator")
        self.assertEqual(records[1]["impact"], "high")
        self.assertNotIn("evidence_operator", records[0])
        for record in records[2:]:
            self.assertNotIn("evidence_operator", record)
        self.assertTrue(verify_log(self.log.entries()).confirmed, verify_log(self.log.entries()).findings)


def json_of(log):
    import json
    return json.dumps(log.entries())


if __name__ == "__main__":
    unittest.main()
