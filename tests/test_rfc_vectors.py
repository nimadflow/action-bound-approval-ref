# SPDX-License-Identifier: Apache-2.0
"""The RFC #401 v2.1 worked example: 4 digests and 3 negatives must reproduce exactly."""

import unittest

from aba_ref.canonicalize import canonical_bytes, digest, digest_bytes
from aba_ref.verify import check_invocation, check_raw_bytes

from .helpers import EX, VECTORS

D = VECTORS["digests"]
PUBLISHED_INVOCATION = (
    '{"amount":"125.00","currency":"USD","memo":"invoice 2026-1207 caf\u00e9",'
    '"recipient":"acct:example-payee-001","tool":"payments.transfer"}'
)


class PositiveVectors(unittest.TestCase):
    def test_1_invocation_digest(self):
        self.assertEqual(digest(EX["invocation"]), D["invocation"])

    def test_1b_invocation_canonical_bytes_are_the_published_133_bytes(self):
        raw = canonical_bytes(EX["invocation"])
        self.assertEqual(raw, PUBLISHED_INVOCATION.encode("utf-8"))
        self.assertEqual(len(raw), 133)

    def test_2_approval_record_digest(self):
        a = EX["approval"]
        record = {
            "approval_id": a["approval_id"], "approver": a["approver"], "approver_channel": a["approver_channel"],
            "bound_fields": a["bound_fields"],
            "canonicalization": "RFC8785-JCS;UTF-8;no-unicode-normalization;sha256",
            "digest_scope": "full", "excluded_fields": [], "expires_at": a["expires_at"],
            "invocation_digest": D["invocation"], "issued_at": a["issued_at"], "job_id": EX["job_id"],
            "max_uses": 1, "session_id": EX["session_id"],
        }
        self.assertEqual(digest(record), D["approval_record"])

    def test_3_attempt_1_digest(self):
        self.assertEqual(digest(EX["published_canonical_attempt_records"][0]), D["attempt_1"])

    def test_4_attempt_2_digest_with_consumed_at_null(self):
        record = EX["published_canonical_attempt_records"][1]
        self.assertIsNone(record["consumed_at"])
        self.assertEqual(digest(record), D["attempt_2"])


class NegativeVectors(unittest.TestCase):
    def neg(self, index):
        return VECTORS["negatives"][index]

    def test_5_amount_changed(self):
        n = self.neg(0)
        ok, got = check_invocation(n["invocation"], D["invocation"])
        self.assertEqual(got, n["digest"])
        self.assertFalse(ok)

    def test_6_memo_in_nfd(self):
        n = self.neg(1)
        self.assertIn("e\u0301", n["invocation"]["memo"])
        ok, got = check_invocation(n["invocation"], D["invocation"])
        self.assertEqual(got, n["digest"])
        self.assertFalse(ok)

    def test_7_insertion_order_compact_is_not_jcs(self):
        n = self.neg(2)
        raw = n["bytes_utf8"].encode("utf-8")
        self.assertEqual(len(raw), 133)  # same length, different bytes: only the order differs
        ok, got = check_raw_bytes(raw, D["invocation"])
        self.assertEqual(got, n["digest"])
        self.assertFalse(ok)

    def test_7b_same_object_in_published_layout_does_confirm(self):
        # The ordering rule is what makes the digest deterministic: JCS sorts the members.
        ok, _ = check_invocation({"tool": "payments.transfer", "recipient": "acct:example-payee-001",
                                  "amount": "125.00", "currency": "USD", "memo": EX["invocation"]["memo"]},
                                 D["invocation"])
        self.assertTrue(ok)

    def test_negatives_all_differ_from_invocation_and_from_each_other(self):
        digests = [n["digest"] for n in VECTORS["negatives"]] + [D["invocation"]]
        self.assertEqual(len(set(digests)), 4)

    def test_no_unicode_normalization_anywhere(self):
        nfc, nfd = "caf\u00e9", "cafe\u0301"
        self.assertNotEqual(digest_bytes(nfc.encode()), digest_bytes(nfd.encode()))
        self.assertNotEqual(digest({"memo": nfc}), digest({"memo": nfd}))


if __name__ == "__main__":
    unittest.main()
