# SPDX-License-Identifier: Apache-2.0
"""RFC #401 v5 worked example. Digests are SHA-256 of the published canonical bytes.

The canonical strings are hashed with the standard library, then again through
this package's JCS path. When the rfc8785 package is installed, a third
implementation (Andrew Rundgren's reference, not the jcs package) must produce
the same bytes.
"""

import hashlib
import json
import unittest
from pathlib import Path

from aba_ref.canonicalize import canonical_bytes, digest, digest_bytes
from aba_ref.verify import check_invocation, check_raw_bytes

from .helpers import EX, VECTORS

D = VECTORS["digests"]
C = VECTORS["canonical"]
PUBLISHED = (
    "invocation", "approval_record", "att_0000", "att_0001", "att_0002",
    "rb_0001", "mismatch_invocation", "att_0003", "negative_nfd",
)
ENTRIES = (
    "entry_approval", "entry_att_0000", "entry_att_0001", "entry_att_0002", "entry_rb_0001",
)


def _sha(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


class PublishedBytes(unittest.TestCase):
    def test_standard_library_sha256_matches_every_published_digest(self):
        for name in PUBLISHED:
            self.assertEqual(_sha(C[name]), D[name] if name != "mismatch_invocation" else D["negative_amount"], name)
        self.assertEqual(_sha(C["negative_insertion_order"]), D["negative_insertion_order"])

    def test_jcs_reproduces_the_published_canonical_bytes(self):
        objects = {
            "invocation": EX["invocation"],
            "approval_record": EX["records"]["approval"],
            "att_0000": EX["records"]["att_0000"],
            "att_0001": EX["records"]["att_0001"],
            "att_0002": EX["records"]["att_0002"],
            "rb_0001": EX["records"]["rb_0001"],
            "mismatch_invocation": EX["mismatch_invocation"],
            "att_0003": EX["records"]["att_0003"],
            "negative_nfd": VECTORS["negatives"][1]["invocation"],
        }
        for name, obj in objects.items():
            self.assertEqual(canonical_bytes(obj), C[name].encode("utf-8"), name)
            self.assertEqual(digest(obj), _sha(C[name]), name)

    def test_chain_entry_digests_match_the_published_canonical_bytes(self):
        import jcs
        self.assertEqual(D["entry_rb_0001"], D["example_head"])
        for name in ENTRIES:
            obj = json.loads(C[name])
            raw = jcs.canonicalize(obj, utf8=True)
            if isinstance(raw, str):
                raw = raw.encode("utf-8")
            self.assertEqual(raw, C[name].encode("utf-8"), name)
            self.assertEqual(canonical_bytes(obj), C[name].encode("utf-8"), name)
            self.assertEqual(_sha(C[name]), D[name], name)

    def test_v4_vectors_file_still_records_the_host_refusal(self):
        v4_path = Path(__file__).resolve().parents[1] / "testdata" / "rfc401_v4_vectors.json"
        v4 = json.loads(v4_path.read_text(encoding="utf-8"))
        old = v4["example"]["records"]["att_0000"]
        self.assertEqual(old["dispatch_evidence"], "platform_refused_before_send")
        self.assertNotIn("observed_digest", old)
        self.assertEqual(_sha(v4["canonical"]["att_0000"]), v4["digests"]["att_0000"])
        self.assertEqual(v4["digests"]["att_0000"], VECTORS["v4_history"]["digests"]["att_0000"])
        self.assertEqual(v4["digests"]["example_head"], VECTORS["v4_history"]["digests"]["example_head"])
        self.assertNotEqual(v4["digests"]["att_0000"], D["att_0000"])
        self.assertNotEqual(v4["digests"]["example_head"], D["example_head"])

    def test_invocation_and_mismatch_lengths(self):
        self.assertEqual(len(C["invocation"].encode("utf-8")), 133)
        self.assertEqual(len(C["mismatch_invocation"].encode("utf-8")), 134)
        self.assertEqual(canonical_bytes(EX["invocation"]), C["invocation"].encode("utf-8"))


class NegativeVectors(unittest.TestCase):
    def neg(self, index):
        return VECTORS["negatives"][index]

    def test_amount_changed(self):
        n = self.neg(0)
        ok, got = check_invocation(n["invocation"], D["invocation"])
        self.assertEqual(got, n["digest"])
        self.assertEqual(got, D["negative_amount"])
        self.assertFalse(ok)

    def test_memo_in_nfd(self):
        n = self.neg(1)
        self.assertIn("e\u0301", n["invocation"]["memo"])
        ok, got = check_invocation(n["invocation"], D["invocation"])
        self.assertEqual(got, n["digest"])
        self.assertFalse(ok)

    def test_insertion_order_compact_is_not_jcs(self):
        n = self.neg(2)
        raw = n["bytes_utf8"].encode("utf-8")
        self.assertEqual(len(raw), 133)
        self.assertEqual(_sha(n["bytes_utf8"]), n["digest"])
        ok, got = check_raw_bytes(raw, D["invocation"])
        self.assertEqual(got, n["digest"])
        self.assertFalse(ok)

    def test_same_object_in_published_layout_does_confirm(self):
        ok, _got = check_invocation(
            {"tool": "payments.transfer", "recipient": "acct:example-payee-001",
             "amount": "125.00", "currency": "USD", "memo": EX["invocation"]["memo"]},
            D["invocation"])
        self.assertTrue(ok)

    def test_negatives_all_differ_from_invocation_and_from_each_other(self):
        digests = [n["digest"] for n in VECTORS["negatives"]] + [D["invocation"]]
        self.assertEqual(len(set(digests)), 4)

    def test_att_0003_observed_digest_is_the_amount_negative(self):
        self.assertEqual(EX["records"]["att_0003"]["observed_digest"], D["negative_amount"])
        self.assertEqual(EX["records"]["att_0003"]["presented_digest"], D["invocation"])
        self.assertEqual(digest(EX["records"]["att_0003"]), D["att_0003"])

    def test_no_unicode_normalization_anywhere(self):
        nfc, nfd = "caf\u00e9", "cafe\u0301"
        self.assertNotEqual(digest_bytes(nfc.encode()), digest_bytes(nfd.encode()))
        self.assertNotEqual(digest({"memo": nfc}), digest({"memo": nfd}))


def _rfc8785():
    try:
        import rfc8785
    except ImportError:
        return None
    return rfc8785


class IndependentJcs(unittest.TestCase):
    def test_rfc8785_package_matches_the_published_bytes(self):
        rfc8785 = _rfc8785()
        if rfc8785 is None:
            self.skipTest("rfc8785 is not installed")
        objects = {
            "invocation": EX["invocation"],
            "approval_record": EX["records"]["approval"],
            "att_0000": EX["records"]["att_0000"],
            "att_0001": EX["records"]["att_0001"],
            "att_0002": EX["records"]["att_0002"],
            "rb_0001": EX["records"]["rb_0001"],
            "mismatch_invocation": EX["mismatch_invocation"],
            "att_0003": EX["records"]["att_0003"],
            "negative_nfd": json.loads(C["negative_nfd"]),
        }
        for name, obj in objects.items():
            self.assertEqual(rfc8785.dumps(obj), C[name].encode("utf-8"), name)
        for name in ENTRIES:
            self.assertEqual(rfc8785.dumps(json.loads(C[name])), C[name].encode("utf-8"), name)


if __name__ == "__main__":
    unittest.main()
