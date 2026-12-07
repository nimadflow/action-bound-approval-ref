# SPDX-License-Identifier: Apache-2.0
"""Optional adapter tests. The real corpus file is never vendored or fetched by tests.

To also run against a local copy of the AER-1 file base/unicode-vectors.json:
    AER1_UNICODE_VECTORS=/path/to/unicode-vectors.json python -m unittest -v tests.test_corpus_unicode
"""

import base64
import hashlib
import json
import os
import unittest

from aba_ref.corpus import check_unicode_vectors


def vec(name, payload: bytes, committed_payload: bytes, expected):
    return {"name": name, "expected": expected, "payload_utf8_hex": payload.hex(),
            "payload_base64": base64.b64encode(payload).decode(),
            "sha256": hashlib.sha256(committed_payload).hexdigest()}


NFC, NFD = "caf\u00e9".encode(), "cafe\u0301".encode()


class AdapterOnSyntheticFixture(unittest.TestCase):
    def test_match_and_mismatch_semantics_without_normalization(self):
        doc = {"vectors": [vec("nfc", NFC, NFC, "match"), vec("nfd", NFD, NFD, "match"),
                           vec("nfd-vs-nfc", NFD, NFC, "mismatch")]}
        self.assertEqual([r.status for r in check_unicode_vectors(doc)], ["pass", "pass", "pass"])

    def test_a_verifier_that_normalized_would_fail_the_mismatch_vector(self):
        doc = {"vectors": [vec("nfd-vs-nfc", NFD, NFC, "match")]}  # wrong expectation on purpose
        self.assertEqual(check_unicode_vectors(doc)[0].status, "fail")

    def test_unknown_shape_is_unsupported_not_pass(self):
        results = check_unicode_vectors({"vectors": [{"name": "x", "expected": "maybe"}, "junk"]})
        self.assertEqual([r.status for r in results], ["unsupported", "unsupported"])
        self.assertEqual(check_unicode_vectors({"nothing": 1})[0].status, "unsupported")

    def test_base64_and_hex_must_agree(self):
        v = vec("x", NFC, NFC, "match")
        v["payload_base64"] = base64.b64encode(NFD).decode()
        self.assertEqual(check_unicode_vectors({"vectors": [v]})[0].status, "fail")


@unittest.skipUnless(os.environ.get("AER1_UNICODE_VECTORS"), "set AER1_UNICODE_VECTORS to a local unicode-vectors.json")
class AdapterOnLocalCorpusFile(unittest.TestCase):
    def test_every_vector_in_the_local_file_passes(self):
        with open(os.environ["AER1_UNICODE_VECTORS"], encoding="utf-8") as handle:
            results = check_unicode_vectors(json.load(handle))
        self.assertTrue(results)
        self.assertEqual([r for r in results if r.status != "pass"], [])


if __name__ == "__main__":
    unittest.main()
