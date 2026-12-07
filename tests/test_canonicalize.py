# SPDX-License-Identifier: Apache-2.0
import unittest

from aba_ref.canonicalize import CanonicalizationError, canonical_bytes, loads_strict


class Strictness(unittest.TestCase):
    def test_members_are_sorted_and_compact(self):
        self.assertEqual(canonical_bytes({"b": 1, "a": [True, None]}), b'{"a":[true,null],"b":1}')

    def test_floats_rejected(self):
        with self.assertRaises(CanonicalizationError):
            canonical_bytes({"amount": 1.25})

    def test_unsafe_integers_rejected(self):
        with self.assertRaises(CanonicalizationError):
            canonical_bytes({"n": 2**60})

    def test_duplicate_member_names_rejected_on_load(self):
        with self.assertRaises(CanonicalizationError):
            loads_strict('{"a":1,"a":2}')

    def test_non_finite_numbers_rejected_on_load(self):
        with self.assertRaises(CanonicalizationError):
            loads_strict('{"a":NaN}')

    def test_non_string_keys_rejected(self):
        with self.assertRaises(CanonicalizationError):
            canonical_bytes({1: "x"})


if __name__ == "__main__":
    unittest.main()
