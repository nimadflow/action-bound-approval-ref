# SPDX-License-Identifier: Apache-2.0
"""Shared-run cases. Expected verdicts are the case files, checked here before any table is trusted.

Digests are SHA-256 of the published canonical bytes (stdlib), then again through
jcs 0.3.0. When rfc8785 0.1.4 is installed, that package must emit the same bytes.
"""

import hashlib
import importlib.util
import json
import re
import unittest
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "conformance" / "shared-run"
README = KIT / "README.md"
RESULTS = KIT / "RESULTS.md"
VECTORS = json.loads((ROOT / "testdata" / "rfc401_v5_vectors.json").read_text(encoding="utf-8"))

DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
CASE_ORDER = (
    "att-0000", "att-0001", "att-0002", "att-0003", "rb-0001",
    "neg-amount-1250", "neg-memo-nfd", "neg-insertion-order",
)
NOT_EXERCISED_HERE = {"R3.4", "R4.4", "R5", "R5.1", "R5.2"}
AMEP_V5_COMMIT = "5c7d795ad25bff779d4ea77dc249d61158a66c1f"
AMEP_MATCH_RE = re.compile(r"^match at `([0-9a-f]{40})`")


def _load_runner():
    spec = importlib.util.spec_from_file_location("shared_run", KIT / "run_reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RUN = _load_runner()


def _digests(value):
    if isinstance(value, str):
        yield from DIGEST_RE.findall(value)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _digests(item)
    elif isinstance(value, list):
        for item in value:
            yield from _digests(item)


def _jcs_bytes(obj) -> bytes:
    import jcs
    raw = jcs.canonicalize(obj, utf8=True)
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return raw


class SharedRunCases(unittest.TestCase):
    def cases(self):
        return RUN.load_cases()

    def test_the_case_set_is_the_worked_example_and_the_three_negatives(self):
        found = self.cases()
        self.assertEqual([case["case_id"] for case in found], list(CASE_ORDER))
        self.assertEqual([case["order"] for case in found], list(range(1, 9)))
        for case in found:
            self.assertTrue(case["requirements"])
            self.assertTrue(case["expected"]["summary"])
            for requirement in case["requirements"]:
                self.assertNotIn(requirement, NOT_EXERCISED_HERE)
        by_id = {case["case_id"]: case for case in found}
        self.assertTrue(by_id["att-0003"]["separate_from_timeline"])
        self.assertEqual(by_id["att-0003"]["inputs"]["setup"], [])
        self.assertEqual(by_id["rb-0001"]["expected"]["verdict"]["log_length"], 5)
        self.assertNotIn("att-0003", json.dumps(by_id["rb-0001"]["inputs"]["setup"]))

    def test_every_case_matches_its_expected_verdict(self):
        for case in self.cases():
            self.assertEqual(RUN.run_case(case), [], case["case_id"])

    def test_every_value_is_taken_from_the_vectors_file(self):
        published = set(VECTORS["digests"].values()) | set(VECTORS["v4_history"]["digests"].values())
        canonical = VECTORS["canonical"]
        records = VECTORS["example"]["records"]
        for case in self.cases():
            for digest in _digests(case):
                self.assertIn(digest, published, f"{case['case_id']} has {digest}")
            source = case["source"]
            if case["kind"] == "timeline":
                key = source["record_key"]
                self.assertEqual(case["expected"]["record"], records[key])
                self.assertEqual(case["expected"]["record_canonical_utf8"], canonical[source["record_canonical_key"]])
                self.assertEqual(case["expected"]["record_digest"], VECTORS["digests"][key])
                self.assertEqual(case["expected"]["approval_record"], records["approval"])
                self.assertEqual(
                    case["expected"]["approval_record_canonical_utf8"], canonical["approval_record"])
                self.assertEqual(
                    case["expected"]["approval_record_digest"], VECTORS["digests"]["approval_record"])
                self.assertEqual(
                    case["inputs"]["approved_invocation_canonical_utf8"], canonical["invocation"])
                self.assertEqual(case["inputs"]["approved_invocation"], VECTORS["example"]["invocation"])
            else:
                self.assertEqual(case["expected"]["digest"], VECTORS["digests"][source["digest_key"]])
                self.assertEqual(case["inputs"]["approved_digest"], VECTORS["digests"]["invocation"])
                if case["inputs"]["form"] == "jcs_object":
                    self.assertEqual(case["inputs"]["canonical_utf8"], canonical[source["canonical_key"]])
                    self.assertEqual(
                        case["inputs"]["invocation"], VECTORS["negatives"][source["negative_index"]]["invocation"])
                else:
                    self.assertEqual(case["inputs"]["bytes_utf8"], canonical[source["canonical_key"]])
                    self.assertEqual(
                        case["inputs"]["bytes_utf8"], VECTORS["negatives"][source["negative_index"]]["bytes_utf8"])

    def test_stdlib_sha256_of_the_published_canonical_text(self):
        for case in self.cases():
            if case["kind"] == "timeline":
                self.assertEqual(
                    RUN.sha256_text(case["expected"]["record_canonical_utf8"]),
                    case["expected"]["record_digest"], case["case_id"])
                self.assertEqual(
                    RUN.sha256_text(case["expected"]["approval_record_canonical_utf8"]),
                    case["expected"]["approval_record_digest"])
                self.assertEqual(
                    RUN.sha256_text(case["inputs"]["approved_invocation_canonical_utf8"]),
                    case["inputs"]["approved_invocation_digest"])
                for step in case["inputs"]["setup"]:
                    self.assertEqual(
                        RUN.sha256_text(step["expect_record_canonical_utf8"]), step["expect_record_digest"])
            elif case["inputs"]["form"] == "jcs_object":
                self.assertEqual(
                    RUN.sha256_text(case["inputs"]["canonical_utf8"]), case["expected"]["digest"])
            else:
                raw = case["inputs"]["bytes_utf8"]
                self.assertEqual(len(raw.encode("utf-8")), 133)
                self.assertEqual(RUN.sha256_text(raw), case["expected"]["digest"])
                self.assertEqual(
                    "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                    VECTORS["digests"]["negative_insertion_order"])

    def _canonical_pairs(self, case):
        if case["kind"] == "timeline":
            yield case["expected"]["record"], case["expected"]["record_canonical_utf8"]
            yield case["expected"]["approval_record"], case["expected"]["approval_record_canonical_utf8"]
            yield case["inputs"]["approved_invocation"], case["inputs"]["approved_invocation_canonical_utf8"]
            for step in case["inputs"]["setup"]:
                yield step["expect_record"], step["expect_record_canonical_utf8"]
            if case["case_id"] == "att-0003":
                yield case["inputs"]["action"]["invocation"], VECTORS["canonical"]["mismatch_invocation"]
            return
        if case["inputs"]["form"] == "jcs_object":
            yield case["inputs"]["invocation"], case["inputs"]["canonical_utf8"]
            return
        yield json.loads(case["inputs"]["bytes_utf8"]), VECTORS["canonical"]["invocation"]

    def test_jcs_0_3_0_reproduces_the_published_bytes(self):
        self.assertEqual(version("jcs"), "0.3.0")
        for case in self.cases():
            for obj, text in self._canonical_pairs(case):
                self.assertEqual(_jcs_bytes(obj), text.encode("utf-8"), case["case_id"])
            if case["case_id"] == "neg-insertion-order":
                raw = case["inputs"]["bytes_utf8"].encode("utf-8")
                self.assertNotEqual(_jcs_bytes(json.loads(case["inputs"]["bytes_utf8"])), raw)

    def test_rfc8785_0_1_4_reproduces_the_published_bytes(self):
        try:
            import rfc8785
        except ImportError:
            self.skipTest("rfc8785 is not installed")
        self.assertEqual(version("rfc8785"), "0.1.4")
        for case in self.cases():
            for obj, text in self._canonical_pairs(case):
                self.assertEqual(rfc8785.dumps(obj), text.encode("utf-8"), case["case_id"])
            if case["case_id"] == "neg-insertion-order":
                raw = case["inputs"]["bytes_utf8"].encode("utf-8")
                self.assertNotEqual(rfc8785.dumps(json.loads(case["inputs"]["bytes_utf8"])), raw)

    def test_readme_publishes_the_expected_results_and_the_scope(self):
        text = README.read_text(encoding="utf-8")
        for case in self.cases():
            self.assertIn(case["case_id"], text)
            self.assertIn(case["expected"]["summary"], text)
        for phrase in ("R2.7.5", "R3.4", "R4.4", "R5", "label", "5c7d795"):
            self.assertIn(phrase, text)
        self.assertIn("cosai-401-shared-run-2", text)

    def _amep_cells(self, text):
        cells_by_case = {}
        for line in text.splitlines():
            if line.startswith("| `"):
                cells = RUN._split_row(line)
                cells_by_case[cells[0].strip("`")] = cells[-1]
        return cells_by_case

    def test_results_table_lists_every_case_with_an_amep_match_at_the_v5_commit(self):
        text = RESULTS.read_text(encoding="utf-8")
        self.assertIn("## Divergences", text)
        self.assertIn("## Who ran what", text)
        for case in self.cases():
            self.assertIn(f"`{case['case_id']}`", text)
            self.assertIn(case["expected"]["summary"], text)
        amep = self._amep_cells(text)
        self.assertEqual(sorted(amep), sorted(CASE_ORDER))
        for case_id, cell in amep.items():
            found = AMEP_MATCH_RE.match(cell)
            self.assertIsNotNone(found, f"{case_id}: AMEP cell is not a match: {cell}")
            self.assertEqual(found.group(1), AMEP_V5_COMMIT, case_id)
            self.assertNotIn("needs rerun", cell, case_id)
            self.assertNotIn("pending", cell, case_id)

    def test_renderer_copies_published_summaries_and_records_a_mismatch_as_found(self):
        found = {case["case_id"]: [] for case in self.cases()}
        sha = "a" * 40
        text = RUN.render_results(self.cases(), found, sha, False, "2026-12-08T00:00:00Z")
        for case in self.cases():
            self.assertIn(case["expected"]["summary"], text)
            self.assertIn(f"match at `{sha}`", text)
        self.assertIn("None found in this reference run.", text)
        self._assert_fresh_amep_cells(text)
        bad = dict(found)
        bad["att-0003"] = ["observed digest differed"]
        text = RUN.render_results(self.cases(), bad, "b" * 40, False, "2026-12-08T00:00:00Z")
        self.assertIn("observed digest differed", text)
        self.assertIn("mismatch at `" + ("b" * 40) + "`", text)
        self.assertNotIn("None found in this reference run.", text)
        self._assert_fresh_amep_cells(text)

    def _assert_fresh_amep_cells(self, text):
        """With no RESULTS.md to copy from, each AMEP cell is the case file's amep_column, else pending."""
        by_id = {case["case_id"]: case for case in self.cases()}
        amep = self._amep_cells(text)
        self.assertEqual(sorted(amep), sorted(CASE_ORDER))
        for case_id, cell in amep.items():
            self.assertEqual(cell, by_id[case_id].get("amep_column", "pending"), case_id)

    def test_main_writes_a_table_without_replacing_the_expected_verdicts(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "RESULTS.md"
            self.assertEqual(RUN.main(["--results", str(dest)]), 0)
            text = dest.read_text(encoding="utf-8")
        for case in self.cases():
            self.assertIn(case["expected"]["summary"], text)
        self._assert_fresh_amep_cells(text)

    def _amep_content(self, text):
        preserved = {"cells": self._amep_cells(text), "who": None, "divergences": None}
        lines = text.split("\n")
        for index, line in enumerate(lines):
            if line.startswith("| AMEP |"):
                preserved["who"] = line
            if line.strip() == "## Divergences":
                preserved["divergences"] = "\n".join(lines[index + 1:]).strip("\n")
                break
        return preserved

    def test_rerunning_the_runner_keeps_the_amep_content_of_results(self):
        import shutil
        import tempfile
        before = RESULTS.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "RESULTS.md"
            shutil.copyfile(RESULTS, dest)
            self.assertEqual(RUN.main(["--results", str(dest)]), 0)
            after = dest.read_text(encoding="utf-8")
        kept_before = self._amep_content(before)
        kept_after = self._amep_content(after)
        self.assertEqual(len(kept_before["cells"]), len(CASE_ORDER))
        self.assertIsNotNone(kept_before["who"])
        self.assertIn("**AMEP (v5 cases):**", kept_before["divergences"])
        self.assertEqual(kept_after["cells"], kept_before["cells"])
        self.assertEqual(kept_after["who"], kept_before["who"])
        self.assertEqual(kept_after["divergences"], kept_before["divergences"])
        self.assertNotIn("| pending |", after)
        self.assertNotIn("needs rerun", after)


if __name__ == "__main__":
    unittest.main()
