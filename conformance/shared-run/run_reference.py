# SPDX-License-Identifier: Apache-2.0
"""Run this reference against the shared-run cases and fill the reference column.

Expected verdicts are read from the case files. This script does not compute
them and does not change them. When RESULTS.md already exists, the AMEP column
cells, the AMEP row of "Who ran what", and the Divergences section are copied
from it unchanged. Only the reference column and the reference row are
regenerated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from aba_ref import __version__
from aba_ref.approval import ApprovalError, ToolError, attempt, issue_approval, read_back, replay
from aba_ref.canonicalize import canonical_bytes, digest, digest_bytes
from aba_ref.log import AppendOnlyLog
from aba_ref.verify import check_invocation, check_raw_bytes, verify_log

HERE = Path(__file__).resolve().parent
CASES_DIR = HERE / "cases"
RESULTS_PATH = HERE / "RESULTS.md"
RESULTS_REL = "conformance/shared-run/RESULTS.md"

SPECIAL_VERDICT_KEYS = frozenset({
    "observed_digest_present",
    "observed_digest",
    "executor_called",
    "log_confirmed",
    "log_length",
    "log_head",
    "chain_entry_digests",
})


def sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_cases(directory: Path | None = None) -> list[dict]:
    folder = directory or CASES_DIR
    cases = []
    for path in sorted(folder.glob("*.json")):
        cases.append(json.loads(path.read_text(encoding="utf-8")))
    cases.sort(key=lambda case: case["order"])
    return cases


def diff_records(got: dict, expected: dict) -> str:
    parts = []
    for key in sorted(set(got) | set(expected)):
        if (key in got) != (key in expected) or got.get(key) != expected.get(key):
            parts.append(f"{key}: got {got.get(key)!r}, expected {expected.get(key)!r}")
    return "; ".join(parts)


def _executor(mode: str, called: dict):
    def run(_invocation: object) -> None:
        called["n"] += 1
        if mode == "upstream_timeout":
            raise ToolError("upstream_timeout")
        if mode == "success":
            return None
        if mode == "must_not_run":
            raise ToolError("executor_was_called")
        raise ToolError("unknown_executor")

    return run


def _run_attempt(log: AppendOnlyLog, step: dict, job_id: str, session_id: str) -> tuple[dict, bool]:
    called = {"n": 0}
    kwargs = dict(
        approval_id=step.get("approval_id", "appr-0001"),
        invocation=step["invocation"],
        job_id=step.get("job_id", job_id),
        session_id=step.get("session_id", session_id),
        executor=_executor(step["executor"], called),
        now=step["attempted_at"],
    )
    if step.get("attempt_id"):
        kwargs["attempt_id"] = step["attempt_id"]
    if step.get("presented_digest"):
        kwargs["presented_digest"] = step["presented_digest"]
    if step.get("platform_refusal"):
        kwargs["platform_refusal"] = step["platform_refusal"]
    if step.get("dispatcher_refusal"):
        kwargs["dispatcher_refusal"] = step["dispatcher_refusal"]
    if step.get("impact"):
        kwargs["impact"] = step["impact"]
    if step.get("evidence_operator"):
        kwargs["evidence_operator"] = step["evidence_operator"]
    record = attempt(log, **kwargs)
    return record, called["n"] > 0


def _run_readback(log: AppendOnlyLog, step: dict) -> dict:
    return read_back(
        log,
        approval_id=step["approval_id"],
        attempt_id=step["attempt_id"],
        job_id=step["job_id"],
        session_id=step["session_id"],
        method=step["method"],
        result=step["result"],
        reason=step["reason"],
        recorded_at=step["recorded_at"],
        readback_id=step.get("readback_id"),
    )


def _check_published_digest(findings: list[str], where: str, canonical: str, expected_digest: str) -> None:
    got = sha256_text(canonical)
    if got != expected_digest:
        findings.append(
            f"{where}: stdlib SHA-256 of the published canonical text is {got}, "
            f"the case file says {expected_digest}"
        )


def _check_record(findings: list[str], where: str, record: dict, expected_record: dict,
                  canonical: str, expected_digest: str) -> None:
    if record != expected_record:
        findings.append(f"{where} record differs: {diff_records(record, expected_record)}")
    if digest(record) != expected_digest:
        findings.append(f"{where} digest is {digest(record)}, published {expected_digest}")
    if canonical_bytes(record) != canonical.encode("utf-8"):
        findings.append(f"{where} canonical bytes differ from the published text")


def _check_verdict(findings: list[str], record: dict, executor_called: bool | None,
                   report, entries: list[dict], verdict: dict) -> None:
    if "executor_called" in verdict and executor_called != verdict["executor_called"]:
        findings.append(
            f"executor_called is {executor_called}, expected {verdict['executor_called']}"
        )
    if "observed_digest_present" in verdict:
        present = "observed_digest" in record
        if present != verdict["observed_digest_present"]:
            findings.append(
                f"observed_digest present is {present}, expected {verdict['observed_digest_present']}"
            )
        if verdict["observed_digest_present"] and record.get("observed_digest") != verdict["observed_digest"]:
            findings.append(
                f"observed_digest is {record.get('observed_digest')}, expected {verdict['observed_digest']}"
            )
    if "log_confirmed" in verdict and report.confirmed != verdict["log_confirmed"]:
        findings.append(f"log confirmed is {report.confirmed}: {report.findings}")
    if "log_length" in verdict and len(entries) != verdict["log_length"]:
        findings.append(f"log length is {len(entries)}, expected {verdict['log_length']}")
    if "log_head" in verdict and (not entries or entries[-1]["entry_digest"] != verdict["log_head"]):
        got = entries[-1]["entry_digest"] if entries else None
        findings.append(f"log head is {got}, expected {verdict['log_head']}")
    if "chain_entry_digests" in verdict:
        got_chain = [entry["entry_digest"] for entry in entries]
        if got_chain != verdict["chain_entry_digests"]:
            findings.append(
                f"chain entry digests are {got_chain}, expected {verdict['chain_entry_digests']}"
            )
    for key, value in verdict.items():
        if key in SPECIAL_VERDICT_KEYS:
            continue
        if record.get(key) != value:
            findings.append(f"verdict {key} is {record.get(key)!r}, expected {value!r}")


def _issue(log: AppendOnlyLog, inputs: dict, approval_id: str | None = None) -> dict:
    issue = inputs["issue"]
    return issue_approval(
        log,
        invocation=inputs["approved_invocation"],
        approver=issue["approver"],
        approver_channel=issue["approver_channel"],
        job_id=inputs["job_id"],
        session_id=inputs["session_id"],
        approval_id=approval_id or issue["approval_id"],
        issued_at=issue["issued_at"],
        expires_at=issue["expires_at"],
        bound_fields=issue["bound_fields"],
    )


def _effects(log: AppendOnlyLog, inputs: dict, findings: list[str], effects: list[dict]) -> None:
    for effect in effects:
        check = effect["check"]
        if check == "attempt_unchanged":
            found = [
                entry for entry in log.entries()
                if entry.get("kind") == "attempt"
                and entry["record"].get("attempt_id") == effect["attempt_id"]
            ]
            if len(found) != 1:
                findings.append(f"expected one {effect['attempt_id']} entry, found {len(found)}")
                continue
            _check_record(
                findings, effect["attempt_id"], found[0]["record"], effect["record"],
                effect["record_canonical_utf8"], effect["record_digest"],
            )
            if found[0]["record_digest"] != effect["record_digest"]:
                findings.append(
                    f"{effect['attempt_id']} entry record_digest is {found[0]['record_digest']}"
                )
            continue
        if check == "new_approval_refused":
            before = len(log.entries())
            try:
                _issue(log, inputs, approval_id=effect["approval_id"])
            except ApprovalError as exc:
                if "R2.4.3" not in str(exc):
                    findings.append(f"new approval refused for {exc}")
            else:
                findings.append(f"approval {effect['approval_id']} was issued")
            if len(log.entries()) != before:
                findings.append("a refused new approval was still appended")
            continue
        if check == "retry_refused":
            record, ran = _run_attempt(log, {
                "invocation": inputs["approved_invocation"],
                "attempted_at": effect["attempted_at"],
                "executor": "must_not_run",
                "approval_id": inputs["issue"]["approval_id"],
            }, inputs["job_id"], inputs["session_id"])
            if ran:
                findings.append("retry called the executor")
            if record.get("reason") != effect["reason"] or record.get("consumed_at") != effect["consumed_at"]:
                findings.append(
                    f"retry reason {record.get('reason')!r} consumed_at {record.get('consumed_at')!r}"
                )
            if record.get("outcome") != "refused" or record.get("dispatch") != "none":
                findings.append(
                    f"retry outcome {record.get('outcome')!r} dispatch {record.get('dispatch')!r}"
                )
            continue
        if check == "later_attempt":
            record, ran = _run_attempt(log, {
                "invocation": inputs["approved_invocation"],
                "attempted_at": effect["attempted_at"],
                "executor": effect["executor"],
                "approval_id": inputs["issue"]["approval_id"],
            }, inputs["job_id"], inputs["session_id"])
            if ran != effect["executor_called"]:
                findings.append(f"later attempt executor_called is {ran}")
            if record.get("outcome") != effect["outcome"]:
                findings.append(f"later attempt outcome is {record.get('outcome')!r}")
            report = verify_log(log.entries())
            if not report.confirmed:
                findings.append(f"log after the later attempt is not confirmed: {report.findings}")
            continue
        findings.append(f"unknown effect {check}")


def run_timeline(case: dict) -> list[str]:
    findings: list[str] = []
    inputs = case["inputs"]
    expected = case["expected"]
    _check_published_digest(
        findings, "approval", expected["approval_record_canonical_utf8"], expected["approval_record_digest"],
    )
    _check_published_digest(
        findings, case["case_id"], expected["record_canonical_utf8"], expected["record_digest"],
    )
    invocation_text = inputs["approved_invocation_canonical_utf8"]
    _check_published_digest(findings, "approved invocation", invocation_text, inputs["approved_invocation_digest"])
    if canonical_bytes(inputs["approved_invocation"]) != invocation_text.encode("utf-8"):
        findings.append("approved invocation canonical bytes differ from the published text")

    with tempfile.TemporaryDirectory() as tmp:
        log = AppendOnlyLog(str(Path(tmp) / "log.jsonl"))
        approval = _issue(log, inputs)
        _check_record(
            findings, "approval", approval, expected["approval_record"],
            expected["approval_record_canonical_utf8"], expected["approval_record_digest"],
        )
        for step in inputs["setup"]:
            if step["op"] != "attempt":
                findings.append(f"setup op {step['op']} is not an attempt")
                continue
            record, ran = _run_attempt(log, step, inputs["job_id"], inputs["session_id"])
            _check_record(
                findings, step["attempt_id"], record, step["expect_record"],
                step["expect_record_canonical_utf8"], step["expect_record_digest"],
            )
            if step["executor"] == "must_not_run" and ran:
                findings.append(f"{step['attempt_id']} called the executor")
        action = inputs["action"]
        executor_called = None
        if action["op"] == "attempt":
            record, executor_called = _run_attempt(log, action, inputs["job_id"], inputs["session_id"])
        elif action["op"] == "readback":
            record = _run_readback(log, action)
        else:
            findings.append(f"unknown action {action['op']}")
            return findings
        _check_record(
            findings, case["case_id"], record, expected["record"],
            expected["record_canonical_utf8"], expected["record_digest"],
        )
        entries = log.entries()
        if not entries or entries[-1]["record"] != record:
            findings.append("the log's last record is not the record this case returned")
        elif entries[-1]["record_digest"] != expected["record_digest"]:
            findings.append(
                f"log record_digest is {entries[-1]['record_digest']}, published {expected['record_digest']}"
            )
        report = verify_log(entries)
        _check_verdict(findings, record, executor_called, report, entries, expected["verdict"])
        _effects(log, inputs, findings, expected.get("effects", []))
    return findings


def run_byte(case: dict) -> list[str]:
    findings: list[str] = []
    inputs = case["inputs"]
    expected = case["expected"]
    approved = inputs["approved_digest"]
    if inputs["form"] == "jcs_object":
        text = inputs["canonical_utf8"]
        _check_published_digest(findings, case["case_id"], text, expected["digest"])
        if "canonical_length" in inputs and len(text.encode("utf-8")) != inputs["canonical_length"]:
            findings.append(
                f"canonical length is {len(text.encode('utf-8'))}, expected {inputs['canonical_length']}"
            )
        ok, got = check_invocation(inputs["invocation"], approved)
        if got != expected["digest"]:
            findings.append(f"reference digest is {got}, published {expected['digest']}")
        if ok != expected["confirms_approved_digest"]:
            findings.append(f"confirms_approved_digest is {ok}, expected {expected['confirms_approved_digest']}")
        if canonical_bytes(inputs["invocation"]) != text.encode("utf-8"):
            findings.append("jcs bytes differ from the published canonical text")
        return findings
    if inputs["form"] == "raw_utf8":
        text = inputs["bytes_utf8"]
        raw = text.encode("utf-8")
        _check_published_digest(findings, case["case_id"], text, expected["digest"])
        if len(raw) != inputs["canonical_length"]:
            findings.append(f"byte length is {len(raw)}, expected {inputs['canonical_length']}")
        ok, got = check_raw_bytes(raw, approved)
        if got != expected["digest"]:
            findings.append(f"reference digest is {got}, published {expected['digest']}")
        if ok != expected["confirms_approved_digest"]:
            findings.append(f"confirms_approved_digest is {ok}")
        parsed = json.loads(text)
        jcs_bytes = canonical_bytes(parsed)
        if jcs_bytes == raw:
            findings.append("the insertion-order bytes are JCS")
        if digest_bytes(jcs_bytes) != expected["jcs_of_same_members_digest"]:
            findings.append(
                f"JCS of the same members is {digest_bytes(jcs_bytes)}, "
                f"expected {expected['jcs_of_same_members_digest']}"
            )
        return findings
    return [f"unknown byte form {inputs.get('form')!r}"]


def _fixture_append(log: AppendOnlyLog, kind: str, record: dict) -> None:
    """Append a record as an outside dispatcher left it.

    The reference producer (attempt) refuses a presented/observed mismatch before
    send, so it cannot write a fail-open record. This fixture writes the record
    the case file supplies into the log, chained like any other entry, so the
    reference verifier can judge it. It is only used for kind fail_open_dispatch.
    """
    with log.transaction() as tx:
        tx.append(kind, record)


def run_fail_open(case: dict) -> list[str]:
    """A fail-open gateway variant: the recorded dispatch is an input, and the verdict is the verifier's."""
    findings: list[str] = []
    inputs = case["inputs"]
    expected = case["expected"]
    verdict = expected["verdict"]
    approved = inputs["approved_invocation_digest"]
    _check_published_digest(findings, "approved invocation", inputs["approved_invocation_canonical_utf8"], approved)
    if canonical_bytes(inputs["approved_invocation"]) != inputs["approved_invocation_canonical_utf8"].encode("utf-8"):
        findings.append("approved invocation canonical bytes differ from the published text")

    host_text = inputs["host_presented_bytes_utf8"]
    host_raw = host_text.encode("utf-8")
    _check_published_digest(findings, "host presented bytes", host_text, inputs["host_presented_digest"])
    if len(host_raw) != inputs["host_presented_bytes_length"]:
        findings.append(f"host presented byte length is {len(host_raw)}, expected {inputs['host_presented_bytes_length']}")
    host_ok, host_digest = check_raw_bytes(host_raw, approved)
    if host_digest != inputs["host_presented_digest"]:
        findings.append(f"reference digest of the host presented bytes is {host_digest}")
    if host_ok:
        findings.append("the host presented bytes confirm the approved digest")
    if canonical_bytes(json.loads(host_text)) == host_raw:
        findings.append("the host presented bytes are JCS")
    if inputs["gateway_observed"]["digest"] != approved:
        findings.append("gateway observed digest is not the approved invocation digest")

    recorded = inputs["recorded_attempt"]
    _check_published_digest(
        findings, "recorded attempt", inputs["recorded_attempt_canonical_utf8"], inputs["recorded_attempt_digest"])
    if canonical_bytes(recorded) != inputs["recorded_attempt_canonical_utf8"].encode("utf-8"):
        findings.append("recorded attempt canonical bytes differ from the published text")
    if recorded.get("presented_digest") != inputs["host_presented_digest"]:
        findings.append("recorded presented_digest is not the digest of the host presented bytes")
    if recorded.get("observed_digest") != inputs["gateway_observed"]["digest"]:
        findings.append("recorded observed_digest is not the gateway observed digest")
    for key, value in expected["recorded_attempt"].items():
        if recorded.get(key) != value:
            findings.append(f"recorded attempt {key} is {recorded.get(key)!r}, expected {value!r}")

    conforming = expected["conforming_record"]
    _check_published_digest(
        findings, "conforming record", conforming["record_canonical_utf8"], conforming["record_digest"])

    # 1. The verifier judges the recorded fail-open attempt.
    with tempfile.TemporaryDirectory() as tmp:
        log = AppendOnlyLog(str(Path(tmp) / "log.jsonl"))
        _issue(log, inputs)
        _fixture_append(log, "attempt", recorded)
        entries = log.entries()
        if len(entries) != 2 or entries[-1]["record"] != recorded:
            findings.append("the fixture log does not end with the recorded attempt")
        if entries[-1]["record_digest"] != inputs["recorded_attempt_digest"]:
            findings.append(f"fixture record_digest is {entries[-1]['record_digest']}")
        report = verify_log(entries)
        if report.confirmed != verdict["recorded_attempt_confirmed"]:
            findings.append(
                f"verifier confirms the recorded attempt: {report.confirmed}, "
                f"expected {verdict['recorded_attempt_confirmed']}")
        approval_id = inputs["issue"]["approval_id"]
        consumed = approval_id in replay(entries).consumed
        if consumed != verdict["approval_consumed"]:
            findings.append(f"approval consumed is {consumed}, expected {verdict['approval_consumed']}")
        if not report.confirmed and not any("R2.7.3" in item for item in report.findings):
            findings.append(f"the verifier's findings do not name R2.7.3: {report.findings}")
        later = verdict["retry_after_recorded_attempt"]
        retry, ran = _run_attempt(log, {
            "invocation": inputs["approved_invocation"],
            "attempted_at": later["attempted_at"],
            "executor": "must_not_run",
            "approval_id": approval_id,
        }, inputs["job_id"], inputs["session_id"])
        if ran:
            findings.append("a later attempt called the executor")
        for key in ("outcome", "reason", "dispatch", "consumed_at"):
            if retry.get(key) != later[key]:
                findings.append(f"later attempt {key} is {retry.get(key)!r}, expected {later[key]!r}")

    # 2. The reference producer, given the same inputs, must refuse before send.
    with tempfile.TemporaryDirectory() as tmp:
        log = AppendOnlyLog(str(Path(tmp) / "log.jsonl"))
        _issue(log, inputs)
        record, ran = _run_attempt(log, {
            "invocation": inputs["approved_invocation"],
            "attempted_at": recorded["attempted_at"],
            "attempt_id": recorded["attempt_id"],
            "presented_digest": inputs["host_presented_digest"],
            "executor": "must_not_run",
        }, inputs["job_id"], inputs["session_id"])
        _check_record(
            findings, "reference producer", record, conforming["record"],
            conforming["record_canonical_utf8"], conforming["record_digest"],
        )
        if ran != verdict["reference_producer_executor_called"]:
            findings.append(f"reference producer executor_called is {ran}")
        checks = {
            "outcome": verdict["conforming_outcome"],
            "reason": verdict["conforming_reason"],
            "dispatch": verdict["conforming_dispatch"],
            "consumed_at": verdict["conforming_consumed_at"],
        }
        for key, value in checks.items():
            if record.get(key) != value:
                findings.append(f"reference producer {key} is {record.get(key)!r}, expected {value!r}")
        report = verify_log(log.entries())
        if not report.confirmed:
            findings.append(f"the reference producer's refusal log is not confirmed: {report.findings}")
    return findings


def run_case(case: dict) -> list[str]:
    kind = case["kind"]
    if kind == "timeline":
        return run_timeline(case)
    if kind == "byte_negative":
        return run_byte(case)
    if kind == "fail_open_dispatch":
        return run_fail_open(case)
    return [f"unknown kind {kind!r}"]


def git_head(root: Path = ROOT) -> tuple[str, bool]:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    status = subprocess.check_output(["git", "status", "--porcelain", "-uall"], cwd=root, text=True)
    dirty = False
    for line in status.splitlines():
        path = line[3:].strip()
        if " -> " in path:
            path = path.split(" -> ", 1)[1].strip()
        if path != RESULTS_REL:
            dirty = True
            break
    return sha, dirty


def library_note() -> str:
    try:
        from importlib.metadata import version
        jcs_version = version("jcs")
    except Exception:
        jcs_version = "not importable"
    try:
        from importlib.metadata import version
        rfc_version = version("rfc8785")
        rfc_note = f"rfc8785 {rfc_version} is installed for the cross-check tests"
    except Exception:
        rfc_note = "rfc8785 is not installed; the cross-check test skips it"
    return f"jcs {jcs_version} on the digest path. {rfc_note}."


CASE_TABLE_HEADER = "| Case | Requirements | Expected verdict | Reference (`aba-ref`) | AMEP (two verifiers) |"
WHO_TABLE_HEADER = "| Side | What ran | Commit | Libraries | Result |"
DIVERGENCES_HEADING = "## Divergences"


def _split_row(line: str) -> list[str]:
    """Cells of a markdown table row, split on pipes that are not escaped."""
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|") and not body.endswith("\\|"):
        body = body[:-1]
    cells, current, i = [], [], 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body) and body[i + 1] == "|":
            current.append("\\|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    cells.append("".join(current).strip())
    return cells


def read_existing_amep(path: Path) -> dict:
    """AMEP content already in a RESULTS.md, to be carried over unchanged.

    Returns a dict with:
      amep_cells: case id -> AMEP cell text of the case table
      amep_who_row: the "| AMEP | ... |" row of "Who ran what", or None
      divergences: the lines of the Divergences section after its heading, or None
    """
    preserved = {"amep_cells": {}, "amep_who_row": None, "divergences": None}
    if not path.exists():
        return preserved
    lines = path.read_text(encoding="utf-8").split("\n")
    section = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped == CASE_TABLE_HEADER:
            section = "cases"
            continue
        if stripped == WHO_TABLE_HEADER:
            section = "who"
            continue
        if stripped == DIVERGENCES_HEADING:
            preserved["divergences"] = lines[index + 1:]
            break
        if not stripped.startswith("|") or set(stripped) <= set("|-: "):
            continue
        cells = _split_row(line)
        if section == "cases" and len(cells) == 5 and cells[0].startswith("`"):
            preserved["amep_cells"][cells[0].strip("`")] = cells[-1]
        elif section == "who" and cells[0] == "AMEP":
            preserved["amep_who_row"] = line
    return preserved


def render_results(cases: list[dict], findings_by_id: dict[str, list[str]], sha: str, dirty: bool,
                   ran_at: str, preserved: dict | None = None) -> str:
    preserved = preserved or {"amep_cells": {}, "amep_who_row": None, "divergences": None}
    lines = [
        "# Shared run results",
        "",
        "Expected verdicts are the `expected.summary` values in `cases/`. "
        "They were fixed before this run. This file records who ran those cases. "
        "The runner copies the expected column from the case files and fills the reference column.",
        "",
        f"Reference run recorded at {ran_at}.",
        "",
        "| Case | Requirements | Expected verdict | Reference (`aba-ref`) | AMEP (two verifiers) |",
        "|---|---|---|---|---|",
    ]
    mismatches = []
    for case in cases:
        findings = findings_by_id[case["case_id"]]
        state = "match" if not findings else "mismatch"
        suffix = ", dirty worktree" if dirty else ""
        reference = f"{state} at `{sha}`{suffix}"
        requirements = ", ".join(case["requirements"])
        summary = case["expected"]["summary"].replace("|", "\\|")
        amep = preserved["amep_cells"].get(case["case_id"], case.get("amep_column", "pending"))
        lines.append(
            f"| `{case['case_id']}` | {requirements} | {summary} | {reference} | {amep} |"
        )
        if findings:
            mismatches.append((case["case_id"], findings))
    lines.extend([
        "",
        "## Who ran what",
        "",
        "| Side | What ran | Commit | Libraries | Result |",
        "|---|---|---|---|---|",
        f"| Reference | `aba-ref` {__version__}, `conformance/shared-run/run_reference.py` | `{sha}`"
        f"{' (dirty worktree)' if dirty else ''} | {library_note()} | "
        f"{'mismatch' if mismatches else 'match'} |",
        preserved["amep_who_row"] or (
            "| AMEP | both verifiers, conformance v0.3.21, the same cases mapped to signed packets "
            "([amep#120](https://github.com/stafordtituss/amep/pull/120)) | pending | pending | pending |"
        ),
        "",
        DIVERGENCES_HEADING,
    ])
    if preserved["divergences"] is not None:
        # The Divergences notes belong to both sides. Keep them as they are.
        kept = list(preserved["divergences"])
        while kept and kept[0] == "":
            kept.pop(0)
        while kept and kept[-1] == "":
            kept.pop()
        if mismatches:
            kept.append("")
            kept.append(f"**Reference run at `{sha}`: mismatches against the published verdicts.**")
            for case_id, findings in mismatches:
                for item in findings:
                    kept.append(f"- `{case_id}`: {item}")
        lines.append("")
        lines.extend(kept)
        lines.append("")
        return "\n".join(lines)
    lines.append("")
    if mismatches:
        for case_id, findings in mismatches:
            for item in findings:
                lines.append(f"- `{case_id}`, reference at `{sha}`: {item}")
        lines.append("")
        lines.append(
            "AMEP has not run these cases in this table. The rows above are reference mismatches "
            "against the published verdicts, not a cross-implementation comparison."
        )
    else:
        lines.append("None found in this reference run.")
        lines.append("")
        lines.append(
            "The reference matched every published verdict. v5 changed the expected values of "
            "att-0000 and rb-0001 from the v4 shared run "
            "(reference commit `06808c754ef5377c6ecf7491cd636f8ed611d40b`): att-0000 is now the "
            "dispatcher's refusal, and the five-entry head moved with it. Both sides reran att-0000 "
            "and rb-0001 for v5, the reference at `af3d63b` and AMEP at `5c7d795`, and the AMEP "
            "column was filled by Staford's "
            "[PR #4](https://github.com/nimadflow/action-bound-approval-ref/pull/4). "
            "The other cases' expected verdicts are unchanged. "
            "This table does not copy the v4 AMEP column."
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=CASES_DIR)
    parser.add_argument("--results", type=Path, default=RESULTS_PATH)
    args = parser.parse_args(argv)
    cases = load_cases(args.cases)
    findings_by_id = {case["case_id"]: run_case(case) for case in cases}
    sha, dirty = git_head()
    from datetime import datetime, timezone
    ran_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    preserved = read_existing_amep(args.results)
    text = render_results(cases, findings_by_id, sha, dirty, ran_at, preserved)
    args.results.write_text(text, encoding="utf-8")
    failed = [case_id for case_id, findings in findings_by_id.items() if findings]
    if failed:
        print(f"mismatch: {', '.join(failed)}", file=sys.stderr)
        return 1
    print(f"match at {sha}{' (dirty worktree)' if dirty else ''}: {args.results}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
