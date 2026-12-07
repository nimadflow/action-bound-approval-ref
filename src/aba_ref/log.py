# SPDX-License-Identifier: Apache-2.0
"""Append-only, hash-chained log (JSON Lines).

Each line wraps one record WITHOUT changing the record's bytes, so a record's
published digest is the same inside and outside the log:

    entry = {kind, prev_entry_digest, record, record_digest, seq}
    record_digest = digest(JCS(record))
    entry_digest  = digest(JCS(entry))        # stored in the line as "entry_digest"

A chain detects edits, reordering, and removal from the middle. It does NOT
detect truncation of the tail (RFC R1.3; AER-1 §13 makes the same point for
its own chains). Hold the head digest and length somewhere else and pass them
to the verifier to detect truncation.

"Append-only" here is a property of this code, not of the filesystem.
"""

from __future__ import annotations

import contextlib
import json
import os
from typing import Any, Iterator

from .canonicalize import CanonicalizationError, canonical_bytes, digest, loads_strict

try:  # POSIX advisory lock; absent on Windows
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

KINDS = ("approval", "attempt", "readback")


class LogError(Exception):
    pass


def make_entry(seq: int, prev: str | None, kind: str, record: dict) -> dict:
    body = {
        "kind": kind,
        "prev_entry_digest": prev,
        "record": record,
        "record_digest": digest(record),
        "seq": seq,
    }
    return {**body, "entry_digest": digest(body)}


def entry_body(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k != "entry_digest"}


def check_chain(entries: list[dict]) -> list[str]:
    """Return a list of findings. Empty list means the chain is internally consistent."""
    findings: list[str] = []
    prev = None
    for index, entry in enumerate(entries, start=1):
        where = f"entry {index}"
        if not isinstance(entry, dict):
            findings.append(f"{where}: not an object")
            return findings
        expected_keys = {"kind", "prev_entry_digest", "record", "record_digest", "seq", "entry_digest"}
        if set(entry) != expected_keys:
            findings.append(f"{where}: unexpected or missing members {sorted(set(entry) ^ expected_keys)}")
            return findings
        if entry["seq"] != index:
            findings.append(f"{where}: seq is {entry['seq']!r}, expected {index}")
        if entry["kind"] not in KINDS:
            findings.append(f"{where}: unknown kind {entry['kind']!r}")
        if entry["prev_entry_digest"] != prev:
            findings.append(f"{where}: prev_entry_digest does not match the previous entry (chain broken)")
        try:
            if digest(entry["record"]) != entry["record_digest"]:
                findings.append(f"{where}: record_digest does not match the record bytes")
            if digest(entry_body(entry)) != entry["entry_digest"]:
                findings.append(f"{where}: entry_digest does not match the entry")
        except CanonicalizationError as exc:
            findings.append(f"{where}: cannot canonicalize ({exc})")
            return findings
        prev = entry["entry_digest"]
    return findings


def head_of(entries: list[dict]) -> str | None:
    return entries[-1]["entry_digest"] if entries else None


def parse_lines(data: bytes) -> list[dict]:
    entries = []
    if not data:
        return entries
    if not data.endswith(b"\n"):
        raise LogError("log does not end with a newline (partial write or edit)")
    for number, line in enumerate(data.decode("utf-8").split("\n")[:-1], start=1):
        try:
            entries.append(loads_strict(line))
        except (json.JSONDecodeError, CanonicalizationError) as exc:
            raise LogError(f"line {number}: not valid strict JSON ({exc})") from exc
    return entries


def read_entries(path: str) -> list[dict]:
    try:
        with open(path, "rb") as handle:
            return parse_lines(handle.read())
    except FileNotFoundError:
        raise LogError(f"no such log: {path}") from None


class Transaction:
    def __init__(self, handle, entries: list[dict]):
        self._handle = handle
        self.entries = entries

    def append(self, kind: str, record: dict) -> dict:
        if kind not in KINDS:
            raise LogError(f"unknown kind {kind!r}")
        entry = make_entry(len(self.entries) + 1, head_of(self.entries), kind, record)
        line = canonical_bytes(entry) + b"\n"
        self._handle.write(line)
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self.entries.append(entry)
        return entry


class AppendOnlyLog:
    def __init__(self, path: str):
        self.path = path

    def entries(self) -> list[dict]:
        return read_entries(self.path)

    @contextlib.contextmanager
    def transaction(self) -> Iterator[Transaction]:
        """Exclusive lock, load, verify the existing chain, then allow appends.

        A log whose chain is already broken is never extended.
        """
        with open(self.path, "a+b") as handle:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                handle.seek(0)
                entries = parse_lines(handle.read())
                findings = check_chain(entries)
                if findings:
                    raise LogError("refusing to append to a log that fails verification: " + findings[0])
                yield Transaction(handle, entries)
            finally:
                if fcntl is not None:
                    fcntl.flock(handle, fcntl.LOCK_UN)
