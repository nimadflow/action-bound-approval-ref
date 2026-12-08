# SPDX-License-Identifier: Apache-2.0
import json
import os
import tempfile
import unittest
from pathlib import Path

from aba_ref.approval import attempt, issue_approval, read_back
from aba_ref.log import AppendOnlyLog

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "testdata" / "rfc401_v5_vectors.json").read_text(encoding="utf-8"))
EX = VECTORS["example"]


class LogCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "log.jsonl")
        self.log = AppendOnlyLog(self.path)

    def issue(self, **over):
        a = EX["approval"]
        args = dict(invocation=EX["invocation"], approver=a["approver"], approver_channel=a["approver_channel"],
                    job_id=EX["job_id"], session_id=EX["session_id"], approval_id=a["approval_id"],
                    issued_at=a["issued_at"], expires_at=a["expires_at"], bound_fields=a["bound_fields"])
        args.update(over)
        return issue_approval(self.log, **args)

    def attempt(self, executor=None, **over):
        args = dict(approval_id=EX["approval"]["approval_id"], invocation=EX["invocation"], job_id=EX["job_id"],
                    session_id=EX["session_id"], executor=executor or (lambda inv: None), now=EX["attempt_1_at"])
        args.update(over)
        return attempt(self.log, **args)

    def read_back(self, **over):
        args = dict(approval_id=EX["approval"]["approval_id"], attempt_id="att-0001", job_id=EX["job_id"],
                    session_id=EX["session_id"], method="idempotency-key-lookup", result="inconclusive",
                    reason="original_request_may_still_land", recorded_at=EX["readback_at"])
        args.update(over)
        return read_back(self.log, **args)

    def lines(self):
        return Path(self.path).read_text(encoding="utf-8").splitlines(keepends=True)

    def write_lines(self, lines):
        Path(self.path).write_text("".join(lines), encoding="utf-8")
