Captured output from a real run on Python 3.12 with jcs 0.3.0. The optional rfc8785 0.1.4 cross-check was installed for that test run.

- `demo_output.txt`  `python -m aba_ref demo`
- `test_output.txt`  `python -m unittest -v`

The demo uses fixed timestamps and ids, so the log head digest is reproducible: `sha256:10f2532afcd8a949cbe40a68bacd2a222213b7fb3cf43e1eb85845f1f97a1027` (five entries).

- `cli_session.txt`  the individual commands (digest, issue, attempt, readback, head, verify, and the att-0003 attempt) run by hand
