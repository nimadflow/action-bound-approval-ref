Captured output from a real run on Python 3.12 with jcs 0.3.0. The optional rfc8785 0.1.4 cross-check was installed for that test run.

- `demo_output.txt`  `python -m aba_ref demo`
- `test_output.txt`  `python -m unittest -v`

The demo uses fixed timestamps and ids, so the log head digest is reproducible: `sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d` (five entries).

- `cli_session.txt`  the individual commands (digest, issue, attempt, readback, head, verify, and the att-0003 attempt) run by hand
