# action-bound-approval-ref

A small reference implementation of **action-bound one-time approval**, the human-in-the-loop pattern proposed in CoSAI WS4 issue #401 (RFC v2.1).

Author: Sang Hyun Hwang (@nimadflow), Independent Researcher (South Korea)
License: Apache-2.0

## What this is, and what it is not

It reproduces the RFC's synthetic worked example byte for byte and shows that the pattern can actually run: canonicalize an invocation, issue an approval bound to it, spend the approval on the first attempt, record every attempt including refused ones, keep an append-only hash-chained log, and verify that log from the command line.

**It is not a security proof.** It does not evaluate any deployed system, and passing its tests says the code matches the RFC text, not that the pattern defeats a real attacker. See [Limits](#limits-read-this).

Placement of the pattern inside WS4 is the chairs' call. The RFC text is the source of truth. If this code and the RFC disagree, the RFC wins and this is a bug.

## Run it

Python 3.9 or newer. One third-party dependency, the `jcs` library (RFC 8785). Everything else is the standard library.

```bash
python3 -m venv .venv
.venv/bin/pip install jcs
export PYTHONPATH=src            # or: .venv/bin/pip install -e .

.venv/bin/python -m unittest -v          # 4 RFC digests + 3 negative vectors + lifecycle tests
.venv/bin/python -m aba_ref demo         # the worked example end to end
```

Captured output from a real run is in [`examples/`](examples/).

### Commands

| Command | What it does |
|---|---|
| `demo` | Runs the RFC example, compares each digest with the published value, verifies the log, runs the negatives, then shows tamper and truncation behavior on copies of the log. |
| `digest FILE.json` | Canonicalizes a JSON file (JCS, UTF-8) and prints its digest. `--show-bytes` prints the canonical bytes. |
| `issue ...` | Records an approval for an invocation file (`--log --invocation --approval-id --approver --channel --job --session --expires-at`). |
| `attempt ...` | Presents an invocation file against an approval. The executor is a stub (`--simulate success\|timeout`); nothing real happens. Exit code 3 means refused. |
| `verify LOG` | Verifies the chain and every rule. Exit 0 confirmed, 1 not confirmed. Optional `--invocation FILE --approval-id ID`, `--expect-head DIGEST`, `--expect-length N`. |
| `head LOG` | Prints the head digest and length. Store these somewhere else to detect truncation. |
| `corpus-check FILE` | Optional. Checks a local copy of one AER-1 corpus file, see below. |

## The layout (published, as RFC R4.2 asks)

- Serialization: RFC 8785 (JCS), UTF-8, lexicographically sorted members, compact.
- No Unicode normalization at any point (NFC and NFD are different bytes and different digests).
- Digest: `sha256:` plus lowercase hex of SHA-256 over those exact bytes.
- Label carried in every approval record: `RFC8785-JCS;UTF-8;no-unicode-normalization;sha256`. A verifier that sees any other label reports *not confirmed*.
- Floats are rejected (use decimal strings, as the example does with `"125.00"`). Integers beyond 2^53 are rejected. Duplicate member names are rejected on load.

## Test vectors

All of these are in `testdata/rfc401_v2_1_vectors.json` (ASCII-escaped so an editor cannot silently normalize the memo) and are asserted exactly by `tests/test_rfc_vectors.py`.

| Vector | Digest |
|---|---|
| Invocation (133 JCS bytes, NFC `é`) | `sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa` |
| Approval record | `sha256:2fe88dafcb4b3a72ac93bf3b7db4a7b1efc1e1b327d5b009ec8b7b2e8144682b` |
| Attempt 1 (failed, consumed) | `sha256:79a23d052925c480433fe0910e4f3cf0f01483cba3718d03353225bb1d74a116` |
| Attempt 2 (refused, `consumed_at` null) | `sha256:8c2421ec5bdffc22a1e4cb40855f6cf1863742b8a0646b8e35c46e90d8ca980e` |
| Negative: `amount` is `"1250.00"` | `sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81` |
| Negative: memo in NFD (`e` + U+0301) | `sha256:775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74` |
| Negative: members in insertion order, compact, not JCS | `sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1` |

The lifecycle tests drive the real issue / attempt code with the example's ids and timestamps and assert that the records it writes are identical to the published ones, so the published digests are reproduced by the lifecycle itself, not only by hashing hand-copied objects.

## How the log works

Each line wraps one record **without changing the record's bytes**, so a record has the same digest inside and outside the log:

```
entry         = {kind, prev_entry_digest, record, record_digest, seq}
record_digest = digest(JCS(record))
entry_digest  = digest(JCS(entry))        # stored in the line as "entry_digest"
```

The chain detects an edited record, a reordered line, and a removed middle entry. It does **not** detect removal of the tail. `verify` says so every time unless you pass `--expect-head` or `--expect-length`, which you must obtain from somewhere the log writer cannot rewrite. The demo shows both cases. For the example, the head digest of the three-entry log is `sha256:f27b8097a03c6696ab9d4cb98fd77852a9d9223f055f16927c205f2bf31fefe5`.

"Append-only" is a property of this code (an exclusive lock, a chain check before every append, and no API that edits or removes), not of the filesystem. Someone with write access to the file can rewrite all of it; the external anchor is what turns that into something you can detect.

## How it maps to the RFC (R1 to R4)

| RFC item | Where it lives | Notes |
|---|---|---|
| R1.1 approval is its own event: who, digest, scope, context, expiry, consumption | `approval.issue_approval`, record fields | Consumption is shown in the attempt records. |
| R1.2 survives the session | JSON Lines file, fsync after each append | Durable as far as the file is. |
| R1.3 append-only, tamper-evident | `log.py`, `verify.py` | Chain plus optional external head and length. Truncation caveat above. |
| R1.4 digests, not raw payloads | records carry digests | The invocation itself is never written to the log. |
| R2.1 consumed at attempt time, whatever the outcome | `approval.attempt` | Spent before the executor runs. |
| R2.2 every attempt leaves a record; consumption and outcome together | `approval.attempt` | `consumed_at` is null when the approval was already consumed or expired (the v2.1 sentence). |
| R2.3 refused attempts recorded with a reason | `decide()` reasons | `approval_unknown`, `context_mismatch`, `approval_already_consumed`, `approval_expired`, `digest_mismatch`, `invocation_not_canonicalizable`. |
| R2.4 no silent re-arm | no re-arm API; verifier flags a second consumption | |
| R2.5 do not record consumption only on success | consumption is recorded for failures too | |
| R3.1 bound to job or session, in the approval and every attempt | records carry `job_id`, `session_id` | |
| R3.2 approver, expiry, use count of one | record fields; `max_uses` other than 1 is rejected | |
| R3.3 other job or session is refused | `decide()` | |
| R4.1 default digest is the full canonical invocation | `issue_approval` requires `bound_fields` to cover every member | |
| R4.2 published byte layout, ordering rule | the layout section above; unknown label is not confirmed | |
| R4.3 JCS and UTF-8 recommended, no normalization | `canonicalize.py` | |
| R4.4 subset digests need a published schema | **not implemented.** Only `digest_scope: "full"` is accepted. | |
| R4.5 excluded fields listed | `excluded_fields` is always `[]` here | Meaningful only once R4.4 exists. |

## How it relates to AER-1

[AER-1](https://datatracker.ietf.org/doc/draft-zambo-aer1/) (`draft-zambo-aer1`, by Brennan Zambo) is an **individual Informational Internet-Draft, an open proposal, not an adopted standard**. This repository is **not an AER-1 implementation**, does not emit AER-1 receipts, and is not endorsed by its author. The relationship is by analogy, on the receipt side:

- **§3** (a producer MUST issue a receipt for every call it receives, including rejected ones): this code records every attempt, including refused ones. Different record format, same principle.
- **§3.3** (input commitment over the exact bytes, with a published layout and member ordering rule): the layout section and the insertion-order negative vector follow the same idea.
- **§13** (security considerations: chains and truncation, and a standalone record not being bound to a job, session or principal, so replay needs a context binding): the chain truncation caveat above, and the job and session binding in R3.

The RFC text suggests approval records could be carried as AER-1 entries or alongside them. Nothing here tries to do that.

### Optional: AER-1 corpus adapter (one file only)

`aba_ref corpus-check` checks a **local copy** of `base/unicode-vectors.json` from the published corpus (`https://zambo.dev/aer1/corpus.json` lists it). That file describes its own format (a `spec` string, a `desc` per vector, and the fields `expected`, `payload_utf8_hex`, `sha256`), so the adapter uses only those documented fields and no inference. Rule: SHA-256 of the exact payload bytes, no normalization; `match` must equal the committed digest, `mismatch` must differ. Anything it does not understand is reported *unsupported*, never *pass*.

The corpus is not vendored or downloaded by the tests. To run against a copy: `AER1_UNICODE_VECTORS=/path/to/unicode-vectors.json python -m unittest tests.test_corpus_unicode`.

**Future work:** the receipt-shaped corpus files (for example the input-hash key-order vectors) use the AER-1 receipt schema and would need a real AER-1 reading, not guesses. They are not handled.

## Limits (read this)

- **No UI integrity.** Nothing here checks that the human was shown the bound fields (the RFC's own caveat, §3.2.9 of the tool design guide).
- **Nothing stops a caller from issuing an approval.** The RFC says untrusted content must not be able to approve. That is a property of the approval channel, which is outside this code. `issue_approval` is a plain function.
- **Digests are chained, not signed.** No keys, no signatures, no identity proof. `approver` is a string.
- **Timestamps come from the producer's clock** and are checked for consistency, not for truth.
- **Crash window.** The attempt record is written after the executor returns. A hard process kill during execution leaves no record and the approval un-spent in the log. Exceptions and `KeyboardInterrupt` are recorded. A production design needs a write-ahead record.
- **Single machine.** An exclusive file lock serializes writers on one host. No distributed consensus.
- **Stub executor only.** No real payments or side effects. Values are synthetic.

### Choices that go beyond the RFC text

The RFC is silent or loose on these; they are choices of this code and open questions for the pattern.

1. A wrong digest presented in the **right** job and session spends the approval (`digest_mismatch`, `consumed_at` set). Reasoning: it is an attempt against a live approval (R2.1, R2.2), and quiet probing is what R2.5 worries about.
2. A wrong job or session never spends it (`context_mismatch`, `consumed_at` null), so an outsider cannot burn someone else's approval.
3. Expiry is exclusive: an attempt at exactly `expires_at` is refused.
4. An invocation that cannot be canonicalized is still recorded (`presented_digest` null) and spends a live approval.

## Layout

```
README.md  LICENSE  NOTICE  pyproject.toml
src/aba_ref/
  canonicalize.py   JCS bytes + digest, strict JSON loading
  approval.py       issue, consume-on-attempt, refusal, shared decide()
  log.py            append-only hash-chained log
  verify.py         verifier
  corpus.py         optional AER-1 unicode-vectors adapter
  cli.py, __main__.py
tests/              unittest; RFC vectors, canonicalization, lifecycle, tamper, corpus adapter
testdata/rfc401_v2_1_vectors.json
examples/           captured demo and test output
```

## Reporting a mismatch

If a digest here differs from the published RFC value, or you read a rule differently, open an issue with the vector name and your output.
