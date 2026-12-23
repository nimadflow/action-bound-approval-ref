# action-bound-approval-ref

This is the reference implementation reproducing the CoSAI WS4 RFC #401 v5 worked example.

Author: Sang Hyun Hwang (@nimadflow), Independent Researcher (South Korea)
License: Apache-2.0

## What this is, and what it is not

A small reference implementation of **action-bound one-time approval**, the human-in-the-loop pattern proposed in CoSAI WS4 issue #401.

It reproduces the RFC's synthetic worked example byte for byte and shows that the pattern can actually run: canonicalize an invocation, issue an approval bound to it, spend the approval when a call is dispatched, record every attempt including refused ones, append a read-back without editing the unknown attempt, keep an append-only hash-chained log, and verify that log from the command line.

**It is not a security proof.** It does not evaluate any deployed system, and passing its tests says the code matches the RFC text, not that the pattern defeats a real attacker. See [Limits](#limits-read-this).

Placement of the pattern inside WS4 is the chairs' call. The RFC text is the source of truth. If this code and the RFC disagree, the RFC wins and this is a bug.

## Run it

Python 3.9 or newer. One runtime dependency, the `jcs` library (RFC 8785). Everything else is the standard library. An optional second JCS library, `rfc8785`, is used only by the cross-check tests when it is installed (`pip install 'aba-ref[crosscheck]'`).

```bash
python3 -m venv .venv
.venv/bin/pip install jcs
export PYTHONPATH=src            # or: .venv/bin/pip install -e .

.venv/bin/python -m unittest -v          # v5 digests, att-0003, lifecycle, dispatch rules, shared-run cases
.venv/bin/python -m aba_ref demo         # the worked example end to end
PYTHONPATH=src .venv/bin/python conformance/shared-run/run_reference.py
```

Captured output from a real run is in [`examples/`](examples/).

### Commands

| Command | What it does |
|---|---|
| `demo` | Runs the v5 worked example, compares each digest with the published value, verifies the log, runs the byte negatives and att-0003, then shows tamper and truncation on copies of the log. |
| `digest FILE.json` | Canonicalizes a JSON file (JCS, UTF-8) and prints its digest. `--show-bytes` prints the canonical bytes. |
| `issue ...` | Records an approval for an invocation file (`--log --invocation --approval-id --approver --channel --job --session --expires-at`). |
| `attempt ...` | Presents an invocation file against an approval. The executor is a stub (`--simulate success\|timeout\|schema-refusal\|reject`). `--presented-digest` is the caller's claim when it differs from the file the dispatcher would send. Exit code 3 means refused. |
| `readback ...` | Appends a read-back for an attempt whose outcome is `unknown`. |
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

All of these are in `testdata/rfc401_v5_vectors.json` (ASCII-escaped so an editor cannot silently normalize the memo) and are asserted exactly by `tests/test_rfc_vectors.py`. `testdata/rfc401_v4_vectors.json` is the previous example, kept so the v4 bytes stay recoverable.

The canonical JSON text from the RFC is hashed with the standard-library SHA-256, then produced again by `jcs`. When `rfc8785` is installed, that package (Andrew Rundgren's reference implementation, a different codebase from `jcs`) must emit the same bytes.

| Vector | Digest |
|---|---|
| Invocation (133 JCS bytes, NFC `é`) | `sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa` |
| Approval record | `sha256:2fe88dafcb4b3a72ac93bf3b7db4a7b1efc1e1b327d5b009ec8b7b2e8144682b` |
| att-0000 (dispatcher refusal before send, `schema_validation`) | `sha256:badfb3ced4911d06ed1932a531e733081281490369a214c7aa801228ec822071` |
| att-0001 (dispatched timeout, outcome `unknown`, with `observed_digest`) | `sha256:0001ea48293a27ef4724879a19baf35073c768d06d3c6095ec7489ec04409894` |
| att-0002 (retry refused while unknown) | `sha256:0bc57fc7e91e7ee15a5e9d2056924dad7c708554f7c30c17f1cddca40d894d3f` |
| rb-0001 (inconclusive read-back) | `sha256:2e2eafa4c11649e08f9bc06fed57292ba4622b8ab4f256e4307432918454e29d` |
| att-0003 (presented digest matches, bytes about to send do not) | `sha256:329a8c7eb34ceb27847ee6c10ab5d76d0cddd640bd18fa0a1c900d457d4915be` |
| Negative: `amount` is `"1250.00"` (also att-0003's `observed_digest`) | `sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81` |
| Negative: memo in NFD (`e` + U+0301) | `sha256:775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74` |
| Negative: members in insertion order, compact, not JCS | `sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1` |

att-0002 and rb-0001 are still the v3 records. v4 left their bytes alone, and v5 leaves them alone too. att-0001 gained `observed_digest` in v4, so its record digest changed then and did not change again. att-0000 changed in v5: the dispatcher records the refusal, with `observed_digest`, `presented_digest`, `impact` `high`, and `evidence_operator` `other_operator`. Its v4 record digest was `sha256:7093d0e94e2cd6f9fc575a21a813ee6cc5eb9e88bb01a7cb858175c91057d0ee`. att-0003 is the v4 negative vector. The earlier v2.1 attempt digests belonged to a `failed` timeout and to a second refusal whose reason was `approval_already_consumed`. The v4 to v5 note is [`docs/rfc401_v5_worked_example_patch.md`](docs/rfc401_v5_worked_example_patch.md).

The lifecycle tests drive `issue_approval`, `attempt`, and `read_back` with the example's ids and timestamps and require the records to be identical to the published ones. att-0003 is produced the same way on a fresh copy of the approval, with `attempt_id` set to `att-0003`.

A success record that carries the approved value only in `presented_digest`, with `observed_digest` missing or equal to the `"1250.00"` digest, does not verify. An implementation that accepts that record has not implemented R2.7.

## Version history

This tree started as the v2.1 record rules. It follows the **v4** record rules: dispatcher-computed `observed_digest` (R2.7) and the v3 dispatch and read-back rules those vectors use (R2.4, R2.6). The worked example is the **v5** patch of att-0000. The sections below say which rules are in this code and which are not.

## Shared run with AMEP

[`conformance/shared-run/`](conformance/shared-run/) publishes the worked-example cases (att-0000, att-0001, att-0002, att-0003, rb-0001) and the three byte-level negatives, with the expected verdicts fixed in the case files before either side runs. `run_reference.py` runs this reference against those files and fills the reference column of `RESULTS.md`. v5 changed the expected values of att-0000 and rb-0001 from the v4 shared run. Both sides reran them for v5, the reference at `af3d63b` and AMEP at `5c7d795` (tag `cosai-401-shared-run-2`), and the AMEP column was filled by Staford's [PR #4](https://github.com/nimadflow/action-bound-approval-ref/pull/4). All eight v5 cases match on both sides. Divergences are listed as found.

A ninth case, `neg-insertion-order-fail-open`, is the fail-open gateway variant of `neg-insertion-order` proposed by @stafordtituss. It is published with its expected verdict before AMEP runs it, so its AMEP cell is `pending`.

R2.7.5 is a label only, and there are no keys in this repository. att-0000 uses that label. R3.4, R4.4, and R5 are not implemented.

## How the log works

Each line wraps one record **without changing the record's bytes**, so a record has the same digest inside and outside the log:

```
entry         = {kind, prev_entry_digest, record, record_digest, seq}
record_digest = digest(JCS(record))
entry_digest  = digest(JCS(entry))        # stored in the line as "entry_digest"
```

`kind` is `approval`, `attempt`, or `readback`. `observed_digest`, when the record has one, is a member of `record`, so the entry hash covers it. That is this illustration of R2.7.1: the dispatcher writes the digest into the bytes it chains. There is no signature.

The chain detects an edited record, a reordered line, and a removed middle entry. It does **not** detect removal of the tail. `verify` says so every time unless you pass `--expect-head` or `--expect-length`, which you must obtain from somewhere the log writer cannot rewrite. The demo shows both cases. For the example, the head digest of the five-entry log (approval, att-0000, att-0001, att-0002, rb-0001) is `sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d`. The v4 head was `sha256:10f2532afcd8a949cbe40a68bacd2a222213b7fb3cf43e1eb85845f1f97a1027`.

"Append-only" is a property of this code (an exclusive lock, a chain check before every append, and no API that edits or removes), not of the filesystem. Someone with write access to the file can rewrite all of it; the external anchor is what turns that into something you can detect.

## How it maps to the RFC

| RFC item | In this reference | Where |
|---|---|---|
| R1.1 approval is its own event: who, digest, scope, context, expiry | yes | `issue_approval` |
| R1.2 survives the session | yes, as far as the file | JSON Lines, fsync after each append |
| R1.3 append-only, tamper-evident | yes, with the truncation caveat above | `log.py`, `verify.py` |
| R1.4 digests, not raw payloads | yes | the invocation itself is never written to the log |
| R2.1 consumed at dispatch | yes | a refusal before send does not consume |
| R2.2 every attempt leaves a record; consumption and outcome together | yes | `consumed_at` is null when the attempt consumes nothing |
| R2.3 refused attempts recorded with a reason | yes | see the reason list below |
| R2.4.1 no-dispatch consumes nothing; the same approval may be reused | yes | `dispatch: none` plus `dispatch_evidence` |
| R2.4.2 outcome `unknown` when the record cannot show what happened; the approval stays consumed | yes | a timeout after send is `unknown` |
| R2.4.3 no new approval while an outcome is `unknown` | yes, for the same `job_id` | `issue_approval` and the verifier |
| R2.4.4 no retry while `unknown` | yes | reason `outcome_unknown` |
| R2.5 do not record consumption only on success | yes | failed and unknown attempts record consumption too |
| R2.6.1 read-back is its own appended entry | yes | kind `readback` |
| R2.6.2 a new approval only after non-execution is confirmed | yes | needs `late_arrival: rejected` or `original_request: cannot_land` |
| R2.6.3 a changed version is reconciled first | held blocked | `version_changed` stays blocked; there is no reconcile step |
| R2.6.4 an inconclusive read-back leaves the action blocked | yes | the published rb-0001 |
| R2.7.1 `observed_digest` computed by the dispatcher over the bytes it sent or was about to send, inside the chained record | yes | `attempt()` hashes `invocation`; the caller cannot pass `observed_digest` |
| R2.7.2 both digests on the attempt, including a refusal | yes for dispatch, for the dispatcher schema refusal, and for `digest_mismatch` | att-0002 omits `observed_digest` because that blocked retry is still the v3 record |
| R2.7.3 a difference is `digest_mismatch`, even when `presented_digest` matches the approval | yes | att-0003; the verifier rejects a success built from `presented_digest` alone |
| R2.7.4 the same party writes the dispatch evidence | yes, inside this process | `attempt()` chooses `dispatch_evidence` |
| R2.7.5 high-impact no-dispatch or `not_executed` counts only with another operator's key | illustrated with a label | `impact=high` and `evidence_operator`. There is no key. See below. |
| R3.1 bound to job or session | yes | `job_id`, `session_id` on the approval and on every attempt |
| R3.2 approver, expiry, use count of one | yes | `max_uses` other than 1 is rejected |
| R3.3 another job or session is refused | yes | reason `context_mismatch`, and it consumes nothing |
| R3.4 target principal or account scope | no | deployment choice; this reference has no such field |
| R4.1 default digest is the full canonical invocation | yes | `bound_fields` must name every member |
| R4.2 published byte layout | yes | an unknown label is not confirmed |
| R4.3 JCS, UTF-8, no normalization | yes | `canonicalize.py` |
| R4.4 subset digests | no | only `digest_scope: "full"` is accepted |
| R4.5 excluded fields listed | empty list only | meaningful once R4.4 exists |
| R4.6 a change to a bound field invalidates the approval | yes | the digest check |
| R5.1 consumption store and policy gate outside the model | no | one process; there is no model boundary |
| R5.2 the agent cannot inspect, forge, or clear that state | no | the functions are ordinary Python |

Refusal reasons this code writes: `approval_unknown`, `context_mismatch`, `outcome_unknown`, `approval_already_consumed`, `approval_expired`, `schema_validation`, `invocation_not_canonicalizable`, `digest_mismatch`.

### R2.7.5 in this tree

v5 att-0000 is a high-impact payment. It carries `impact` `high` and `evidence_operator` `other_operator`. That label stands for the dispatching party's operator. `agent_host` stands for the agent host. The other timeline records still omit both fields. Records that omit `impact` verify as written.

Pass `impact="high"` when the call is high-impact. A no-dispatch refusal or a `not_executed` statement then counts as evidence that nothing left only when the dispatching party wrote it and `evidence_operator` is `other_operator`. A refusal the host records (`platform_refused_before_send`) does not count, including when the caller attaches the other operator's label. Otherwise `attempt()` records outcome `unknown`, `dispatch` `unshown`, error `no_independent_operator`, and consumes the approval. `unshown` is a value this reference uses so it does not claim `dispatch: none` for evidence R2.7.4 and R2.7.5 do not accept.

`other_operator` and `agent_host` are labels. A deployment that implements R2.7.5 checks a signature from a key the agent host does not hold. This file has no keys.

## How it relates to AER-1

[AER-1](https://datatracker.ietf.org/doc/draft-zambo-aer1/) (`draft-zambo-aer1`, by Brennan Zambo) is an **individual Informational Internet-Draft, an open proposal, not an adopted standard**. This repository is **not an AER-1 implementation**, does not emit AER-1 receipts, and is not endorsed by its author. The relationship is by analogy, on the receipt side:

- **§3** (a producer MUST issue a receipt for every call it receives, including rejected ones): this code records every attempt, including refused ones. Different record format, same principle.
- **§3.3** (input commitment over the exact bytes, with a published layout and member ordering rule): the layout section and the insertion-order negative vector follow the same idea.
- **§13** (security considerations: chains and truncation, and a standalone record not being bound to a job, session or principal, so replay needs a context binding): the chain truncation caveat above, and the job and session binding in R3.

The RFC text suggests approval records could be carried as AER-1 entries or alongside them. Nothing here tries to do that. AMEP v0.3 §5.14 rule 5 is the source the RFC cites for R2.7.5. This repository does not speak AMEP.

### Optional: AER-1 corpus adapter (one file only)

`aba_ref corpus-check` checks a **local copy** of `base/unicode-vectors.json` from the published corpus (`https://zambo.dev/aer1/corpus.json` lists it). That file describes its own format (a `spec` string, a `desc` per vector, and the fields `expected`, `payload_utf8_hex`, `sha256`), so the adapter uses only those documented fields and no inference. Rule: SHA-256 of the exact payload bytes, no normalization; `match` must equal the committed digest, `mismatch` must differ. Anything it does not understand is reported *unsupported*, never *pass*.

The corpus is not vendored or downloaded by the tests. To run against a copy: `AER1_UNICODE_VECTORS=/path/to/unicode-vectors.json python -m unittest tests.test_corpus_unicode`.

**Future work:** the receipt-shaped corpus files (for example the input-hash key-order vectors) use the AER-1 receipt schema and would need a real AER-1 reading, not guesses. They are not handled.

## Limits (read this)

- **No UI integrity.** Nothing here checks that the human was shown the bound fields (the RFC's own caveat, §3.2.9 of the tool design guide).
- **Nothing stops a caller from issuing an approval.** The RFC says untrusted content must not be able to approve. That is a property of the approval channel, which is outside this code. `issue_approval` is a plain function. R5 asks for a store the model cannot touch. This process does not have that split.
- **Digests are chained, not signed.** No keys, no signatures, no identity proof. `approver` is a string. `evidence_operator` is a string.
- **Timestamps come from the producer's clock** and are checked for consistency, not for truth.
- **Crash window.** The dispatched attempt is appended after the stub executor returns. A hard process kill in that window leaves no attempt line, so the approval is still unspent in the log. The verifier enforces the unknown-outcome rules when the line is present. Exceptions and `KeyboardInterrupt` are recorded before they propagate.
- **Single machine.** An exclusive file lock serializes writers on one host. No distributed consensus.
- **Stub executor only.** No real payments or side effects. Values are synthetic. No network calls.

### Choices that go beyond the RFC text

The RFC is silent or loose on these; they are choices of this code.

1. A digest mismatch discovered before send does not consume the approval (R2.4.1 and R2.7.3). The same approval can be used for a later matching invocation. The v2.1 tree spent the approval on any wrong digest in the right job. v3 moved consumption to dispatch, and this tree follows that.
2. A wrong job or session never spends the approval (`context_mismatch`), so a different context cannot burn it.
3. Expiry is exclusive: an attempt at exactly `expires_at` is refused.
4. An invocation that cannot be canonicalized is still recorded (`presented_digest` null, `observed_digest` null) and does not consume.
5. After dispatch, `upstream_timeout`, an unexpected exception (`executor_exception`), and `KeyboardInterrupt` (`interrupted`) are outcome `unknown`. Any other `ToolError` code is outcome `failed` because the tool returned a definite error. Both consume the approval.
6. "No new approval while an outcome is unknown" is applied to the same `job_id`. A different job can still receive an approval.
7. `result: version_changed` keeps the action blocked even if a later read-back would otherwise confirm non-execution. This reference has no reconcile operation.
8. att-0002 omits `observed_digest` so its published digest stays the v3 value. att-0000, a `digest_mismatch` refusal, and every dispatched attempt include it.
9. Attempt ids are unique labels shaped like `att-0000`. The producer assigns the next free id from `att-0000` unless the caller passes one. att-0003 is passed in, on its own fresh log. The verifier checks the shape and rejects duplicates. It does not require a dense sequence.

## Layout

```
README.md  LICENSE  NOTICE  pyproject.toml
src/aba_ref/
  canonicalize.py   JCS bytes + digest, strict JSON loading
  approval.py       issue, dispatch, refusal, read-back, shared classify()
  log.py            append-only hash-chained log
  verify.py         verifier
  corpus.py         optional AER-1 unicode-vectors adapter
  cli.py, __main__.py
tests/              unittest; RFC vectors, canonicalization, lifecycle, dispatch rules, shared-run cases, corpus adapter
testdata/rfc401_v5_vectors.json
testdata/rfc401_v4_vectors.json   previous example, kept so those bytes stay recoverable
docs/rfc401_v5_worked_example_patch.md
conformance/shared-run/   published cases, the reference runner, and RESULTS.md
examples/           captured demo and test output
```

## Reporting a mismatch

If a digest here differs from the published RFC value, or you read a rule differently, open an issue with the vector name and your output.
