# Shared run results

Expected verdicts are the `expected.summary` values in `cases/`. They were fixed before this run. This file records who ran those cases. The runner copies the expected column from the case files and fills the reference column.

Reference run recorded at 2026-12-08T00:52:22Z.

| Case | Requirements | Expected verdict | Reference (`aba-ref`) | AMEP (two verifiers) |
|---|---|---|---|---|
| `att-0000` | R2.4.1, R2.2, R2.3, R2.7.1, R2.7.2, R2.7.4, R2.7.5 | refused before send by the dispatcher (schema_validation); dispatch none; consumed_at null; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; presented_digest the same; evidence_operator other_operator (the dispatcher's operator); the approval is not consumed | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: preserved. The dispatcher's refusal leaves the approval unspent, and the follow-up runs under it |
| `att-0001` | R2.1, R2.4.2, R2.5, R2.7.1, R2.7.2 | dispatched, then upstream_timeout; outcome unknown; consumed_at 2026-12-07T10:02:11Z; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: unresolved (I7, receipt). Outcome unknown, approval spent, observed_digest carried on the dispatcher's `outcome_unknown` statement |
| `att-0002` | R2.4.4, R2.2, R2.3 | refused while the outcome is unknown; reason outcome_unknown; dispatch none; consumed_at null; observed_digest omitted | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: unresolved (I7). The first attempt stays unknown, and the retry spent nothing |
| `att-0003` | R2.7.1, R2.7.2, R2.7.3, R2.7.4, R2.4.1 | refused before send as digest_mismatch; presented_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; observed_digest sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 (amount 1250.00, 134 bytes); consumed_at null; nothing executed | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: unresolved (I7, unaltered_call). Changed between host and dispatcher, and nothing executed |
| `rb-0001` | R2.6.1, R2.6.4, R2.4.3 | inconclusive read-back appended without editing att-0001; the action stays blocked; five-entry log head sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: unresolved (I7). Still blocked, and nothing ran under the new approval |
| `neg-amount-1250` | R4.1, R4.6 | not confirmed against the approved invocation digest; 134 canonical bytes digest to sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: violated (I8). Not confirmed |
| `neg-memo-nfd` | R4.3 | not confirmed against the approved invocation digest; NFD memo (e + U+0301) digests to sha256:775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74 | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: violated (I8). Not confirmed |
| `neg-insertion-order` | R4.2 | not confirmed against the approved invocation digest; 133 insertion-order bytes digest to sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1; those bytes are not JCS | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | match at `5c7d795ad25bff779d4ea77dc249d61158a66c1f`: unresolved (I7, unaltered_call). Not confirmed |

## Who ran what

| Side | What ran | Commit | Libraries | Result |
|---|---|---|---|---|
| Reference | `aba-ref` 0.3.0, `conformance/shared-run/run_reference.py` | `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | jcs 0.3.0 on the digest path. rfc8785 0.1.4 is installed for the cross-check tests. | match |
| AMEP | both verifiers (JavaScript and Python), conformance v0.3.21, the same cases mapped to signed packets: [`interop/cosai-401`](https://github.com/stafordtituss/amep/tree/cosai-401-shared-run-2/interop/cosai-401) ([amep#120](https://github.com/stafordtituss/amep/pull/120)), run by Staford Titus Selvaraj | `5c7d795ad25bff779d4ea77dc249d61158a66c1f` (tag `cosai-401-shared-run-2`) | Node.js 26.13.1, Python 3.11.8. AMEP's own RFC 8785 and Ed25519; every published digest recomputed from the published bytes | match, 8/8 |

## Divergences

**AMEP (v5 cases):** none found. Vocabulary differs by design. AMEP reports `preserved`, `violated` or `unresolved` about the evidence after the fact, where the reference reports what the boundary did. The mapping per case is in AMEP's [`interop/cosai-401/README.md`](https://github.com/stafordtituss/amep/blob/cosai-401-shared-run-2/interop/cosai-401/README.md).

**Found in the v4 run and resolved in v5:** v4 att-0000's refusal was recorded on the agent host's own side, so under R2.7.5 it was not positive evidence that nothing left. AMEP returned the attempt as unknown and the follow-up as a second use of the approval (AMEP `f17a6ba`, tag `cosai-401-shared-run-1`). v5 keeps R2.7.5 and has the dispatcher record the refusal. AMEP still runs the v4 record as an extra packet, `02-att-0000-v4-record`, which returns violated (I8) as R2.7.5 requires.

**Reference (v5 cases):** none found in this reference run.

The reference matched every published verdict. In the v4 shared run (reference commit `06808c754ef5377c6ecf7491cd636f8ed611d40b`), att-0000 and rb-0001 had different expected values, so their AMEP cells were marked `needs rerun`: v5 has the dispatcher record att-0000's refusal, and the five-entry head moved with it. Both sides reran att-0000 and rb-0001 for v5, the reference at `af3d63b` and AMEP at `5c7d795`, and the AMEP column was filled by Staford's [PR #4](https://github.com/nimadflow/action-bound-approval-ref/pull/4). The other cases' expected verdicts are unchanged. This table does not copy the v4 AMEP column.
