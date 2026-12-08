# Shared run results

Expected verdicts are the `expected.summary` values in `cases/`. They were fixed before this run. This file records who ran those cases. The runner copies the expected column from the case files and fills the reference column.

Reference run recorded at 2026-12-08T00:52:22Z.

| Case | Requirements | Expected verdict | Reference (`aba-ref`) | AMEP (two verifiers) |
|---|---|---|---|---|
| `att-0000` | R2.4.1, R2.2, R2.3, R2.7.1, R2.7.2, R2.7.4, R2.7.5 | refused before send by the dispatcher (schema_validation); dispatch none; consumed_at null; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; presented_digest the same; evidence_operator other_operator (the dispatcher's operator); the approval is not consumed | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | needs rerun |
| `att-0001` | R2.1, R2.4.2, R2.5, R2.7.1, R2.7.2 | dispatched, then upstream_timeout; outcome unknown; consumed_at 2026-12-07T10:02:11Z; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | pending |
| `att-0002` | R2.4.4, R2.2, R2.3 | refused while the outcome is unknown; reason outcome_unknown; dispatch none; consumed_at null; observed_digest omitted | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | pending |
| `att-0003` | R2.7.1, R2.7.2, R2.7.3, R2.7.4, R2.4.1 | refused before send as digest_mismatch; presented_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; observed_digest sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 (amount 1250.00, 134 bytes); consumed_at null; nothing executed | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | pending |
| `rb-0001` | R2.6.1, R2.6.4, R2.4.3 | inconclusive read-back appended without editing att-0001; the action stays blocked; five-entry log head sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | needs rerun |
| `neg-amount-1250` | R4.1, R4.6 | not confirmed against the approved invocation digest; 134 canonical bytes digest to sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | pending |
| `neg-memo-nfd` | R4.3 | not confirmed against the approved invocation digest; NFD memo (e + U+0301) digests to sha256:775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74 | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | pending |
| `neg-insertion-order` | R4.2 | not confirmed against the approved invocation digest; 133 insertion-order bytes digest to sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1; those bytes are not JCS | match at `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | pending |

## Who ran what

| Side | What ran | Commit | Libraries | Result |
|---|---|---|---|---|
| Reference | `aba-ref` 0.3.0, `conformance/shared-run/run_reference.py` | `af3d63b2cfa7c304183098dd904d7894d6cf83b7` | jcs 0.3.0 on the digest path. rfc8785 0.1.4 is installed for the cross-check tests. | match |
| AMEP | both verifiers, conformance v0.3.21, the same cases mapped to signed packets ([amep#120](https://github.com/stafordtituss/amep/pull/120)) | pending | pending | pending |

## Divergences

None found in this reference run.

The reference matched every published verdict. att-0000 and rb-0001 are marked `needs rerun` because v5 changed their expected values from the v4 shared run (reference commit `06808c754ef5377c6ecf7491cd636f8ed611d40b`): att-0000 is now the dispatcher's refusal, and the five-entry head moved with it. The other cases' expected verdicts are unchanged. Their AMEP column stays pending for Staford's own results PR. This table does not copy the v4 AMEP column.
