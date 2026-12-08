# Shared run results

Expected verdicts are the `expected.summary` values in `cases/`. They were fixed before this run. This file records who ran those cases. The runner copies the expected column from the case files and fills the reference column.

Reference run recorded at 2026-12-08T00:15:35Z.

| Case | Requirements | Expected verdict | Reference (`aba-ref`) | AMEP (two verifiers) |
|---|---|---|---|---|
| `att-0000` | R2.4.1, R2.2, R2.3 | refused before send (schema_validation); dispatch none; consumed_at null; observed_digest omitted; the approval is not consumed | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `att-0001` | R2.1, R2.4.2, R2.5, R2.7.1, R2.7.2 | dispatched, then upstream_timeout; outcome unknown; consumed_at 2026-12-07T10:02:11Z; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `att-0002` | R2.4.4, R2.2, R2.3 | refused while the outcome is unknown; reason outcome_unknown; dispatch none; consumed_at null; observed_digest omitted | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `att-0003` | R2.7.1, R2.7.2, R2.7.3, R2.7.4, R2.4.1 | refused before send as digest_mismatch; presented_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; observed_digest sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 (amount 1250.00, 134 bytes); consumed_at null; nothing executed | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `rb-0001` | R2.6.1, R2.6.4, R2.4.3 | inconclusive read-back appended without editing att-0001; the action stays blocked; five-entry log head sha256:10f2532afcd8a949cbe40a68bacd2a222213b7fb3cf43e1eb85845f1f97a1027 | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `neg-amount-1250` | R4.1, R4.6 | not confirmed against the approved invocation digest; 134 canonical bytes digest to sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `neg-memo-nfd` | R4.3 | not confirmed against the approved invocation digest; NFD memo (e + U+0301) digests to sha256:775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74 | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |
| `neg-insertion-order` | R4.2 | not confirmed against the approved invocation digest; 133 insertion-order bytes digest to sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1; those bytes are not JCS | match at `06808c754ef5377c6ecf7491cd636f8ed611d40b` | pending |

## Who ran what

| Side | What ran | Commit | Libraries | Result |
|---|---|---|---|---|
| Reference | `aba-ref` 0.2.0, `conformance/shared-run/run_reference.py` | `06808c754ef5377c6ecf7491cd636f8ed611d40b` | jcs 0.3.0 on the digest path. rfc8785 0.1.4 is installed for the cross-check tests. | match |
| AMEP | both verifiers, conformance v0.3.21, the same cases mapped to signed packets ([amep#120](https://github.com/stafordtituss/amep/pull/120)) | pending | pending | pending |

## Divergences

None found.

The reference matched every published verdict. AMEP has not run these cases in this table, so no cross-implementation divergence is recorded. When that side reports a commit, replace the pending column and list any disagreement here as found.
