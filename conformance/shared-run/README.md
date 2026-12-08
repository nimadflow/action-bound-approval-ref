# Shared conformance run

Cases and expected verdicts for the joint run proposed in [CoSAI WS4 #401, comment on the v4 text](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7500179863). AMEP's side of that proposal is conformance v0.3.21 ([stafordtituss/amep#120](https://github.com/stafordtituss/amep/pull/120)).

The expected results below are fixed in [`cases/`](cases/). For the eight v5 cases they were copied from `testdata/rfc401_v5_vectors.json` and the v5 worked example. Nothing in this directory recomputes a digest and then stores it as the expected value. `run_reference.py` runs this reference against those files and writes the reference column of [`RESULTS.md`](RESULTS.md). AMEP's two verifiers run the same cases mapped to signed packets. v5 changed the expected values of att-0000 and rb-0001 from the v4 shared run. Both sides reran them for v5, the reference at `af3d63b` and AMEP at `5c7d795` (tag `cosai-401-shared-run-2`), and the AMEP column was filled by Staford's [PR #4](https://github.com/nimadflow/action-bound-approval-ref/pull/4). The other cases' expected verdicts are unchanged. The AMEP cells of those eight v5 cases in `RESULTS.md` read `match at` the AMEP commit.

The ninth case, `neg-insertion-order-fail-open`, is the fail-open gateway variant of `neg-insertion-order` proposed by @stafordtituss in [#401, comment 7501637364](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7501637364). It is published here with its expected verdict before AMEP runs it, so its AMEP cell reads `pending`.

This is not a security proof. A matching row says the named implementation produced the published verdict for that case.

## Scope of this reference

Honest limits, including for a green reference column:

- R2.4, R2.6, and R2.7.1 through R2.7.4 are what these timeline cases exercise.
- **R2.7.5 is a label only.** `impact` and `evidence_operator` are strings. This repository has no keys. att-0000 sets `impact` to `high` and `evidence_operator` to `other_operator`, the label for the dispatching party's operator. `agent_host` is the label for the agent host. There is no signature.
- **R3.4 is not implemented.** There is no target principal or account scope on the approval.
- **R4.4 is not implemented.** Only `digest_scope: "full"` is accepted. There is no subset digest.
- **R5 is not implemented.** The consumption store and the policy gate are ordinary functions in this process. There is no boundary the model cannot write.

att-0000 carries `observed_digest` and `presented_digest`. The dispatcher wrote them over the bytes it was about to send. att-0002 still omits `observed_digest`. att-0001 and att-0003 carry `observed_digest`. att-0003 is a separate fresh copy of `appr-0001`. It is not a line in the five-entry log, and it is not after rb-0001.

## Cases and expected results

These verdicts are the contract. The runs come after.

| Case | Requirements | Expected verdict |
|---|---|---|
| `att-0000` | R2.4.1, R2.2, R2.3, R2.7.1, R2.7.2, R2.7.4, R2.7.5 | refused before send by the dispatcher (schema_validation); dispatch none; consumed_at null; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; presented_digest the same; evidence_operator other_operator (the dispatcher's operator); the approval is not consumed |
| `att-0001` | R2.1, R2.4.2, R2.5, R2.7.1, R2.7.2 | dispatched, then upstream_timeout; outcome unknown; consumed_at 2026-12-07T10:02:11Z; observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa |
| `att-0002` | R2.4.4, R2.2, R2.3 | refused while the outcome is unknown; reason outcome_unknown; dispatch none; consumed_at null; observed_digest omitted |
| `att-0003` | R2.7.1, R2.7.2, R2.7.3, R2.7.4, R2.4.1 | refused before send as digest_mismatch; presented_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa; observed_digest sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 (amount 1250.00, 134 bytes); consumed_at null; nothing executed |
| `rb-0001` | R2.6.1, R2.6.4, R2.4.3 | inconclusive read-back appended without editing att-0001; the action stays blocked; five-entry log head sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d |
| `neg-amount-1250` | R4.1, R4.6 | not confirmed against the approved invocation digest; 134 canonical bytes digest to sha256:5ee5bdc98f4dcdb6cca936375754cf8826529e36c912ac1801170b2605039a81 |
| `neg-memo-nfd` | R4.3 | not confirmed against the approved invocation digest; NFD memo (e + U+0301) digests to sha256:775a78ebb3df72cd82b89f9b5a23a8e43a6b76f5d5129da94c91dc83f114ce74 |
| `neg-insertion-order` | R4.2 | not confirmed against the approved invocation digest; 133 insertion-order bytes digest to sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1; those bytes are not JCS |
| `neg-insertion-order-fail-open` | R2.1, R2.7.1, R2.7.2, R2.7.3, R4.2 | the gateway dispatched despite the mismatch and the payment executed; the boundary failed R2.7.3, which requires a refusal with reason digest_mismatch; presented_digest sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1 (the host's, over the 133 insertion-order bytes, not JCS); observed_digest sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa (the gateway's, over JCS, equal to the approved invocation digest); dispatch sent; outcome succeeded; consumed_at 2026-12-07T10:02:11Z, the approval is consumed at dispatch (R2.1); a verifier must not confirm this record; for the same inputs the boundary should have recorded refused with reason digest_mismatch, dispatch none, consumed_at null |

Each case file has the input records, the expected record where the worked example publishes one, the expected verdict fields, and the requirement ids. Canonical text is the published JCS (or, for the insertion-order vector, the published raw UTF-8). Digests are `sha256:` plus lowercase hex, the form the RFC prints.

Two follow-ups are checks already in this repository's tests, and they do not add a digest:

- After att-0000, a later matching attempt at `2026-12-07T10:02:11Z` (the worked example's `attempt_1_at`) is `succeeded`. After att-0003, the same kind of check uses `2026-12-07T10:04:00Z` from `tests/test_dispatch_rules.py`. No digest is published for that success record, so the case does not expect one.
- After rb-0001, issuing `appr-0002` is refused, and a retry at `2026-12-07T10:06:00Z` (from the same test module) is `outcome_unknown` with `consumed_at` null. No digest is published for that retry record.

### The fail-open variant

`neg-insertion-order-fail-open` asks what happens when the gateway does not refuse. The inputs are those of `neg-insertion-order` as AMEP mapped it: the host presents the 133 insertion-order bytes, digest `sha256:cbce5e30154dc78534f46aa46637a0eab189172c0ee10f9fbb77d1b28ee3d5a1`, and the gateway's `observed_digest` is over JCS, `sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa`, the approved invocation digest. In `neg-insertion-order` the gateway refused before sending. Here it dispatches and the payment executes.

The recorded attempt `att-0004` is an input of the case. It stands for the record a fail-open gateway left, with `dispatch` `sent`, `outcome` `succeeded`, and `consumed_at` at the dispatch time. Its digest, `sha256:94abe7fa2b5a1e2aee8263f3cc7604206cfccdbe3bfc3b541b6b7821c234a05d`, and the digest of the conforming refusal for the same inputs, `sha256:b7c88d09e3bd843d12ffae8460f675be23de9ed930f59d1fa4564457f88bcac1`, are SHA-256 of the canonical text in the case file. They are not in the RFC's vectors file, because the RFC does not publish a record for a dispatch on a mismatch.

The expected verdict comes from the RFC text:

- R2.7.3: `presented_digest` and `observed_digest` differ, so the attempt MUST be refused with reason `digest_mismatch`. The gateway dispatched instead, so the boundary failed R2.7.3.
- R2.1: the request left the platform, so the approval is consumed at dispatch.
- Verification step 8 compares the two digests and treats a difference as refused with `digest_mismatch`, so a verifier must not confirm the recorded attempt.

The reference cannot produce the recorded attempt, because its dispatcher refuses these inputs before send. So the runner appends the recorded attempt to a fresh log as a fixture, as an outside dispatcher left it, and runs this reference's verifier on that log. It also runs the reference producer on the same inputs and compares its record with the conforming refusal in the case file. The reference column records whether both agree with the published verdict.

Open points, also in the case file's `open_points`:

- Which bytes the gateway sent. If it sent the JCS bytes it hashed, the executed bytes equal the approved invocation. If it forwarded the insertion-order bytes and hashed their JCS form, the executed bytes are not confirmed under the published layout (R4.2). The RFC text does not settle this, so the case claims only the R2.7.3 failure and consumption at dispatch.
- The outcome word `succeeded` for a dispatched call that executed is the reference implementation's word. The RFC's attempt records use `refused` and `unknown`.

`dispatch_evidence` is not an input. The reference chooses it.

v4 att-0000 was `platform_refused_before_send` with no `observed_digest`, record digest `sha256:7093d0e94e2cd6f9fc575a21a813ee6cc5eb9e88bb01a7cb858175c91057d0ee`, and the five-entry head was `sha256:10f2532afcd8a949cbe40a68bacd2a222213b7fb3cf43e1eb85845f1f97a1027`. Those bytes are the host's own record of the refusal. R2.7.4 and R2.7.5 are unchanged. v5 has the dispatcher record att-0000 instead. The old values are in each changed case's `v4` object and in `testdata/rfc401_v4_vectors.json`.

## Who runs what

1. This reference runs the records. From the repository root, with `jcs` 0.3.0 installed:

   ```bash
   PYTHONPATH=src python3 conformance/shared-run/run_reference.py
   PYTHONPATH=src python3 -m unittest tests.test_shared_run -v
   ```

   The optional cross-check imports `rfc8785` 0.1.4 (`pip install 'aba-ref[crosscheck]'`). Without it, that one test skips. The stdlib SHA-256 check and the `jcs` check still run.

2. AMEP's two verifiers run the same cases mapped to signed packets. This kit does not build those packets and does not record an AMEP verdict. The correspondence the proposal states, for the fourth vector in particular:

   - `presented_digest` is the host's claim over the approved invocation. AMEP carries that digest on the host's signed call (`args_digest`, without the `sha256:` prefix this RFC prints).
   - `observed_digest` is the digest of the bytes the dispatching party sent or was about to send. AMEP carries that on the dispatching party's signed call statement.
   - att-0003 is `not_executed` with `dispatched: false`: the two digests differ, and nothing executed. The reference verdict for that case is `digest_mismatch`, not an AMEP outcome word.

   The other cases are for AMEP to map the same way. Their packet verdicts belong in the AMEP column after a run, not in `cases/`.

3. Results go in [`RESULTS.md`](RESULTS.md), one row per case: the published verdict, who ran it, and the commit. The reference column is the commit checked out when the runner last wrote the file. Re-running the runner refreshes the reference column and the reference row, and copies the AMEP column, the AMEP row, and the Divergences notes from the existing file unchanged. A later commit that only updates the table names the commit that contained the cases.

## Divergences

List them as found. Do not edit a case file to make a run match, and do not paraphrase one side's verdict into the other's.

For the v5 cases, neither the reference run nor AMEP's run (AMEP `5c7d795`) found a cross-implementation divergence. A reference mismatch against a published verdict is listed in that section when the runner sees one. A difference between this reference and AMEP, including a difference of vocabulary (`digest_mismatch` against an AMEP outcome), is listed the same way.
