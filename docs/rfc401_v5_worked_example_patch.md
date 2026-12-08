# RFC #401 v5 worked-example patch

R2.7.4 and R2.7.5 stay as written in v4. This note is the worked-example text that replaces v4 att-0000, plus every digest that moves because that record changed. Digests were recomputed with the standard-library SHA-256 over RFC 8785 bytes, then checked with `jcs` 0.3.0 and `rfc8785` 0.1.4. They were not typed by hand.

`other_operator` is a label for the dispatching party's operator. `agent_host` is a label for the agent host. This reference has no keys, so the label stands where a deployment would check a signature. The two labels are different operators.

## att-0000, as it should appear in the RFC body

Replace the v4 att-0000 paragraph with this.

att-0000 is a no-dispatch refusal recorded by the dispatching party, over the bytes it was about to send. The caller presented the approved invocation, so `presented_digest` and `observed_digest` are the same value and both sit inside the record. `evidence_operator` is `other_operator`, the dispatching party's operator, which is a different operator from the agent host. The approval is not consumed and may be reused.

```json
{"approval_id":"appr-0001","attempt_id":"att-0000","attempted_at":"2026-12-07T10:01:50Z","consumed_at":null,"dispatch":"none","dispatch_evidence":"dispatcher_refused_before_send","evidence_operator":"other_operator","impact":"high","job_id":"job-7f3a","observed_digest":"sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa","outcome":"refused","presented_digest":"sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa","reason":"schema_validation","session_id":"sess-2210"}
```

att-0000 digest (v5): `sha256:badfb3ced4911d06ed1932a531e733081281490369a214c7aa801228ec822071`

The v4 line it replaces was:

```json
{"approval_id":"appr-0001","attempt_id":"att-0000","attempted_at":"2026-12-07T10:01:50Z","consumed_at":null,"dispatch":"none","dispatch_evidence":"platform_refused_before_send","job_id":"job-7f3a","outcome":"refused","presented_digest":"sha256:1ba00ea744a13e6e4a3654b19550be25c6b596cdf81397009ea2d68d7e4186aa","reason":"schema_validation","session_id":"sess-2210"}
```

att-0000 digest (v4): `sha256:7093d0e94e2cd6f9fc575a21a813ee6cc5eb9e88bb01a7cb858175c91057d0ee`

## Digests that change

Record digests of the invocation, the approval, att-0001, att-0002, rb-0001, att-0003, and the three byte negatives do not change. att-0001, att-0002, and rb-0001 keep their v4 bytes.

| What | v4 | v5 |
|---|---|---|
| att-0000 record digest | `sha256:7093d0e94e2cd6f9fc575a21a813ee6cc5eb9e88bb01a7cb858175c91057d0ee` | `sha256:badfb3ced4911d06ed1932a531e733081281490369a214c7aa801228ec822071` |
| log entry 2, att-0000 | `sha256:734de1e81f9358fc33f29ca5cd1e6e4ab91d3cd2da043279c3e2c2a2c44f2d4a` | `sha256:1738a9a51b1c12532d304faba2b27b67faa5cdfa7f6a1a6d94ec66269908c908` |
| log entry 3, att-0001 | `sha256:545b00f488af750fe4c1ac63d2695e288a6b6812fc5ed6f3b93e8326973b6957` | `sha256:16224301549d56a413d2abfb317b35381836f027cff0c9aef20b8284117cdbbd` |
| log entry 4, att-0002 | `sha256:cddf27334d104da324dda2334b87646e67c67717be323bb6cbd7307a42170d32` | `sha256:1d0088ae94312f700ba98dcede0bac0d69516e09509ebaa6b4e2069db79a3d15` |
| five-entry head (log entry 5, rb-0001) | `sha256:10f2532afcd8a949cbe40a68bacd2a222213b7fb3cf43e1eb85845f1f97a1027` | `sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d` |

The approval entry digest does not change: `sha256:644b309b15d75698562dcae6738667d19f93fb17b4690710f11591ae3f897f5c`. Entries 3, 4, and 5 change because each one's `prev_entry_digest` is the entry before it. Their records do not change.

Five-entry head (v5), the value to print for the log of approval, att-0000, att-0001, att-0002, rb-0001:

`sha256:98df064ed7c779d7347ba88c9835b747f650283602503bbf167ff31a2f811b8d`

## Changelog entry, v4 to v5

v4 to v5, worked example only, after the shared conformance run. R2.7.4 and R2.7.5 are unchanged. @stafordtituss found, in AMEP's shared run at commit `f17a6ba` (tag `cosai-401-shared-run-1`), that v4 att-0000 records `platform_refused_before_send` on the agent host's own side, so under those rules a high-impact no-dispatch statement is not positive evidence, the attempt is `unknown`, the approval stays consumed, and the 10:02:11 follow-up is a second use. v5 keeps the rules and changes the example: the dispatching party records att-0000's schema refusal over the bytes it was about to send, with `observed_digest` and `presented_digest` inside the record, attributed to that party's operator (`other_operator`), which is a different operator from the agent host. The att-0000 record digest and the chain entries after it, including the five-entry head, are recomputed above. Every other record in the timeline is unchanged.
