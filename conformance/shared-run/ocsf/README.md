# RFC 401 v5 worked example as OCSF 1.9.0 events

The six records of the v5 worked example in CoSAI WS4 #401, written as OCSF 1.9.0 API Activity (6003) events, with a stdlib script that builds and checks them. Requested in [#401, comment 7537108921](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/401#issuecomment-7537108921).

This is a mapping, not a conformance claim. It shows that the RFC records fit an OCSF event without losing a field, and that an OCSF integrity fingerprint can cover the canonical bytes including `presented_digest` and `observed_digest` (R2.7.1).

## Files

- `build_events.py`: stdlib Python. Reads `testdata/rfc401_v5_vectors.json`, checks the published record digests, entry digests and log head, builds the six events, adds fingerprints and the chain, rebuilds each RFC record from its event, and writes the output files here.
- `rfc401-v5.ocsf.ndjson`: the six events, one RFC 8785 JCS line each.
- `rfc401-v5.ocsf.pretty.json`: the same events, indented.

From the repository root:

```bash
python3 -I conformance/shared-run/ocsf/build_events.py
python3 -I conformance/shared-run/ocsf/build_events.py --schema /path/to/ocsf-schema   # optional, a checkout at v1.9.0
```

The optional schema check is a local check of attribute names, enum values, required attributes and type_uid against the schema files. It is not the OCSF project's validator.

## Mapping

All six events: class 6003, profiles `ai_operation` and `record_integrity`, plus `security_control` on the approval and the attempts.

| RFC field | OCSF attribute |
|---|---|
| `approval_id` | `delegation.uid` (with `delegation.created_time` = `issued_at`) |
| `job_id` | `metadata.correlation_uid` |
| `session_id` | `message_context.uid` |
| `attempt_id`, `readback_id` | `api.request.uid` |
| `approver` | `actor.user.uid` |
| `reason` (refused) or `error` (unknown) | `status_detail` |
| record id | `metadata.uid`, and `attestation_list[0].uid` |
| everything else | `unmapped`, verbatim, plus `rfc401_record_digest` and, for the five log records, `rfc401_log_entry_digest` |

| Record | activity_id | action_id / disposition_id | status_id | status_detail |
|---|---|---|---|---|
| appr-0001 | 1 Create | 1 Allowed / 8 Approved | 1 Success | none |
| att-0000 | 1 Create | 2 Denied / 2 Blocked | 2 Failure | schema_validation |
| att-0001 | 1 Create | 1 Allowed / 1 Allowed | 0 Unknown | upstream_timeout |
| att-0002 | 1 Create | 2 Denied / 2 Blocked | 2 Failure | outcome_unknown |
| rb-0001 | 2 Read | not set | 0 Unknown | original_request_may_still_land |
| att-0003 | 1 Create | 2 Denied / 2 Blocked | 2 Failure | digest_mismatch |

**Outcome rule for attempt records.** `status_id` 2 means outcome `refused`, and `status_detail` holds the RFC `reason`. `status_id` 0 means outcome `unknown`, and `status_detail` holds the RFC `error`. With this rule and the table above, each attempt record can be rebuilt from its event alone.

Attempts are Create because the call they gate creates a transfer. rb-0001 is a Read (an idempotency-key lookup); it is not a control decision, so it has no action or disposition and does not list `security_control`.

Values that come from the example's context, not from the records: `api.operation` (the bound invocation's tool), `message_context.service.name`, `src_endpoint.name` (required by API Activity: the approver channel or the example host), the product and actor names (placeholders), and `severity_id` 1. att-0000's `impact: high` stays in `unmapped`, because it does not mean the same thing as severity.

## Integrity

Each event has one attestation. Its fingerprint is SHA-256 over the JCS bytes of the whole event, excluding only that attestation's `fingerprint` (the example has no signatures): `algorithm_id` 3, `serialization_id` 2 (JCS), `encoding_id` 1 (Hex). The five log events share `chain_uid` job-7f3a, and each links to the one before through `prev_event` (`uid` = the previous event's `metadata.uid`, plus its `type_uid` and fingerprint). att-0003 is a separate case and is not chained.

The OCSF fingerprints are over OCSF bytes. They are not the RFC record or entry digests, which travel in `unmapped`.

## What the script checks

- RFC record digests 6 of 6, entry digests 5 of 5, and the log head, against the published vectors.
- Fingerprints 6 of 6, chain links 4 of 4. Setting att-0003's `observed_digest` to the presented value breaks its fingerprint.
- Round trip: each event rebuilds its RFC record with the published digest, 6 of 6.

## Limits

- **`delegation` is a stretch.** OCSF describes a delegation as durable and independent of any session. appr-0001 is single use, lasts 15 minutes, and names one job and session. `delegation` in 1.9.0 has only `uid`, `created_time`, `issuer_uid` and `parent_uid`, so `expires_at`, `max_uses` and the binding fields stay in `unmapped`.
- **No signatures.** The fingerprints show integrity of the bytes, not who wrote them. R2.7.5's operator separation is a label here, as in the rest of this repository.
- **Names are placeholders.** `example-dispatcher` and `example-agent-host` are not real parties.
