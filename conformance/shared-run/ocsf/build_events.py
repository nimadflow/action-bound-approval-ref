# SPDX-License-Identifier: Apache-2.0
"""Convert the CoSAI WS4 RFC 401 v5 worked example to OCSF 1.9.0 API Activity events.

Stdlib only. From the repository root:
  python3 -I conformance/shared-run/ocsf/build_events.py [--schema /path/to/ocsf-schema-1.9.0]
It reads testdata/rfc401_v5_vectors.json (the published v5 vectors) and writes
its output next to this script. A different vectors file can be given as the
first argument.

What it does, in order:
 1. Recomputes every RFC record digest from the canonical bytes and checks it
    against the published value (stops on any mismatch).
 2. Emits one OCSF API Activity (6003) event per record: appr-0001, att-0000,
    att-0001, att-0002, rb-0001 (the five-entry log, in log order) and att-0003
    (the separate negative vector).
 3. Every RFC field is either mapped to an OCSF attribute or kept verbatim in
    `unmapped`, so nothing is dropped.
    Outcome rule for attempt records: status_id 2 (Failure) means outcome
    "refused" and the RFC detail field is `reason`; status_id 0 (Unknown) means
    outcome "unknown" and the detail field is `error`. status_detail carries that
    field's value. A reader can rebuild each attempt record from this rule alone.
    Each event's metadata.uid is the RFC record id, and prev_event.uid names the
    previous event's metadata.uid.
 4. Adds a record_integrity attestation to each event: a SHA-256 fingerprint over
    the RFC 8785 JCS bytes of the whole event, excluding only that attestation's
    fingerprint and signatures. The five log events also chain through
    prev_event, the way the RFC log chains through prev_entry_digest.
 5. Rebuilds each RFC record from its OCSF event and checks that its digest still
    matches the published one (round trip).
 6. With --schema, checks attribute names, enum values, required attributes and
    type_uid against a local copy of the OCSF schema repo.

Writes rfc401-v5.ocsf.ndjson (one JCS line per event) and rfc401-v5.ocsf.pretty.json.
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

PRODUCT = "example-dispatcher"
AGENT_HOST = "example-agent-host"
CHAIN_UID = "job-7f3a"  # the example's one append-only log
TOOL = "payments.transfer"  # bound tool, from the approved invocation
SERVICE = "payments"


def jcs(obj):
    # RFC 8785 for this data: ASCII keys, strings, integers, null, lists. No floats.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def ms(iso):
    return int(datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp() * 1000)


def iso(ms_value):
    return datetime.fromtimestamp(ms_value / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


STATUS = {"refused": 2, "unknown": 0, "inconclusive": 0, "succeeded": 1, "success": 1}
STATUS_BACK = {2: "refused", 0: "unknown"}


def base(activity_id, time_ms, rec, profiles):
    return {
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": activity_id,
        "type_uid": 600300 + activity_id,
        "severity_id": 1,
        "time": time_ms,
        "metadata": {
            "version": "1.9.0",
            "profiles": profiles,
            "product": {"name": PRODUCT},
            "correlation_uid": rec["job_id"],
        },
        "message_context": {"uid": rec["session_id"], "service": {"name": SERVICE}},
    }


def from_approval(rec, digests):
    ev = base(1, ms(rec["issued_at"]), rec, ["ai_operation", "security_control", "record_integrity"])
    ev["actor"] = {"user": {"uid": rec["approver"]}}
    ev["src_endpoint"] = {"name": rec["approver_channel"]}
    ev["api"] = {"operation": TOOL}
    ev["delegation"] = {"uid": rec["approval_id"], "created_time": ms(rec["issued_at"])}
    ev["action_id"] = 1
    ev["disposition_id"] = 8  # Approved
    ev["status_id"] = 1
    mapped = {"approval_id", "approver", "issued_at", "job_id", "session_id"}
    ev["unmapped"] = {k: v for k, v in rec.items() if k not in mapped}
    ev["unmapped"].update(digests)
    return ev


def from_attempt(rec, digests, issued_at):
    ev = base(1, ms(rec["attempted_at"]), rec, ["ai_operation", "security_control", "record_integrity"])
    ev["actor"] = {"application": {"name": AGENT_HOST}}
    ev["src_endpoint"] = {"name": AGENT_HOST}
    ev["api"] = {"operation": TOOL, "request": {"uid": rec["attempt_id"]}}
    ev["delegation"] = {"uid": rec["approval_id"], "created_time": ms(issued_at)}
    sent = rec["dispatch"] == "sent"
    ev["action_id"] = 1 if sent else 2  # Allowed / Denied
    ev["disposition_id"] = 1 if sent else 2  # Allowed / Blocked
    ev["status_id"] = STATUS[rec["outcome"]]
    detail_key = "error" if "error" in rec else "reason"
    ev["status_detail"] = rec[detail_key]
    mapped = {"approval_id", "attempt_id", "attempted_at", "job_id", "session_id", "outcome", detail_key}
    ev["unmapped"] = {k: v for k, v in rec.items() if k not in mapped}
    ev["unmapped"].update(digests)
    return ev


def from_readback(rec, digests, issued_at):
    # A read-back is a lookup, not a control decision: no action_id / disposition_id,
    # and security_control is not listed.
    ev = base(2, ms(rec["recorded_at"]), rec, ["ai_operation", "record_integrity"])
    ev["actor"] = {"application": {"name": PRODUCT}}
    ev["src_endpoint"] = {"name": PRODUCT}
    ev["api"] = {"operation": TOOL, "request": {"uid": rec["readback_id"]}}
    ev["delegation"] = {"uid": rec["approval_id"], "created_time": ms(issued_at)}
    ev["status_id"] = STATUS[rec["result"]]
    ev["status_detail"] = rec["reason"]
    mapped = {"approval_id", "readback_id", "recorded_at", "job_id", "session_id", "reason"}
    ev["unmapped"] = {k: v for k, v in rec.items() if k not in mapped}
    ev["unmapped"].update(digests)
    return ev


def to_record(ev):
    """Rebuild the RFC record from an OCSF event (round-trip check)."""
    u = {k: v for k, v in ev["unmapped"].items() if not k.startswith("rfc401_")}
    common = {"job_id": ev["metadata"]["correlation_uid"], "session_id": ev["message_context"]["uid"],
              "approval_id": ev["delegation"]["uid"]}
    if ev.get("disposition_id") == 8:
        return {**u, **common, "approver": ev["actor"]["user"]["uid"], "issued_at": iso(ev["time"])}
    if ev["activity_id"] == 2:
        return {**u, **common, "readback_id": ev["api"]["request"]["uid"], "recorded_at": iso(ev["time"]),
                "reason": ev["status_detail"]}
    # Outcome rule: status_id 2 -> "refused" (detail in `reason`),
    # status_id 0 -> "unknown" (detail in `error`).
    outcome = STATUS_BACK[ev["status_id"]]
    detail_key = "error" if outcome == "unknown" else "reason"
    return {**u, **common, "attempt_id": ev["api"]["request"]["uid"], "attempted_at": iso(ev["time"]),
            "outcome": outcome, detail_key: ev["status_detail"]}


def attest(ev, uid, prev=None, chain=True):
    att = {"uid": uid, "authority_uid": PRODUCT}
    if chain:
        att["chain_uid"] = CHAIN_UID
    if prev is not None:
        att["prev_event"] = prev
    ev["attestation_list"] = [att]
    # Fingerprint covers the whole event, attestation included, minus its own fingerprint/signatures.
    value = sha256_hex(jcs(ev))
    att["fingerprint"] = {
        "algorithm_id": 3, "algorithm": "SHA-256",
        "serialization_id": 2, "serialization": "JCS",
        "encoding_id": 1, "encoding": "Hex",
        "value": value,
    }
    return value


def verify_fingerprint(ev):
    copy = json.loads(json.dumps(ev))
    att = copy["attestation_list"][0]
    want = att.pop("fingerprint")["value"]
    att.pop("signatures", None)
    return sha256_hex(jcs(copy)) == want


# ---------- optional schema check ----------
def schema_check(events, root):
    def load(p):
        with open(os.path.join(root, p)) as f:
            return json.load(f)

    dic = load("dictionary.json")["attributes"]

    def obj_attrs(name):
        d = load(f"objects/{name}.json")
        attrs = dict(d.get("attributes", {}))
        for inc in attrs.pop("$include", []) if isinstance(attrs.get("$include"), list) else []:
            attrs.update(load(inc).get("attributes", {}))
        ext = d.get("extends")
        if ext and ext not in ("object",):
            parent = obj_attrs(ext)
            parent.update(attrs)
            attrs = parent
        return attrs

    def class_attrs(path):
        d = load(path)
        attrs = dict(d.get("attributes", {}))
        incs = attrs.pop("$include", [])
        for inc in incs if isinstance(incs, list) else [incs]:
            if inc.startswith("profiles/"):
                continue  # profile attributes count only when the event lists the profile
            attrs.update(load(inc).get("attributes", {}))
        ext = d.get("extends")
        if ext:
            parent = class_attrs("events/base_event.json" if ext == "base_event" else f"events/{ext}/{ext}.json")
            for k, v in attrs.items():
                parent[k] = {**parent.get(k, {}), **v}
            attrs = parent
        return attrs

    cls = class_attrs("events/application/api_activity.json")
    errors = []

    def enum_of(attrs, key):
        # The class enum (e.g. status_id 1/2) adds to the dictionary enum (0/99).
        e = dict(dic.get(key, {}).get("enum") or {})
        e.update((attrs.get(key) or {}).get("enum") or {})
        return e

    def walk(obj, otype, path):
        attrs = obj_attrs(otype)
        for k, v in obj.items():
            if k not in attrs:
                errors.append(f"{path}.{k}: not an attribute of {otype}")
                continue
            t = dic.get(k, {}).get("type")
            en = enum_of(attrs, k)
            if en and k.endswith("_id") and str(v) not in en:
                errors.append(f"{path}.{k}={v}: not in enum")
            if t and not t.endswith("_t") and t not in ("object",):
                for item in (v if isinstance(v, list) else [v]):
                    if isinstance(item, dict):
                        walk(item, t, f"{path}.{k}")

    for ev in events:
        name = ev["api"].get("request", {}).get("uid") or ev["delegation"]["uid"]
        allowed = dict(cls)
        for p in ev["metadata"]["profiles"]:
            pa = load(f"profiles/{p}.json")["attributes"]
            for k, v in pa.items():
                allowed[k] = {**allowed.get(k, {}), **v}
        for k, v in ev.items():
            if k == "unmapped":
                continue
            if k not in allowed:
                errors.append(f"{name}.{k}: not an attribute of api_activity or its listed profiles")
                continue
            en = enum_of(allowed, k)
            if en and k.endswith("_id") and str(v) not in en:
                errors.append(f"{name}.{k}={v}: not in enum")
            t = dic.get(k, {}).get("type")
            if t and not t.endswith("_t"):
                for item in (v if isinstance(v, list) else [v]):
                    if isinstance(item, dict):
                        walk(item, t, f"{name}.{k}")
        for k, v in cls.items():
            if v.get("requirement") == "required" and k not in ev:
                errors.append(f"{name}: required attribute {k} missing")
        if not ev["type_uid"] == ev["class_uid"] * 100 + ev["activity_id"]:
            errors.append(f"{name}: type_uid mismatch")
    return errors


RECORD_KEYS = ["approval_record", "att_0000", "att_0001", "att_0002", "rb_0001", "att_0003"]
ENTRY_KEYS = ["approval", "att_0000", "att_0001", "att_0002", "rb_0001"]


def load_vectors(v):
    """Take the six records and the five log entries from the published v5 vectors file,
    and check every entry digest and the log head before anything is converted."""
    if "record_digests" in v:  # already in this script's own shape
        return v
    d, c = v["digests"], v["canonical"]
    for k in ENTRY_KEYS:
        got = "sha256:" + sha256_hex(c["entry_" + k].encode("utf-8"))
        assert got == d["entry_" + k], f"entry {k}: digest {got} differs from published {d['entry_' + k]}"
    assert d["entry_rb_0001"] == d["example_head"], "log head is not the last entry digest"
    print("RFC log entry digests: all 5 match; head", d["example_head"][:23] + "...")
    return {
        "canonical": {k: c[k] for k in RECORD_KEYS},
        "record_digests": {k: d[k] for k in RECORD_KEYS},
        "log_entry_digests": {k: d["entry_" + k] for k in ENTRY_KEYS},
        "log_head": d["example_head"],
    }


def main():
    args = sys.argv[1:]
    schema = None
    if "--schema" in args:
        i = args.index("--schema")
        schema = args[i + 1]
        del args[i:i + 2]
    here = os.path.dirname(os.path.abspath(__file__))
    src = args[0] if args else os.path.join(here, "..", "..", "..", "testdata", "rfc401_v5_vectors.json")
    with open(src, encoding="utf-8") as f:
        data = load_vectors(json.load(f))

    recs = {}
    for key, canon in data["canonical"].items():
        got = "sha256:" + sha256_hex(canon.encode("utf-8"))
        want = data["record_digests"][key]
        assert got == want, f"{key}: digest {got} differs from published {want}"
        rec = json.loads(canon)
        assert jcs(rec) == canon.encode("utf-8"), f"{key}: re-serialization is not byte-identical"
        recs[key] = rec
    print("RFC record digests: all 6 match the published values")

    issued_at = recs["approval_record"]["issued_at"]
    entry = data["log_entry_digests"]

    def digests(key, log_key=None):
        d = {"rfc401_record_digest": data["record_digests"][key]}
        if log_key:
            d["rfc401_log_entry_digest"] = entry[log_key]
        return d

    log = [
        ("appr-0001", from_approval(recs["approval_record"], digests("approval_record", "approval"))),
        ("att-0000", from_attempt(recs["att_0000"], digests("att_0000", "att_0000"), issued_at)),
        ("att-0001", from_attempt(recs["att_0001"], digests("att_0001", "att_0001"), issued_at)),
        ("att-0002", from_attempt(recs["att_0002"], digests("att_0002", "att_0002"), issued_at)),
        ("rb-0001", from_readback(recs["rb_0001"], digests("rb_0001", "rb_0001"), issued_at)),
    ]
    events, prev = [], None
    for uid, ev in log:
        ev["metadata"]["uid"] = uid  # prev_event.uid must equal the previous event's metadata.uid
        value = attest(ev, uid, prev)
        prev = {"uid": uid, "type_uid": ev["type_uid"],
                "fingerprint": {"algorithm_id": 3, "algorithm": "SHA-256", "value": value}}
        events.append(ev)
    separate = from_attempt(recs["att_0003"], digests("att_0003"), issued_at)
    separate["metadata"]["uid"] = "att-0003"
    attest(separate, "att-0003", chain=False)
    events.append(separate)

    keys = ["approval_record", "att_0000", "att_0001", "att_0002", "rb_0001", "att_0003"]
    for key, ev in zip(keys, events):
        assert verify_fingerprint(ev), f"{key}: fingerprint does not verify"
        back = "sha256:" + sha256_hex(jcs(to_record(ev)))
        assert back == data["record_digests"][key], f"{key}: round trip gives {back}"
    for a, b in zip(events[:4], events[1:5]):
        assert b["attestation_list"][0]["prev_event"]["fingerprint"]["value"] == a["attestation_list"][0]["fingerprint"]["value"]
    print("OCSF fingerprints: all 6 verify; chain links: 4 of 4; round trip to RFC digests: 6 of 6")

    if schema:
        errs = schema_check(events, schema)
        if errs:
            print("Schema check FAILED:")
            for e in errs:
                print("  " + e)
            sys.exit(1)
        print("Schema check: names, enums, required attributes and type_uid OK against", schema)

    os.chdir(here)
    with open("rfc401-v5.ocsf.ndjson", "wb") as f:
        for ev in events:
            f.write(jcs(ev) + b"\n")
    with open("rfc401-v5.ocsf.pretty.json", "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print("Wrote rfc401-v5.ocsf.ndjson and rfc401-v5.ocsf.pretty.json")
    for ev in events:
        a = ev["attestation_list"][0]
        print(f'  {a["uid"]:9} activity_id={ev["activity_id"]} action_id={ev.get("action_id", "-")} '
              f'disposition_id={ev.get("disposition_id", "-")} status_id={ev["status_id"]} '
              f'fingerprint={a["fingerprint"]["value"][:16]}...')


if __name__ == "__main__":
    main()
