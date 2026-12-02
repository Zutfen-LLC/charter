#!/usr/bin/env python3
"""Deterministic synthetic fixture set for the disconnected C09 verifier.

The historical C09 offline fixtures (transport/anchor, unsafe, replacement and
historical-gap pairs) are run products of a full native qualification; they are
historical-only inputs that a fresh host cannot re-acquire. This generator
produces a versioned synthetic replacement set with the same verifier-facing
contract: a valid retention-profile export with custody_audit, a second
independently anchored replacement export, a partial-loss export that unpacks
with a declared gap, and an authenticated unsafe-path manifest control.

Every value is fixed: no clock, randomness, or environment input participates,
so regeneration is byte-identical. The committed copies under
fixtures/pp06-offline/ are the versioned fixture set; `--check` re-derives them
and refuses any drift. The anchors are trust inputs supplied to
scripts/c09-offline.sh; the verifier harness never derives them.

Run: python3 scripts/pp06-offline-fixture-gen.py [--check]
"""
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tests" / "contracts"))
from model import canonical, sha256_bytes  # noqa: E402

OUT = REPO / "fixtures" / "pp06-offline"
FIXTURE_VERSION = "pp06-offline-fixtures-v1"
RETENTION_PROFILE = "charter-s3-compliance-v1"
RETENTION_LEVEL = "s3:object-lock:COMPLIANCE"
RECEIPT_DOMAIN = b"CHARTER-RETAINED-RECEIPT-v1\x00"
SCHEMA = "charter-export-bundle-v1"
DEPLOYMENT = "pp06-fixture"
BUCKET = "charter-pp06-fixture"
HOLD = "11111111-2222-4333-8444-555555555555"
SVC = {"kind": "service", "id": "charter-control-plane"}
RETAIN_UNTIL = "2027-06-01T00:00:00Z"


def ref(blob):
    return {"sha256": sha256_bytes(blob), "bytes": len(blob)}


def build_events(base, steps):
    """steps: (type, recorded_at, actor, payload_fn); payload_fn(events) -> dict."""
    events, prev = [], None
    for seq, (typ, at, actor, payload_fn) in enumerate(steps):
        ev = {"schema_version": "1.0.0", **base, "seq": seq, "type": typ,
              "recorded_at": at, "actor": actor, "payload": payload_fn(events),
              "prev_hash": prev}
        ev["event_hash"] = sha256_bytes(
            canonical({k: v for k, v in ev.items() if k != "event_hash"}))
        prev = ev["event_hash"]
        events.append(ev)
    return events


def ack_payload(target_seq):
    def fn(events):
        target = events[target_seq]
        body = canonical(target)
        h = target["event_hash"]
        tenant = target["tenant_id"]
        turn = target["turn_id"]
        receipt = {
            "deployment": DEPLOYMENT, "tenant": tenant, "evidence_id": h,
            "bucket": BUCKET,
            "key": f"charter/v1/{DEPLOYMENT}/{tenant}/data/events/{turn}/{h}",
            "version": f"v{target_seq}", "sha256": sha256_bytes(body),
            "length": len(body), "mode": "COMPLIANCE",
            "retain_until": RETAIN_UNTIL, "seq": target_seq, "event_hash": h,
        }
        return {"acked_seq": target_seq, "acked_event_hash": h,
                "receipt": sha256_bytes(RECEIPT_DOMAIN + canonical(receipt)),
                "storage_level": RETENTION_LEVEL, "retained_receipt": receipt}
    return fn


def turn_steps(custodian, request, source, output):
    provider, endpoint, model = "pp06-fixture-provider", "ep-fixture-1", "fixture-model-a"
    destination = {"provider": provider, "endpoint_id": endpoint, "model_id": model}

    def stamp(n):
        return f"2026-01-15T10:{n // 60:02d}:{n % 60:02d}.000Z"

    return [
        ("turn_received", stamp(0), {"kind": "user", "id": custodian},
         lambda ev: {"evidence_profile": RETENTION_PROFILE, "custodian_id": custodian,
                     "input": ref(request)}),
        ("policy_decision", stamp(1), SVC,
         lambda ev: {"decision": "allow", "route": endpoint, "destination": destination}),
        ("usage_reserved", stamp(2), SVC, lambda ev: {"units": 1000}),
        ("context_sealed", stamp(3), SVC,
         lambda ev: {"objects": [ref(source), ref(request)],
                     "request_sha256": sha256_bytes(request),
                     "sources": [{"source_id": "doc-fixture-1", "version": 2,
                                  "sha256": sha256_bytes(source)}]}),
        ("disclosure_intent", stamp(4), SVC,
         lambda ev: {"provider": provider, "endpoint_id": endpoint,
                     "model_id": model, "request": ref(request)}),
        ("evidence_ack", stamp(5), SVC, ack_payload(4)),
        ("provider_accepted", stamp(6), SVC,
         lambda ev: {"provider": provider, "endpoint_id": endpoint, "model_id": model}),
        ("output_recorded", stamp(7), SVC,
         lambda ev: {"complete": True, "objects": [ref(output)]}),
        ("evidence_ack", stamp(8), SVC, ack_payload(7)),
        ("response_released", stamp(9), SVC, lambda ev: {}),
        ("usage_settled", stamp(10), SVC, lambda ev: {"units": 420, "basis": "provider_reported"}),
        ("turn_completed", stamp(11), SVC, lambda ev: {"outcome": "completed"}),
    ]


def retained_versions(events, lines, objects, tenant, turn):
    rows = []
    for seq, ev in enumerate(events):
        if seq == 0:
            key = f"charter/v1/{DEPLOYMENT}/{tenant}/admissions/{ev['event_hash']}"
        else:
            key = f"charter/v1/{DEPLOYMENT}/{tenant}/events/{turn}/{seq}"
        rows.append({"key": key, "version": f"m{seq}", "kind": "marker",
                     "sha256": ev["event_hash"], "bytes": len(lines[seq]),
                     "source": "signed"})
    for seq, ev in enumerate(events):
        rows.append({"key": f"charter/v1/{DEPLOYMENT}/{tenant}/data/events/{turn}/{ev['event_hash']}",
                     "version": f"e{seq}", "kind": "event",
                     "sha256": sha256_bytes(lines[seq]), "bytes": len(lines[seq]),
                     "source": "signed"})
    for sha, blob in objects.items():
        rows.append({"key": f"charter/v1/{DEPLOYMENT}/{tenant}/data/objects/{sha}",
                     "version": "o1", "kind": "object", "sha256": sha,
                     "bytes": len(blob), "source": "signed"})
    return rows


def custody_audit(export_id, snapshot_id, tenant):
    intent = "sha256:" + "ab" * 32
    return {"version": "scoped_projection_v1", "rows": [
        {"id": "1", "at": "2026-01-14T09:00:01Z", "action": "export.request",
         "actor_id": "u-requester-1", "tenant_id": tenant, "export_id": export_id,
         "snapshot_id": snapshot_id, "intent_digest": intent},
        {"id": "2", "at": "2026-01-15T08:00:01Z", "action": "export.approve",
         "actor_id": "u-approver-1", "tenant_id": tenant, "export_id": export_id,
         "snapshot_id": snapshot_id, "intent_digest": intent},
    ]}


def export_bundle(index, request, source, output, partial_holes=()):
    """Build one synthetic retention-profile export; returns (files, manifest)."""
    tenant = "t-0001"
    custodian = "u-custodian-1"
    turn = f"b7f4ac{index:02d}-4000-8000-0002-{index:012d}"
    export_id = f"a1c2d3{index:02d}-4000-8000-0001-{index:012d}"
    base = {"tenant_id": tenant, "project_id": "p-alpha", "matter_id": "m-0001",
            "turn_id": turn}
    events = build_events(base, turn_steps(custodian, request, source, output))
    lines = [canonical(e) for e in events]
    end = len(events) - 1
    holes = list(partial_holes)
    surviving = [i for i in range(len(events)) if i not in holes]
    log = b"".join(lines[i] + b"\n" for i in surviving)
    objects = {sha256_bytes(b): b for b in (request, source, output)}
    snapshot_id = "sha256:" + f"{index:064x}"
    partial = bool(holes)

    if partial:
        retained_rows = retained_versions([events[i] for i in surviving],
                                          [lines[i] for i in surviving],
                                          objects, tenant, turn)
        missing = []
        for i in holes:
            missing.append({"key": f"charter/v1/{DEPLOYMENT}/{tenant}/events/{turn}/{i}",
                            "version": f"m{i}", "disposition": "deleted", "plan_epoch": 7})
            missing.append({"key": f"charter/v1/{DEPLOYMENT}/{tenant}/data/events/{turn}/{events[i]['event_hash']}",
                            "version": f"e{i}", "disposition": "deleted", "plan_epoch": 7})
        gaps = [{"kind": "partial_loss", "turn_id": turn, "custodian_id": custodian,
                 "recorded_at": events[0]["recorded_at"], "hold_ids": [HOLD],
                 "missing_versions": missing}]
        head = events[surviving[-1]]["event_hash"]
        count = len(surviving)
    else:
        retained_rows = retained_versions(events, lines, objects, tenant, turn)
        gaps = []
        head = events[-1]["event_hash"]
        count = len(events)

    turn_entry = {"turn_id": turn, "custodian_id": custodian,
                  "recorded_at": events[0]["recorded_at"], "hold_ids": [HOLD],
                  "event_path": f"events/{turn}.jsonl",
                  "event_sha256": sha256_bytes(log), "event_count": count,
                  "end_sequence": end, "head_hash": head,
                  "partial": partial, "missing_sequences": holes,
                  "retained_versions": retained_rows}

    manifest = {
        "schema_version": SCHEMA, "profile": RETENTION_PROFILE,
        "export_id": export_id,
        "snapshot": {"id": snapshot_id, "revision": "1",
                     "captured_at": "2026-01-15T08:30:00Z", "hold_ids": [HOLD]},
        "scope": {"tenant_id": tenant, "project_id": "p-alpha", "matter_id": "m-0001",
                  "custodian_ids": [custodian],
                  "window_start": "2026-01-01T00:00:00Z",
                  "window_end": "2026-02-01T00:00:00Z"},
        "custody": {"requester_id": "u-requester-1", "approver_id": "u-approver-1",
                    "requested_at": "2026-01-14T09:00:00Z",
                    "approved_at": "2026-01-15T08:00:00Z",
                    "snapshot_id": snapshot_id},
        "turns": [turn_entry],
        "objects": [{"sha256": sha, "bytes": len(blob)} for sha, blob in sorted(objects.items())],
        "gaps": gaps,
        "custody_audit": custody_audit(export_id, snapshot_id, tenant),
    }
    files = {"manifest.json": canonical(manifest)}
    for sha, blob in objects.items():
        files[f"objects/{sha.removeprefix('sha256:')}"] = blob
    files[f"events/{turn}.jsonl"] = log
    return files, manifest


def transport_bytes(files):
    encoded = {path: base64.b64encode(blob).decode() for path, blob in sorted(files.items())}
    return json.dumps(encoded, sort_keys=True, separators=(",", ":")).encode()


def build_all():
    positive_files, positive_manifest = export_bundle(
        1, b'{"model":"fixture-model-a","messages":[{"role":"user","content":"Summarize SYNTHETIC-DOC-1 v2"}]}',
        b"SYNTHETIC-DOC-1 version 2 content", b"Synthetic summary of SYNTHETIC-DOC-1 v2.")
    replacement_files, _ = export_bundle(
        2, b'{"model":"fixture-model-a","messages":[{"role":"user","content":"Summarize SYNTHETIC-DOC-2 v1"}]}',
        b"SYNTHETIC-DOC-2 version 1 content", b"Synthetic summary of SYNTHETIC-DOC-2 v1.")
    historical_files, _ = export_bundle(
        3, b'{"model":"fixture-model-a","messages":[{"role":"user","content":"Summarize SYNTHETIC-DOC-3 v1"}]}',
        b"SYNTHETIC-DOC-3 version 1 content", b"Synthetic summary of SYNTHETIC-DOC-3 v1.",
        partial_holes=(10, 11))

    unsafe_manifest = copy.deepcopy(positive_manifest)
    unsafe_manifest["turns"][0]["event_path"] = "../unsafe.jsonl"
    unsafe_bytes = canonical(unsafe_manifest)

    outputs = {
        "positive-transport.json": transport_bytes(positive_files),
        "positive-anchor.txt": (sha256_bytes(positive_files["manifest.json"]) + "\n").encode(),
        "replacement-transport.json": transport_bytes(replacement_files),
        "replacement-anchor.txt": (sha256_bytes(replacement_files["manifest.json"]) + "\n").encode(),
        "historical-transport.json": transport_bytes(historical_files),
        "historical-anchor.txt": (sha256_bytes(historical_files["manifest.json"]) + "\n").encode(),
        "unsafe-manifest.json": unsafe_bytes,
        "unsafe-anchor.txt": (sha256_bytes(unsafe_bytes) + "\n").encode(),
    }
    identity = {
        "fixture_version": FIXTURE_VERSION,
        "generator": "scripts/pp06-offline-fixture-gen.py",
        "profile": RETENTION_PROFILE,
        "description": "Deterministic synthetic fixture set for the disconnected verifier (PP06 slice 4). "
                       "The anchors are trust inputs: supply them to scripts/c09-offline.sh; the harness never derives them.",
        "files": {name: "sha256:" + hashlib.sha256(blob).hexdigest()
                  for name, blob in sorted(outputs.items())},
    }
    outputs["identity.json"] = (json.dumps(identity, indent=2, sort_keys=True) + "\n").encode()
    return outputs


def main():
    check = "--check" in sys.argv[1:]
    outputs = build_all()
    if check:
        ok = True
        for name, blob in sorted(outputs.items()):
            path = OUT / name
            if not path.is_file() or path.read_bytes() != blob:
                print(f"DRIFT {name}: committed fixture differs from deterministic regeneration", file=sys.stderr)
                ok = False
        if not ok:
            raise SystemExit(1)
        print(f"{len(outputs)} fixtures match the deterministic recipe ({FIXTURE_VERSION})")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    for name, blob in sorted(outputs.items()):
        (OUT / name).write_bytes(blob)
    print(f"wrote {len(outputs)} fixtures to {OUT} ({FIXTURE_VERSION})")


if __name__ == "__main__":
    main()
