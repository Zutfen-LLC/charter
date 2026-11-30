# PP09 revision — pinned native primitive receipts

Synthetic only. Probe source is tagged `pp09revision` and the invocation is excluded from routine CI. No customer records, no existing buckets, no production PostgreSQL, no paid services, no external inference, no R1 measurements repeated. Both runs executed the repository's production `s3transport.Client` for conditional create, exact version and retention readback, and version enumeration. AWS SDK requests in the same test provisioned the synthetic bucket and exercised administrator operations/raw one-item pages (not ordinary runtime privileges).

- Baseline source: `a731d8bf3279421a162a1e2c7387350853e4ab53`; Go 1.24.7, pinned in `go.mod`.
- SeaweedFS 4.55 source `a98c9e27185cf1003eca095761a39973c60734db`; binary SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36`, checked against [the repository pin](../retention-qualification.md) at runner invocation. Existing locally pinned executable; no claim about rebuilding from source in this session.
- Single fresh loopback `mini` gateway/process/store, one versioned bucket with default COMPLIANCE retention of one day; ephemeral credentials, storage root and sockets. No PostgreSQL, remote model calls or TLS; telemetry disabled. Not representative capacity infrastructure. First run established basic cases before adding the catalog/closure negative and narrower runtime policy. Both native results remain in [raw](raw/).

| Primitive | Native result | Scope / limit |
| --- | --- | --- |
| Conditional create on a never-used key | 3 rounds × 8 simultaneous writers in each of two fresh runs. Each of six keys had 1 winner, 7 conflicts, 1 exact version with winner bytes and expected retention. | Enough to evaluate clean placement locally, not a cross-node or failover claim. Existing 32+ writer qualification requirement remains. No CAS of versions or permanent namespace uniqueness inferred. |
| Lost acknowledgement | Upstream pinned gateway returned 200; a loopback HTTP relay dropped the committed PUT response. Real transport returned ambiguous, not a version ID. A scoped list and exact read verified one version, bytes and lock; both runs passed. | Relay models the network fault only; storage is native. Unknown/no-commit, late concurrent/stale write, multipart/copy and DB/head settlement remain qualification cases. Never infer no write or fresh dispatch from a lost ACK. |
| Versioning, deletion and lock | Administrator could not delete the protected exact version and original bytes stayed readable. A key-only admin delete created a marker. A fresh conditional PUT at this key succeeded, producing two live historical versions plus one delete marker; both exact versions were visible. | Direct native counterexample to permanent uniqueness with conditional create, even while an old exact version remains protected. Tests do not remove real protected records. |
| Listing and namespace boundary | Nine one-item native pages matched the quiescent production-listing union. Exact `tenant/admissions` was visible without slash, hidden with slash. Sibling `admissionsX` was visible to the broader listing, and must be classified rather than mistaken for an admission. | Fixture census, not snapshot consistency with concurrent mutations or proof of no silent omission. The established exact-root and signed-duplicate oracle tests remain the behavioral RED/GREEN evidence. |
| Closure, signed artifact publication | In run 02, ordinary restricted-writer PUT to the historical test namespace was denied. Exact retained signed manifest remained valid after a controlled privileged addition at the sealed namespace's exact malformed root. The separate complete re-scan observed the extra key. | Native permission and immutable publication checks, not proof of closure/freshness. The signed object authenticates its payload, not the storage's present population. No authority CAS, crash-safe generation activation, credential-drain/restore or backend-wide current integrity capability was demonstrated. |

The separate modeled indistinguishability check (`observation_model.py`) keeps listing, selected version and signed root observations fixed while varying the unrelated live exact-read outcome. It is not backend behavior. The predecessor tagged oracle probes include real transport error handling against a stub and fake-transport equivalence; none of those are represented as native SeaweedFS results. Cross-gateway conditional-create, exact-version-preserving restore, policy/control epoch loss, rollback, per-object/aggregate health, lifecycle/credential coverage and a linearizable activation witness are unresolved, not skipped passes.

## Reproduce

From the Charter root, use Go 1.24.7 and an already verified binary. The second positional argument must be a new absolute directory outside the checkout. The fixed lab port and adjacent defaults must be unoccupied; run only on a disposable synthetic host. Output server log is private; raw committed JSONL is a projection of exact JSON lines from test stdout, not a reconstruction. Invocation (host-private paths substituted):

```sh
bash scripts/pp09-revision/native.sh "$PINNED_WEED" "$ABS_NEW_PRIVATE_OUTPUT"
(cd docs/pp09-revision/raw && sha256sum -c SHA256SUMS)
python3 scripts/pp09-revision/observation_model.py
python3 scripts/pp09-revision/model.py
```

The runner checks the executable hash, generates scoped synthetic credentials and a dedicated scratch tree, starts the native process on loopback, and tears down the exact owned process/scratch location. Both cleanup receipts recorded `process_alive=0 listener=0 scratch_absent=yes`. Each run's measured **test completion wall** (including fault injection and wait) is diagnostic, not storage or whole-turn latency. No optional database lanes, throughput matrix, production restart or durability certification ran in this probe.
