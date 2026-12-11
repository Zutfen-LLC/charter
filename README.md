# Zutfen Charter

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

**Govern AI usage. Control data disclosure. Preserve the work that matters.**

Charter is an open-source, customer-operated, model-independent AI governance and evidence-preservation platform for organizations that need to control how their teams use AI and retain an accountable record of that work.

Rather than relying on a chatbot or its provider to enforce organizational policy, Charter puts a server-side control plane between an AI workspace and model providers. It governs identity, project access, permitted model routes, usage budgets and source-document permissions. It also preserves the actual inputs, context, outputs and decisions associated with an AI interaction, so authorized records staff can place matter holds, manage retention and export independently verifiable evidence.

The current implementation is the **Go control plane, HTTP API, retained evidence services and offline verification tools**. A complete end-user workspace or desktop client is a future integration, not a feature of the current repository.

> **Project status: integrated synthetic technical pilot qualified (C01–C09).**  
> The [C09 acceptance campaign](https://github.com/Zutfen-LLC/charter/pull/21) demonstrated the combined governance, preservation and export workflow in disposable infrastructure. This is not production deployment qualification, a live enterprise integration certification, or a claim of legal or regulatory sufficiency. **Use synthetic data only.**

## What Charter implements

| Capability | Current implementation |
| --- | --- |
| Identity and project access | Delegated OIDC access-token validation, tenant/project isolation, project membership, role grants and revocation. The qualified IdP is synthetic; interactive sign-in and live Entra integration are not qualified. |
| Governed model routing | Server-owned model registry, project-specific allowlists, local-only policies, revalidation before dispatch and no automatic provider fallback. Deterministic adapters support reproducible tests. |
| Budgets and usage | Project and tenant budget limits, reservations before dispatch, settlement, recovery and scoped usage reads. The pilot uses integer byte-based cost units, not actual provider bills. |
| Permission-bound source context | Read-only SharePoint connector contract and implementation for opaque, versioned document selections; delegated access is rechecked before disclosure and delivery. Qualified with synthetic source data and ACLs, not a live Microsoft tenant. |
| Evidence capture | Exact inputs, sealed context and request bytes, model/destination identity, policy and usage events, outputs, artifacts and disclosure outcomes. Hash-chained events, content-addressed objects and durable acknowledgement precede successful response release. |
| Retention and matter holds | Separate retained records, overlapping holds, native exact-version protection, authorized release, expiry and conditional disposal; historical gaps and shared-object dispositions remain explicit. |
| Scoped evidence export | Frozen selection by tenant, project, matter, custodian and time window; separate request/approval actors; revalidated delivery authority; scoped custody records and manifest-bound portable evidence. |
| Independent verification | Linux CLI tools that verify original bytes, object hashes, event chains, manifest integrity and explicit gaps without a running Charter service, database, network or service credentials. |

## How it works

```mermaid
flowchart TB
    Client["AI client / pilot harness"] --> API["Charter control plane"]
    IdP["Identity provider"] --> API
    API --> Policy["Identity, project policy<br/>and budget admission"]
    Policy --> Context["Permission-bound context"]
    Sources["Source connector"] --> Context
    Context --> Capture["Seal request and record<br/>disclosure intent"]
    Capture --> Model["Permitted model adapter"]
    Model --> Output["Durable output capture<br/>and final release checks"]
    Output --> Client
    Policy --> DB["PostgreSQL<br/>coordination and accounting"]
    Capture --> Store["Retained evidence<br/>S3 Object Lock lab"]
    Output --> Store
    Records["Records officer"] --> Holds["Matter holds / retention"]
    Holds --> Store
    Records --> Export["Scoped export workflow"]
    Reviewer["Independent export reviewer"] --> Export
    Store --> Export
    Export --> Bundle["Portable evidence bundle"]
    Bundle --> Verify["Offline verifier"]
    Anchor["Independently trusted manifest digest"] --> Verify
```

This diagram describes the qualified retained-evidence architecture. The C09 harness uses synthetic identity, source and model adapters; the ordinary development runtime has a separate default PostgreSQL evidence profile.

A governed interaction proceeds through the following boundaries:

1. **Authenticate and authorize.** Validate the caller and current project membership. Resolve the requested model through the server-owned registry and project policy.
2. **Reserve and seal.** Reserve usage budget and obtain authorized source excerpts. Record exact request bytes and source lineage, not a reconstructed chat summary.
3. **Record before dispatch.** Persist and acknowledge disclosure intent before invoking the permitted model. A failed admission or unverified required acknowledgement cannot authorize work.
4. **Capture before delivery.** Persist the output, settle accounting and recheck delivery authorization. Buffer responses rather than releasing unrecorded streaming output.
5. **Preserve and manage records.** Apply matter holds and retention rules independently of mutable workspace state. Releasing one overlapping hold does not remove another hold's protection.
6. **Export and verify.** Freeze an authorized evidence selection, require approval by a different active user, generate and audit the package, then reauthorize retrieval. A reviewer verifies the exported directory against an independently trusted manifest digest.

Charter records ambiguous disclosure outcomes conservatively. It does not silently rerun an ambiguous model call or switch to another provider.

### Workspace data is not the preservation record

Deleting an ordinary workspace artifact or project, losing access to a source document, or revoking a custodian does not by itself delete held evidence. The restricted records service operates on preserved evidence, not the current workspace view. Project members, tenant administrators, records officers, export reviewers and operators have different capabilities; holding an administrative role does not automatically grant access to evidence content.

A captured source excerpt preserves the material actually supplied to the model, with its source identity and version metadata. It is not a preservation copy of the entire source library.

### Storage and runtime boundaries

Charter uses Go, PostgreSQL and embedded SQL migrations. Migration credentials are separate from serving credentials; workspace, evidence and accounting access are separated. The server checks runtime authority, establishes its ownership fence and recovers unfinished work before accepting requests.

There are two distinct evidence profiles:

| Profile | Intended use |
| --- | --- |
| `postgres-append-only` (default) | Local development and durable capture. Database permissions restrict the application, but this is **not WORM or retention enforcement** against a database owner. |
| `s3-object-lock` (explicit synthetic lab) | Storage-native COMPLIANCE retention, exact version readback and legal-hold protection. Startup requires a qualified, explicitly configured storage authority and restricted credentials. No silent fallback to PostgreSQL. |

The integrated pilot used real disposable PostgreSQL 16.16 and pinned SeaweedFS 4.55. The normal serving binary does not enable a live SharePoint transport or a hosted inference route. A separately configured local HTTP adapter is available outside the retained synthetic profile; it uses Charter's own bounded loopback protocol, not an OpenAI-compatible endpoint. C09's hosted-class route is an in-process deterministic test route, not external inference.

## Pilot status and evidence

The mandatory technical pilot is implemented through [C09](https://github.com/Zutfen-LLC/charter/issues/9). The accepted candidate is recorded in the [merged qualification PR](https://github.com/Zutfen-LLC/charter/pull/21) and its [final qualification record](https://github.com/Zutfen-LLC/charter/pull/21#issuecomment-7258795868).

| Acceptance gate | Qualified result |
| --- | --- |
| Integrated native matrix | 44/44 rows |
| Disconnected offline verification | 13/13 rows, covering 18/18 required cases |
| Receipt-integrity negative controls | 99/99 rejected |
| Independent clean-checkout reproduction | PASS |
| Final regression, independent review and publication | PASS |
| Complete mandatory matrix | 61/61 rows |
| Technical pilot decision | GO — bounded synthetic scope only |

The pilot demonstrated held AI work across two permitted model routes, source changes and deletion, workspace deletion and custodian revocation, scoped export and disconnected verification of preserved originals. It also exercised local-only and budget denial, role separation, overlapping holds, actual native expiry/disposal, shared references, concurrency, failure injection and restart/recovery.

See the qualification record for exact identities, evidence seals, independent reproduction, failed attempts and their dispositions. In particular, an initial native C07 regression fixture refusal remains unresolved; the required regression coverage passed on an exact-source retry and was accepted for the bounded pilot, not characterized as a proven harmless flake.

### What is not qualified or delivered

- No production or customer-data deployment, live Entra/SharePoint integration, live hosted inference, provider-cost reconciliation or production-scale operational qualification.
- No finished desktop/web workspace, interactive SSO experience, general document sync, arbitrary agent tools or broad provider compatibility.
- No legal admissibility guarantee, regulatory certification, or direct Purview/Relativity ingestion support.
- No independent proof of storage-administrator trustworthiness or external source truth. Offline verification establishes integrity relative to the independently trusted manifest and authenticated selection; it does not establish completeness beyond that selection.
- Historical C07 records with missing disposal attribution remain fail-closed. Charter cannot recall copies already delivered to reviewers.

## Getting started

Use disposable infrastructure and synthetic fixtures. Follow the [local prerequisites](docs/local-development.md#prerequisites) for a supported Go toolchain, Docker with Compose v2 and Python 3. The `go` directive in [go.mod](go.mod) is the module minimum, not the CI version pin.

```bash
git clone https://github.com/Zutfen-LLC/charter.git
cd charter
scripts/dev.sh test
```

The development test command provisions a disposable PostgreSQL instance, runs formatting, Go and Python contract checks, and tears down the database. For server bootstrap, restricted runtime credentials and health/readiness checks, follow [Local development](docs/local-development.md). To move an existing database to a newer revision, follow [UPGRADING.md](UPGRADING.md). The executable exposes `charter migrate` and `charter serve`; a healthy development server is not proof of native retention qualification.

To reproduce the integrated retained-evidence pilot from a clean, pinned checkout, follow the [C09 reproduction guide](docs/c09-pilot-reproduction.md). It identifies the pinned lab tools/images, fresh evidence-directory requirements and the distinction between integrated execution receipts and the full independent acceptance decision. Ordinary development tests do not substitute for the native-storage pilot.

### Verify an authorized export offline

On Linux, build the tools from a trusted checkout:

```bash
CGO_ENABLED=0 go build -o charter-export-unpack ./cmd/charter-export-unpack
CGO_ENABLED=0 go build -o charter-verify ./cmd/charter-verify
```

If the authorized package was delivered in Charter's JSON transport format, unpack it into a new private directory. Supply the expected manifest digest (including the `sha256:` prefix) from a separately authenticated case channel, not from the package being checked.

```bash
./charter-export-unpack -out ./case-export \
  -profile charter-s3-compliance-v1 -manifest-sha256 "$TRUSTED_DIGEST" \
  < ./charter-export.json

./charter-verify -bundle ./case-export \
  -profile charter-s3-compliance-v1 -manifest-sha256 "$TRUSTED_DIGEST"
```

Exit 0 means complete relative to the authenticated selection; exit 2 means authenticated evidence with explicit gaps, **not** complete success. Integrity failures, unsupported profiles and operational errors have distinct exits. For transport, custody, safe copying and the full verification contract, see the [reviewer handoff](docs/export-review-handoff.md) and [verifier profiles](docs/verifier-profiles.md).

## Roadmap

The governance-first foundation is established. Future decisions include the end-user workspace/client architecture (thin web or an evaluated reusable client), live enterprise identity and document integrations, approved real model endpoints, operational scaling, deployment hardening and release/distribution.

[Optional C10 ZCode evaluation](https://github.com/Zutfen-LLC/charter/issues/10) is a separate post-pilot decision, not an unfinished technical pilot gate. No fork or vendor binary is required by the current implementation.

## Documentation

| Area | Reference |
| --- | --- |
| Architecture and contracts | [ADR 0001](docs/adr/0001-governance-and-evidence-contracts.md), [role matrix](docs/contracts/role-matrix.md), [state transitions](docs/contracts/state-machines.md), [versioning](docs/contracts/versioning.md) |
| Runtime and development | [Local development](docs/local-development.md), [runtime credential protection](docs/runtime-protection.md), [ownership fence](docs/fence-ownership.md) |
| Governance and context | [Identity and access](docs/identity-and-access.md), [model routing and budgets](docs/model-routing-and-budget.md), [SharePoint context](docs/sharepoint-context.md) |
| Preservation | [Evidence capture](docs/evidence-capture.md), [retained evidence profile](docs/retention-candidate.md), [native storage qualification](docs/retention-qualification.md), [hold and retention lifecycle](docs/hold-retention-lifecycle.md) |
| Export and verification | [Reviewer handoff](docs/export-review-handoff.md), [verifier profiles](docs/verifier-profiles.md) |
| Pilot and qualification | [Pilot design](docs/pilot.md), [reproduction](docs/c09-pilot-reproduction.md), [frozen matrix](docs/c09-qualification-matrix-v1.tsv), [qualification protocol](docs/c09-qualification-protocol-v1.md) |

Some milestone documents retain the original slice's implementation status; read them with the later milestones and current qualification record. Track future work in the [issue backlog](https://github.com/Zutfen-LLC/charter/issues).

## Development, security and licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for project workflow and synthetic-fixture requirements. Keep customer records, actual case details, credentials, private endpoints and non-synthetic evidence out of this public repository, its issues and CI artifacts. Do not report suspected vulnerabilities or exposed credentials in public issues.

Charter is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for project attribution. The license permits use, modification and redistribution, including commercial use, subject to its terms. Third-party components retain their own licenses and notices. The Apache License does not grant general rights to use project names or trademarks. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution provenance and distribution requirements.
