# Release readiness

Charter has no supported distribution or automated release pipeline. Builds from source and qualification receipts are not project releases. The repository maintainer ([`ezutfen`](https://github.com/ezutfen)) owns the release decision. Only the maintainer, or an operator explicitly authorized by the maintainer for that candidate, may create a release tag or publish release artifacts. No tag or publication is authorized by a PR merge, green CI, or this guide. Approval of a distribution candidate requires independent review and an explicit maintainer decision under [PP16 (#39)](https://github.com/Zutfen-LLC/charter/issues/39).

## Checks available today

Record evidence against the exact candidate revision and state what each check covers:

| Check | What it establishes |
| --- | --- |
| [Ordinary CI](../.github/workflows/ci.yml) on PRs and `main` pushes | Go formatting, vet (ordinary and retention-tagged), compile-only coverage for the tagged Charter command, pinned Staticcheck, uncached Go tests against a disposable PostgreSQL 16 service, and Python contract fixtures. The [Go test census](../scripts/ci-postgres-required.txt) is mandatory; the [report checker](../scripts/ci-go-report.py) fails on missing required cases or unexpected runtime skips. This is not a native retention run or a test of a packaged release. |
| [Targeted PP06 native qualification](../.github/workflows/pp06-native.yml) | Separate scheduled or manual `main` lane for the native probe and disconnected verifier. Its receipt identifies the source and build profile. It is not the full C09 or PP09 campaign and does not qualify a distribution. |
| [Go dependency scan](../.github/workflows/dependency-scan.yml) | Separate scheduled or manual `main` source scan. Review the database revision, scope and verdict under the [scan runbook](pp07-dependency-automation.md); a successful job can still have advisory findings requiring triage. No binary or image audit is performed. |

## PP16 handoff: work not yet qualified

[PP16](https://github.com/Zutfen-LLC/charter/issues/39) owns this work after its prerequisites are accepted, including applicable [release-tier verification (#29)](https://github.com/Zutfen-LLC/charter/issues/29). Before any publication:

1. Inventory the actual candidate source, binaries, resolved dependencies, images and bundled assets. Review component rights and provenance; include required license texts, attribution and NOTICE material. The repository's [source license and contribution policy](../CONTRIBUTING.md#licensing-and-contribution-provenance) do not establish redistribution clearance for a package.
2. Qualify a reproducible build with pinned inputs and recorded toolchain, build settings and exact source revision. Produce an artifact-specific SBOM, checksums and a provenance attestation. Establish signing and independent verification for the artifacts and manifest, including image digests and signatures if images are distributed.
3. Define supported versions and platforms, update and security-maintenance responsibilities, release notes, and upgrade, cutover and rollback constraints. Independently exercise clean install, supported upgrade with holds and open claims, restore and urgent update on disposable infrastructure. Verify migration and historical [verifier profile](verifier-profiles.md) compatibility, evidence preservation and no unintended redispatch. Record dependency checks, capacity and alerting results.
4. Record the independent approval and maintainer decision against the exact artifacts and digests, including residual limitations, before authorizing a tag or publication.

Until then, do not claim that a distribution is supported, audited, signed, secure, or qualified for production. Keep historical synthetic qualification evidence tied to its original scope.