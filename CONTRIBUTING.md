# Working on Charter

## Propose and review changes

Use the issue number to scope each change. Branch from current `main` and open a focused pull request with the issue, tests run and results, and any limitations. Use synthetic fixtures so another contributor can reproduce the work without a cloud account or credentials.

The repository maintainer ([`ezutfen`](https://github.com/ezutfen)) owns review and decides whether to accept and merge a contribution. Others can review and recommend changes; a review recommendation or green CI is not acceptance. Leave the PR open for the maintainer when the issue requires a review stop. Accepting a contribution is separate from approving a release; see [release readiness](docs/release-readiness.md).

If a migration needs operator steps on an existing database (new roles, grants or required configuration), register it and document the order as described in [UPGRADING.md](UPGRADING.md#adding-a-migration-that-needs-operator-steps); `charter migrate` then enforces the order.

For changes to identity, routing, retention, or export, state the trust boundaries and include a negative-path test. Keep credentials, private endpoints, actual client or matter information, and non-synthetic evidence out of commits, issues, and CI artifacts. Report suspected vulnerabilities privately as described in [the security policy](SECURITY.md). Do not post credentials or vulnerability details in public.

## Document sources and verification

- For claims about existing behavior, link to the implementing code and enforcing test, preferably at a commit SHA for revision-specific claims. Link to the authoritative upstream source for external facts. An issue or ADR can show intent, but is not evidence that the behavior shipped or was tested.
- For an observed result, record the tested commit SHA, command or workflow run, environment or profile, outcome and limitations. Label work that was not exercised as planned or unverified, rather than implying it passed. Link historical results to their original evidence; do not present a synthetic pilot as production or release qualification.
- Credit third-party text, diagrams, examples and other assets. Record their source revision or version, applicable license, attribution and any modifications in the PR. Keep sensitive evidence private; cite only a public-safe summary when one is available.

## Licensing and contribution provenance

Charter is licensed under the [Apache License, Version 2.0](LICENSE), with project attribution in [NOTICE](NOTICE). Contributions intentionally submitted for inclusion are governed by Section 5 of the Apache License. Submit only work you have the right to contribute under these terms, including any required employer or other copyright-holder permission. Identify incorporated third-party material, its source and applicable licenses in the pull request. Preserve existing copyright, attribution and license notices; do not relicense third-party material merely by placing it in this repository.

Use `SPDX-License-Identifier: Apache-2.0` for new original source files where the file format supports an appropriate comment, without removing existing notices or changing required file-format directives. This is a source-marking convention, not an additional restriction on the Apache License.

Before distributing binaries or containers, inventory the actual components and versions included in the distribution and provide their required licenses and notices, including those for transitive dependencies, tooling and bundled assets as applicable. The project license does not replace those obligations.

Do not copy ZCode sources, binaries or bundled assets into this repository until the upstream and distribution review is complete. The upstream license does not establish that all of its dependencies, remote components or bundled assets can be redistributed under the same terms.
