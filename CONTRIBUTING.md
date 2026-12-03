# Working on Charter

Use the issue number to scope each change. Put new behavior on a branch and open a focused pull request with the issue, tests run and results, and any limitations. Use synthetic fixtures so another contributor can reproduce the work without a cloud account or credentials.

For changes to identity, routing, retention, or export, state the trust boundaries and include a negative-path test. Keep credentials, private endpoints, actual client or matter information, and non-synthetic evidence out of commits, issues, and CI artifacts. Report suspected vulnerabilities privately as described in [the security policy](SECURITY.md). Do not post credentials or vulnerability details in public.

## Licensing and contribution provenance

Charter is licensed under the [Apache License, Version 2.0](LICENSE), with project attribution in [NOTICE](NOTICE). Contributions intentionally submitted for inclusion are governed by Section 5 of the Apache License. Submit only work you have the right to contribute under these terms, including any required employer or other copyright-holder permission. Identify incorporated third-party material, its source and applicable licenses in the pull request. Preserve existing copyright, attribution and license notices; do not relicense third-party material merely by placing it in this repository.

Use `SPDX-License-Identifier: Apache-2.0` for new original source files where the file format supports an appropriate comment, without removing existing notices or changing required file-format directives. This is a source-marking convention, not an additional restriction on the Apache License.

Before distributing binaries or containers, inventory the actual components and versions included in the distribution and provide their required licenses and notices, including those for transitive dependencies, tooling and bundled assets as applicable. The project license does not replace those obligations.

Do not copy ZCode sources, binaries or bundled assets into this repository until the upstream and distribution review is complete. The upstream license does not establish that all of its dependencies, remote components or bundled assets can be redistributed under the same terms.
