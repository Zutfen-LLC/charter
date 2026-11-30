# PP09 publication record — BLOCKED

> Historical publication record. See the [successor adjudication](integrity-adjudication.md) for the independent dispositions and approved integrity scope; no production approval has been given. The original publication record is retained below.

This draft publishes the investigation for maintainer review. It is not an approval, a new architecture trial, a production change or a capacity promotion. No additional native run or model review was performed for publication.

## Review is outstanding

The original investigation attempted four review lanes (preservation, recovery, lifecycle and scalability) using an unapproved local 4B model. The first attempt produced no review output or per-lane exit receipts; its wrapper failed when it tried to read the missing receipts. The shorter-prompt retry was stopped: all four lanes exited 143, three left only incomplete fragments, and one left no output. The wrapper's successful exit is not a review success. Neither attempt provides valid independent review evidence. No reviewer was invoked for publication; selection and the review channel are reserved to the maintainer.

## Validation and custody

An earlier focused Go test invocation failed before running assertions: `-run '^(TestPP09(?!Native))'` uses negative lookahead, which Go's regex engine does not support. The corrected invocation selected the desired tagged tests with explicit alternatives and passed. This was a test selection error, not a storage result. The failed command and error, corrected validation logs, unmodified working drafts, private native stdout/stderr and cleanup receipts, and failed review transcripts remain in private host custody. The repo includes only [sanitized native receipts](raw/), the [evidence and limitations](native.md), the design and acceptance documents, and synthetic tooling. Repository CI is ordinary software validation, not native qualification or design approval.

## Explicit maintainer decisions

1. Select reviewers and the channel. Review the actual counterexample: an unrelated, listed historical admission becomes unreadable while the selected turn, catalog proof and even the listing remain unchanged. Decide whether a storage-enforced, synchronous proof can preserve the existing refusal under an explicitly defined trust and fault model. If no equivalent proof is available, keep the design blocked. This draft does not narrow the refusal boundary.
2. If pursuing that direction, separately approve the backend trust roots, mutation/restore boundaries, how closure and current integrity are proved, and who can activate or recover a generation without rollback. Neither a signature nor clean-key conditional creation is sufficient.
3. Separately approve any cross-format identity, tombstone retention/reuse, hold and rollback policy changes. Only after an approved direction may the proposed acceptance mapping and Stage A/B budgets be qualified; no existing gate is waived.
