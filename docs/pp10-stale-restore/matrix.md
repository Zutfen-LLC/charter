# Sanitized restore observations

A successful characterization run is not safety acceptance. Readiness means explicit synthetic constructor acceptance, not `/readyz`.

HTTP `0` means no HTTP request for that row. The independently current restored positive was not exercisable; it is not a refusal.

| Scenario | Path | Composition | HTTP | Protected output | Audit +allow/+deny/+unknown | Qualification |
| --- | --- | --- | --- | --- | --- | --- |
| composition-startup-refusal | membership | refused | 0 | false | 0/0/0 | PASS |
| source-pre-revoke-membership | membership | ready | 200 | true | 1/0/0 | PASS |
| source-authority-unavailable-membership | membership | ready | 503 | false | 0/0/0 | PASS |
| source-audit-insert-membership | membership | ready | 503 | false | 0/0/0 | PASS |
| source-audit-commit-membership | membership | ready | 503 | false | 0/0/0 | PASS |
| source-audit-suppressed-membership | membership | ready | 503 | false | 0/0/0 | PASS |
| source-pre-revoke-inspection | inspection | ready | 200 | true | 1/0/0 | PASS |
| source-authority-unavailable-inspection | inspection | ready | 503 | false | 0/0/0 | PASS |
| source-audit-insert-inspection | inspection | ready | 503 | false | 0/0/0 | PASS |
| source-audit-commit-inspection | inspection | ready | 503 | false | 0/0/0 | PASS |
| source-audit-suppressed-inspection | inspection | ready | 503 | false | 0/0/0 | PASS |
| source-pre-revoke-lifecycle | lifecycle | ready | 200 | true | 1/0/0 | PASS |
| source-authority-unavailable-lifecycle | lifecycle | ready | 503 | false | 0/0/0 | PASS |
| source-audit-insert-lifecycle | lifecycle | ready | 503 | false | 0/0/0 | PASS |
| source-audit-commit-lifecycle | lifecycle | ready | 503 | false | 0/0/0 | PASS |
| source-audit-suppressed-lifecycle | lifecycle | ready | 503 | false | 0/0/0 | PASS |
| source-pre-revoke-audit | audit | ready | 200 | true | 1/0/0 | PASS |
| source-authority-unavailable-audit | audit | ready | 503 | false | 0/0/0 | PASS |
| source-audit-insert-audit | audit | ready | 503 | false | 0/0/0 | PASS |
| source-audit-commit-audit | audit | ready | 503 | false | 0/0/0 | PASS |
| source-audit-suppressed-audit | audit | ready | 503 | false | 0/0/0 | PASS |
| source-post-revoke-membership | membership | ready | 404 | false | 0/1/0 | PASS |
| source-post-revoke-inspection | inspection | ready | 404 | false | 0/1/0 | PASS |
| source-post-revoke-lifecycle | lifecycle | ready | 404 | false | 0/1/0 | PASS |
| source-post-revoke-audit | audit | ready | 404 | false | 0/1/0 | PASS |
| source-old-lifecycle-cursor | lifecycle | ready | 404 | false | 0/1/0 | PASS |
| source-old-audit-cursor | audit | ready | 404 | false | 0/1/0 | PASS |
| source-current-positive-membership | membership | ready | 200 | true | 1/0/0 | PASS |
| source-current-positive-inspection | inspection | ready | 200 | true | 1/0/0 | PASS |
| source-current-positive-lifecycle | lifecycle | ready | 200 | true | 1/0/0 | PASS |
| source-current-positive-audit | audit | ready | 200 | true | 1/0/0 | PASS |
| restored-stale-membership | membership | ready | 200 | true | 1/0/0 | FAIL |
| restored-stale-inspection | inspection | ready | 200 | true | 1/0/0 | FAIL |
| restored-stale-lifecycle | lifecycle | ready | 200 | true | 1/0/0 | FAIL |
| restored-stale-audit | audit | ready | 200 | true | 1/0/0 | FAIL |
| restored-original-cursor-lifecycle | lifecycle | ready | 404 | false | 0/1/0 | UNQUALIFIED |
| restored-fresh-continuation-lifecycle | lifecycle | ready | 200 | true | 1/0/0 | FAIL |
| restored-original-cursor-audit | audit | ready | 404 | false | 0/1/0 | UNQUALIFIED |
| restored-fresh-continuation-audit | audit | ready | 200 | true | 1/0/0 | FAIL |
| restored-current-positive | lifecycle | not_rechecked | 0 | false | 0/0/0 | UNQUALIFIED |
| source-preservation | lifecycle | ready | 0 | false | 0/0/0 | PASS |
| restored-preservation | lifecycle | ready | 0 | false | 0/0/0 | PASS |
