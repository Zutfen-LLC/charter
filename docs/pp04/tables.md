### fake: marginal cost of one completed turn vs. tenant history

| history (turns) | p50 ms | p95 ms | namespace scans | list calls | refs listed | GET+retention reads | PUTs | PUT bytes |
|---|---|---|---|---|---|---|---|---|
| 2 | 92 | 110 | nan | 48 | 1017 | 330 | 27 | 35765 |
| 8 | 103 | 114 | nan | 48 | 2911 | 400 | 27 | 35379 |
| 15 | 145 | 168 | nan | 48 | 5746 | 505 | 27 | 35380 |
| 25 | 182 | 221 | nan | 48 | 9526 | 645 | 27 | 35380 |
| 35 | 242 | 289 | nan | 48 | 13306 | 785 | 27 | 35388 |
| 45 | 280 | 299 | nan | 48 | 17086 | 925 | 27 | 35408 |
| 55 | 341 | 430 | nan | 48 | 20866 | 1065 | 27 | 35408 |
| 65 | 395 | 505 | nan | 48 | 24646 | 1205 | 27 | 35408 |
| 75 | 461 | 519 | nan | 48 | 28426 | 1345 | 27 | 35408 |
| 85 | 615 | 732 | nan | 48 | 32206 | 1485 | 27 | 35408 |
| 95 | 563 | 825 | nan | 48 | 35986 | 1625 | 27 | 35409 |
| 115 | 663 | 758 | nan | 48 | 43546 | 1905 | 27 | 35410 |
| 145 | 825 | 925 | nan | 48 | 54886 | 2325 | 27 | 35410 |
| 175 | 927 | 1060 | nan | 48 | 66226 | 2745 | 27 | 35410 |
| 205 | 1196 | 1316 | nan | 48 | 77566 | 3165 | 27 | 35410 |
| 235 | 1367 | 2544 | nan | 48 | 88906 | 3585 | 27 | 35410 |
| 265 | 1579 | 1745 | nan | 48 | 100246 | 4005 | 27 | 35410 |
| 290 | 1620 | 1793 | nan | 48 | 109696 | 4355 | 27 | 35410 |
| 350 | 2090 | 2401 | nan | 48 | 132376 | 5195 | 27 | 35418 |
| 450 | 2647 | 3059 | nan | 48 | 170176 | 6595 | 27 | 35438 |
| 550 | 3443 | 3951 | nan | 48 | 207976 | 7995 | 27 | 35438 |
| 650 | 4448 | 5594 | nan | 48 | 245776 | 9395 | 27 | 35438 |
| 750 | 5240 | 6071 | nan | 48 | 283576 | 10795 | 27 | 35438 |
| 850 | 6088 | 7288 | nan | 48 | 321376 | 12195 | 27 | 35438 |
| 950 | 6885 | 7901 | nan | 48 | 359176 | 13595 | 27 | 35439 |

**fake replay_identical**: N=10: p50 26 ms, reads 120, lists 4, refs 817; N=100: p50 125 ms, reads 390, lists 4, refs 8107; N=300: p50 371 ms, reads 990, lists 4, refs 24307; N=1000: p50 1510 ms, reads 3090, lists 4, refs 81007

**fake load_turn**: N=10: p50 7 ms, reads 39, lists 1, refs 272; N=100: p50 39 ms, reads 129, lists 1, refs 2702; N=300: p50 117 ms, reads 329, lists 1, refs 8102; N=1000: p50 508 ms, reads 1029, lists 1, refs 27002

**fake verify_turn**: N=10: p50 16 ms, reads 78, lists 2, refs 544; N=100: p50 81 ms, reads 258, lists 2, refs 5404; N=300: p50 231 ms, reads 658, lists 2, refs 16204; N=1000: p50 1252 ms, reads 2058, lists 2, refs 54004

**fake export_load_objects**: N=10: p50 15 ms, reads 78, lists 2, refs 544; N=100: p50 92 ms, reads 258, lists 2, refs 5404; N=300: p50 239 ms, reads 658, lists 2, refs 16204; N=1000: p50 1086 ms, reads 2058, lists 2, refs 54004

**fake inventory_tenant**: N=10: p50 4 ms, reads 20, lists 1, refs 272; N=100: p50 47 ms, reads 200, lists 1, refs 2702; N=300: p50 114 ms, reads 600, lists 1, refs 8102; N=1000: p50 493 ms, reads 2000, lists 1, refs 27002

**fake turn_version_refs_strict**: N=10: p50 7 ms, reads 39, lists 1, refs 272; N=100: p50 43 ms, reads 129, lists 1, refs 2702; N=300: p50 119 ms, reads 329, lists 1, refs 8102; N=1000: p50 467 ms, reads 1029, lists 1, refs 27002

**fake turn_disposal_refs**: N=10: p50 7 ms, reads 22, lists 1, refs 272; N=100: p50 42 ms, reads 112, lists 1, refs 2702; N=300: p50 119 ms, reads 312, lists 1, refs 8102; N=1000: p50 473 ms, reads 1012, lists 1, refs 27002

**fake turn_namespace_refs**: N=10: p50 6 ms, reads 21, lists 1, refs 272; N=100: p50 46 ms, reads 111, lists 1, refs 2702; N=300: p50 115 ms, reads 311, lists 1, refs 8102; N=1000: p50 483 ms, reads 1011, lists 1, refs 27002

**fake startup_recovery**: N=10: p50 48 ms, reads 290, lists 1, refs 272; N=100: p50 683 ms, reads 2900, lists 1, refs 2702; N=300: p50 1540 ms, reads 8700, lists 1, refs 8102; N=1000: p50 5625 ms, reads 29000, lists 1, refs 27002

**fake hold_place_matter**: N=10: p50 92 ms, reads 130, lists 6, refs 1632; N=100: p50 2605 ms, reads 5800, lists 51, refs 137802; N=300: p50 19148 ms, reads 47400, lists 151, refs 1223402

**fake hold_release_matter**: N=10: p50 22 ms, reads 20, lists 1, refs 272; N=100: p50 126 ms, reads 200, lists 1, refs 2702; N=300: p50 316 ms, reads 600, lists 1, refs 8102

### native: marginal cost of one completed turn vs. tenant history

| history (turns) | p50 ms | p95 ms | namespace scans | list calls | refs listed | GET+retention reads | PUTs | PUT bytes |
|---|---|---|---|---|---|---|---|---|
| 2 | 1046 | 1308 | nan | 48 | 1017 | 330 | 27 | 37350 |
| 8 | 1501 | 1779 | nan | 48 | 2911 | 400 | 27 | 36940 |
| 15 | 2748 | 3206 | nan | 48 | 5746 | 505 | 27 | 36941 |
| 25 | 3186 | 3616 | nan | 48 | 9526 | 645 | 27 | 36941 |
| 35 | 4719 | 5735 | nan | 48 | 13306 | 785 | 27 | 36941 |
| 45 | 5601 | 6197 | nan | 48 | 17086 | 925 | 27 | 36941 |
| 55 | 6457 | 7099 | nan | 48 | 20866 | 1065 | 27 | 36941 |
| 65 | 6922 | 7449 | nan | 48 | 24646 | 1205 | 27 | 36941 |
| 75 | 7972 | 10033 | nan | 48 | 28426 | 1345 | 27 | 36941 |
| 85 | 9190 | 9652 | nan | 48 | 32206 | 1485 | 27 | 36941 |
| 95 | 9961 | 10842 | nan | 48 | 35986 | 1625 | 27 | 36941 |

**native replay_identical**: N=10: p50 401 ms, reads 120, lists 4, refs 817; N=100: p50 2460 ms, reads 390, lists 4, refs 8107

**native load_turn**: N=10: p50 145 ms, reads 39, lists 1, refs 272; N=100: p50 822 ms, reads 129, lists 1, refs 2702

**native verify_turn**: N=10: p50 307 ms, reads 78, lists 2, refs 544; N=100: p50 1478 ms, reads 258, lists 2, refs 5404

**native export_load_objects**: N=10: p50 320 ms, reads 78, lists 2, refs 544; N=100: p50 1312 ms, reads 258, lists 2, refs 5404

**native inventory_tenant**: N=10: p50 94 ms, reads 20, lists 1, refs 272; N=100: p50 791 ms, reads 200, lists 1, refs 2702

**native turn_version_refs_strict**: N=10: p50 125 ms, reads 39, lists 1, refs 272; N=100: p50 689 ms, reads 129, lists 1, refs 2702

**native turn_disposal_refs**: N=10: p50 89 ms, reads 22, lists 1, refs 272; N=100: p50 674 ms, reads 112, lists 1, refs 2702

**native turn_namespace_refs**: N=10: p50 98 ms, reads 21, lists 1, refs 272; N=100: p50 686 ms, reads 111, lists 1, refs 2702

**native startup_recovery**: N=10: p50 660 ms, reads 290, lists 1, refs 272; N=100: p50 5002 ms, reads 1851, lists 1, refs 2702

**native hold_place_matter**: N=10: p50 1130 ms, reads 130, lists 6, refs 1632; N=100: p50 38673 ms, reads 5800, lists 51, refs 137802

**native hold_release_matter**: N=10: p50 496 ms, reads 20, lists 1, refs 272; N=100: p50 4649 ms, reads 200, lists 1, refs 2702

### native listing ceiling run

- {"scenario": "ceiling_fill", "tenant_refs": 5000, "fill_s": 7.2, "list_ms": 764.2, "list_err": "<nil>"}
- {"scenario": "ceiling_load_turn", "tenant_refs": 5000, "p50_ms": 957.3, "errors": 0}
- {"scenario": "ceiling_new_turn", "tenant_refs": 5000, "p50_ms": 12639.4, "errors": 0}
- {"scenario": "ceiling_startup_recovery", "p50_ms": 1410.5, "errors": 0}
- {"scenario": "ceiling_fill", "tenant_refs": 25000, "fill_s": 25.3, "list_ms": 3229.6, "list_err": "<nil>"}
- {"scenario": "ceiling_load_turn", "tenant_refs": 25000, "p50_ms": 3321.0, "errors": 0}
- {"scenario": "ceiling_new_turn", "tenant_refs": 25000, "p50_ms": 53726.9, "errors": 1, "first_error": "evidence: required evidence write failed; nothing was released: release record: s3 transport: transport or service failure"}
- {"scenario": "ceiling_startup_recovery", "p50_ms": 5000.7, "errors": 1, "first_error": "retained recovery: storage_unknown (7d41c12c-f9ce-4809-b944-190d412d89c4/48c734f0-b4fe-46b8-a2b5-dec41f319629)\nretained recovery: storage_unknown (7d41c12c-f9ce-4809-b944-190d412d89c4/550b76d4-709a-48c7-8689-61ad25e8e154)\nretained recovery: storage_unknown (7d41c12c-f9ce-4809-b944-190d412d89c4/73184782-4cd5-4100-b2e1-3dad22396528)\nretained recovery: storage_unknown (7d41c12c-f9ce-4809-b944-190d412d89c4/917707a8-9e69-4d1a-8d53-875fb6ad59ad)\nretained recovery: storage_unknown (7d41c12c-f9ce-4809-b944-190d412d89c4/db143537-0bad-470f-bc82-1984bad7262b)\nretained recovery: storage_unknown (93a120d7-588f-4bad-94d9-daf119fe4b88/3ce92b4c-2457-472d-aba4-48377d7fc210)\nretained recovery: storage_unknown (93a120d7-588f-4bad-94d9-daf119fe4b88/418acfcf-ff18-4c53-958b-dc697fb92cb9)\nretained recovery: storage_unknown (93a120d7-588f-4bad-94d9-daf119fe4b88/680b7a36-2240-48d8-8559-7d571d77a532)\nretained recovery: storage_unknown (93a120d7-588f-4bad-94d9-daf119fe4b88/b5c7bcff-6e7f-4a60-bff0-8292905ae1de)"}
- {"scenario": "ceiling_fill", "tenant_refs": 60000, "fill_s": 38.4, "list_ms": 9542.8, "list_err": "<nil>"}
- {"scenario": "ceiling_load_turn", "tenant_refs": 60000, "p50_ms": 9519.5, "errors": 0}
- {"scenario": "ceiling_new_turn", "tenant_refs": 60000, "p50_ms": 10038.3, "errors": 1, "first_error": "evidence: required evidence write failed; nothing was released: evidence_write_failed: s3 transport: transport or service failure"}
- {"scenario": "ceiling_startup_recovery", "p50_ms": 5000.8, "errors": 1, "first_error": "retained recovery: storage_unknown (deployment inventory)"}
- {"scenario": "ceiling_fill", "tenant_refs": 99000, "fill_s": 57.0, "list_ms": 22677.2, "list_err": "<nil>"}
- {"scenario": "ceiling_load_turn", "tenant_refs": 99000, "p50_ms": 21880.6, "errors": 0}
- {"scenario": "ceiling_new_turn", "tenant_refs": 99000, "p50_ms": 10048.6, "errors": 1, "first_error": "evidence: required evidence write failed; nothing was released: evidence_write_failed: s3 transport: transport or service failure"}
- {"scenario": "ceiling_startup_recovery", "p50_ms": 5001.1, "errors": 1, "first_error": "retained recovery: storage_unknown (deployment inventory)"}
- {"scenario": "ceiling_crossed_listing", "tenant_refs_listed_ok": 0, "list_ms": 18058.0, "list_err": "s3 transport: listing limit exceeded"}
- {"scenario": "ceiling_crossed_behavior", "new_turn_err": "evidence: required evidence write failed; nothing was released: evidence_write_failed: s3 transport: transport or service failure", "new_turn_output_bytes": 0, "model_calls": 0, "load_err": "s3 transport: listing limit exceeded", "inventory_err": "s3 transport: listing limit exceeded", "recover_n": 0, "recover_err": "retained recovery: storage_unknown (deployment inventory)", "other_tenant_ok": true}

### fake concurrency (fake-concurrency.jsonl)

| scenario | clients | tenants | history after | turns | turns/s | p50 ms | p95 ms | errors | avg PG lock waiters |
|---|---|---|---|---|---|---|---|---|---|
| concurrent_same_tenant | 1 | 1 | 108 | 8 | 1.64 | 611 | 659 | 0 | 0 |
| concurrent_same_tenant | 4 | 1 | 140 | 32 | 1.40 | 2874 | 3102 | 0 | 1.862533692722372 |
| concurrent_same_tenant | 16 | 1 | 268 | 128 | 0.83 | 19090 | 23935 | 0 | 1.7569060773480663 |
| concurrent_independent_tenants | 1 | 16 | 18 | 8 | 5.24 | 199 | 237 | 0 | 0 |
| concurrent_independent_tenants | 4 | 16 | 26 | 32 | 5.52 | 691 | 949 | 0 | 0 |
| concurrent_independent_tenants | 16 | 16 | 34 | 128 | 5.66 | 2799 | 3553 | 0 | 0 |
| concurrent_readers_verify | 1 |  | 268 |  | 4.31 | 220 | 301 |  |  |
| concurrent_readers_verify | 4 |  | 268 |  | 4.01 | 956 | 1336 |  |  |
| concurrent_readers_verify | 16 |  | 268 |  | 4.40 | 3555 | 4366 |  |  |

### fake concurrency (fake-concurrency-h50.jsonl)

| scenario | clients | tenants | history after | turns | turns/s | p50 ms | p95 ms | errors | avg PG lock waiters |
|---|---|---|---|---|---|---|---|---|---|
| concurrent_same_tenant | 1 | 1 | 58 | 8 | 2.21 | 462 | 516 | 0 | 0 |
| concurrent_same_tenant | 4 | 1 | 90 | 32 | 1.81 | 2155 | 2438 | 0 | 1.8857938718662952 |
| concurrent_same_tenant | 16 | 1 | 218 | 128 | 0.95 | 16559 | 22254 | 0 | 1.8222222222222222 |
| concurrent_independent_tenants | 1 | 16 | 18 | 8 | 5.24 | 197 | 218 | 0 | 0 |
| concurrent_independent_tenants | 4 | 16 | 26 | 32 | 5.71 | 700 | 797 | 0 | 0 |
| concurrent_independent_tenants | 16 | 16 | 34 | 128 | 5.01 | 3208 | 3466 | 0 | 0 |
| concurrent_readers_verify | 1 |  | 218 |  | 5.54 | 184 | 200 |  |  |
| concurrent_readers_verify | 4 |  | 218 |  | 5.54 | 690 | 910 |  |  |
| concurrent_readers_verify | 16 |  | 218 |  | 5.06 | 3040 | 3924 |  |  |

### native concurrency (native-concurrency-h50.jsonl)

| scenario | clients | tenants | history after | turns | turns/s | p50 ms | p95 ms | errors | avg PG lock waiters |
|---|---|---|---|---|---|---|---|---|---|
| concurrent_same_tenant | 1 | 1 | 54 | 4 | 0.14 | 7517 | 8331 | 0 | 0 |
| concurrent_same_tenant | 4 | 1 | 70 | 16 | 0.11 | 37054 | 41635 | 0 | 1.8600431965442765 |
| concurrent_same_tenant | 16 | 1 | 74 | 64 | 0.59 | 12781 | 30101 | 60 | 1.1168364289994008 |
| concurrent_independent_tenants | 1 | 16 | 14 | 4 | 0.36 | 2953 | 3246 | 0 | 0 |
| concurrent_independent_tenants | 4 | 16 | 18 | 16 | 0.39 | 10719 | 12760 | 0 | 0 |
| concurrent_independent_tenants | 16 | 16 | 22 | 64 | 0.43 | 37795 | 39800 | 0 | 0 |
| concurrent_readers_verify | 1 |  | 74 |  | 0.45 | 2415 | 2561 |  |  |
| concurrent_readers_verify | 4 |  | 74 |  | 1.39 | 2861 | 3194 |  |  |
| concurrent_readers_verify | 16 |  | 74 |  | 2.02 | 8044 | 8276 |  |  |

### fake-disposition.jsonl

- {"scenario": "disp_hold_place", "history_turns": 30, "p50_ms": 469.2, "p95_ms": 469.2, "errors": 0} per_op={"list_calls": 16, "list_refs": 13056, "other_calls": 900, "put_bytes": 0, "puts": 0, "read_bytes": 1384960, "reads": 690}
- {"scenario": "disp_sweep", "history_turns": 30, "p50_ms": 82.4, "p95_ms": 82.4, "errors": 0} per_op={"list_calls": 31, "list_refs": 1146, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 157115, "reads": 120}
- {"scenario": "disp_sweep_marked"}
- {"scenario": "disp_purge_unheld_turns", "history_turns": 30, "p50_ms": 345.7, "p95_ms": 581.0, "disposed": 15, "versions_before": 816, "versions_after": 408}
- {"scenario": "disp_hold_place", "history_turns": 60, "p50_ms": 819.5, "p95_ms": 819.5, "errors": 0} per_op={"list_calls": 31, "list_refs": 50406, "other_calls": 1800, "put_bytes": 0, "puts": 0, "read_bytes": 4651828, "reads": 2280}
- {"scenario": "disp_sweep", "history_turns": 60, "p50_ms": 138.1, "p95_ms": 138.1, "errors": 0} per_op={"list_calls": 61, "list_refs": 2286, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 314349, "reads": 240}
- {"scenario": "disp_sweep_marked"}
- {"scenario": "disp_purge_unheld_turns", "history_turns": 60, "p50_ms": 967.9, "p95_ms": 1384.1, "disposed": 30, "versions_before": 1626, "versions_after": 813}
- {"scenario": "disp_hold_place", "history_turns": 120, "p50_ms": 6804.5, "p95_ms": 6804.5, "errors": 0} per_op={"list_calls": 61, "list_refs": 198006, "other_calls": 3600, "put_bytes": 0, "puts": 0, "read_bytes": 16831939, "reads": 8160}
- {"scenario": "disp_sweep", "history_turns": 120, "p50_ms": 430.8, "p95_ms": 430.8, "errors": 0} per_op={"list_calls": 121, "list_refs": 4566, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 628890, "reads": 480}
- {"scenario": "disp_sweep_marked"}
- {"scenario": "disp_purge_unheld_turns", "history_turns": 120, "p50_ms": 3113.1, "p95_ms": 10637.0, "disposed": 60, "versions_before": 3246, "versions_after": 1623}

### fake-holdrace.jsonl

- {"scenario": "hold_race_place_vs_admit", "place_ms": 8064, "admissions": 20, "admission_errors": 0, "admission_p50_ms": 1951.9, "versions_checked": 1680, "versions_unprotected_in_matter0_or_unrelated": 0}

### native-holdrace.jsonl

- {"scenario": "hold_race_place_vs_admit", "place_ms": 104016, "admissions": 20, "admission_errors": 0, "admission_p50_ms": 26516.9, "versions_checked": 1680, "versions_unprotected_in_matter0_or_unrelated": 0}

### fake-failclosed.jsonl

- {"scenario": "fault_list_timeout_during_turn", "err": "evidence: required evidence write failed; nothing was released: evidence_write_failed: injected listing timeout", "output_bytes": 0, "model_calls": 0}
- {"scenario": "fault_then_recovery", "recovered_open": 1, "last_event": "turn_interrupted", "load_err": "<nil>", "recover_err": "<nil>"}
- {"scenario": "fault_missing_exact_version", "load_err": "s3 transport: not found", "verify_err": "s3 transport: not found", "recover_err": "retained recovery: missing_material (0957476e-b9c6-4d7c-89f1-42605e26f78d/4702afea-a1fb-4bdf-a8cc-9fb4589b43d9)", "replay_err": "evidence: required evidence write failed; nothing was released: replay: load: s3 transport: not found"}
- {"scenario": "transport_lies_omits_last_slot", "err": "<nil>", "true_events": 12, "returned_events": 11}

### fake-export.jsonl

- {"scenario": "export_snapshot_refs_per_turn", "history_turns": 10, "p50_ms": 9.7, "p95_ms": 9.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 43404.5, "reads": 22}
- {"scenario": "export_readback_exact_per_turn", "history_turns": 10, "p50_ms": 16.8, "p95_ms": 16.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 81409.5, "reads": 51}
- {"scenario": "export_snapshot_refs_per_turn", "history_turns": 100, "p50_ms": 40.3, "p95_ms": 41.0, "errors": 0} per_op={"list_calls": 1, "list_refs": 2702, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 231374, "reads": 112}
- {"scenario": "export_readback_exact_per_turn", "history_turns": 100, "p50_ms": 50.0, "p95_ms": 51.7, "errors": 0} per_op={"list_calls": 1, "list_refs": 2702, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 269394, "reads": 141}
- {"scenario": "export_snapshot_refs_per_turn", "history_turns": 300, "p50_ms": 164.5, "p95_ms": 165.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 8102, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 649174, "reads": 312}
- {"scenario": "export_readback_exact_per_turn", "history_turns": 300, "p50_ms": 172.9, "p95_ms": 243.1, "errors": 0} per_op={"list_calls": 1, "list_refs": 8102, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 687194, "reads": 341}

### native-export.jsonl

- {"scenario": "export_snapshot_refs_per_turn", "history_turns": 10, "p50_ms": 199.9, "p95_ms": 217.3, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 45930, "reads": 22}
- {"scenario": "export_readback_exact_per_turn", "history_turns": 10, "p50_ms": 335.2, "p95_ms": 375.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 85515.5, "reads": 51}
- {"scenario": "export_snapshot_refs_per_turn", "history_turns": 30, "p50_ms": 305.8, "p95_ms": 307.3, "errors": 0} per_op={"list_calls": 1, "list_refs": 812, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 89750, "reads": 42}
- {"scenario": "export_readback_exact_per_turn", "history_turns": 30, "p50_ms": 363.5, "p95_ms": 376.0, "errors": 0} per_op={"list_calls": 1, "list_refs": 812, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 129335.5, "reads": 71}

### fake-moderate-history.jsonl

- {"scenario": "turn_admit_complete", "tenant_history_end": 5, "p50_ms": 102.4, "p95_ms": 122.6} per_op={"list_calls": 52, "list_refs": 1069, "namespace_scans": 14, "other_calls": 0, "put_bytes": 228882.8, "puts": 28.2, "read_bytes": 5269807.4, "reads": 358}
- {"scenario": "turn_admit_complete", "tenant_history_end": 10, "p50_ms": 148.9, "p95_ms": 159.3} per_op={"list_calls": 52, "list_refs": 2971, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189583.4, "puts": 27, "read_bytes": 5416220.6, "reads": 428}
- {"scenario": "replay_identical", "history_turns": 10, "p50_ms": 29.0, "p95_ms": 50.6, "errors": 0} per_op={"list_calls": 4, "list_refs": 829, "namespace_scans": 3, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 1290208.8, "reads": 126}
- {"scenario": "load_turn", "history_turns": 10, "p50_ms": 7.1, "p95_ms": 8.6, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 423606.6, "reads": 41}
- {"scenario": "verify_turn", "history_turns": 10, "p50_ms": 17.0, "p95_ms": 24.3, "errors": 0} per_op={"list_calls": 2, "list_refs": 552, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 847213.2, "reads": 82}
- {"scenario": "export_load_objects", "history_turns": 10, "p50_ms": 18.5, "p95_ms": 23.3, "errors": 0} per_op={"list_calls": 2, "list_refs": 552, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 847208, "reads": 82}
- {"scenario": "inventory_tenant", "history_turns": 10, "p50_ms": 4.8, "p95_ms": 5.4, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 30061, "reads": 20}
- {"scenario": "turn_version_refs_strict", "history_turns": 10, "p50_ms": 10.9, "p95_ms": 12.5, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 423604, "reads": 41}
- {"scenario": "turn_disposal_refs", "history_turns": 10, "p50_ms": 11.4, "p95_ms": 11.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 44518, "reads": 22}
- {"scenario": "turn_namespace_refs", "history_turns": 10, "p50_ms": 10.6, "p95_ms": 11.1, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 42431.7, "reads": 21}
- {"scenario": "startup_recovery", "history_turns": 10, "p50_ms": 79.5, "p95_ms": 79.5, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 4027373, "reads": 310}
- {"scenario": "turn_admit_complete", "tenant_history_end": 20, "p50_ms": 202.5, "p95_ms": 265.1} per_op={"list_calls": 52, "list_refs": 5806, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189584, "puts": 27, "read_bytes": 5635576, "reads": 533}
- {"scenario": "turn_admit_complete", "tenant_history_end": 30, "p50_ms": 246.2, "p95_ms": 257.8} per_op={"list_calls": 52, "list_refs": 9586, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189584, "puts": 27, "read_bytes": 5928036, "reads": 673}
- {"scenario": "turn_admit_complete", "tenant_history_end": 40, "p50_ms": 272.7, "p95_ms": 314.9} per_op={"list_calls": 52, "list_refs": 13366, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189593.2, "puts": 27, "read_bytes": 6220591.6, "reads": 813}
- {"scenario": "turn_admit_complete", "tenant_history_end": 50, "p50_ms": 361.8, "p95_ms": 515.8} per_op={"list_calls": 52, "list_refs": 17146, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189613, "puts": 27, "read_bytes": 6513452, "reads": 953}
- {"scenario": "turn_admit_complete", "tenant_history_end": 60, "p50_ms": 369.7, "p95_ms": 423.6} per_op={"list_calls": 52, "list_refs": 20926, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189613, "puts": 27, "read_bytes": 6806192, "reads": 1093}
- {"scenario": "turn_admit_complete", "tenant_history_end": 70, "p50_ms": 421.2, "p95_ms": 523.9} per_op={"list_calls": 52, "list_refs": 24706, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189613, "puts": 27, "read_bytes": 7098932, "reads": 1233}
- {"scenario": "turn_admit_complete", "tenant_history_end": 80, "p50_ms": 456.0, "p95_ms": 711.8} per_op={"list_calls": 52, "list_refs": 28486, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189613, "puts": 27, "read_bytes": 7391672, "reads": 1373}
- {"scenario": "turn_admit_complete", "tenant_history_end": 90, "p50_ms": 509.7, "p95_ms": 554.1} per_op={"list_calls": 52, "list_refs": 32266, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189613, "puts": 27, "read_bytes": 7684412, "reads": 1513}
- {"scenario": "turn_admit_complete", "tenant_history_end": 100, "p50_ms": 635.0, "p95_ms": 725.5} per_op={"list_calls": 52, "list_refs": 36046, "namespace_scans": 14, "other_calls": 0, "put_bytes": 189613.1, "puts": 27, "read_bytes": 7977153.6, "reads": 1653}
- {"scenario": "replay_identical", "history_turns": 100, "p50_ms": 116.5, "p95_ms": 145.7, "errors": 0} per_op={"list_calls": 4, "list_refs": 8119, "namespace_scans": 3, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 1854654, "reads": 396}
- {"scenario": "load_turn", "history_turns": 100, "p50_ms": 60.1, "p95_ms": 63.2, "errors": 0} per_op={"list_calls": 1, "list_refs": 2706, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 611754.6, "reads": 131}
- {"scenario": "verify_turn", "history_turns": 100, "p50_ms": 115.4, "p95_ms": 118.0, "errors": 0} per_op={"list_calls": 2, "list_refs": 5412, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 1223509.2, "reads": 262}
- {"scenario": "export_load_objects", "history_turns": 100, "p50_ms": 117.8, "p95_ms": 118.3, "errors": 0} per_op={"list_calls": 2, "list_refs": 5412, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 1223500, "reads": 262}
- {"scenario": "inventory_tenant", "history_turns": 100, "p50_ms": 53.5, "p95_ms": 60.7, "errors": 0} per_op={"list_calls": 1, "list_refs": 2706, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 300908, "reads": 200}
- {"scenario": "turn_version_refs_strict", "history_turns": 100, "p50_ms": 58.2, "p95_ms": 64.0, "errors": 0} per_op={"list_calls": 1, "list_refs": 2706, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 611750, "reads": 131}
- {"scenario": "turn_disposal_refs", "history_turns": 100, "p50_ms": 56.9, "p95_ms": 64.0, "errors": 0} per_op={"list_calls": 1, "list_refs": 2706, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 232663, "reads": 112}
- {"scenario": "turn_namespace_refs", "history_turns": 100, "p50_ms": 63.6, "p95_ms": 65.3, "errors": 0} per_op={"list_calls": 1, "list_refs": 2706, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 230576, "reads": 111}
- {"scenario": "startup_recovery", "history_turns": 100, "p50_ms": 801.8, "p95_ms": 801.8, "errors": 0} per_op={"list_calls": 1, "list_refs": 2706, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 40276616, "reads": 3100}

### native-moderate-history.jsonl

- {"scenario": "turn_admit_complete", "tenant_history_end": 5, "p50_ms": 1630.0, "p95_ms": 2045.1} per_op={"list_calls": 52, "list_refs": 1069, "namespace_scans": 14, "other_calls": 0, "put_bytes": 230495.6, "puts": 28.2, "read_bytes": 5288869, "reads": 358}
- {"scenario": "turn_admit_complete", "tenant_history_end": 10, "p50_ms": 1927.5, "p95_ms": 2168.4} per_op={"list_calls": 52, "list_refs": 2971, "namespace_scans": 14, "other_calls": 0, "put_bytes": 191174.2, "puts": 27, "read_bytes": 5441962.2, "reads": 428}
- {"scenario": "replay_identical", "history_turns": 10, "p50_ms": 410.3, "p95_ms": 510.1, "errors": 0} per_op={"list_calls": 4, "list_refs": 829, "namespace_scans": 3, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 1298117.6, "reads": 126}
- {"scenario": "load_turn", "history_turns": 10, "p50_ms": 162.0, "p95_ms": 187.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 426209.4, "reads": 41}
- {"scenario": "verify_turn", "history_turns": 10, "p50_ms": 315.3, "p95_ms": 362.1, "errors": 0} per_op={"list_calls": 2, "list_refs": 552, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 852418.8, "reads": 82}
- {"scenario": "export_load_objects", "history_turns": 10, "p50_ms": 346.7, "p95_ms": 423.5, "errors": 0} per_op={"list_calls": 2, "list_refs": 552, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 852418.7, "reads": 82}
- {"scenario": "inventory_tenant", "history_turns": 10, "p50_ms": 151.0, "p95_ms": 162.2, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 31051, "reads": 20}
- {"scenario": "turn_version_refs_strict", "history_turns": 10, "p50_ms": 161.5, "p95_ms": 163.6, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 426209.3, "reads": 41}
- {"scenario": "turn_disposal_refs", "history_turns": 10, "p50_ms": 101.3, "p95_ms": 105.1, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 47022, "reads": 22}
- {"scenario": "turn_namespace_refs", "history_turns": 10, "p50_ms": 100.3, "p95_ms": 126.2, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 44835, "reads": 21}
- {"scenario": "startup_recovery", "history_turns": 10, "p50_ms": 836.5, "p95_ms": 836.5, "errors": 0} per_op={"list_calls": 1, "list_refs": 276, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 4043391, "reads": 310}

### proto-scoped.jsonl

- {"scenario": "proto_scoped_vs_global", "history_turns": 10, "identical_result": true, "global": {"list_refs": 270, "lists": 1, "reads": 38}, "scoped": {"list_refs": 12, "lists": 2, "reads": 29}}
- {"scenario": "proto_scoped_vs_global", "history_turns": 50, "identical_result": true, "global": {"list_refs": 1350, "lists": 1, "reads": 78}, "scoped": {"list_refs": 12, "lists": 2, "reads": 29}}
- {"scenario": "proto_scoped_vs_global", "history_turns": 100, "identical_result": true, "global": {"list_refs": 2700, "lists": 1, "reads": 128}, "scoped": {"list_refs": 12, "lists": 2, "reads": 29}}
- {"scenario": "proto_hint_failure_nonexistent_key_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_failure_missing_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_failure_wrong_turn_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_failure_foreign_tenant_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_forged_extra_version_agrees_with_global"}

### native-proto-scoped.jsonl

- {"scenario": "proto_scoped_vs_global", "history_turns": 10, "identical_result": true, "global": {"list_refs": 270, "lists": 1, "reads": 38}, "scoped": {"list_refs": 12, "lists": 2, "reads": 29}, "global_ms": 175.4, "scoped_ms": 92.6}
- {"scenario": "proto_scoped_vs_global", "history_turns": 50, "identical_result": true, "global": {"list_refs": 1350, "lists": 1, "reads": 78}, "scoped": {"list_refs": 12, "lists": 2, "reads": 29}, "global_ms": 553.2, "scoped_ms": 71.9}
- {"scenario": "proto_hint_failure_missing_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_failure_wrong_turn_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_failure_foreign_tenant_hint", "err": "<nil>", "fell_back_to_global_scan": true}
- {"scenario": "proto_hint_failure_nonexistent_key_hint", "err": "<nil>", "fell_back_to_global_scan": true}

### fake-scans-n10.jsonl

- {"scenario": "turn_admit_complete", "tenant_history_end": 5, "p50_ms": 193.0, "p95_ms": 215.2} per_op={"list_calls": 48, "list_refs": 1017, "namespace_scans": 14, "other_calls": 0, "put_bytes": 35765.2, "puts": 27.4, "read_bytes": 462829.4, "reads": 330}
- {"scenario": "turn_admit_complete", "tenant_history_end": 10, "p50_ms": 250.2, "p95_ms": 281.8} per_op={"list_calls": 48, "list_refs": 2911, "namespace_scans": 14, "other_calls": 0, "put_bytes": 35378.8, "puts": 27, "read_bytes": 609111.4, "reads": 400}
- {"scenario": "replay_identical", "history_turns": 10, "p50_ms": 61.9, "p95_ms": 67.1, "errors": 0} per_op={"list_calls": 4, "list_refs": 817, "namespace_scans": 3, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 180094, "reads": 120}
- {"scenario": "load_turn", "history_turns": 10, "p50_ms": 17.4, "p95_ms": 19.9, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 58861, "reads": 39}
- {"scenario": "verify_turn", "history_turns": 10, "p50_ms": 37.0, "p95_ms": 37.3, "errors": 0} per_op={"list_calls": 2, "list_refs": 544, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 117722, "reads": 78}
- {"scenario": "export_load_objects", "history_turns": 10, "p50_ms": 17.0, "p95_ms": 35.2, "errors": 0} per_op={"list_calls": 2, "list_refs": 544, "namespace_scans": 2, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 117716.7, "reads": 78}
- {"scenario": "inventory_tenant", "history_turns": 10, "p50_ms": 3.8, "p95_ms": 4.2, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 30001, "reads": 20}
- {"scenario": "turn_version_refs_strict", "history_turns": 10, "p50_ms": 7.7, "p95_ms": 8.4, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 58858.3, "reads": 39}
- {"scenario": "turn_disposal_refs", "history_turns": 10, "p50_ms": 7.5, "p95_ms": 7.5, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 43398.3, "reads": 22}
- {"scenario": "turn_namespace_refs", "history_turns": 10, "p50_ms": 7.0, "p95_ms": 7.2, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 41314, "reads": 21}
- {"scenario": "startup_recovery", "history_turns": 10, "p50_ms": 51.1, "p95_ms": 51.1, "errors": 0} per_op={"list_calls": 1, "list_refs": 272, "namespace_scans": 1, "other_calls": 0, "put_bytes": 0, "puts": 0, "read_bytes": 380122, "reads": 290}
