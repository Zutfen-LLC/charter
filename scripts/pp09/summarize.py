#!/usr/bin/env python3
"""Render docs/pp09/raw/*.jsonl into markdown tables (read-only, synthetic data)."""
import json, sys, pathlib
raw = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else 'docs/pp09/raw')
rows = [json.loads(l) for l in (raw / 'native-results.jsonl').read_text().splitlines()]
f = lambda x: f"{x:.0f}"
print('| retained turns | workers | op p50 ms | op p95 ms | census-list p50 | verify p50 | exact reads/op | HTTP req/op | heap MB | VmHWM MB |')
print('|---|---|---|---|---|---|---|---|---|---|')
for r in rows:
    if r['kind'] == 'r1' and r.get('tenant') in ('hot', 'c0') and 'verify' in r:
        print(f"| {r['turns']} ({r['tenant']}) | {r['workers']} | {f(r['total']['p50_ms'])} | {f(r['total']['p95_ms'])} | {f(r['census_list']['p50_ms'])} | {f(r['verify']['p50_ms'])} | {r['exact_reads_per_op']:.0f} | {r['http_requests_per_op']:.0f} | {r['peak_heap_inuse_mb']:.0f} | {r['vmhwm_mb']:.0f} |")
