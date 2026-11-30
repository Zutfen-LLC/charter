#!/usr/bin/env python3
"""PP04: aggregate raw JSONL benchmark output into tables and SVG charts.

usage: analyze.py RESULTS_DIR OUT_DIR
Reads <RESULTS_DIR>/{fake,native}-*.jsonl written by internal/records/pp04_bench_test.go
(build tag pp04bench) and writes markdown tables (tables.md), a machine-readable
summary (summary.json) and SVG charts. Standard library only.
"""
import json, sys, os, glob, math

res, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)

def load(pat):
    rows = []
    for f in sorted(glob.glob(os.path.join(res, pat))):
        for line in open(f):
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows

def fit(xs, ys, deg):
    """least squares polynomial fit (normal equations), returns coeffs low->high and R^2"""
    n = deg + 1
    A = [[sum(x ** (i + j) for x in xs) for j in range(n)] for i in range(n)]
    b = [sum(y * x ** i for x, y in zip(xs, ys)) for i in range(n)]
    for i in range(n):
        p = max(range(i, n), key=lambda r: abs(A[r][i])); A[i], A[p] = A[p], A[i]; b[i], b[p] = b[p], b[i]
        for r in range(i + 1, n):
            f = A[r][i] / A[i][i]
            for c in range(i, n): A[r][c] -= f * A[i][c]
            b[r] -= f * b[i]
    co = [0] * n
    for i in reversed(range(n)):
        co[i] = (b[i] - sum(A[i][j] * co[j] for j in range(i + 1, n))) / A[i][i]
    my = sum(ys) / len(ys)
    ss_res = sum((y - sum(c * x ** i for i, c in enumerate(co))) ** 2 for x, y in zip(xs, ys))
    ss_tot = sum((y - my) ** 2 for y in ys) or 1
    return co, 1 - ss_res / ss_tot

def svg_lines(path, title, xl, yl, series, logx=False, logy=False, w=720, h=380):
    pad = dict(l=70, r=20, t=40, b=55)
    pts = [(x, y) for s in series for x, y in s['pts'] if y is not None and y > 0 and x > 0]
    if not pts: return
    fx = (lambda v: math.log10(v)) if logx else (lambda v: v)
    fy = (lambda v: math.log10(v)) if logy else (lambda v: v)
    x0, x1 = min(fx(p[0]) for p in pts), max(fx(p[0]) for p in pts)
    y0, y1 = (min(fy(p[1]) for p in pts) if logy else 0), max(fy(p[1]) for p in pts)
    if x1 == x0: x1 += 1
    if y1 == y0: y1 += 1
    X = lambda v: pad['l'] + (fx(v) - x0) / (x1 - x0) * (w - pad['l'] - pad['r'])
    Y = lambda v: h - pad['b'] - (fy(v) - y0) / (y1 - y0) * (h - pad['t'] - pad['b'])
    cols = ['#2563eb', '#dc2626', '#059669', '#d97706', '#7c3aed']
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" font-family="sans-serif" font-size="12">',
         '<rect width="100%" height="100%" fill="#ffffff"/>',
         f'<text x="{w/2}" y="22" text-anchor="middle" font-size="14" font-weight="bold">{title}</text>',
         f'<text x="{w/2}" y="{h-10}" text-anchor="middle">{xl}</text>',
         f'<text x="16" y="{h/2}" text-anchor="middle" transform="rotate(-90 16 {h/2})">{yl}</text>',
         f'<line x1="{pad["l"]}" y1="{h-pad["b"]}" x2="{w-pad["r"]}" y2="{h-pad["b"]}" stroke="#444"/>',
         f'<line x1="{pad["l"]}" y1="{pad["t"]}" x2="{pad["l"]}" y2="{h-pad["b"]}" stroke="#444"/>']
    for k in range(5):
        yv = y0 + (y1 - y0) * k / 4
        val = 10 ** yv if logy else yv
        yy = h - pad['b'] - (yv - y0) / (y1 - y0) * (h - pad['t'] - pad['b'])
        o.append(f'<line x1="{pad["l"]}" y1="{yy}" x2="{w-pad["r"]}" y2="{yy}" stroke="#ddd"/><text x="{pad["l"]-6}" y="{yy+4}" text-anchor="end">{val:,.0f}</text>')
    xs_all = sorted({p[0] for p in pts})
    for xv in xs_all[:: max(1, len(xs_all) // 8)]:
        o.append(f'<text x="{X(xv)}" y="{h-pad["b"]+16}" text-anchor="middle">{xv:,.0f}</text>')
    for i, s in enumerate(series):
        c = cols[i % len(cols)]
        sp = [(x, y) for x, y in s['pts'] if y is not None and y > 0 and x > 0]
        if len(sp) > 1:
            d = ' '.join(f'{"M" if j == 0 else "L"}{X(x):.1f},{Y(y):.1f}' for j, (x, y) in enumerate(sp))
            o.append(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="2"{" stroke-dasharray=&quot;6 4&quot;" if s.get("dash") else ""}/>')
        for x, y in sp: o.append(f'<circle cx="{X(x):.1f}" cy="{Y(y):.1f}" r="3" fill="{c}"/>')
        o.append(f'<rect x="{pad["l"]+10}" y="{pad["t"]+4+i*16}" width="10" height="10" fill="{c}"/><text x="{pad["l"]+26}" y="{pad["t"]+13+i*16}">{s["name"]}</text>')
    o.append('</svg>')
    open(os.path.join(out, path), 'w').write('\n'.join(o))

def by(rows, scen, store=None, payload=None):
    return [r for r in rows if r['scenario'] == scen and (store is None or r['store'] == store) and (payload is None or r.get('payload') == payload)]

summary, md = {}, []
for store in ('fake', 'native'):
    rows = load(f'{store}-small-history.jsonl')
    if not rows: continue
    grow = [r for r in by(rows, 'turn_admit_complete')]
    xs = [(r['tenant_history_start'] + r['tenant_history_end']) / 2 for r in grow]
    summary[store] = {}
    for key in ('reads', 'list_refs', 'list_calls', 'puts', 'put_bytes', 'read_bytes'):
        ys = [r['per_op'][key] for r in grow]
        co, r2 = fit(xs, ys, 1)
        summary[store][f'turn_{key}_linear'] = {'intercept': co[0], 'slope_per_history_turn': co[1], 'r2': r2}
    lat = [r['p50_ms'] for r in grow]
    co1, r21 = fit(xs, lat, 1); co2, r22 = fit(xs, lat, 2)
    summary[store]['turn_p50_ms_linear'] = {'intercept': co1[0], 'slope': co1[1], 'r2': r21}
    summary[store]['turn_p50_ms_quadratic'] = {'c0': co2[0], 'c1': co2[1], 'c2': co2[2], 'r2': r22}
    md.append(f'### {store}: marginal cost of one completed turn vs. tenant history\n')
    md.append('| history (turns) | p50 ms | p95 ms | namespace scans | list calls | refs listed | GET+retention reads | PUTs | PUT bytes |')
    md.append('|---|---|---|---|---|---|---|---|---|')
    for r, x in zip(grow, xs):
        p = r['per_op']
        md.append(f"| {x:.0f} | {r['p50_ms']:.0f} | {r['p95_ms']:.0f} | {p.get('namespace_scans', float('nan')):.0f} | {p['list_calls']:.0f} | {p['list_refs']:.0f} | {p['reads']:.0f} | {p['puts']:.0f} | {p['put_bytes']:.0f} |")
    md.append('')
    svg_lines(f'{store}-turn-latency.svg', f'{store}: completed-turn latency vs tenant history', 'turns already retained in tenant', 'p50 / p95 latency (ms)',
              [{'name': 'p50', 'pts': list(zip(xs, [r['p50_ms'] for r in grow]))}, {'name': 'p95', 'pts': list(zip(xs, [r['p95_ms'] for r in grow]))}])
    svg_lines(f'{store}-turn-reads.svg', f'{store}: storage reads and listed refs per completed turn', 'turns already retained in tenant', 'count per completed turn',
              [{'name': 'exact-version reads', 'pts': list(zip(xs, [r['per_op']['reads'] for r in grow]))}, {'name': 'refs listed (all pages)', 'pts': list(zip(xs, [r['per_op']['list_refs'] for r in grow]))}])
    for scen in ('replay_identical', 'load_turn', 'verify_turn', 'export_load_objects', 'inventory_tenant', 'turn_version_refs_strict', 'turn_disposal_refs',
                 'turn_namespace_refs', 'startup_recovery', 'hold_place_matter', 'hold_release_matter'):
        rr = by(rows, scen)
        if not rr: continue
        md.append(f'**{store} {scen}**: ' + '; '.join(f"N={r['history_turns']}: p50 {r['p50_ms']:.0f} ms, reads {r['per_op'].get('reads',0):.0f}, lists {r['per_op'].get('list_calls',0):.0f}, refs {r['per_op'].get('list_refs',0):.0f}" for r in rr) + '\n')

# ---------- additional scenario families ----------
def short(r, keys):
    return {k: (round(r[k], 1) if isinstance(r.get(k), float) else r.get(k)) for k in keys if k in r}

# recovery vs retained turns (native default timeout, native extended timeout, fake)
rec_series = []
for label, pat in (('native, default 5 s window', 'native-deployment-recovery-default.jsonl'), ('native, 900 s what-if window', 'native-recovery-extended.jsonl'), ('fake (CPU only)', 'fake-deployment-recovery.jsonl')):
    rows = by(load(pat), 'startup_recovery_multitenant')
    pts = [(r['history_turns'], r['p50_ms'] / 1000) for r in rows if not r.get('errors')]
    if pts:
        rec_series.append({'name': label, 'pts': pts})
        co, r2 = fit([x for x, _ in pts], [y for _, y in pts], 1)
        summary.setdefault('recovery_fit', {})[label] = {'intercept_s': co[0], 'seconds_per_turn': co[1], 'r2': r2, 'points': len(pts)}
if rec_series:
    svg_lines('recovery-vs-turns.svg', 'Startup recovery time vs retained turns (successful runs only)', 'retained turns in deployment', 'seconds', rec_series)

# listing cost vs refs (native ceiling fill)
rows = load('native-ceiling.jsonl')
lp = [(r['tenant_refs'], r['list_ms'] / 1000) for r in by(rows, 'ceiling_fill') if r.get('list_ms')]
if lp:
    co, r2 = fit([x for x, _ in lp], [y for _, y in lp], 1)
    summary['native_listing_cost'] = {'ms_per_ref': co[1] * 1000, 'intercept_s': co[0], 'r2': r2, 'points': lp}
    svg_lines('native-list-cost.svg', 'Native listing time vs versions listed (single namespace scan)', 'versions listed', 'seconds', [{'name': 'measured', 'pts': lp}])
md.append('### native listing ceiling run\n')
for r in rows:
    if r['scenario'].startswith('ceiling'):
        md.append('- ' + json.dumps(short(r, ['scenario', 'tenant_refs', 'tenant_refs_listed_ok', 'fill_s', 'list_ms', 'list_err', 'p50_ms', 'errors', 'first_error', 'new_turn_err', 'new_turn_output_bytes', 'model_calls', 'load_err', 'inventory_err', 'recover_n', 'recover_err', 'other_tenant_ok'])))
md.append('')

# concurrency
for store, pat in (('fake', 'fake-concurrency.jsonl'), ('fake', 'fake-concurrency-h50.jsonl'), ('native', 'native-concurrency-h50.jsonl')):
    rr = [r for r in load(pat) if r['scenario'].startswith('concurrent')]
    if not rr: continue
    md.append(f'### {store} concurrency ({pat})\n')
    md.append('| scenario | clients | tenants | history after | turns | turns/s | p50 ms | p95 ms | errors | avg PG lock waiters |')
    md.append('|---|---|---|---|---|---|---|---|---|---|')
    for r in rr:
        md.append(f"| {r['scenario']} | {r['clients']} | {r.get('tenants','')} | {r.get('history_after', r.get('history',''))} | {r.get('turns','')} | {r.get('turns_per_s', r.get('reads_per_s',0)):.2f} | {r['p50_ms']:.0f} | {r['p95_ms']:.0f} | {r.get('errors','')} | {r.get('pg_lock_waiter_avg','')} |")
    md.append('')

# disposition / hold race / failures / export / moderate / proto
for pat in ('fake-disposition.jsonl', 'fake-holdrace.jsonl', 'native-holdrace.jsonl', 'fake-failclosed.jsonl', 'fake-export.jsonl', 'native-export.jsonl', 'fake-moderate-history.jsonl', 'native-moderate-history.jsonl', 'proto-scoped.jsonl', 'native-proto-scoped.jsonl', 'fake-scans-n10.jsonl'):
    rr = load(pat)
    if not rr: continue
    md.append(f'### {pat}\n')
    for r in rr:
        if r['scenario'] in ('turn_admit_complete',) and 'moderate' not in pat and 'scans' not in pat: continue
        po = r.get('per_op') or {}
        md.append('- ' + json.dumps(short(r, ['scenario', 'history_turns', 'tenant_history_end', 'p50_ms', 'p95_ms', 'errors', 'disposed', 'versions_before', 'versions_after', 'place_ms', 'admissions', 'admission_errors', 'admission_p50_ms', 'versions_checked', 'versions_unprotected_in_matter0_or_unrelated', 'err', 'output_bytes', 'model_calls', 'recovered_open', 'last_event', 'load_err', 'verify_err', 'recover_err', 'replay_err', 'true_events', 'returned_events', 'identical_result', 'global', 'scoped', 'global_ms', 'scoped_ms', 'fell_back_to_global_scan'])) + (' per_op=' + json.dumps({k: round(v, 1) for k, v in po.items() if k in ('namespace_scans', 'list_calls', 'list_refs', 'reads', 'read_bytes', 'puts', 'put_bytes', 'other_calls')}) if po else ''))
    md.append('')
open(os.path.join(out, 'summary.json'), 'w').write(json.dumps(summary, indent=2))
open(os.path.join(out, 'tables.md'), 'w').write('\n'.join(md))
print('wrote', out)
