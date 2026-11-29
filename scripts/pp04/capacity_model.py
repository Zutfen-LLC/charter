#!/usr/bin/env python3
"""PP04 pilot capacity model (projection, NOT measurement).

Constants below are MEASURED values from the PP04 campaign (see the investigation
document, section 4) on the reference lab; everything derived from them is a
projection and is labelled so. Standard library only.

usage: capacity_model.py [--md]
"""
import sys

# ---- measured constants (reference lab: 4 vCPU VM, loopback SeaweedFS 4.55, PostgreSQL 16) ----
V_PER_TURN        = 27       # object versions created per completed synthetic turn (12 events)
SCANS_PER_TURN    = 14       # whole-tenant namespace scans per completed turn (11 Append + 3 Load/verify)
READS_BASE        = 295      # exact-version reads per turn at zero history
READS_PER_HIST    = 14       # extra admission-marker reads per retained turn, per turn
LIST_MS_PER_REF   = 0.16     # native listing cost per version listed (measured 0.13-0.16 ms up to 60k refs; 0.23 at 99k)
READ_MS           = 2.5      # native exact-version read (GET + GetObjectRetention), measured 2.3-2.7 ms
TURN_BASE_S       = 1.02     # native p50 of one completed turn at zero history (fit intercept)
RECOVERY_S_PER_TURN = 0.078  # native startup recovery per retained turn (measured 0.82 s / 10 turns, 4.34 s / 50)
RECOVERY_WINDOW_S = 5.0      # production default Recorder.EvidenceTimeout bounds Recover as a whole
LIST_CEILING_REFS = 100_000  # s3transport.Client.Versions hard cap
BYTES_PER_TURN_SMALL = 36_000
# ---- assumptions (explicit, adjustable) ----
WORKDAYS_PER_YEAR = 250
SCOPED_TURN_S     = TURN_BASE_S   # projection: scoped lookup removes the history terms, keeps the per-turn constant

def cur_turn_s(n):
    """projected p50 seconds for one completed turn at n retained turns in the tenant (current code)"""
    scan = n * V_PER_TURN * LIST_MS_PER_REF / 1000 + n * READ_MS / 1000
    return TURN_BASE_S + SCANS_PER_TURN * scan

def cur_append_s(n):
    """projected duration of ONE Append (one scan) - must stay under the 5 s evidence write bound"""
    return n * V_PER_TURN * LIST_MS_PER_REF / 1000 + n * READ_MS / 1000 + 0.07

def calendar_turns(users, per_user_day, days):
    return users * per_user_day * days * WORKDAYS_PER_YEAR / 365

def first_n(pred, hi=200000):
    lo = 1
    while lo < hi and not pred(lo):
        lo += 1 if lo < 2000 else 50
    return lo

N_LAT10  = first_n(lambda n: cur_turn_s(n) > 10)
N_LAT30  = first_n(lambda n: cur_turn_s(n) > 30)
N_APPEND = first_n(lambda n: cur_append_s(n) > 5.0)
N_RECOV  = int(RECOVERY_WINDOW_S / RECOVERY_S_PER_TURN)
N_CEIL   = LIST_CEILING_REFS // V_PER_TURN

if __name__ == '__main__':
    print(f'thresholds (turns retained in ONE tenant / deployment), current architecture, native lab, default timeouts:')
    print(f'  startup recovery exceeds its {RECOVERY_WINDOW_S:.0f}s window : {N_RECOV}  (MEASURED boundary between 50 ok and 70 failed)')
    print(f'  turn p50 > 10 s                       : {N_LAT10}  (projection; measured 9.96 s at 100)')
    print(f'  turn p50 > 30 s                       : {N_LAT30}  (projection)')
    print(f'  one Append > 5 s evidence bound       : {N_APPEND}  (projection)')
    print(f'  100,000-ref listing ceiling           : {N_CEIL}  (arithmetic from measured 27 versions/turn)')
    print()
    print('| users | turns/user/day | turns/day | day recovery window breaks | day p50>10 s | day listing ceiling | turns @30d | @90d | @365d | GB @365d (small, 36KB/turn) |')
    print('|---|---|---|---|---|---|---|---|---|---|')
    for u in (10, 50, 100):
        for t in (3, 10, 25):
            tpd = calendar_turns(u, t, 1)
            row = [u, t, f'{tpd:.0f}']
            for n in (N_RECOV, N_LAT10, N_CEIL):
                row.append(f'{n / tpd:.1f}')
            for d in (30, 90, 365):
                row.append(f'{calendar_turns(u, t, d):,.0f}')
            row.append(f'{calendar_turns(u, t, 365) * BYTES_PER_TURN_SMALL / 1e9:.1f}')
            print('| ' + ' | '.join(map(str, row)) + ' |')
