#!/usr/bin/env python3
"""Sensitivity only: generate the documented lookup/allocation arithmetic."""

from math import ceil


HISTORIES = (100, 1000, 4000, 100000, 1000000)


def projects(n):
    # PP09 baseline: one admission version per turn, 15 modeled censuses,
    # four measured fixed exact reads on the diagnostic chain per lookup.
    # Never multiply percentiles; these are call counts, not observations.
    reads = 15 * (n + 4)
    lists = 15 * (ceil(n / 1000) + 1)
    # C+D: illustrative sized pages; two 128-way historical maps, 2xGET
    # per proof level plus 4 fixed control/identity reads per proof-bearing
    # operation. This excludes exact target chain reads and all mutations.
    depth, capacity = 1, 128
    while n > capacity:
        depth += 1
        capacity *= 128
    return (n, reads, 2 * reads, lists, depth, 15 * (4 + 2 * depth), 27 * n, 2 * n * 256)


if __name__ == '__main__':
    print('turns\tR1_exact_reads\tR1_HTTP_reads\tR1_list_pages\tC+D_levels\tC+D_control_reads\tnominal_versions\tindex_logical_bytes')
    for history in HISTORIES:
        print(*projects(history), sep='\t')
    print(f'A theoretical physical full-census rate: {2*250000/300:.1f} exact-read HTTP/s')
    print(f'B theoretical physical full-census rate: {2*5000000/(4*3600):.1f} exact-read HTTP/s')
    print(f'A 20%-headroom sustainable burst floor: {60/.8:g} turns/h')
