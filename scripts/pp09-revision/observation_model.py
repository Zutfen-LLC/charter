#!/usr/bin/env python3
"""Synthetic observation model, not a transport or a proposed verifier."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class View:
    # Observations of the selected identity and of the sealed map are unchanged
    # across worlds. The second exact-read outcome is a live backend observation.
    signed_map: str = 'same-root-and-negative-proofs'
    listing: tuple[str, ...] = ('a', 'b')
    exact_a: str = 'present'
    exact_b: str = 'present'


def exhaustive(v):
    return v.listing == ('a', 'b') and v.exact_a == v.exact_b == 'present'


def scoped_transcript(v):
    # Even granting the reader a complete key/version listing, that doesn't
    # prove a different object's data and retention response can be read.
    return v.signed_map, v.listing, v.exact_a


if __name__ == '__main__':
    healthy = View()
    assert exhaustive(healthy)
    for outcome in ('missing', 'integrity', 'unknown'):
        damaged = replace(healthy, exact_b=outcome)
        assert scoped_transcript(healthy) == scoped_transcript(damaged)
        assert not exhaustive(damaged)
        print(f'unrelated={outcome}: equal scoped observations, opposite exhaustive outcomes')
