#!/usr/bin/env python3
"""Integer envelope tests only. No cryptographic parser, signer or verifier."""
from math import prod, log2, isqrt, log
from random import Random

RAD = (623523, 1, 1, 1, 11, 11, 11, 14, 45, 2128,
       194, 164, 194, 164, 4, 512, 155) + (140,) * 168
FIXED = 20800

def encode(r, width, digits, stream):
    if not 0 <= stream < 1 << width or len(r) != len(digits):
        raise ValueError("bad fixed field or digit count")
    accum = 0
    for d, m in reversed(tuple(zip(digits, r))):
        if not 0 <= d < m:
            raise ValueError("noncanonical digit")
        accum = accum * m + d
    required_bits = (prod(r) - 1).bit_length() + width
    return ((accum << width) | stream).to_bytes((required_bits + 7)//8, "little")

def decode(r, width, raw, group):
    required_bits = (prod(r) - 1).bit_length() + width
    if len(raw) != (required_bits + 7)//8:
        raise ValueError("length")
    val = int.from_bytes(raw, "little")
    stream = val & ((1 << width) - 1)
    val >>= width
    digits = []
    groups = [r[i:i+group] for i in range(0, len(r), group)]
    for part in groups:
        val, x = divmod(val, prod(part))
        for m in part:
            x, d = divmod(x, m)
            digits.append(d)
        assert x == 0
    if val:
        raise ValueError("noncanonical tuple")
    return tuple(digits), stream

def rejection(r, width, n):
    try:
        decode(r, width, n, 4)
    except ValueError:
        return
    raise AssertionError("accepted noncanonical format")

def test():
    rng = Random(2761)
    for b, ctr, size in [(19, 623523, 2762), (8, 1, 2761),
                         (16, 1, 2760), (15, 1, 2761), (15, 128, 2761), (17, 512, 2761)]:
        r = (ctr,) + RAD[1:]
        width = FIXED + 19 - b
        zero = (0,) * len(r)
        ceiling = tuple(m - 1 for m in r)
        tested = 0
        for t in [(zero, 0), (ceiling, (1 << width)-1)] + [
            (tuple(rng.randrange(m) for m in r), rng.getrandbits(width)) for _ in range(1000)
        ]:
            wire = encode(r, width, *t)
            assert len(wire) == size and decode(r, width, wire, 4) == decode(r,width,wire,1) == t
            tested += 1
        rejection(r, width, bytes(size-1))
        rejection(r, width, (prod(r) << width).to_bytes(size, "little"))
        slack = size * 8 - width - log2(prod(r))
        means = [f'{n*n/(1<<b):,.3f}' for n in (7991,13000)]
        goal_pairs = (RAD[0] + ctr - 1) // ctr
        goal = isqrt(goal_pairs * (1 << b) - 1) + 1
        print(f"b={b:2} ctr={ctr:6} bytes={size} slack={slack:.4f} bits "
              f"valid_cases={tested} reject_cases=2 offered_ideal_7991_13000={means} "
              f"balanced_list_for_equivalent_nominal_offer_cap={goal}")
    # Ideal judge availability only: 47,325 is a modeled acceptance mean;
    # this does not account for pair-selection dependencies or refusal caps.
    for n, b in [(7991,8),(13000,8),(13000,16)]:
        offers = n * n / (1 << b)
        print(f"nominal availability at n={n}, b={b}: P(no hit) ~ 2^{(-offers/47325/log(2)):.2f}")
if __name__ == "__main__":
    test()
