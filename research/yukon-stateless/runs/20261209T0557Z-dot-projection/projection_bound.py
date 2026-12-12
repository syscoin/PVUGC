"""Arithmetic for the fixed-route two-disclosure code-size bound.

Only abstract words and projections; no keys, crypto or signing logic.
"""
from itertools import product, combinations
from math import prod, log2

def two_cover_free(code):
    return all(not all(t <= max(a, b) for t, a, b in zip(target, left, right))
               for left, right in combinations(code, 2)
               for target in code if target not in (left, right))

def check_small():
    for alphabet in ((2,2,2), (3,2,2)):
        words = tuple(product(*(range(n) for n in alphabet)))
        checked = 0
        for mask in range(1 << len(words)):
            code = [w for i, w in enumerate(words) if mask >> i & 1]
            if two_cover_free(code):
                for w in code:
                    assert (sum(t[:1] == w[:1] for t in code) == 1 or
                            sum(t[1:] == w[1:] for t in code) == 1)
                assert len(code) <= alphabet[0] + prod(alphabet[1:])
            checked += 1
        print('exhaustive abstract codebooks', alphabet, checked)

def main():
    check_small()
    balanced_route_word_cap = 7**15 + 21*7**14
    full_balanced_words = 2153352741026347952556871
    route_slots = 2**35
    signing_budget = 3744996
    best_case_model_den = balanced_route_word_cap*route_slots*signing_budget
    print('fixed-route exact two-cover-free code cap', balanced_route_word_cap)
    print('bits in cap', log2(balanced_route_word_cap))
    print('bits in unrestricted balanced code', log2(full_balanced_words))
    print('optimistic per-candidate repeat denominator bits', log2(best_case_model_den))
    assert best_case_model_den < 2**101
    print('original-filter budget: needed conditional two-disclosure weight <= 2^', log2(138600)+70-127, sep='')
if __name__ == '__main__':
    main()
