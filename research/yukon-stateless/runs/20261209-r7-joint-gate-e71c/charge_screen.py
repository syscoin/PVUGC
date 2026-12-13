#!/usr/bin/env python3
"""Conditional relaxation targets for a redesigned per-word gate charge.
No such relaxation is claimed valid. All feasibility tests are exact integers.
"""
from moment_screen import first_not_excluded, minV, envelope
from math import log2
K=first_not_excluded()

def min_suffix(g,W=86,h=5,V=2049):
    k=(K+g-1)//g
    # >=one field per layer; leave enough fields for remaining layers
    mins=[0]+[minV(w,k,V) for w in range(1,W-h+2)]
    tab=[0]+[10**9]*W
    for d in range(1,h+1):
        tab=[min((tab[w-v]+mins[v] for v in range(1,min(w,len(mins)-1)+1)),default=10**9) for w in range(W+1)]
    return min(tab)

def threshold(V,h=5,W=86):
    lo,hi=0,1
    while min_suffix(hi,W,h,V)>V: hi*=2
    while lo+1<hi:
        g=(lo+hi)//2
        if min_suffix(g,W,h,V)<=V:hi=g
        else:lo=g
    return hi

if __name__=='__main__':
    for g in (1,2,4,16,256,4096,65536):
        print('mass multiplier',g,'min suffix at 86 fields',min_suffix(g),flush=True)
    for V in (2049,1686):
        g=threshold(V)
        print('budget',V,'minimum integer multiplier',g,'log2',log2(g),'lower test',min_suffix(g-1,V=V),'at threshold',min_suffix(g,V=V),flush=True)
