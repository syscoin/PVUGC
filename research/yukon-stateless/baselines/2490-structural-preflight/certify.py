"""Exact honest code sizes and an abstract two-coverage certificate.
The fixed route and word space are combinatorial objects; no signatures or keys.
"""
from screen import upol, range_sum
from math import log2, comb

def dom_counts(caps,S):
    """d[t][u] = count of paired words, sums t and u, with pointwise tword <= uword."""
    d=[[0]*(S+1) for _ in range(S+1)]
    d[0][0]=1
    max_prev=0
    for c in caps:
        e=[[0]*(S+1) for _ in range(S+1)]
        for t in range(min(max_prev,S)+1):
            drow=d[t]
            pre=[0]
            for z in drow:
                pre.append(pre[-1]+z)
            for i in range(min(S-t,c)+1):
                erow=e[t+i]
                for u in range(i,min(S,max_prev+c)+1):
                    erow[u]+=pre[u+1-i]-pre[max(0,u-c)]
        d=e
        max_prev+=c
    return d
def word(caps,S):
    r=[1]+[0]*S
    for c in caps:
        a=[]; acc=0
        for i in range(S+1):
            acc+=r[i]-(r[i-c-1] if i>c else 0)
            a.append(acc)
        r=a
    return r
def compute_witness(cs,ds,S,R,top=64,carry=138600):
    L=dom_counts(cs,S); F=dom_counts(ds,S)
    a=word(cs,S); b=word(ds,S)
    count=0
    for t in range(S+1):
        fa=sum(L[t][u]*b[S-u] for u in range(S+1))
        gc=sum(F[S-t][v]*a[S-v] for v in range(S+1))
        count+=fa*gc
    N=word(cs+ds,S)[S]
    return count,N,log2(count)-3*log2(N),log2(count)-3*log2(N)-2*log2(top*R)-log2(carry), -log2(N)-log2(top*R)-log2(carry)
def main():
    for n,A,B,cA,cB,h,rem in [
        (29,29,0,22,0,4,189), # baseline
        (29,9,20,26,6,0,157),
        (29,6,23,26,6,0,139),
        (29,3,26,26,6,0,121),
        (29,0,29,0,6,0,97),
    ]:
        caps=[cA]*(A-h)+[cB]*B
        # Spread sizes between the two disjoint parts.
        caps.sort(reverse=True)
        L=caps[::2]+[20]; F=caps[1::2]
        R=comb(A,h)*2**(n-A)
        print('profile',n,A,B,cA,cB,h,rem,'route count',R,flush=True)
        out=compute_witness(L,F,rem,R)
        print('subset count, depth words, log2 cover given same route, log2 weighted pair contribution, log2 exact repeat contribution:',out,flush=True)
        if A==29:
            # Positive independent check for one partition witness. The
            # alternate partition can be more or less conservative.
            direct=compute_witness([cA]*12+[20],[cA]*13,rem,R)
            print('original subset partition',direct,flush=True)
if __name__=='__main__':
    main()
