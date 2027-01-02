import hashlib, json, random, struct
from collections import defaultdict, deque

# One SHA256 compression, standard IV and round constants. Bits in each word LE.
IV=(0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19)
RC=tuple(int(x,16) for x in '''428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2'''.split())

def bits(b):return [(x>>i)&1 for x in b for i in range(8)]
def unbits(b):return bytes(sum(b[j+i]<<i for i in range(8)) for j in range(0,len(b),8))
def xorbytes(a,b):return bytes(x^y for x,y in zip(a,b))

class DAG:
    def __init__(self):self.g=[]
    def node(self,ins,t):self.g.append((tuple(ins),tuple(t)));return len(self.g)-1
    def inp(self):return self.node((),())
    def const(self,b):return self.node((),(b,))
    def xor(self,a,b):return self.node((a,b),(0,1,1,0))
    def and_(self,a,b):return self.node((a,b),(0,0,0,1))
    def inv(self,a):return self.node((a,),(1,0))
    def word(self,v):return [self.const((v>>i)&1) for i in range(32)]
    def wx(self,a,b):return [self.xor(x,y) for x,y in zip(a,b)]
    def wa(self,a,b):return [self.and_(x,y) for x,y in zip(a,b)]
    def x3(self,a,b,c):return self.wx(self.wx(a,b),c)
    def rot(self,a,k):return a[k:]+a[:k]
    def shr(self,a,k):return a[k:]+[self.const(0) for _ in range(k)]
    def add(self,a,b):
        carry=self.const(0); out=[]
        for x,y in zip(a,b):
            p=self.xor(x,y);out.append(self.xor(p,carry))
            carry=self.xor(self.and_(x,y),self.and_(p,carry))
        return out
    def addmany(self,*v):
        a=v[0]
        for b in v[1:]:a=self.add(a,b)
        return a
    def sha(self,inp):
        assert len(inp)%8==0 and len(inp)<=55*8
        p=inp+[self.const(b) for b in bits(b'\x80'+b'\0'*(55-len(inp)//8)+struct.pack('>Q',len(inp)))]
        w=[]
        for j in range(0,512,32):w.append(sum([p[j+k:j+k+8] for k in (24,16,8,0)],[]))
        for i in range(16,64):
            s0=self.x3(self.rot(w[i-15],7),self.rot(w[i-15],18),self.shr(w[i-15],3))
            s1=self.x3(self.rot(w[i-2],17),self.rot(w[i-2],19),self.shr(w[i-2],10))
            w.append(self.addmany(w[i-16],s0,w[i-7],s1))
        state=[self.word(x) for x in IV];a,b,c,d,e,f,g,h=state
        for i in range(64):
            S1=self.x3(self.rot(e,6),self.rot(e,11),self.rot(e,25))
            ch=self.wx(self.wa(e,f),self.wa([self.inv(x) for x in e],g))
            t1=self.addmany(h,S1,ch,self.word(RC[i]),w[i])
            S0=self.x3(self.rot(a,2),self.rot(a,13),self.rot(a,22))
            maj=self.x3(self.wa(a,b),self.wa(a,c),self.wa(b,c))
            t2=self.add(S0,maj)
            a,b,c,d,e,f,g,h=self.add(t1,t2),a,b,c,self.add(d,t1),e,f,g
        out=[]
        for x,y in zip(state,(a,b,c,d,e,f,g,h)):
            q=self.add(x,y);out+=sum([q[k:k+8] for k in (24,16,8,0)],[])
        return out

# Input witness bits and salt r; all other constants are encoded. The two SHA
# rails use the same logical circuit with independent masks on their wires.
# Random wire numbering, arbitrary record order, no separate rail root list.
# Final XOR combiner syntax is public and gives the paired roots.
def build(F,payload,key,secret,rng):
    d=DAG();n=max(abs(l) for c in F for l in c);w=[d.inp() for _ in range(n)];r=[d.inp() for _ in range(256)]
    a=[d.const(b) for b in bits(secret)]; kk=[d.const(b) for b in bits(key)]
    sat=[]
    for clause in F:
        miss=d.const(1)
        for l in clause:
            bit=w[abs(l)-1]; lit=bit if l>0 else d.inv(bit)
            miss=d.and_(miss,d.inv(lit))
        sat.append(d.inv(miss))
    # Pad satisfaction vector to a byte; target is one in every real clause.
    sat+= [d.const(0)]*((-len(sat))%8)
    target=[d.const(int(i<len(F))) for i in range(len(sat))]
    left=d.sha(a+r+sat);right=d.sha(a+r+target)
    out=[d.xor(d.xor(kk[i],r[i]),d.xor(left[i],right[i])) for i in range(256)]
    m=[rng.randrange(2) for _ in d.g]
    for i in w+r+out:m[i]=0
    ids=list(range(len(d.g)));rng.shuffle(ids)
    records=[]
    for i,(ins,t) in enumerate(d.g):
        p=sum(m[x]<<j for j,x in enumerate(ins))
        tab=[t[x^p]^m[i] for x in range(len(t))]
        records.append([ids[i],[ids[x] for x in ins],tab])
    rng.shuffle(records)
    C={'w':[ids[i] for i in w],'r':[ids[i] for i in r],'out':[ids[i] for i in out], 'g':records,'E':xorbytes(payload,key).hex()}
    # Retain only in checker for independent SHA equality checks.
    test_roots=([ids[i] for i in left],[ids[i] for i in right],{ids[i]:m[i] for i in left+right})
    return C,test_roots

class Public:
    def __init__(self,C):
        self.C=C;self.g={i:(ins,t) for i,ins,t in C['g']}
        # Kahn sort public DAG, independent of creation IDs.
        pending={i:len(ins) for i,(ins,t) in self.g.items()};follow=defaultdict(list)
        for i,(ins,t) in self.g.items():
            for j in ins:follow[j].append(i)
        q=deque(i for i,d in pending.items() if d==0); self.order=[]
        while q:
            i=q.popleft();self.order.append(i)
            for j in follow[i]:
                pending[j]-=1
                if not pending[j]:q.append(j)
        assert len(self.order)==len(self.g)
    def eval(self,w,r,override=None):
        v=dict(zip(self.C['w']+self.C['r'],w+bits(r)))
        for i in self.order:
            if override and i in override:v[i]=override[i];continue
            ins,t=self.g[i]
            if not t:continue
            v[i]=t[sum(v[j]<<k for k,j in enumerate(ins))]
        return v
    def open(self,w,r):
        v=self.eval(w,r);z=unbits([v[i] for i in self.C['out']]);return xorbytes(bytes.fromhex(self.C['E']),xorbytes(z,r))
    def recover(self,w,r):
        # Match rail roots by ordered public output combiner ports, without
        # knowing key, secret, semantic witness, hidden masks or source trace.
        roots=[]
        for o in self.C['out']:
            ins,t=self.g[o];assert len(ins)==2 and sum(t)==2
            rail=self.g[ins[1]][0];assert len(rail)==2
            roots.append(tuple(rail))
        # Each pair represents delta = left mask XOR right mask. Compare gate
        # tables up to input/output XOR translations. AND anchors all three
        # deltas; XOR/NOT provide affine equations. The right rail constant
        # leaves may correspond to arbitrary left semantic residual wires.
        ids={}; known={};eq=[]; todo=list(roots); seen=set()
        def var(p):
            if p not in ids:ids[p]=len(ids)
            return ids[p]
        def setv(i,b):
            if i in known:assert known[i]==b
            else:known[i]=b
        while todo:
            p=todo.pop()
            if p in seen:continue
            seen.add(p);v=var(p);l,rn=p
            if l==rn:setv(v,0);continue
            li,lt=self.g[l];ri,rt=self.g[rn]
            if not ri:
                # Matched SHA constants are semantically identical. The only
                # potentially unequal leaves are the actual clause wires,
                # which are nonconstant gate outputs on the left by design.
                if not li and len(lt)==len(rt)==1:setv(v,lt[0]^rt[0])
                continue
            assert len(li)==len(ri) and len(lt)==len(rt)
            ps=list(zip(li,ri)); vi=[var(q) for q in ps];todo.extend(ps)
            if len(lt)==4 and sum(lt) in (1,3):
                assert sum(rt) in (1,3)
                rare=lambda t:t.index(int(sum(t)==1))
                dx=rare(lt)^rare(rt)
                for k,i in enumerate(vi):setv(i,(dx>>k)&1)
                setv(v,lt[rare(lt)]^rt[rare(rt)])
            else:
                # XOR or NOT, affine coefficient 1 for each input.
                assert all(lt[x]==(lt[0]^(x.bit_count()&1)) for x in range(len(lt)))
                assert all(rt[x]==(rt[0]^(x.bit_count()&1)) for x in range(len(rt)))
                vs=set()
                for i in [v]+vi:
                    if i in vs:vs.remove(i)
                    else:vs.add(i)
                eq.append((vs,lt[0]^rt[0]))
        # Sparse unit propagation (all roots are fixed for this SHA DAG).
        adj=defaultdict(list);res=[];queue=deque()
        for k,(vs,b) in enumerate(eq):
            uv=set()
            for i in vs:
                if i in known:b^=known[i]
                else:uv.add(i);adj[i].append(k)
            res.append([uv,b])
            if len(uv)<=1:queue.append(k)
        while queue:
            k=queue.popleft();uv,b=res[k]
            if not uv:assert b==0;continue
            if len(uv)!=1:continue
            i=next(iter(uv));setv(i,b)
            for j in adj[i]:
                s=res[j]
                if i in s[0]:
                    s[0].remove(i);s[1]^=b
                    if len(s[0])<=1:queue.append(j)
        assert all(ids[p] in known for p in roots), 'relative output mask not fixed'
        v=self.eval(w,r); override={l:v[rn]^known[ids[(l,rn)]] for l,rn in roots}
        vv=self.eval(w,r,override);z=unbits([vv[i] for i in self.C['out']]);payload=xorbytes(bytes.fromhex(self.C['E']),xorbytes(z,r))
        return payload,{'paired_nodes':len(ids),'fixed_relative_masks':len(known),'root_masks_fixed':256}

def test():
    F=[[1],[-1],[2,3],[-2,-3]];G=[[1],[1],[2,3],[-2,-3]]
    out=[]
    for label,formula in [('false',F),('true',G)]:
        rng=random.Random(20261221+(label=='true'));payload=rng.randbytes(32);key=rng.randbytes(32);secret=rng.randbytes(16)
        C,roots=build(formula,payload,key,secret,rng);C=json.loads(json.dumps(C));P=Public(C)
        accepted=0
        for x in range(8):
            w=[(x>>i)&1 for i in range(3)];r=rng.randbytes(32);s=[int(any(w[abs(l)-1]==int(l>0) for l in c)) for c in formula];v=P.eval(w,r)
            # Validate the actual two SHA256 rails against hashlib.
            left,right,m=roots
            assert unbits([v[i]^m[i] for i in left])==hashlib.sha256(secret+r+bytes([sum(b<<j for j,b in enumerate(s))])).digest()
            assert unbits([v[i]^m[i] for i in right])==hashlib.sha256(secret+r+bytes([(1<<len(formula))-1])).digest()
            if all(s):accepted+=1;assert P.open(w,r)==payload
        assert (accepted==0)==(label=='false')
        recovered,stats=P.recover([0,0,0],rng.randbytes(32));assert recovered==payload
        out.append(dict(fixture=label,accepted=accepted,gates=len(C['g']),recovered_sha256=hashlib.sha256(recovered).hexdigest(),**stats))
    print(json.dumps(out,sort_keys=True))
if __name__=='__main__':test()
