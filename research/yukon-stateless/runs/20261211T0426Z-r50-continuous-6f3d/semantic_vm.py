#!/usr/bin/env python3
"""Pure numerical support for the R50 public compression screen.

Contains semantic field splitting and canonical Huffman encode/decode only.
The input is the exact public accepted809 guest, with upstream source pins and
Apache-2.0 notices alongside. This file contains no native interpreter builder,
candidate VM image, Lean object, credential, or private recovery reference.
"""
from pathlib import Path
from types import SimpleNamespace
import collections,hashlib,heapq,json,struct

def sx(n, width):
    return n - (1 << width) if n >> (width - 1) else n

def split_word(w):
    op, f3 = w & 127, (w >> 12) & 7
    rd, a, b = (w >> 7) & 31, (w >> 15) & 31, (w >> 20) & 31
    if op == 0x33:
        return w & 0xFE00707F, [rd, a, b], None
    if op == 0x13:
        if f3 in (1, 5):
            return w & 0xFC00707F, [rd, a], (w >> 20) & 63
        return w & 0x707F, [rd, a], sx(w >> 20, 12)
    if op == 0x03:
        imm, scale = sx(w >> 20, 12), 1 << (f3 % 4)
        assert imm % scale == 0
        return w & 0x707F, [rd, a], imm // scale
    if op == 0x23:
        imm, scale = sx((w >> 25) * 32 + rd, 12), 1 << f3
        assert imm % scale == 0
        return w & 0x707F, [a, b], imm // scale
    if op == 0x37:
        return op, [rd], sx(w >> 12, 20)
    if op == 0x6F:
        imm = sx(((w >> 31) << 20) | (((w >> 12) & 255) << 12)
                 | (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1), 21)
        assert imm % 4 == 0
        return op, [rd], imm // 4
    if op == 0x67:
        assert f3 == 0
        return op, [rd, a], sx(w >> 20, 12)
    if op == 0x63:
        imm = sx(((w >> 31) << 12) | (((w >> 7) & 1) << 11)
                 | (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1), 13)
        assert imm % 4 == 0
        return w & 0x707F, [a, b], imm // 4
    assert w == 0x73, hex(w)
    return w, [], None

def uleb(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return out

def huffman(src):
 c=collections.Counter(src);heap=[];tick=0
 for b,n in sorted(c.items()):heap.append((n,tick,b));tick+=1
 heapq.heapify(heap)
 while len(heap)>1:
  an,_,a=heapq.heappop(heap);bn,_,b=heapq.heappop(heap);heapq.heappush(heap,(an+bn,tick,(a,b)));tick+=1
 lengths={}
 def walk(t,n):
  if isinstance(t,int):lengths[t]=max(1,n)
  else:walk(t[0],n+1);walk(t[1],n+1)
 walk(heap[0][2],0);order=sorted(lengths,key=lambda b:(lengths[b],b));maxlen=max(lengths.values());cnt=[sum(l==n for l in lengths.values()) for n in range(1,maxlen+1)]
 codes={};code=0;last=0
 for b in order:
  ln=lengths[b];code<<=ln-last;codes[b]=(code,ln);code+=1;last=ln
 buf=0;nb=0;out=bytearray()
 for b in src:
  c,n=codes[b];buf=(buf<<n)|c;nb+=n
  while nb>=8:nb-=8;out.append(buf>>nb&255)
 if nb:out.append((buf<<(8-nb))&255)
 block=struct.pack('<HBB',len(src),maxlen,len(order))+bytes(cnt)+bytes(order)+out
 return block,{'decoded_bytes':len(src),'max_code_bits':maxlen,'symbols':len(order),'header_and_book_bytes':4+maxlen+len(order),'bitstream_bytes':len(out),'total_bytes':len(block)}

def decode_blocks(data,count=3):
 p=0;outs=[]
 for _ in range(count):
  n,ml,ns=struct.unpack_from('<HBB',data,p);p+=4;counts=data[p:p+ml];p+=ml;syms=data[p:p+ns];p+=ns;nb=0;bitbuf=0;out=bytearray()
  for _ in range(n):
   code=off=0
   for c in counts:
    if not nb:bitbuf=data[p];p+=1;nb=8
    code=code*2+((bitbuf>>(nb-1))&1);nb-=1
    if code<c:out.append(syms[off+code]);break
    code-=c;off+=c
   else:raise ValueError('invalid Huffman code')
  outs.append(bytes(out))
 return outs,p

def descriptor(base):
 op=base&127;f=base>>12&7
 if op==51:return 7
 if op==19:return 3|8
 if op==3:return 3|8|((f%4)<<4)
 if op==35:return 6|8|(f<<4)
 if op==55:return 1|8|(12<<4)
 if op==111:return 1|8|(2<<4)
 if op==103:return 3|8
 if op==99:return 6|8|(2<<4)
 assert base==115
 return 0

INPUT=Path(__file__).resolve().parent/"public809-keygen-words.json"
assert hashlib.sha256(INPUT.read_bytes()).hexdigest()=='dc5212a1dd665ea91938384a800afec9526efdc3474ce12e3bedaed7dd94a5f9'
PUBLIC=json.loads(INPUT.read_text())
BASE=PUBLIC["words"]
assert len(BASE)==914 and hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in BASE)).hexdigest()==PUBLIC["code_sha256"]
SPLIT=[split_word(w) for w in BASE]
BASES=sorted({x[0] for x in SPLIT})
OPS=BASES
STREAMS=[bytes(BASES.index(b) for b,rs,i in SPLIT),bytes(r for b,rs,i in SPLIT for r in rs),b"".join(uleb(2*i if i>=0 else -2*i-1) for b,rs,i in SPLIT if i is not None)]
prior=SimpleNamespace(uleb=uleb)
