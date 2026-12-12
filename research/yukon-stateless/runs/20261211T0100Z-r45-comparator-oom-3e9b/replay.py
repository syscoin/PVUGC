#!/usr/bin/env python3
# Independently verify R44 data and word-indexed decoder semantics; not a Lean certificate.
import re,sys
from pathlib import Path
img,lean=map(lambda p:Path(p).read_text(),sys.argv[1:3])
def arr(text,name,bits=None):
    x=re.search(r'def '+name+r'\s*:[^=]+:=\s*\[([\s\S]*?)\]',text).group(1)
    return [int(y,0) for y in re.findall(r'(0x[0-9a-fA-F]+|[0-9]+)#'+str(bits),x)] if bits else list(map(int,re.findall(r'\d+',x)))
words=arr(img,'roWords',64); raw=arr(img,'roBytes',8); stream=arr(img,'vfDataQ',8)[288:]
dictionary=[(w>>(8*j))&255 for w in words for j in range(8)]
assert len(words)==178 and len(raw)==1424 and dictionary==raw
d=arr(lean,'tokDsts'); s=arr(lean,'tokSrcs'); out=dictionary[:824]; copies=prefix=0
assert len(d)==len(s)==95 and len(stream)==124
for k in range(94):
    n=d[k+1]-d[k]; b=stream[s[k]]
    assert len(out)==d[k] and s[k+1]-s[k]==(2 if b>=128 else 1)
    if b>=128:
        dist=stream[s[k]+1]; assert 1<=dist<=d[k] and n==256-b
        for m in range(n):
            j=d[k]+m-dist; prefix+=j<824
            v=out[j]; assert v==dictionary[d[k]+m]; out.append(v); copies+=1
    else:
        assert n==1 and b==dictionary[d[k]]; out.append(b)
    assert s[k+1]==124 or 0xfffa70+d[k+1]<=0xffff80+s[k+1]
assert out==raw and copies==536 and prefix==3
print('178 words, 1424 bytes, 94 tokens, 536 copied bytes, 3 prefix reads: PASS (finite model only)')
