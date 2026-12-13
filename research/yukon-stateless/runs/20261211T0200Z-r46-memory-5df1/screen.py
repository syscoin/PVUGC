# Run from a clean #790 checkout: python3 screen.py
import re,json
from pathlib import Path
p=Path("submission/ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean")
s=p.read_text()
def extract(name,bits):
    a=re.search(r"def "+name+r" : [^\n]*:= \[([\s\S]*?)\]",s).group(1)
    return [int(x,0) for x in re.findall(r"(0x[0-9a-f]+|\d+)#"+str(bits),a)]
raw=bytes(extract("kroBytes",8))
words=extract("kroWords",64)
M=1<<24
base=lambda n: ((M-n)//16)*16
assert len(raw)==768 and len(words)==96
valid=[t for t in range(70) if base(len(raw)-t)==base(len(raw)) and raw[:len(raw)-t].ljust(len(raw),b"\0")==raw]
assert max(valid)==15
packed=raw[:753]
a=bytearray(M); b=bytearray(M)
a[base(len(raw)):base(len(raw))+len(raw)]=raw
b[base(len(packed)):base(len(packed))+len(packed)]=packed
assert a==b
assert all(int.from_bytes(packed[8*i:8*i+8],"little")==words[i] for i in range(96))
print(json.dumps({"valid_trims":valid,"memory_bytes_equal":M,"words_equal":96,"S":2758,"A":37929,"score":(2758<<26)|37929}))
