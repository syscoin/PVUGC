#!/usr/bin/env python3
"""Bounded byte-only analysis of pending PR #749. No Lean or candidate edits.
This interpreter checks only the ordinary RV64 instructions reached by the fixed
startup blocks. It is an independent executable check, not a formal certificate.
"""
from pathlib import Path
import re,json,hashlib
HERE=Path(__file__).resolve().parent
R=HERE/'source/ShrincsGolfCandidate/Match/Machine'
texts={n:(R/f'{n}.lean').read_text() for n in ['Img','ImgKeygen']}
def arr(text,name,bits):
 m=re.search(r'\bdef '+name+r'\s*:[^\n]*:=\s*\[(.*?)\]',text,re.S)
 if not m:raise ValueError(name)
 return [int(x,0) for x in re.findall(r'(0x[0-9a-fA-F]+|\d+)#'+str(bits),m.group(1))]
def putcode(code,base,words):
 for i,w in enumerate(words):code[base+4*i]=w
kc={};vc={}
putcode(kc,0x1000,arr(texts['ImgKeygen'],'CODE_kg_start',32)[:1])
for base,name in [(0x1088,'CODE_kg_patch_tail'),(0x1ab4,'CODE_kg_prefix'),(0x1c1c,'CODE_kg_rodec')]:putcode(kc,base,arr(texts['ImgKeygen'],name,32))
putcode(vc,0x1000,arr(texts['Img'],'CODE_vf_start',32)[:1])
putcode(vc,0x2690,arr(texts['Img'],'CODE_VF_boot',32))
MASK=(1<<64)-1;MEM=1<<24
def sx(v,n):return v-(1<<n) if v&(1<<(n-1)) else v
def run(code,packed,stop,expect):
 base=16*((MEM-len(packed))//16);mem={base+i:b for i,b in enumerate(packed)};reg=[0]*32;reg[2]=base;pc=0x1000;cycles=0;reads=[];writes=[];stage={}
 def load(a,n,sgn=False):
  if a%n or not(0<=a and a+n<=MEM):raise ValueError(f'invalid load {a:#x} width {n}')
  reads.append((a,n));v=sum(mem.get(a+i,0)<<(8*i) for i in range(n));return sx(v,8*n) if sgn else v
 def put(a,n,v):
  if a%n or not(0<=a and a+n<=MEM):raise ValueError(f'invalid store {a:#x} width {n}')
  writes.append((a,n))
  for i in range(n):mem[a+i]=(v>>(8*i))&255
 error=None
 try:
  while pc!=stop or cycles==0:
   if cycles>=30000:raise ValueError('bounded step limit')
   if pc not in code:raise ValueError(f'bad fetch {pc:#x}')
   if pc in (0x2700,0x2754,0x2778,0x1c1c,0x1c5c):stage[hex(pc)]={'cycles':cycles,'sp':hex(reg[2]),'dst5':hex(reg[5]),'dst6':hex(reg[6])}
   w=code[pc];op=w&127;rd=(w>>7)&31;f=(w>>12)&7;rs1=(w>>15)&31;rs2=(w>>20)&31;fun7=w>>25;imm=sx(w>>20,12);nextpc=pc+4;val=None
   if op==0x37:val=sx(w&0xfffff000,32)
   elif op==0x13:
    if f==0:val=reg[rs1]+imm
    elif f==1:val=reg[rs1]<<((w>>20)&63)
    elif f==5:val=(sx(reg[rs1],64) if (w>>30)&1 else reg[rs1])>>((w>>20)&63)
    elif f==7:val=reg[rs1]&(imm&MASK)
    elif f==6:val=reg[rs1]|(imm&MASK)
    elif f==4:val=reg[rs1]^(imm&MASK)
    elif f==3:val=int(reg[rs1]<(imm&MASK))
    else:raise ValueError(f'unsupported immediate {w:#x}')
   elif op==0x33:
    if f==0:val=reg[rs1]-reg[rs2] if fun7==32 else reg[rs1]+reg[rs2]
    elif f==1:val=reg[rs1]<<(reg[rs2]&63)
    elif f==5:val=(sx(reg[rs1],64) if fun7==32 else reg[rs1])>>(reg[rs2]&63)
    elif f==7:val=reg[rs1]&reg[rs2]
    elif f==6:val=reg[rs1]|reg[rs2]
    else:raise ValueError(f'unsupported binary {w:#x}')
   elif op==3:
    n={0:1,1:2,2:4,3:8,4:1,5:2,6:4}[f];val=load((reg[rs1]+imm)&MASK,n,f in (0,1,2))
   elif op==0x23:
    im=sx(((w>>25)<<5)|((w>>7)&31),12);put((reg[rs1]+im)&MASK,1<<f,reg[rs2])
   elif op==0x63:
    im=sx((((w>>31)&1)<<12)|(((w>>7)&1)<<11)|(((w>>25)&63)<<5)|(((w>>8)&15)<<1),13)
    a,b=reg[rs1],reg[rs2];take={0:a==b,1:a!=b,4:sx(a,64)<sx(b,64),5:sx(a,64)>=sx(b,64),6:a<b,7:a>=b}[f]
    if take:nextpc=pc+im
   elif op==0x6f:
    im=sx((((w>>31)&1)<<20)|(((w>>12)&255)<<12)|(((w>>20)&1)<<11)|(((w>>21)&1023)<<1),21);val=pc+4;nextpc=pc+im
   elif op==0x67:val=pc+4;nextpc=(reg[rs1]+imm)&~1
   else:raise ValueError(f'unsupported opcode {w:#x} at {pc:#x}')
   if val is not None and rd:reg[rd]=val&MASK
   reg[0]=0;cycles+=1;pc=nextpc&MASK
 except ValueError as e:error=str(e)
 mismatches=[]
 for addr,bs in expect:
  for i,b in enumerate(bs):
   if mem.get(addr+i,0)!=b:mismatches.append({'address':hex(addr+i),'expected':b,'actual':mem.get(addr+i,0)})
 return {
  'stored_bytes':len(packed),'data_base':hex(base),'cycles':cycles,
  'terminal_pc':hex(pc),'terminal_sp':hex(reg[2]),'error':error,
  'target_mismatch_count':len(mismatches),'first_mismatches':mismatches[:4],
  'final_registers_nonzero':{f'x{i}':hex(v) for i,v in enumerate(reg) if v},
  'lowest_read_address':hex(min((a for a,n in reads),default=0)),
  'highest_read_end':hex(max((a+n for a,n in reads),default=0)),
  'lowest_write_address':hex(min((a for a,n in writes),default=0)),
  'highest_write_end':hex(max((a+n for a,n in writes),default=0)),
  'write_count':len(writes),
  'writes_outside_expected_output_regions':sum(not any(lo<=a and a+n<=lo+len(bs) for lo,bs in expect) for a,n in writes),
  'stages':stage}
kg=arr(texts['ImgKeygen'],'kgData',8);kraw=arr(texts['ImgKeygen'],'kroBytes',8);packed=kg[16:244]
mt=arr(texts['Img'],'mtPacked',8);vf=arr(texts['Img'],'vfData',8)
expected=[(0xffe4f0,arr(texts['Img'],'r0Bytes',8)),(0xffe5f0,arr(texts['Img'],'r1Bytes',8)),(0xffe6f0,arr(texts['Img'],'r14Bytes',8)),(0xfff970,arr(texts['Img'],'mtBytes',8)),(0xfffa70,arr(texts['Img'],'roBytes',8))]
results={}
for n in range(5):results['keygen_trim_'+str(n)]=run(kc,packed[:-n] if n else packed,0x1004,[(0xfffd00,kraw)])
for n in range(3):results['verify_leading_zero_trim_'+str(n)]=run(vc,mt+vf[n:],0x19cc,expected)
for n in range(1,4):results['verify_mt_padding_trim_'+str(n)]=run(vc,mt[:-n]+vf,0x19cc,expected)
results['verify_trailing_byte_trim_1']=run(vc,(mt+vf)[:-1],0x19cc,expected)
assert results['keygen_trim_0']['cycles']==2026 and results['keygen_trim_0']['target_mismatch_count']==0 and results['keygen_trim_0']['error'] is None,results['keygen_trim_0']
assert results['verify_leading_zero_trim_0']['cycles']==14360 and results['verify_leading_zero_trim_0']['target_mismatch_count']==0 and results['verify_leading_zero_trim_0']['error'] is None,results['verify_leading_zero_trim_0']
assert results['keygen_trim_0']['final_registers_nonzero']==results['keygen_trim_2']['final_registers_nonzero']
assert results['keygen_trim_2']['writes_outside_expected_output_regions']==0
manifest=json.loads((HERE/'source-manifest.json').read_text())
for entry in manifest['files']:
 assert hashlib.sha256((HERE/'source'/entry['path']).read_bytes()).hexdigest()==entry['sha256'],entry['path']
def groups(bs,n):
 out=[];start=0
 for i,b in enumerate(bs):
  if b>=128:
   out.append((start,i+1,bs[start:i+1]));start=i+1
   if len(out)==n:return out
 raise ValueError('truncated groups')
def base128(x):
 ds=[x&127];x>>=7
 while x:ds.append(x&127);x>>=7
 ds=list(reversed(ds));ds[-1]|=128;return ds
def decode_kg(g):
 acc=0
 for b in g:acc=((acc<<7)+(b if b<128 else b-256))&MASK
 value=(acc+129)&MASK
 return (((value>>4)<<7)&MASK) if g[-1]%16==0 else value
target=arr(texts['ImgKeygen'],'kroWords',64)
shorter=[];candidate_encodings_checked=0
for d,((start,end,g),value) in enumerate(zip(groups(kg,96),target)):
 assert decode_kg(g)==value
 cs=[];direct=base128((value-1)&MASK)
 if direct[-1]%16:cs.append(direct)
 if value%128==0:cs.extend(base128((value>>7)*16+(k<<61)) for k in range(8))
 cs=[c for c in cs if decode_kg(c)==value];candidate_encodings_checked+=len(cs)
 best=min(cs,key=lambda c:(len(c),c))
 if len(best)<len(g):shorter.append({'word':d,'offset':start,'old':g,'new':best})
effective=kg[:242]+[0,0]+[0x80]*8
records=[];offset=0
for d,(start,end,g) in enumerate(groups(effective,96)):
 assert decode_kg(g)==target[d]
 src=0xffff00+end;dst=0xfffd00+8*(d+1)
 assert (dst<src if d<95 else src<=dst)
 records.append({'word':d,'start':start,'end':end,'source_minus_next_output':src-dst,'steps':7+5*(end-start)+(2 if g[-1]%16==0 else 0)})
assert records[-1]['end']==252
assert sum(r['steps'] for r in records)==2012
report={
 'exact_pending_head':manifest['head'],
 'helper_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
 'status':'Byte-only candidate; upstream S2759 claim and complete modified certificate remain unverified.',
 'all_snapshot_source_hashes_match':len(manifest['files']),
 'candidate_source_mutations':False,'lean_started':False,
 'replay_scope':{
  'initial_memory':'Fresh zeroed memory plus the image data; low-address inputs are the all-zero instance.',
  'initial_registers':'x2 is the exact dataBase; all other registers are zero, matching Riscv.initialMachine.',
  'instruction_scope':'Only the fixed entry/prefix/decoder/exit blocks through the startup continuation PC; no oracle calls or complete keygen/sign/verify run.',
  'output_checks':'All 768 keygen table bytes, terminal pc and sp, and equality of all 32 final registers against the original concrete baseline.',
  'frame_checks':'Every observed keygen write lies inside [0xfffd00,0x1000000); memory outside this range is untouched in the replay. Recorded reads remain above 0xffff00, outside the declared low-address secret-key input buffer.',
  'universal_limits':'No Lean theorem for all secret keys, arbitrary initial states, frame relations, code admission, whole-program correctness, security, or the final certificate has been established.',
  'interpreter_limits':'A small independently written RV64 subset interpreter with bounds/alignment checks, checked against two original source step-count/output baselines; not the trusted Lean kernel or an official isolated verifier.'
 },
 'bounded_startup_variants':len(results),
 'keygen_canonical_encodings_checked':candidate_encodings_checked,
 'keygen_shorter_direct_or_quotient_encodings':shorter,
 'saving':{
  'change':'kgPacked := (kgData.drop 16).take 226 instead of take 228',
  'stored_data_bytes_before':228,'stored_data_bytes_after':226,
  'keygen_image_bytes_before':5176,'keygen_image_bytes_after':5174,
  'hypothetical_A':25262,'claimed_S':2759,'claimed_C_unchanged':551800,
  'data_base_unchanged':'0xffff10',
  'effective_stream':'kgData.take 242 ++ [0,0] ++ List.replicate 8 0x80',
  'effective_stream_length':252,'outputs_checked':96,
  'target_output_bytes_checked':768,
  'loop_steps_before':2002,'loop_steps_after':2012,
  'startup_steps_before':2026,'startup_steps_after':2036,
  'cycle_delta':10,
  'minimum_positive_continue_gap_bytes':min(r['source_minus_next_output'] for r in records[:-1]),
  'last_input_end':'0xfffffc','last_output_end':'0x1000000',
  'existing_step_allowance_arithmetic':'2036 + 7 + 50 = 2093 <= 2100',
  'existing_step_allowance_remaining':7,
  'initial_last_loaded_word_before':'0x80808048','initial_last_loaded_word_after':'0x8048',
  'keygen_stored_sha256_before':hashlib.sha256(bytes(packed)).hexdigest(),
  'keygen_stored_sha256_after':hashlib.sha256(bytes(packed[:-2])).hexdigest(),
  'formal_proof_status':'Not attempted; decoder finite facts/loading/step theorems require updates and kernel checking.'
 },
 'source_sha256':{f:hashlib.sha256((R/f).read_bytes()).hexdigest() for f in ['ImgKeygen.lean','KgPrefix.lean','KgDec.lean','Img.lean','VfBoot.lean']},
 'source_contract_facts':[
  'Riscv.initialMachine has zero memory; Programs.initialState loads the image then low-address input buffers.',
  'dataBase = 16 * ((2^24 - data.length) / 16). Both 228 and 226 yield 0xffff10.',
  'The fixed tail patch writes 0x80808080 at 0xfffff4 and 0x80808080 as a dword at 0xfffff8.',
  'KgDec.accStep shifts by seven and adds the signed byte. The two implicit zeros precede an existing 0x80 terminator of an all-zero target word.',
  'Each ordinary instruction is charged one cycle; both baseline runs reproduce the source step counts before examining variants.'
 ],
 'tail_records':records[87:],
 'results':results,
 'negative_results':[
  'All 96 keygen values already have shortest direct or quotient encodings among the checked algebraic alternatives.',
  'Removing three trailing keygen bytes changes a nonzero target and eventually reads at the invalid address 0x1000000.',
  'Removing four changes dataBase to 0xffff20 and makes the fixed patch perform an invalid store.',
  'Verifier leading-group and unary-padding removal fails the unchanged fixed nibble-tail loop termination.',
  'Verifier final-byte removal corrupts two decoded bytes. No verifier saving is claimed.'
 ]
}
print(json.dumps(report,indent=2))


