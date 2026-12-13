function audit(img,proof,prefix,rod,physicalLength){
  const ck=(x,m)=>{if(!x)throw Error(m)};
  function list(n,bits){const m=img.match(new RegExp("def "+n+"\\s*:[^\\n]*:=\\s*\\[([^\\]]*)\\]"));ck(m,n);return [...m[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+bits+"\\b","g"))].map(x=>BigInt(x[1]));}
  const logical=list("kgData",8).map(Number),expected=list("kroBytes",8).map(Number),words=list("kroWords",64);
  const payload=logical.slice(16,16+physicalLength),top=0x1000000,db=(top-payload.length)&~15;ck(db===0xffff10,"aligned base");
  const mem=new Map(payload.map((x,i)=>[db+i,x])),written=new Set(),read=new Set(),loadPcs=new Map(),writes=new Set(),insns=new Map();
  const code=new Map();for(const [n,pc] of [["CODE_kg_start",0x1000],["CODE_kg_patch_tail",0x1088],["CODE_kg_prefix",0x1ab4],["CODE_kg_rodec",0x1c1c]])list(n,32).forEach((w,i)=>{ck(!code.has(pc+4*i),"overlap");code.set(pc+4*i,Number(w))});
  const U=x=>BigInt.asUintN(64,x),S=x=>BigInt.asIntN(64,x),sx=(x,b)=>Number(BigInt.asIntN(b,BigInt(x)));
  const reg=Array(32).fill(0n);reg[2]=BigInt(db);
  let pc=0x1000,steps=0,restoreSeen=false,loads=0,stores=0,firstRead=top,lastRead=0,readsFromZero=0,logicalChecks=0;
  function addr(a,w){const i=Number(U(a));ck(i>=0xfffd00&&i+w<=top&&i%w===0,"out of high frame "+i.toString(16));return i}
  function load(a,w){const i=addr(a,w);loads++;let n=0n;for(let j=0;j<w;j++){const k=i+j;read.add(k);if(!written.has(k)&&!mem.has(k))readsFromZero++;n|=BigInt(mem.get(k)??0)<<BigInt(8*j)}firstRead=Math.min(firstRead,i);lastRead=Math.max(lastRead,i+w);loadPcs.set(pc,(loadPcs.get(pc)||0)+1);return n}
  function store(a,w,v){const i=addr(a,w);stores++;for(let j=0;j<w;j++){const k=i+j;writes.add(k);written.add(k);mem.set(k,Number(U(v)>>BigInt(j*8)&255n))}}
  function set(i,v){if(i)reg[i]=U(v)}
  function wordAt(a){return Array.from({length:8},(_,i)=>BigInt(mem.get(a+i)??0)<<BigInt(i*8)).reduce((x,y)=>x|y,0n)}
  while(pc!==0x1004){
    if(pc===0x1c1c&&!restoreSeen){restoreSeen=true;for(let i=0;i<logical.length;i++){ck((mem.get(0xffff00+i)??0)===logical[i],"restored logical byte "+i);logicalChecks++}if(physicalLength===226){ck(wordAt(0xfffff0)===0x8080808000008048n,"tail low");ck(wordAt(0xfffff8)===0x80808080n,"tail high")}}
    ck(++steps<3000,"step cap");const w=code.get(pc);ck(w!==undefined,"unmodeled fetch");insns.set(pc,(insns.get(pc)||0)+1);const op=w&127,rd=w>>>7&31,f=w>>>12&7,x=w>>>15&31,y=w>>>20&31,imm=sx(w>>>20,12);let next=pc+4;
    if(op===0x6f){set(rd,BigInt(pc+4));next=pc+sx((w>>>31)*1048576+((w>>>12)&255)*4096+((w>>>20)&1)*2048+((w>>>21)&1023)*2,21)}
    else if(op===0x37)set(rd,BigInt.asIntN(32,BigInt(w&0xfffff000)));
    else if(op===0x13){if(f===0)set(rd,reg[x]+BigInt(imm));else if(f===1)set(rd,reg[x]<<BigInt(y+32*(w>>>25&1)));else if(f===5&&!(w>>>30&1))set(rd,reg[x]>>BigInt(y+32*(w>>>25&1)));else if(f===7)set(rd,reg[x]&U(BigInt(imm)));else throw Error("opimm")}
    else if(op===0x33&&f===0)set(rd,reg[x]+reg[y]);
    else if(op===3){if(f===0)set(rd,BigInt.asIntN(8,load(reg[x]+BigInt(imm),1)));else if(f===6)set(rd,load(reg[x]+BigInt(imm),4));else throw Error("load")}
    else if(op===0x23){ck(f===2||f===3,"store width");store(reg[x]+BigInt(sx((w>>>25)*32+(w>>>7&31),12)),f===2?4:8,reg[y])}
    else if(op===0x63){const off=sx((w>>>31)*4096+(w>>>7&1)*2048+(w>>>25&63)*32+(w>>>8&15)*2,13);let take=f===1?reg[x]!==reg[y]:f===5?S(reg[x])>=S(reg[y]):f===6?reg[x]<reg[y]:null;ck(take!==null,"branch");if(take)next=pc+off}
    else throw Error("unmodeled opcode");
    pc=next;
  }
  ck(restoreSeen,"restore not seen");ck(expected.length===768&&words.length===96,"target size");
  for(let i=0;i<768;i++)ck((mem.get(0xfffd00+i)??0)===expected[i],"target byte "+i);
  for(let i=0;i<96;i++)ck(wordAt(0xfffd00+8*i)===words[i],"target word "+i);
  ck(writes.size===768,"write frame complete");ck(reg[2]===0xfffd00n&&reg[15]===0xfffd00n,"register endpoints");
  // Exact comparison of proof table offsets against signed terminator boundaries and cost.
  let offsets=[0],cost=0,acc=0n,idx=0,minGap=10000;
  for(let j=0;j<logical.length;j++){let b=logical[j];acc=U((acc<<7n)+BigInt(b<128?b:b-256));if(b>=128){let v=U(acc+129n);if((b&15)===0)v=U((v>>4n)<<7n);ck(v===words[idx],"finite decoder "+idx);const e=j+1,gap=0xffff00+e-(0xfffd00+8*(idx+1));ck(idx===95?gap<=0:gap>0,"in-place condition");if(idx!==95)minGap=Math.min(minGap,gap);cost+=7+5*(e-offsets[idx])+((b&15)===0?2:0);offsets.push(e);idx++;acc=0n}}
  ck(idx===96&&offsets.at(-1)===logical.length,"finite exact termination");
  if(proof){
    const m=proof.match(/def lebOffs : List Nat := \[([^\]]*)\]/);const o=m[1].match(/\d+/g).map(Number);ck(JSON.stringify(o)===JSON.stringify(offsets),"actual Lean offsets mismatch");
    ck(proof.includes("kgData.length = "+logical.length),"Lean length");ck(proof.includes("dwStepsFrom 0 96 = "+cost),"Lean loop count");
    ck(proof.includes("Steps keygenImage s "+steps+" "+steps),"Lean startup count");
    ck(prefix.includes("0x8080808000008048#64")&&rod.includes("kgPacked.length = 226")&&rod.includes(" "+steps+" "+steps+" u"),"caller constants");
  }
  return {physicalLength,logicalLength:logical.length,logicalChecks,steps,loads,stores,distinctReadBytes:read.size,distinctWriteBytes:writes.size,firstRead:firstRead.toString(16),lastReadExclusive:lastRead.toString(16),readsFromInitialZero:readsFromZero,loadPcs:[...loadPcs].map(([x,n])=>[x.toString(16),n]),finiteConditions:idx,loopCost:cost,minGap,registers:reg.map(x=>x.toString(16)),frame:"all read and write accesses confined above 0xfffd00; initial low input not read or written; replay independent of arbitrary secret key bytes under specified initial-state convention",instructionCounts:[...insns].map(([x,n])=>[x.toString(16),n])};
}
export {audit};
