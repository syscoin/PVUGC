function check(loader,kg,sg,vf){
 const assert=(v,m)=>{if(!v)throw Error(m)};
 const ext=(s,n,b)=>[...s.match(new RegExp("def "+n+" : [^=]+:= \\[([^\\]]+)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g"))].map(m=>Number(m[1]));
 const sx=(v,n)=>(v<<(32-n))>>(32-n);
 const results=[];
 for(const [name,data,first,size] of [["keygen",ext(kg,"kroBytes",8),ext(kg,"CODE_kg_start",32)[0],5724],["sign",[...ext(sg,"msBytes",8),...ext(vf,"mtBytes",8),...ext(vf,"roBytes",8)],ext(sg,"CODE_sg_start",32)[0],18624]]){
  const code=ext(loader,name+"Loader",32), enc=ext(loader,name+"Data",8), jump=Number(loader.match(new RegExp("def "+name+"Image : Image := ⟨\\[(0x[0-9a-f]+)#32\\]"))[1]);
  assert(code.at(-2)===first,"displaced word");
  const M=2**24,oldBase=M-data.length,newBase=M-Math.ceil(enc.length/16)*16,start=0x1000+size-data.length, scratch=0x100000,end=scratch+data.length;
  const mem=new Map();enc.forEach((v,i)=>{if(v)mem.set(newBase+i,v)});
  const ref=new Map();data.forEach((v,i)=>{if(v)ref.set(oldBase+i,v)});
  const reg=Array(32).fill(0n);reg[2]=BigInt(newBase);const want=Array(32).fill(0n);want[2]=BigInt(oldBase);want[15]=BigInt(name==="keygen"?oldBase:M);
  const set=(r,v)=>{if(r)reg[r]=BigInt.asUintN(64,v)};
  const residues={read:Array(8).fill(0),write:Array(8).fill(0)}, blockCounts={}, blockDefs=[[-1,1],[0,4],[4,3],[7,3],[10,2],[12,5],[17,1],[18,4],[22,6],[28,9]]; let blockLeft=0;
  let pc=0x1000,steps=0,loads=0,stores=0,src=0;const counts={}, ranges={read:[M,0],write:[M,0]};const touches=(kind,a,k)=>{ranges[kind][0]=Math.min(a,ranges[kind][0]);ranges[kind][1]=Math.max(a+k,ranges[kind][1]);assert(a>=80&&a%k===0&&a+k<=M,"input/bounds/alignment")};
  while(pc!==0x1004){
   assert(++steps<100000,"fuel");assert(pc===0x1000||(pc>=start&&(pc-start)%4===0&&(pc-start)/4<code.length),"fetch");
   const w=pc===0x1000?jump:code[(pc-start)/4],op=w&127,rd=(w>>>7)&31,f=(w>>>12)&7,r1=(w>>>15)&31,r2=(w>>>20)&31;let next=pc+4,imm=sx(w>>>20,12);
   counts[pc]=(counts[pc]||0)+1;
   if(blockLeft===0){const idx=pc===0x1000?-1:(pc-start)/4;const b=blockDefs.find(b=>b[0]===idx);assert(b,"block start "+idx);blockLeft=b[1];blockCounts[idx]=(blockCounts[idx]||0)+1;}
   blockLeft--;
   if(op===0x13){if(f===0)set(rd,reg[r1]+BigInt(imm));else if(f===7)set(rd,reg[r1]&BigInt(imm));else if(f===5&&(w>>>26)===0)set(rd,reg[r1]>>BigInt(imm&63));else throw Error("opimm");}
   else if(op===0x37)set(rd,BigInt(w&0xfffff000));
   else if(op===3){const a=Number(reg[r1])+imm,k=f===4?1:f===3?8:0;assert(k,"load opcode");touches("read",a,k);if(k===1)residues.read[a%8]++;assert(Math.floor(a/8)*8>=80,"read aligned word");assert((a>=scratch&&a+k<=end)||(a>=newBase&&a+k<=newBase+enc.length),"read footprint");let v=0n;for(let i=0;i<k;i++)v|=BigInt(mem.get(a+i)||0)<<BigInt(8*i);set(rd,v);loads++;if(a>=newBase){assert(a===newBase+src,"stream order");src+=k;}}
   else if(op===0x23){imm=sx((w>>>25)*32+((w>>>7)&31),12);const a=Number(reg[r1])+imm,k=f===0?1:f===3?8:0;assert(k,"store opcode");touches("write",a,k);if(k===1)residues.write[a%8]++;assert(Math.floor(a/8)*8>=80,"write aligned word");assert((a>=scratch&&a+k<=end)||(a>=oldBase&&a+k<=M),"write footprint");for(let i=0;i<k;i++){const v=Number((reg[r2]>>BigInt(8*i))&255n);if(v)mem.set(a+i,v);else mem.delete(a+i);}stores++;}
   else if(op===0x63){const off=sx(((w>>>31)<<12)|(((w>>>25)&63)<<5)|(((w>>>8)&15)<<1)|(((w>>>7)&1)<<11),13);assert(f===0||f===1,"branch");if((reg[r1]===reg[r2])===(f===0))next=pc+off;}
   else if(op===0x6f){const off=sx(((w>>>31)<<20)|(((w>>>21)&1023)<<1)|(((w>>>20)&1)<<11)|(w&0xff000),21);set(rd,BigInt(next));next=pc+off;}
   else throw Error("unexpected opcode");
   if(blockLeft!==0)assert(next===pc+4,"mid-block branch");pc=next;
  }
  assert(blockLeft===0,"block completion");assert(src===enc.length,"consumption");assert(mem.size===ref.size&&[...ref].every(([a,v])=>mem.get(a)===v),"memory");assert(reg.every((v,i)=>v===want[i]),"regs");assert(steps===(name==="keygen"?7490:60272),"steps");
  assert(blockDefs.reduce((n,[i,k])=>n+k*(blockCounts[i]||0),0)===steps,"block step sum");results.push({residues,blockCounts,name,steps,extra:steps-1,loads,stores,src,ranges,counts,oldBase,newBase,start,oldImage:size,newImage:size-data.length+enc.length+4*code.length,inputFrame:"all addresses below 80 excluded from reads and writes",hashCalls:0});
 }
 return results;
}
import fs from 'node:fs';
const b=process.argv[2]+'/submission/ShrincsGolfCandidate/Match/Machine/';
console.log(JSON.stringify(check(fs.readFileSync(process.argv[3],'utf8'),...['ImgKeygen.lean','ImgSign.lean','Img.lean'].map(n=>fs.readFileSync(b+n,'utf8'))),null,2));
