// Exact keygen decoder block emulation, usage node check-keygen.mjs /path/to/checkout result.json
import fs from 'node:fs'; import path from 'node:path';
function check(k,res){
const ex=(s,n,b)=>Array.from(s.match(new RegExp("def "+n+" : [^\\n]+:= \\[([\\s\\S]*?)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g")),m=>BigInt(m[1]));
let pre=ex(k,"CODE_rodec_kg_pre",32),body=ex(k,"CODE_rodec_kg",32),w=ex(k,"kroWords",64),orig=ex(k,"kgData",8).map(Number);
const mod=x=>BigInt.asUintN(64,x),sx=(x,n)=>BigInt.asIntN(n,BigInt(x));
function emu(code,data){let m=new Map(data.map((b,i)=>[0xffff00+i,b])),reg=Array(32).fill(0n);reg[2]=0xffff00n;let pc=0,steps=0,loads=0,stores=0,min=Infinity,read=0xffff00;
const load=(addr,n)=>{if(addr<0||addr+n>0x1000000||addr%n)throw Error("bad address");let v=0n;for(let i=0;i<n;i++)v|=BigInt(m.get(addr+i)||0)<<BigInt(8*i);return v;};
while(pc<code.length*4){if(++steps>10000)throw Error("loop");let x=Number(code[pc/4]),op=x&127,rd=x>>7&31,f=x>>12&7,rs=x>>15&31,rt=x>>20&31,A=reg[rs],T=reg[rt],imm=sx(x>>>20,12),next=pc+4,y=0n,write=true;
if(op===0x13){if(f===0)y=A+imm;else if(f===1)y=A<<BigInt(x>>>20&63);else throw Error("op13");}else if(op===0x37)y=sx(x&0xfffff000,32);else if(op===0x33&&f===0)y=A+T;
else if(op===3){let a=Number(A+imm);if(f===0){if(a!==read||a>=0xffff00+data.length)throw Error("read order");read++;y=sx(load(a,1),8);}else if(f===3)y=load(a,8);else throw Error("load");loads++;}
else if(op===0x23&&f===3){let off=sx(((x>>>25)<<5)|(x>>7&31),12),a=Number(A+off);if(a%8||a<0xfffd00||a+8>0x1000000)throw Error("write address");if(stores<95){min=Math.min(min,read-a-8);if(read<a+8)throw Error("overlap");}for(let i=0;i<8;i++)m.set(a+i,Number(T>>BigInt(8*i)&255n));stores++;write=false;}
else if(op===0x63){let off=sx(((x>>>31)<<12)|((x>>>7&1)<<11)|((x>>>25&63)<<5)|((x>>8&15)<<1),13);let cond=f===1?A!==T:f===5?sx(A,64)>=sx(T,64):f===6?A<T:f===7?A>=T:f===0?A===T:false;if(cond)next=pc+Number(off);write=false;}else throw Error("instruction "+x.toString(16));if(write&&rd)reg[rd]=mod(y);pc=next;}
if(stores!==96||reg[2]!==0xfffd00n||read!==0xffff00+data.length)throw Error("final state");for(let i=0;i<96;i++)if(load(0xfffd00+i*8,8)!==w[i])throw Error("word mismatch");return{steps,loads,stores,words:96,minimumUnreadMargin:min,finalSP:reg[2].toString(16)};}
const best=res.find(x=>x.name==="keygen").best;let cand=body.slice();cand[6]=BigInt((best.B<<20)|0x38293);
const a=emu([...pre.slice(0,4),...body],orig),b=emu([...pre.slice(0,4),...cand],best.data);
return{old:a,new:b,oldInstruction:body[6].toString(16),newInstruction:cand[6].toString(16),oldData:orig.length,newData:best.data.length,delta:best.delta,scope:"pre first four instructions and exact loop; skip unconditional transfer between blocks and final tail; no hash or complete keygen execution"};
}
console.log(JSON.stringify(check(fs.readFileSync(path.join(process.argv[2],"submission/ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean"),"utf8"),JSON.parse(fs.readFileSync(process.argv[3],"utf8"))),null,2));
