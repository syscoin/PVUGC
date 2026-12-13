// Reproduce the R13 fixed-delta bias search and exact startup-decoder check.
// Usage: node reproduce.mjs /path/to/upstream-checkout
// Checkout 4d4e1d005bb823f9916a8b0e4ff76532a072825a before running.
// Original decoder lineage credited in upstream RodecS.lean.
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
const d=path.join(process.argv[2],"submission/ShrincsGolfCandidate/Match/Machine");
const img=fs.readFileSync(path.join(d,"ImgSign.lean"),"utf8"),v=fs.readFileSync(path.join(d,"Img.lean"),"utf8");
const extract=(s,n,b)=>Array.from(s.match(new RegExp("def "+n+" : [^\\n]+:= \\[([\\s\\S]*?)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g")),m=>BigInt(m[1]));
const M=1n<<64n,mask=M-1n,mod=x=>x&mask,D=0x300000000000000n;
const w=[...extract(img,"msWords",64),...extract(v,"roWords",64)],bs=extract(img,"sgData",8).map(Number);
function encode(z,B,copy){let g=mod(z-BigInt(B)+128n),a=[];do{a.unshift(Number(g%128n));g/=128n;}while(g);a[a.length-1]+=128;return (z>=mod(BigInt(a.at(-1))-256n))===copy?a:null;}
function solve(B){let bytes=[],offs=[0],dist=[];for(let i=0;i<720;i++){let best=encode(w[i],B,false),bd=0;for(let j=1;j<=Math.min(i,128);j++){if(mod(w[i-j]+(j===1?D:0n))!==w[i])continue;let a=encode(M-BigInt(j),B,true);if(a&&(!best||a.length<best.length)){best=a;bd=j;}}if(!best)return null;bytes.push(...best);offs.push(bytes.length);dist.push(bd);}let padded=Math.ceil(bytes.length/16)*16,base=0xffff70-padded,margin=Math.min(...offs.slice(1,-1).map((x,i)=>base+x-(0xffe8f0+8*(i+1))));let steps=6*720+5*bytes.length+dist.reduce((a,b)=>a+(b===0?0:b===1?6:5),0);return {B,bytes,offs,dist,padded,base,margin,steps};}
let candidates=Array.from({length:128},(_,i)=>solve(i)).filter(x=>x&&x.margin>=0).sort((a,b)=>a.padded-b.padded||a.steps-b.steps||a.bytes.length-b.bytes.length||a.B-b.B);
let a=candidates[0],data=[...a.bytes,...Array(a.padded-a.bytes.length).fill(0),...bs.slice(1712)];
function emulate(code,data,base){let m=new Map(data.map((b,i)=>[base+i,b])),regs=Array(32).fill(0n);regs[2]=BigInt(base);let pc=0,steps=0,loads=0,stores=0;const sx=(x,n)=>BigInt.asIntN(n,BigInt(x)),load=(addr,n)=>{let v=0n;for(let i=0;i<n;i++)v|=BigInt(m.get(addr+i)||0)<<BigInt(8*i);return v;};while(pc<code.length*4){if(++steps>30000)throw Error("loop");let x=Number(code[pc/4]),op=x&127,rd=x>>7&31,f=x>>12&7,rs=x>>15&31,rt=x>>20&31,A=regs[rs],T=regs[rt],imm=sx(x>>>20,12),next=pc+4,y=0n,write=true;if(op===0x13){if(f===0)y=A+imm;else if(f===1)y=A<<BigInt(x>>>20&63);else throw Error("op13");}else if(op===0x37)y=sx(x&0xfffff000,32);else if(op===0x33&&f===0)y=A+T;else if(op===3){if(f===0)y=sx(load(Number(A+imm),1),8);else if(f===3)y=load(Number(A+imm),8);else throw Error("load");loads++;}else if(op===0x23&&f===3){let off=sx(((x>>>25)<<5)|(x>>7&31),12),addr=Number(A+off);for(let i=0;i<8;i++)m.set(addr+i,Number(T>>BigInt(8*i)&255n));stores++;write=false;}else if(op===0x63){let offset=sx(((x>>>31)<<12)|((x>>7&1)<<11)|((x>>>25&63)<<5)|((x>>8&15)<<1),13);let cond=f===1?A!==T:f===5?sx(A,64)>=sx(T,64):f===6?A<T:f===7?A>=T:f===0?A===T:false;if(cond)next=pc+Number(offset);write=false;}else throw Error("instruction "+x.toString(16));if(write&&rd)regs[rd]=mod(y);pc=next;}assert.equal(pc,code.length*4);assert.equal(stores,720);assert.equal(regs[2],0xffe8f0n);for(let i=0;i<738;i++)assert.equal(load(0xffe8f0+i*8,8),w[i]);return {steps,loads,stores,tableWords:738,finalSP:"0x"+regs[2].toString(16)};}
const oldcode=extract(img,"CODE_rodec_sg",32),code=oldcode.slice();code[0]=BigInt((a.padded<<20)|0x10e13);code[11]=BigInt((a.B<<20)|0x38293);
let oldRun=emulate(oldcode,bs,0xfff8c0),newRun=emulate(code,data,a.base);
assert.equal(oldRun.steps,13108);assert.equal(newRun.steps,a.steps+7);assert.equal(a.B,33);assert.equal(data.length,1728);
console.log(JSON.stringify({oldRun,newRun,B:a.B,stream:a.bytes.length,padded:a.padded,margin:a.margin,oldA:26510,newA:26510-1856+data.length,candidates:candidates.length},null,2));
// Optional compare the generated literal lists to the preserved patch:
if(process.argv[3]){let p=fs.readFileSync(path.join(process.argv[3],"submission/ShrincsGolfCandidate/Match/Machine/ImgSign.lean"),"utf8");assert.deepEqual(extract(p,"sgData",8).map(Number),data);assert.deepEqual(extract(p,"CODE_rodec_sg",32),code);}
