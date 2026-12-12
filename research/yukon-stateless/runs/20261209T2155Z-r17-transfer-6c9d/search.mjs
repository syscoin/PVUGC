// Run: node search.mjs /path/to/ImgKeygen.lean
import fs from 'node:fs';
function search(kg){
 const U=x=>BigInt.asUintN(64,x),I=x=>BigInt.asIntN(64,x),sx=(x,n)=>BigInt.asIntN(n,BigInt(x));
 const vals=(n,w)=>{let a=kg.slice(kg.indexOf("def "+n+" "));a=a.slice(a.indexOf("["),a.indexOf("]"));return [...a.matchAll(new RegExp("(0x[0-9a-f]+|[0-9]+)#"+w,"g"))].map(m=>BigInt(m[1]))};
 const words=vals("kroWords",64),code=vals("CODE_kg_rodec",32).map(Number),original=vals("kgData",8).map(Number),top=0x1000000,start=top-768;
 function emulate(data,program){
 let mem=new Uint8Array(2048),lo=top-mem.length,base=16*Math.floor((top-data.length)/16);
 mem.set(data,base-lo);let r=Array(32).fill(0n),pc=0,steps=0,stores=0,loads=0,offsets=[0],strict=true;r[2]=BigInt(base);
 const load=(a,n)=>{if(a<lo||a+n>top||a%n)throw Error("load");let x=0n;for(let j=0;j<n;j++)x|=BigInt(mem[a-lo+j])<<BigInt(8*j);return x};
 const store=(a,n,x)=>{if(a<lo||a+n>top||a%n)throw Error("store");for(let j=0;j<n;j++)mem[a-lo+j]=Number(x>>BigInt(8*j)&255n)};
 while(pc!==84){if(++steps>30000)throw Error("limit");let ins=program[pc/4];if(ins===undefined)throw Error("fetch");let op=ins&127,rd=(ins>>>7)&31,fn=(ins>>>12)&7,a=(ins>>>15)&31,b=(ins>>>20)&31,imm=sx(ins>>>20,12),next=pc+4,x=null;
 if(op===0x37)x=sx(ins&0xfffff000,32);
 else if(op===0x13&&fn===0)x=r[a]+imm;
 else if(op===0x13&&fn===1)x=r[a]<<BigInt((ins>>>20)&63);
 else if(op===0x33&&fn===0&&(ins>>>25)===0)x=r[a]+r[b];
 else if(op===3&&(fn===0||fn===3)){let ad=Number(U(r[a]+imm));x=load(ad,fn===0?1:8);if(fn===0){x=sx(x,8);loads++}}
 else if(op===0x23&&fn===3){let ad=Number(U(r[a]+sx(((ins>>>25)<<5)|((ins>>>7)&31),12)));store(ad,8,r[b]);stores++;offsets.push(loads);if(stores<96&&ad+8>=base+loads)strict=false;}
 else if(op===0x63){let o=sx(((ins>>>31)<<12)|(((ins>>>7)&1)<<11)|(((ins>>>25)&63)<<5)|(((ins>>>8)&15)<<1),13);let cond=fn===1?r[a]!==r[b]:fn===5?I(r[a])>=I(r[b]):fn===6?r[a]<r[b]:null;if(cond===null)throw Error("branch");if(cond)next=pc+Number(o)}
 else throw Error("unsupported "+ins.toString(16));
 if(rd&&x!==null)r[rd]=U(x);pc=next;}
 return {steps,stores,loads,offsets,strict,base,sp:Number(r[2]),equal:words.every((v,i)=>v===load(start+i*8,8))};
 }
 function enc(c,B){let g=U(c+128n-BigInt(B)),a=[Number(g&127n)|128];g>>=7n;while(g){a.unshift(Number(g&127n));g>>=7n}return a}
 function choices(i,B){
 let out=[];for(let dist=0;dist<=i;dist++){
 let c=dist===0?words[i]:-BigInt(dist),a=enc(c,B),last=BigInt(a.at(-1)-256),v=U(c);
 if(dist===0){if(v<U(last))out.push({a,dist})}
 else if(v>=U(last)&&U(words[i-dist]+(last===-BigInt(B+1)?0x0300000000000000n:0n))===words[i])out.push({a,dist});
 }return out.sort((a,b)=>a.a.length-b.a.length||a.dist-b.dist)
 }
 function patch(ins,imm){return ((ins&0xfffff)|((imm&4095)<<20))>>>0}
 const baseRes=emulate(original,code);if(!baseRes.equal||baseRes.steps!==1949)throw Error("baseline");
 let best=null,rows=[],trials=0;
 // Search shortest local encoding and distribute continuation zero padding just before the first threatened store.
 for(let B=0;B<=127;B++){
 let cs=words.map((_,i)=>choices(i,B)[0]);if(cs.some(x=>!x))continue;
 let raw=cs.reduce((s,x)=>s+x.a.length,0);let accepted=null;
 for(let L=raw;L<=272;L++){
 let base=16*Math.floor((top-L)/16);let stream=[],offs=[0],dist=[],pad=L-raw;
 // Greedy minimum padding at each prefix; spare at first word to maximize safety.
 let req=0,cum=0;for(let i=0;i<95;i++){cum+=cs[i].a.length;req=Math.max(req,start+8*(i+1)-base-cum+1)}
 if(req>pad||base+L>top||base+L>start+768)continue;
 for(let i=0;i<96;i++){if(i===0)stream.push(...Array(pad).fill(0));stream.push(...cs[i].a);offs.push(stream.length);dist.push(cs[i].dist)}
 if(stream.length!==L)throw Error("len");
 let pr=code.slice();pr[0]=patch(pr[0],start-base);pr[3]=patch(pr[3],-B-1);pr[10]=patch(pr[10],B);
 trials++;let r;try{r=emulate(stream,pr)}catch(e){continue}
 if(r.equal&&r.strict&&r.stores===96&&r.sp===start){accepted={B,L,raw,base,pad,dist,stream,pr,r};break}
 }
 rows.push({B,raw,accepted:accepted?.L??null});
 if(accepted&&(!best||accepted.L<best.L||accepted.L===best.L&&accepted.r.steps<best.r.steps))best=accepted;
 }
 return {baseRes,rows,trials,best,originalLen:original.length,wordCount:words.length};
}
console.log(JSON.stringify(search(fs.readFileSync(process.argv[2],'utf8')),null,2));
