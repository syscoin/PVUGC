function port(input){
 const M="ShrincsGolfCandidate/Match/Machine/";
 const assert=(x,m)=>{if(!x)throw Error(m)};
 function list(s,n,bits){let m=s.match(new RegExp("def "+n+"\\s*:[^\\n]*:=\\s*\\[([^\\]]*)\\]"));assert(m,n);return [...m[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+bits+"\\b","g"))].map(x=>BigInt(x[1]));}
 const img=input[M+"ImgKeygen.lean"],orig=list(img,"kgData",8).map(Number),target=list(img,"kroWords",64),targetBytes=list(img,"kroBytes",8).map(Number);
 assert(orig.length===250&&target.length===96&&targetBytes.length===768,"sizes");assert(orig.slice(242).every(x=>x===128),"tail");
 const effective=orig.slice(0,242).concat([0,0],Array(8).fill(128));const physical=effective.slice(16,242);
 const U=x=>BigInt.asUintN(64,x),S=x=>BigInt.asIntN(64,x);
 function finite(data){
  let p=0,offsets=[0],n=0,minGap=Infinity,words=[];for(let d=0;d<96;d++){let acc=0n,b;do{assert(p<data.length,"read past stream");b=data[p++];acc=U((acc<<7n)+BigInt(b<128?b:b-256));}while(b<128);
   let v=U(acc+129n);if((b&15)===0)v=U((v>>4n)<<7n);assert(v===target[d],"word "+d);words.push(v);n+=4+5*(p-offsets[d])+3+((b&15)===0?2:0);offsets.push(p);const gap=0xffff00+p-(0xfffd00+8*(d+1));if(d<95){assert(gap>0,"strict gap");minGap=Math.min(minGap,gap)}else assert(gap<=0,"exit");
  }assert(p===data.length,"exact length");return {offsets,loopSteps:n,minGap};}
 const a=finite(orig),b=finite(effective);assert(a.loopSteps===2002&&b.loopSteps===2012,"loop costs");
 const code=new Map();for(const [name,pc] of [["CODE_kg_start",0x1000],["CODE_kg_patch_tail",0x1088],["CODE_kg_prefix",0x1ab4],["CODE_kg_rodec",0x1c1c]])list(img,name,32).forEach((w,i)=>{assert(!code.has(pc+4*i),"overlap");code.set(pc+4*i,Number(w));});
 function replay(payload,seed){
  let db=16*Math.floor((0x1000000-payload.length)/16);assert(db===0xffff10,"base");let mem=new Map();payload.forEach((v,i)=>mem.set(db+i,v));for(let i=0;i<32;i++)mem.set(i,(seed*73+i*29)&255);const before=Array.from({length:32},(_,i)=>mem.get(i));let r=Array(32).fill(0n);r[2]=BigInt(db);let pc=0x1000,steps=0,loads=0,stores=0,lo=Infinity,hi=0;
  const sx=(n,b)=>Number(BigInt.asIntN(b,BigInt(n)));const set=(i,v)=>{if(i)r[i]=U(v)};
  function addr(a,w){a=Number(U(a));assert(Number.isSafeInteger(a)&&a>=0&&a+w<=0x1000000&&a%w===0,"bad address "+a);return a;}
  function load(a,w){a=addr(a,w);loads++;let z=0n;for(let i=0;i<w;i++)z|=BigInt(mem.get(a+i)||0)<<BigInt(8*i);return z;}
  function store(a,w,v){a=addr(a,w);assert(a>=0xfffd00,"write outside frame");stores++;lo=Math.min(lo,a);hi=Math.max(hi,a+w);for(let i=0;i<w;i++)mem.set(a+i,Number((v>>BigInt(8*i))&255n));}
  while(pc!==0x1004){assert(steps++<3000,"timeout");const w=code.get(pc);assert(w!==undefined,"fetch "+pc.toString(16));const op=w&127,rd=(w>>>7)&31,f=(w>>>12)&7,x=(w>>>15)&31,y=(w>>>20)&31,imm=sx(w>>>20,12);let next=pc+4;
   if(op===0x6f){const off=sx(((w>>>31)<<20)|(((w>>>12)&255)<<12)|(((w>>>20)&1)<<11)|(((w>>>21)&1023)<<1),21);set(rd,BigInt(pc+4));next=pc+off;}
   else if(op===0x37)set(rd,BigInt.asIntN(32,BigInt(w&0xfffff000)));
   else if(op===0x13){if(f===0)set(rd,r[x]+BigInt(imm));else if(f===1)set(rd,r[x]<<BigInt((w>>>20)&63));else if(f===5&&!(w>>>30&1))set(rd,r[x]>>BigInt((w>>>20)&63));else if(f===7)set(rd,r[x]&U(BigInt(imm)));else throw Error("opimm "+w.toString(16));}
   else if(op===0x33&&f===0)set(rd,r[x]+r[y]);
   else if(op===3){if(f===0)set(rd,BigInt.asIntN(8,load(r[x]+BigInt(imm),1)));else if(f===6)set(rd,load(r[x]+BigInt(imm),4));else throw Error("load");}
   else if(op===0x23){let off=sx(((w>>>25)<<5)|((w>>>7)&31),12);store(r[x]+BigInt(off),f===2?4:f===3?8:0,r[y]);}
   else if(op===0x63){const off=sx(((w>>>31)<<12)|(((w>>>7)&1)<<11)|(((w>>>25)&63)<<5)|(((w>>>8)&15)<<1),13);let take=f===1?r[x]!==r[y]:f===5?S(r[x])>=S(r[y]):f===6?r[x]<r[y]:null;assert(take!==null,"branch");if(take)next=pc+off;}
   else throw Error("opcode "+w.toString(16));pc=next;
  }
  assert(targetBytes.every((v,i)=>(mem.get(0xfffd00+i)||0)===v),"table bytes");assert(before.every((v,i)=>mem.get(i)===v),"input frame");assert(r[2]===0xfffd00n&&r[15]===0xfffd00n,"continuation");return {steps,loads,stores,writeMin:lo,writeEnd:hi,pc,registers:r.map(x=>x.toString(16))};
 }
 const old=replay(orig.slice(16,244),0),candidate=replay(physical,0);assert(old.steps===2026&&candidate.steps===2036,"startup counts");
 for(let seed=1;seed<=64;seed++){const x=replay(orig.slice(16,244),seed),y=replay(physical,seed);assert(JSON.stringify(x.registers)===JSON.stringify(y.registers),"register comparison");assert(x.steps===2026&&y.steps===2036,"steps");}
 function once(s,old,newv){assert(s.split(old).length===2,"unique match: "+old);return s.replace(old,newv);}
 let i=img;const oldData=i.match(/def kgData : List Byte := \[[^\]]*\]/)[0];const rows=[];for(let j=0;j<effective.length;j+=24)rows.push("  "+effective.slice(j,j+24).map(x=>x+"#8").join(", "));i=once(i,oldData,"def kgData : List Byte := [\n"+rows.join(",\n")+"\n]");i=once(i,"(kgData.drop 16).take 228","(kgData.drop 16).take 226");i=once(i,"keygenImage.byteSize = 5176","keygenImage.byteSize = 5174");
 const patch={};patch[M+"ImgKeygen.lean"]=i;
 patch[M+"KgPrefix.lean"]=input[M+"KgPrefix.lean"].replaceAll("0x80808048#64","0x8048#64").replaceAll("0x8080808080808048#64","0x8080808000008048#64");
 let d=input[M+"KgDec.lean"];const off=d.match(/def lebOffs : List Nat := \[[^\]]*\]/)[0];const ro=[];for(let j=0;j<b.offsets.length;j+=20)ro.push("  "+b.offsets.slice(j,j+20).join(", "));d=once(d,off,"def lebOffs : List Nat := [\n"+ro.join(",\n")+"\n]"); // offsets must not undergo later numeric substitutions
 // replace stream length before reinserting exact offsets, whose numeric values include 250.
 d=once(d,"def lebOffs : List Nat := [\n"+ro.join(",\n")+"\n]","__R31_OFFSETS__");
 d=d.replace(/\b250\b/g,"252").replace(/\b228\b/g,"226").replace(/\b2002\b/g,"2012").replace(/\b2004\b/g,"2014").replace(/\b2026\b/g,"2036").replaceAll("0x80808048#64","0x8048#64").replaceAll("0x8080808080808048#64","0x8080808000008048#64");
 d=once(d,"private theorem tail8 : ∀ j < 2,","private theorem tail8 : ∀ j < 4,");d=once(d,"have hj : j < 2 := by dsimp [j]; omega","have hj : j < 4 := by dsimp [j]; omega");d=once(d,"__R31_OFFSETS__","def lebOffs : List Nat := [\n"+ro.join(",\n")+"\n]");patch[M+"KgDec.lean"]=d;
 patch[M+"RodInit.lean"]=input[M+"RodInit.lean"].replace(/\b228\b/g,"226").replace(/\b2026\b/g,"2036");
 patch["Solution.lean"]=once(input["Solution.lean"],"= 24942 := by decide +kernel","= 24940 := by decide +kernel");const claim=JSON.parse(input["claim.json"]);assert(claim.S===2759&&claim.A===24942&&claim.C===551800,"claim");claim.A-=2;patch["claim.json"]=JSON.stringify(claim)+"\n";
 assert(input[M+"KeygenTop.lean"].includes("trBl 3 + 2100"),"top bound");
 return {patch,evidence:{baseFinite:a,candidateFinite:b,baseReplay:old,candidateReplay:candidate,additionalPairedSeeds:64,physicalBytes:physical.length,logicalBytes:effective.length,stepMargin:2100-2036-7-50,claim,score:claim.S*2**26+claim.A,scope:"finite conditions and independent fixed startup replay only; all Lean source changes uncompiled; no full certificate"}};
}
import fs from 'node:fs';
import path from 'node:path';
const [baseDir,out]=process.argv.slice(2); if(!baseDir||!out||fs.existsSync(out))throw Error('usage: node port.mjs BASE_SUBMISSION NEW_WIP_DIR');
const paths=["ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean","ShrincsGolfCandidate/Match/Machine/KgPrefix.lean","ShrincsGolfCandidate/Match/Machine/KgDec.lean","ShrincsGolfCandidate/Match/Machine/RodInit.lean","ShrincsGolfCandidate/Match/Machine/KeygenTop.lean","Solution.lean","claim.json"];
const input=Object.fromEntries(paths.map(p=>[p,fs.readFileSync(path.join(baseDir,p),'utf8')]));
const {patch,evidence}=port(input);for(const [p,s] of Object.entries(patch)){const f=path.join(out,'submission',p);fs.mkdirSync(path.dirname(f),{recursive:true});fs.writeFileSync(f,s);}fs.writeFileSync(path.join(out,'evidence.json'),JSON.stringify(evidence,null,2)+'\n');
