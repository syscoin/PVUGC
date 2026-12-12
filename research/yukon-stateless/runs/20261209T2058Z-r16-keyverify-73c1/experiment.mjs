function experiment(kg,kd,ri,sol,cl,vf){
 const U=x=>BigInt.asUintN(64,x),I=x=>BigInt.asIntN(64,x);
 const vals=(s,n,w)=>{let a=s.slice(s.indexOf("def "+n+" "));a=a.slice(a.indexOf("["),a.indexOf("]"));return [...a.matchAll(new RegExp("(0x[0-9a-f]+|[0-9]+)#"+w,"g"))].map(m=>BigInt(m[1]))};
 const bytes=vals(kg,"kgData",8).map(Number),words=vals(kg,"kroWords",64),code=vals(kg,"CODE_kg_rodec",32).map(Number);
 const verifyWords=vals(vf,"roWords",64),verifyBytes=vals(vf,"vfData",8).map(Number);
 if(bytes.length!==272||words.length!==96||code.length!==21||verifyWords.length!==178||verifyBytes.length!==576)throw Error("baseline shape");
 function emulate(data,program,target,basePC,tailStop,decodedWords){
  let mem=new Uint8Array(2048),lo=0x1000000-mem.length,top=0x1000000,base=16*Math.floor((top-data.length)/16);
  mem.set(data,base-lo);
  let r=Array(32).fill(0n),pc=basePC,steps=0,loads=0,stores=0,readHigh=base,overlap=[],offsets=[0];r[2]=BigInt(base);
  const check=(a,n)=>{if(a<lo||a+n>top||a%n)throw Error("address "+a+"/"+n)};
  const load=(a,n)=>{check(a,n);let x=0n;for(let j=0;j<n;j++)x|=BigInt(mem[a-lo+j])<<BigInt(8*j);return x};
  const store=(a,n,x)=>{check(a,n);for(let j=0;j<n;j++)mem[a-lo+j]=Number(x>>BigInt(8*j)&255n)};
  const sx=(v,b)=>BigInt.asIntN(b,BigInt(v));
  while(pc!==tailStop){if(++steps>30000)throw Error("limit");let ins=program[(pc-basePC)/4];if(ins===undefined)throw Error("fetch "+pc);let op=ins&127,rd=(ins>>>7)&31,f=(ins>>>12)&7,a=(ins>>>15)&31,b=(ins>>>20)&31,imm=sx(ins>>>20,12),next=pc+4,x=null;
   if(op===0x37)x=sx(ins&0xfffff000,32);
   else if(op===0x13&&f===0)x=r[a]+imm;
   else if(op===0x13&&f===1)x=r[a]<<BigInt((ins>>>20)&63);
   else if(op===0x33&&f===0&&(ins>>>25)===0)x=r[a]+r[b];
   else if(op===3&&(f===0||f===3)){let ad=Number(U(r[a]+imm));x=load(ad,f===0?1:8);if(f===0){x=sx(x,8);loads++;readHigh=Math.max(readHigh,ad+1)}}
   else if(op===0x23&&f===3){let ad=Number(U(r[a]+sx(((ins>>>25)<<5)|((ins>>>7)&31),12)));store(ad,8,r[b]);stores++;offsets.push(readHigh-base);if(stores<decodedWords&&ad+8>=readHigh)overlap.push({stores,end:ad+8,readHigh});}
   else if(op===0x63){let o=sx(((ins>>>31)<<12)|(((ins>>>7)&1)<<11)|(((ins>>>25)&63)<<5)|(((ins>>>8)&15)<<1),13);let cond=f===1?r[a]!==r[b]:f===5?I(r[a])>=I(r[b]):f===6?r[a]<r[b]:null;if(cond===null)throw Error("branch");if(cond)next=pc+Number(o)}
   else throw Error("unsupported "+ins.toString(16));
   if(rd&&x!==null)r[rd]=U(x);pc=next;
  }
  let got=Array.from({length:target.length},(_,j)=>load(top-target.length*8+j*8,8));
  return {steps,loads,stores,base:base.toString(16),sp:r[2].toString(16),matches:got.filter((x,i)=>x===target[i]).length,overlap,offsets,allEqual:got.every((x,i)=>x===target[i])}
 }
 let attempts=[];for(let d=0;d<=9;d++){if(bytes.slice(0,d).some(Boolean))throw Error("nonzero removal");let r=emulate(bytes.slice(d),code,words,0x1000,0x1054,96);attempts.push({removed:d,length:bytes.length-d,...r})}
 if(!attempts[0].allEqual||attempts[0].steps!==1949)throw Error("baseline mismatch");
 let best=attempts.filter(x=>x.allEqual&&x.stores===96&&x.overlap.length===0&&x.sp==="fffd00").at(-1);if(best.removed!==6)throw Error("unexpected candidate "+JSON.stringify(best));
 // Verify-image data: reproduce exact signed digit stream and raw tail.
 const vcode=vals(vf,"CODE_VF_rodec",32).map(Number).slice(0,21);
 const vres=emulate(verifyBytes,vcode,verifyWords,0x26e0,0x2734,160);
 if(!vres.allEqual||vres.stores!==160||vres.steps!==3244)throw Error("verify baseline "+JSON.stringify(vres));
 // exact patch: leave all 21 decoder instructions and addresses unchanged.
 const list=(a,fmt)=>"[\n"+Array.from({length:Math.ceil(a.length/24)},(_,i)=>"  "+a.slice(i*24,i*24+24).map(fmt).join(", ")).join(",\n")+"\n]";
 const editList=(s,n,a,fmt)=>{let start=s.indexOf("def "+n+" "),i=s.indexOf("[",start),j=s.indexOf("]",i);if(start<0||i<0||j<0)throw Error(n);return s.slice(0,i)+list(a,fmt)+s.slice(j+1)};
 let newKG=editList(kg,"kgData",bytes.slice(best.removed),x=>x+"#8").replace("keygenImage.byteSize = 5256","keygenImage.byteSize = 5250");
 let newKD=editList(kd,"lebOffs",best.offsets,x=>String(x)).replace(/\b272\b/g,"266").replace(/\b1944\b/g,"1914").replace(/\b1949\b/g,"1919").replace("else 0xfffef0 + lebOff (d + 1) = 0xfffd00 + 8 * (d + 1)","else 0xfffef0 + lebOff (d + 1) ≤ 0xfffd00 + 8 * (d + 1)");
 // restore any accidentally replaced offsets from the list (offsets <266 except final).
 newKD=editList(newKD,"lebOffs",best.offsets,x=>String(x));
 let newRI=ri.replace(/theorem kg_leb_data[\s\S]*?(?=\ntheorem keygen_fold)/,"theorem kg_leb_data : KgDec.LebAt (RodInit.dataSt 0xfffef0 kgData) := by\n  decide +kernel\n").replace(/\b1949\b/g,"1919");
 const claim=JSON.parse(cl);claim.A-=best.removed;
 let newSol=sol.replace("= 25348 := by decide +kernel","= "+claim.A+" := by decide +kernel");
 return {attempts:attempts.map(({offsets,...r})=>r),best,verify:{steps:vres.steps,stores:vres.stores,matches:vres.matches,base:vres.base},claim,score:claim.S*2**26+claim.A,files:{"ImgKeygen.lean":newKG,"KgDec.lean":newKD,"RodInit.lean":newRI,"Solution.lean":newSol,"claim.json":JSON.stringify(claim)+"\n"}}
}
import fs from "node:fs";
const root=process.argv[2], dst=process.argv[3];const p=root+"/submission/ShrincsGolfCandidate/Match/Machine/";const rd=x=>fs.readFileSync(x,"utf8");const result=experiment(rd(p+"ImgKeygen.lean"),rd(p+"KgDec.lean"),rd(p+"RodInit.lean"),rd(root+"/submission/Solution.lean"),rd(root+"/submission/claim.json"),rd(p+"Img.lean"));fs.mkdirSync(dst,{recursive:true});for(const [n,s] of Object.entries(result.files))fs.writeFileSync(dst+"/"+n,s);delete result.files;console.log(JSON.stringify(result,null,2));
