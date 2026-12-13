function construct(im,kg,rod,top,sol,claim,r29kg,r28rod,port,im760){
 const req=(b,msg)=>{if(!b)throw Error(msg)};
 const pat=n=>new RegExp("(def "+n+"[^=]*:= \\[)([\\s\\S]*?)(\\])");
 const list=(s,n)=>s.match(pat(n))[2];
 const nums=(s,n,k)=>[...list(s,n).matchAll(k===8?/(\d+)#8/g:/((?:0x)[0-9a-f]+)#(?:32|64)/g)].map(x=>BigInt(x[1]));
 const code=nums(im,"CODE_kg_start",32).map(Number), words=nums(im,"kroWords",64), orig=nums(im,"kgData",8).map(Number);
 req(words.length===96&&orig.length===250,"baseline dimensions");
 req(JSON.stringify(words.map(String))===JSON.stringify(nums(im760,"kroWords",64).map(String)),"760 target mismatch");
 req(JSON.stringify(orig)===JSON.stringify(nums(im760,"kgData",8).map(Number)),"760 data mismatch");
 req(JSON.stringify(code.slice(0,17))===JSON.stringify(nums(im760,"CODE_kg_start",32).map(Number).slice(0,17)),"760 decoder mismatch");
 const pr=JSON.parse(port).result;req(pr.physical===244&&pr.logical===253&&pr.steps===2020,"bad witness");
 const mod=code.slice();for(let i=0;i<17;i++)mod[i]=pr.code[i];
 const fmt=(arr,k,cols)=>"\n"+Array.from({length:Math.ceil(arr.length/cols)},(_,i)=>"  "+arr.slice(i*cols,(i+1)*cols).map(x=>k===8?`${x}#8`:`0x${x.toString(16).padStart(8,"0")}#32`).join(", ")).join(",\n")+"\n";
 const replaceList=(s,n,body)=>s.replace(pat(n),(_,a,b,c)=>a+body+c);
 let img=replaceList(im,"CODE_kg_start",fmt(mod,32,10));img=replaceList(img,"kgData",fmt(pr.data,8,24));img=img.replace("keygenImage.byteSize = 4954","keygenImage.byteSize = 4948");
 const offsets=r29kg.match(/def lebOffs : List Nat := \[([\s\S]*?)\]/)[1].match(/\d+/g).map(Number);
 req(JSON.stringify(offsets)===JSON.stringify(pr.offsets),"offsets differ");
 const section=s=>s.match(/theorem kg_leb_data[\s\S]*?(?=private theorem getReg_writeBytesAsWords)/)[0];
 let newRod=rod.replace(section(rod),section(r28rod)).replace("2005 2005","2020 2020").replace("0xffff00 250 _ _ KgDec.kg_len","0xffff00 244 _ _ KgDec.kg_len");
 req(!newRod.includes("0x4ffc0")&&newRod.includes("2020 2020"),"changed accepted #760 caller");
 req(top.includes("trBl 3 + 2100")&&top.includes("trBl 3 + 50"),"caller cost differs");
 const newSol0=sol.replace("= 23538 := by decide +kernel","= 23532 := by decide +kernel");
 req(newSol0!==sol,"algorithm bytes proof not changed");
 const newSol="/- R35: six-byte keygen data reduction; based on jerryfane\u0027s verified PR #760 and its credited authors. Earlier signed-digit decoder port from the R28/R29/R30 research line. Original proofs and attribution retained. -/\n"+newSol0;
 const cc=JSON.parse(claim);req(cc.S===2759&&cc.A===23538&&cc.C===551800,"unexpected claim");cc.A-=6;
 const u=x=>BigInt.asUintN(64,x),sx=(x,n)=>BigInt.asIntN(n,BigInt(x));
 function replay(c,data,seed){
  const TOP=0x1000000, BASE=0xfffd00,db=16*Math.floor((TOP-data.length)/16);req(db===0xffff00,"alignment");
  let mem=new Uint8Array(768);mem.set(data,db-BASE);let R=Array.from({length:32},(_,i)=>u(BigInt(seed)*BigInt(1009+i*13)+BigInt(i*12345)));R[0]=0n;R[2]=BigInt(db);const before=R.slice();
  let pc=0x1000,steps=0,loads=0,stores=0,trace=[],unread=true,low=TOP;
  const read=(a,n)=>{req(a>=BASE&&a+n<=TOP&&a%n===0,"read outside decoder frame");low=Math.min(a,low);let v=0n;for(let j=0;j<n;j++)v|=BigInt(mem[a-BASE+j])<<BigInt(8*j);return v};
  const write=(a,n,v)=>{req(a>=BASE&&a+n<=TOP&&a%n===0,"write outside decoder frame");low=Math.min(a,low);for(let j=0;j<n;j++)mem[a-BASE+j]=Number((v>>BigInt(j*8))&255n)};
  while(pc!==0x1044){req(++steps<10000,"nontermination");const z=c[(pc-0x1000)/4];req(z!==undefined,"bad pc");const op=z&127,rd=(z>>>7)&31,f=(z>>>12)&7,a=(z>>>15)&31,b=(z>>>20)&31,ff=z>>>25,imm=sx(z>>>20,12);let next=pc+4,v;
    if(op===0x13){v=f===0?R[a]+imm:f===1?R[a]<<BigInt((z>>>20)&63):f===5&&z>>>26===0?R[a]>>BigInt((z>>>20)&63):f===7?R[a]&u(imm):null;req(v!==null,"bad immediate");if(rd)R[rd]=u(v)}
    else if(op===0x33&&f===0){req(ff===0||ff===32,"bad ALU");if(rd)R[rd]=u(ff===32?R[a]-R[b]:R[a]+R[b])}
    else if(op===3&&f===0){if(rd)R[rd]=u(sx(read(Number(u(R[a]+imm)),1),8));loads++}
    else if(op===0x23&&f===3){const off=sx(((z>>>25)<<5)|((z>>>7)&31),12),addr=Number(u(R[a]+off));if(addr+8>Number(R[2])&&stores<95)unread=false;write(addr,8,R[b]);stores++;trace.push([Number(R[2])-db,addr+8-BASE]);}
    else if(op===0x63){const off=sx(((z>>>31)<<12)|(((z>>>7)&1)<<11)|(((z>>>25)&63)<<5)|(((z>>>8)&15)<<1),13),go=f===0?R[a]===R[b]:f===1?R[a]!==R[b]:f===4?sx(R[a],64)<sx(R[b],64):f===5?sx(R[a],64)>=sx(R[b],64):f===6?R[a]<R[b]:null;req(go!==null,"bad branch");if(go)next=pc+Number(off);}
    else throw Error("bad opcode "+op);pc=next;R[0]=0n;
  }
  const recovered=words.every((x,i)=>read(BASE+8*i,8)===x),guard=trace.every(([r,w],i)=>i===95?512+r<=w:w<512+r),frame=R.every((v,i)=>[2,5,6,7,15,28].includes(i)||v===before[i]);
  req(recovered&&guard&&unread&&frame&&stores===96&&R[2]===BigInt(BASE)&&R[15]===BigInt(BASE),"replay failed");
  return {steps,loads,stores,low,pc,sp:Number(R[2]),recovered,guard,unread,frame,trace};
 }
 const a=replay(code,orig,0),b=replay(mod,pr.data,0);let frameTrials=0;for(let seed=1;seed<=64;seed++){const x=replay(code,orig,seed),y=replay(mod,pr.data,seed);req(x.steps===a.steps&&y.steps===b.steps,"seed-dependent trace");frameTrials++}
 req(a.steps===2005&&b.steps===2020&&b.loads===253,"unexpected trace counts");
 req(JSON.stringify(b.trace.map(x=>x[0]))===JSON.stringify(offsets.slice(1)),"proof offsets mismatch replay");
 const patch={ "ShrincsGolfCandidate/Match/Machine/ImgKeygen.lean":img,"ShrincsGolfCandidate/Match/Machine/KgDec.lean":r29kg,"ShrincsGolfCandidate/Match/Machine/RodInit.lean":newRod,"Solution.lean":newSol,"claim.json":JSON.stringify(cc)+"\n"};
 return {patch,receipt:{baseline:a,candidate:b,frameTrials,changedDecoderWords:code.flatMap((x,i)=>x===mod[i]?[]:[{i,from:x.toString(16),to:mod[i].toString(16)}]),unchangedCodeSuffix:JSON.stringify(code.slice(17))===JSON.stringify(mod.slice(17)),physicalBytes:pr.data.length,logicalBytes:253,offsetWitnessMatchesTrace:true,callerStepBudgetUpper:2020+4+3+50,callerStepCap:2100,claim:cc,score:cc.S*2**26+cc.A,scope:"exact decoder instruction replay, nonzero register-frame trials, source-level proof port; no Lean kernel check, whole execution or official verification"}};
}
import {readFileSync,mkdirSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
const args=process.argv.slice(2);if(args.length!==11)throw Error("expected 10 input files in documented order and output directory");
const r=construct(...args.slice(0,10).map(p=>readFileSync(p,'utf8')));const out=args[10];for(const [p,s] of Object.entries(r.patch)){const dst=join(out,'wip','submission',p);mkdirSync(dirname(dst),{recursive:true});writeFileSync(dst,s)}writeFileSync(join(out,'replay.json'),JSON.stringify(r.receipt,null,2)+'\n');
