function experiment(kg,sg,vf){
 const ext=(s,n,b)=>[...s.match(new RegExp("def "+n+" : [^=]+:= \\[([^\\]]+)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g"))].map(m=>Number(m[1]));
 const I=(imm,rs,f,rd,op=0x13)=>(((imm&4095)<<20)|(rs<<15)|(f<<12)|(rd<<7)|op)>>>0;
 const S=(imm,rs2,rs1,f)=>((((imm>>5)&127)<<25)|(rs2<<20)|(rs1<<15)|(f<<12)|((imm&31)<<7)|0x23)>>>0;
 const B=(off,r2,r1,f)=>((((off>>12)&1)<<31)|(((off>>5)&63)<<25)|(r2<<20)|(r1<<15)|(f<<12)|(((off>>1)&15)<<8)|(((off>>11)&1)<<7)|0x63)>>>0;
 const J=(off,rd=0)=>((((off>>20)&1)<<31)|(((off>>1)&1023)<<21)|(((off>>11)&1)<<20)|(((off>>12)&255)<<12)|(rd<<7)|0x6f)>>>0;
 const U=(imm,rd)=>((imm&0xfffff000)|(rd<<7)|0x37)>>>0;
 const sign=(v,n)=>(v<<(32-n))>>(32-n);
 const res=[];
 for(const [name,data,first,size] of [["keygen",ext(kg,"kroBytes",8),ext(kg,"CODE_kg_start",32)[0],5724],["sign",[...ext(sg,"msBytes",8),...ext(vf,"mtBytes",8),...ext(vf,"roBytes",8)],ext(sg,"CODE_sg_start",32)[0],18624]]){
  const M=2**24, oldBase=M-data.length, scratch=0x100000, end=scratch+data.length, start=0x1000+size-data.length;
  let enc=[]; for(let i=0;i<data.length;i+=8){let mask=0;for(let j=0;j<8;j++)if(data[i+j])mask|=1<<j;enc.push(mask);for(let j=0;j<8;j++)if(data[i+j])enc.push(data[i+j]);}
  const newBase=M-Math.ceil(enc.length/16)*16;
  let code=[],labels={},fix=[];
  const emit=x=>code.push(x), mark=n=>labels[n]=code.length;
  const branch=(n,r2,r1,f)=>{fix.push({i:code.length,n,r2,r1,f});emit(0)};
  const li=(rd,x)=>{let hi=(x+2048)&~4095;emit(U(hi,rd)); if(x!==hi)emit(I(x-hi,rd,0,rd));};
  emit(I(0,2,0,5));li(6,scratch);li(7,end);
  mark("outer");emit(I(0,5,4,28,3));emit(I(1,5,0,5));emit(I(8,0,0,30));
  mark("inner");emit(I(1,28,7,31));emit(I(0,0,0,29));branch("skip",0,31,0);emit(I(0,5,4,29,3));emit(I(1,5,0,5));
  mark("skip");emit(S(0,29,6,0));emit(I(1,6,0,6));emit(I(1,28,5,28));emit(I(-1,30,0,30));branch("inner",0,30,1);branch("outer",7,6,1);
  li(6,scratch);li(2,oldBase);emit(I(0,2,0,5));
  mark("copy");emit(I(0,6,3,29,3));emit(S(0,29,5,3));emit(S(0,0,6,3));emit(I(8,6,0,6));emit(I(8,5,0,5));branch("copy",7,6,1);
  for(const r of [5,6,7,28,29,30,31])emit(I(0,0,0,r));
  emit(first);emit(J(0x1004-(start+4*code.length)));
  for(const p of fix)code[p.i]=B((labels[p.n]-p.i)*4,p.r2,p.r1,p.f);
  const jump=J(start-0x1000);
  // Decode exact machine words, no use of labels or source-level ops by interpreter.
  const mem=new Uint8Array(M), ref=new Uint8Array(M);
  for(let i=0;i<80;i++)mem[i]=ref[i]=(i*73+19)&255;
  mem.set(enc,newBase);ref.set(data,oldBase);
  const regs=Array(32).fill(0n),expect=Array(32).fill(0n);regs[2]=BigInt(newBase);expect[2]=BigInt(oldBase);
  if(name==="keygen")expect[15]=BigInt(oldBase);else expect[15]=0x1000000n;
  let pc=0x1000,cycles=0,loads=0,stores=0,readSrc=0;
  const set=(r,v)=>{if(r)regs[r]=BigInt.asUintN(64,v)};
  while(pc!==0x1004){
   if(++cycles>1000000)throw Error("loop");
   const word=pc===0x1000?jump:code[(pc-start)/4];if(word===undefined)throw Error("bad pc "+pc);
   const op=word&127,rd=(word>>>7)&31,fun=(word>>>12)&7,r1=(word>>>15)&31,r2=(word>>>20)&31;let next=pc+4,imm=sign(word>>>20,12),addr;
   if(op===0x13){if(fun===0)set(rd,regs[r1]+BigInt(imm));else if(fun===7)set(rd,regs[r1]&BigInt(imm));else if(fun===5)set(rd,regs[r1]>>BigInt(imm&63));else throw Error("opimm");}
   else if(op===0x37)set(rd,BigInt(word&0xfffff000));
   else if(op===3){addr=Number(regs[r1])+imm;let k=fun===4?1:fun===3?8:0;if(!k||addr%k||addr<0||addr+k>M)throw Error("load");let v=0n;for(let i=0;i<k;i++)v|=BigInt(mem[addr+i])<<BigInt(8*i);set(rd,v);loads++;if(addr>=newBase)readSrc+=k;}
   else if(op===0x23){imm=sign((word>>>25)*32+((word>>>7)&31),12);addr=Number(regs[r1])+imm;let k=fun===0?1:fun===3?8:0;if(!k||addr%k||addr<0||addr+k>M)throw Error("store");for(let i=0;i<k;i++)mem[addr+i]=Number((regs[r2]>>BigInt(8*i))&255n);stores++;}
   else if(op===0x63){const off=sign(((word>>>31)<<12)|(((word>>>25)&63)<<5)|(((word>>>8)&15)<<1)|(((word>>>7)&1)<<11),13);if((fun===0&&regs[r1]===regs[r2])||(fun===1&&regs[r1]!==regs[r2]))next=pc+off;else if(fun!==0&&fun!==1)throw Error("branch");}
   else if(op===0x6f){let off=sign(((word>>>31)<<20)|(((word>>>21)&1023)<<1)|(((word>>>20)&1)<<11)|(word&0xff000),21);set(rd,BigInt(next));next=pc+off;}
   else throw Error("unknown "+word.toString(16));
   pc=next;
  }
  if(regs.some((r,i)=>r!==expect[i]))throw Error("reg mismatch");
  for(let i=0;i<M;i++)if(mem[i]!==ref[i])throw Error("memory mismatch "+i);
  if(readSrc!==enc.length)throw Error("source consumption "+readSrc);
  res.push({name,oldImage:size,rawBytes:data.length,compressedBytes:enc.length,loaderWords:code.length,newImage:size-data.length+enc.length+4*code.length,saving:data.length-enc.length-4*code.length,cycles,extraCycles:cycles-1,loads,stores,oldBase,newBase,pc,start,first,jump,code,enc});
 }
 return res;
}
import fs from 'node:fs';
const b=process.argv[2]+'/submission/ShrincsGolfCandidate/Match/Machine/';
console.log(JSON.stringify(experiment(...['ImgKeygen.lean','ImgSign.lean','Img.lean'].map(n=>fs.readFileSync(b+n,'utf8'))),null,2));
