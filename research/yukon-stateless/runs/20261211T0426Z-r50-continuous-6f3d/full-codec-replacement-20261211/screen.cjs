#!/usr/bin/env node
"use strict";
const fs=require("node:fs");
function utf8(s){const a=[];for(const ch of s){const x=ch.codePointAt(0);if(x<128)a.push(x);else if(x<2048)a.push(192|(x>>6),128|(x&63));else if(x<65536)a.push(224|(x>>12),128|((x>>6)&63),128|(x&63));else a.push(240|(x>>18),128|((x>>12)&63),128|((x>>6)&63),128|(x&63));}return a;}
function sha256(input){const b=typeof input==="string"?utf8(input):Array.from(input),len=b.length*8,K=[],H=[],ro=(x,n)=>(x>>>n)|(x<<(32-n));let p=2;while(K.length<64){let prime=true;for(let j=2;j*j<=p;j++)if(p%j===0){prime=false;break;}if(prime){if(H.length<8)H.push((Math.sqrt(p)%1*4294967296)|0);K.push((Math.cbrt(p)%1*4294967296)|0);}p++;}b.push(128);while(b.length%64!==56)b.push(0);let hi=Math.floor(len/4294967296),lo=len>>>0;for(let s=24;s>=0;s-=8)b.push(hi>>>s&255);for(let s=24;s>=0;s-=8)b.push(lo>>>s&255);for(let o=0;o<b.length;o+=64){let w=new Array(64);for(let i=0;i<16;i++)w[i]=(b[o+4*i]<<24)|(b[o+4*i+1]<<16)|(b[o+4*i+2]<<8)|b[o+4*i+3];for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ro(x,7)^ro(x,18)^(x>>>3))+w[i-7]+(ro(y,17)^ro(y,19)^(y>>>10)))|0;}let[a,c,d,e,f,g,h,j]=H;for(let i=0;i<64;i++){let t=(j+(ro(f,6)^ro(f,11)^ro(f,25))+((f&g)^(~f&h))+K[i]+w[i])|0,u=((ro(a,2)^ro(a,13)^ro(a,22))+((a&c)^(a&d)^(c&d)))|0;j=h;h=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}const z=[a,c,d,e,f,g,h,j];for(let i=0;i<8;i++)H[i]=(H[i]+z[i])|0;}return H.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");}
function sx(x,n){return x>=2**(n-1)?x-2**n:x}
function dec(w,pc){
 const op=w&127,rd=(w>>>7)&31,f=(w>>>12)&7,a=(w>>>15)&31,b=(w>>>20)&31,f7=w>>>25;
 let name="",imm=null,target=null;
 if(op===0x33){name=({0:"add",1:"sll",2:"slt",3:"sltu",4:"xor",5:"srl",6:"or",7:"and"})[f];if(f7===32)name=f===0?"sub":"sra";if(f7===1)name=["mul","mulh","mulhsu","mulhu","div","divu","rem","remu"][f];}
 else if(op===0x13){name=["addi","slli","slti","sltiu","xori","srli","ori","andi"][f];imm=f===1||f===5?((w>>>20)&63):sx(w>>>20,12);if(f===5&&(w>>>26)===16)name="srai";}
 else if(op===3){name=["lb","lh","lw","ld","lbu","lhu","lwu"][f];imm=sx(w>>>20,12);}
 else if(op===35){name=["sb","sh","sw","sd"][f];imm=sx(((w>>>25)*32)+rd,12);}
 else if(op===55){name="lui";imm=sx(w>>>12,20);}
 else if(op===99){name=({0:"beq",1:"bne",4:"blt",5:"bge",6:"bltu",7:"bgeu"})[f];imm=sx(((w>>>31)*4096)+(((w>>>7)&1)*2048)+(((w>>>25)&63)*32)+(((w>>>8)&15)*2),13);target=pc+imm;}
 else if(op===111){name="jal";imm=sx(((w>>>31)*1048576)+(((w>>>12)&255)*4096)+(((w>>>20)&1)*2048)+(((w>>>21)&1023)*2),21);target=pc+imm;}
 else if(op===103){name="jalr";imm=sx(w>>>20,12);}
 else if(w===115)name="ecall";else name="unknown";
 return {pc,hex:w.toString(16).padStart(8,"0"),name,rd,a,b,imm,target};
}
function parseLiteralList(source,name) {
 const m=source.match(new RegExp("\\bdef "+name+"\\b[^=\\n]*:=\\s*\\[([\\s\\S]*?)\\]"));if(!m)throw Error("missing literal "+name);
 return [...m[1].matchAll(/(?:0x[0-9a-fA-F]+|\d+)(?:#\d+)?/g)].map(x=>Number(x[0].split("#")[0]));
}
function ulebBytes(n){const a=[];do{let b=n%128;n=Math.floor(n/128);if(n)b+=128;a.push(b);}while(n);return a;}
function encodeWord(r,bases) {
 const base=BigInt(bases[r.op]),op=Number(base%128n),d=BigInt(r.rd)<<7n,a=BigInt(r.rs1)<<15n,b=BigInt(r.rs2)<<20n,i=BigInt(r.imm);let w=base;
 if(op===51)w|=d|a|b;
 else if([19,3,103].includes(op))w|=d|a|((i%4096n)<<20n);
 else if(op===35)w|=a|b|((i%32n)<<7n)|(((i/32n)%128n)<<25n);
 else if(op===99)w|=a|b|(((i/4096n)%2n)<<31n)|(((i/2048n)%2n)<<7n)|(((i/32n)%64n)<<25n)|(((i/2n)%16n)<<8n);
 else if(op===55)w|=d|((i/4096n)<<12n);
 else if(op===111)w|=d|(((i/1048576n)%2n)<<31n)|(((i/4096n)%256n)<<12n)|(((i/2048n)%2n)<<20n)|(((i/2n)%1024n)<<21n);
 return Number(w);
}
function makeModel(alphabet,kind,scale,alpha){
 const local=new Map(),global=Array(alphabet).fill(1);let globalTotal=alphabet,maxTotal=0,maxCell=0;
 return{
  cdf(ctx){let c=local.get(ctx);if(!c){c={counts:Array(alphabet).fill(kind==="uniform"?1:0),total:kind==="uniform"?alphabet:0};local.set(ctx,c);}
   const counts=kind==="uniform"?c.counts:c.counts.map((v,i)=>v*globalTotal+alpha*global[i]);
   const cumulative=[0];for(const v of counts)cumulative.push(cumulative[cumulative.length-1]+v);
   maxTotal=Math.max(maxTotal,cumulative[alphabet]);return{cumulative,total:cumulative[alphabet]};},
  update(ctx,v){const c=local.get(ctx);if(!c)throw Error("model context");const step=kind==="uniform"?scale:1;c.counts[v]+=step;c.total+=step;maxCell=Math.max(maxCell,c.counts[v]);if(kind!=="uniform"){global[v]+=scale;globalTotal+=scale;}},
  info(){return{contexts:local.size,maxTotal,maxCell,globalTotal};}
 };
}
function rangeEncode(events,alphabet,modelSpec) {
 const model=makeModel(alphabet,...modelSpec),out=[];let low=0n,range=0xffffffff,cache=0,cacheSize=1,renorm=0,maxRenorm=0;
 function shiftLow(){const lo=Number(low&0xffffffffn),hi=Number(low>>32n);if(lo<0xff000000||hi!==0){let t=cache;do{out.push((t+hi)&255);t=255;}while(--cacheSize!==0);cache=lo>>>24;}cacheSize++;low=BigInt(lo&0xffffff)<<8n;}
 for(const {ctx,v}of events){const {cumulative,total}=model.cdf(ctx);range=Math.floor(range/total);if(range===0)throw Error("range unit zero");low+=BigInt(range)*BigInt(cumulative[v]);range*=cumulative[v+1]-cumulative[v];let count=0;while(range<0x1000000){range*=256;shiftLow();count++;}renorm+=count;maxRenorm=Math.max(maxRenorm,count);model.update(ctx,v);}
 for(let i=0;i<5;i++)shiftLow();
 return{bytes:out,model:model.info(),renorm,maxRenorm};
}
function rangeReader(bytes,alphabet,modelSpec) {
 const model=makeModel(alphabet,...modelSpec);let p=0,range=0xffffffff,code=0,renorm=0,maxRenorm=0;
 function read(){if(p>=bytes.length)throw Error("range input overread");return bytes[p++];}
 for(let i=0;i<5;i++)code=(code*256+read())%0x100000000;
 return{read(ctx){const {cumulative,total}=model.cdf(ctx),unit=Math.floor(range/total),scaled=Math.floor(code/unit);let v=0;while(v<alphabet&&cumulative[v+1]<=scaled)v++;if(v>=alphabet)throw Error("symbol out of bounds");code-=unit*cumulative[v];range=unit*(cumulative[v+1]-cumulative[v]);let count=0;while(range<0x1000000){range*=256;code=code*256+read();count++;}renorm+=count;maxRenorm=Math.max(maxRenorm,count);if(code>=range)throw Error("interval");model.update(ctx,v);return v;},
 info(){return{readBytes:p,availableBytes:bytes.length,renorm,maxRenorm,model:model.info()};}};
}
function replacementData(rows,constants) {
 const maxima=Array(33).fill(0);for(const r of rows)maxima[r.op]=Math.max(maxima[r.op],r.immBytes.length);
 let contexts=0;const map=maxima.map(n=>{const base=contexts;contexts+=n;return base;});
 const events=[
  rows.map((r,i)=>({ctx:i?rows[i-1].op:33,v:r.op})),
  rows.flatMap(r=>r.regBytes.map((v,i)=>({ctx:3*r.op+["rd","rs1","rs2"].indexOf(r.regFields[i]),v}))),
  rows.flatMap(r=>r.immBytes.map((v,i)=>({ctx:map[r.op]+i,v})))
 ];
 const configs=[{N:914,K:34,contexts:34,shift:5,offset:0x2400},{N:1861,K:32,contexts:99,shift:4,offset:0x3000},{N:881,K:256,contexts,shift:4,offset:0x4000}];
 const encoded=events.map((ev,i)=>rangeEncode(ev,configs[i].K,["hierarchical",1,2**configs[i].shift]));
 const readers=encoded.map((e,i)=>rangeReader(e.bytes,configs[i].K,["hierarchical",1,2**configs[i].shift]));
 const ops=[];for(let i=0;i<914;i++)ops.push(readers[0].read(i?ops[i-1]:33));
 const regs=[],imms=[];
 for(const op of ops)for(let field=0;field<3;field++)if(constants.descriptors[op]&(1<<field))regs.push(readers[1].read(3*op+field));
 for(const op of ops)if(constants.descriptors[op]&8){let done=false;for(let i=0;i<5;i++){const value=readers[2].read(map[op]+i);imms.push(value);if(value<128){done=true;break;}}if(!done)throw Error("ULEB");}
 for(let i=0;i<3;i++)if(JSON.stringify([ops,regs,imms][i])!==JSON.stringify(events[i].map(x=>x.v)))throw Error("range roundtrip");
 const le16=n=>[n&255,n>>8],books=encoded.map((e,i)=>{const cfg=configs[i],payload=e.bytes.slice();if(payload.length%2)payload.push(0);const header=[...le16(cfg.N),...le16(payload.length),...le16(cfg.K),...le16(cfg.contexts),cfg.shift,0,...le16(cfg.offset)];return{config:cfg,header,payload,bytes:[...header,...payload],range:e,read:readers[i].info()};});
 const data=[...map,...constants.descriptors,...constants.handlerOffsets,0,...books.flatMap(b=>b.bytes)];
 const unalignedPrefix=data.length;while(data.length%16)data.push(0);const prefixBytes=data.length;data.push(...constants.guestData);
 return{map,maxima,immediateContexts:contexts,books,data,unalignedPrefix,prefixBytes,prefixPadding:prefixBytes-unalignedPrefix,dataBytes:data.length,grossDataSavingBytes:2550-data.length,roundtrip:true};
}
function assembleRv64(assembly,base=4096){
 const lines=assembly.split(/\r?\n/).map(s=>s.split("#")[0].trim()).filter(Boolean),labels={};let n=0;
 for(const l of lines)if(l.endsWith(":")){if(labels[l.slice(0,-1)]!==undefined)throw Error("duplicate label");labels[l.slice(0,-1)]=base+4*n;}else n++;
 const reg=s=>{if(!/^x(?:[0-9]|[12][0-9]|3[01])$/.test(s))throw Error("register "+s);return +s.slice(1);};
 const imm=s=>Number(s),mem=s=>{const m=s.match(/^(-?\d+)\((x\d+)\)$/);if(!m)throw Error("memory "+s);return{offset:+m[1],rs:reg(m[2])}};
 const I=(v,a,f,d,op=19)=>{if(v< -2048||v>4095)throw Error("I immediate");return(((v&4095)<<20)|(a<<15)|(f<<12)|(d<<7)|op)>>>0;};
 const R=(f7,b,a,f,d)=>((f7<<25)|(b<<20)|(a<<15)|(f<<12)|(d<<7)|51)>>>0;
 const B=(v,b,a,f)=>{if(v%2||v< -4096||v>=4096)throw Error("B offset");v&=8191;return(((v>>12)<<31)|(((v>>5)&63)<<25)|(b<<20)|(a<<15)|(f<<12)|(((v>>1)&15)<<8)|(((v>>11)&1)<<7)|99)>>>0;};
 const J=(v,d)=>{if(v%2||v< -(1<<20)||v>=(1<<20))throw Error("J offset");v&=0x1fffff;return(((v>>20)<<31)|(((v>>1)&1023)<<21)|(((v>>11)&1)<<20)|(((v>>12)&255)<<12)|(d<<7)|111)>>>0;};
 const words=[],listing=[];
 for(const line of lines){if(line.endsWith(":"))continue;const first=line.indexOf(" "),op=line.slice(0,first),a=line.slice(first+1).split(",").map(s=>s.trim()),pc=base+4*words.length;let w;
  if(["addi","andi","sltiu","slli","srli"].includes(op)){const f={addi:0,andi:7,sltiu:3,slli:1,srli:5}[op];w=I(imm(a[2]),reg(a[1]),f,reg(a[0]));}
  else if(op==="lui"){const v=imm(a[1]);if(v<0||v>0xfffff)throw Error("LUI");w=((v<<12)|(reg(a[0])<<7)|55)>>>0;}
  else if(["add","sub","and","or","sll","mul","divu"].includes(op)){const[f7,f]={add:[0,0],sub:[32,0],and:[0,7],or:[0,6],sll:[0,1],mul:[1,0],divu:[1,5]}[op];w=R(f7,reg(a[2]),reg(a[1]),f,reg(a[0]));}
  else if(["lbu","lhu"].includes(op)){const m=mem(a[1]);w=I(m.offset,m.rs,op==="lbu"?4:5,reg(a[0]),3);}
  else if(["sb","sh"].includes(op)){const m=mem(a[1]),v=m.offset&4095;w=(((v>>5)<<25)|(reg(a[0])<<20)|(m.rs<<15)|((op==="sb"?0:1)<<12)|((v&31)<<7)|35)>>>0;}
  else if(["beq","bne","bltu","bgeu"].includes(op)){if(labels[a[2]]===undefined)throw Error("branch label");w=B(labels[a[2]]-pc,reg(a[1]),reg(a[0]),{beq:0,bne:1,bltu:6,bgeu:7}[op]);}
  else if(op==="jal"){if(labels[a[1]]===undefined)throw Error("jump label");w=J(labels[a[1]]-pc,reg(a[0]));}
  else if(op==="jalr")w=I(imm(a[2]),reg(a[1]),0,reg(a[0]),103);
  else throw Error("unsupported assembly "+line);
  words.push(w);listing.push({pc,word:w,assembly:line});
 }
 return{base,labels,words,listing,bytes:4*words.length};
}
function executeReplacement(image,data,expected,decode){
 const M=1<<24,mem=new Uint8Array(M),sourceBase=M-16*Math.ceil(data.length/16),regs=Array(32).fill(0);
 mem.set(data,sourceBase);regs[2]=sourceBase;for(let i=0;i<32;i++)mem[i]=(i*61+19)&255;
 let pc=image.base,steps=0,cycles=0;const counts={},writes={min:M,max:0,count:0},reads={min:M,max:0,count:0},snapshots=[];
 const code=image.words.map((word,i)=>decode(word,image.base+4*i));
 const load=(a,n)=>{if(!Number.isInteger(a)||a<0||a+n>M||a%n)throw Error("invalid load "+a+"/"+n);reads.min=Math.min(reads.min,a);reads.max=Math.max(reads.max,a+n);reads.count++;let v=0;for(let i=0;i<n;i++)v+=mem[a+i]*2**(8*i);return v;};
 const store=(a,n,v)=>{if(!Number.isInteger(a)||a<0xe00000||a+n>0xe05000||a%n)throw Error("invalid or escaping store "+a+"/"+n);writes.min=Math.min(writes.min,a);writes.max=Math.max(writes.max,a+n);writes.count++;for(let i=0;i<n;i++)mem[a+i]=Math.floor(v/2**(8*i))&255;};
 const put=(r,v)=>{if(!Number.isSafeInteger(v)||v<0)throw Error("unsupported/invalid integer "+v);if(r)regs[r]=v;};
 while(pc!==image.labels.normalizer_handoff){
  if(++steps>10000000)throw Error("step guard");const i=(pc-image.base)/4;if(!Number.isInteger(i)||!code[i])throw Error("code fetch "+pc);const d=code[i];counts[d.name]=(counts[d.name]||0)+1;cycles+=["mul","divu"].includes(d.name)?4:1;let next=pc+4;
  const a=regs[d.a],b=regs[d.b];
  switch(d.name){
   case"addi":put(d.rd,a+d.imm);break;case"andi":put(d.rd,(a&d.imm)>>>0);break;case"sltiu":put(d.rd,a<d.imm?1:0);break;
   case"slli":put(d.rd,a*2**d.imm);break;case"srli":put(d.rd,Math.floor(a/2**d.imm));break;
   case"lui":put(d.rd,d.imm*4096);break;case"add":put(d.rd,a+b);break;case"sub":put(d.rd,a-b);break;
   case"and":put(d.rd,(a&b)>>>0);break;case"or":put(d.rd,(a|b)>>>0);break;case"sll":put(d.rd,a*2**(b%64));break;
   case"mul":put(d.rd,a*b);break;case"divu":if(!b)throw Error("division by zero");put(d.rd,Math.floor(a/b));break;
   case"lbu":put(d.rd,load(a+d.imm,1));break;case"lhu":put(d.rd,load(a+d.imm,2));break;
   case"sb":store(a+d.imm,1,b);break;case"sh":store(a+d.imm,2,b);break;
   case"beq":if(a===b)next=d.target;break;case"bne":if(a!==b)next=d.target;break;case"bltu":if(a<b)next=d.target;break;case"bgeu":if(a>=b)next=d.target;break;
   case"jal":put(d.rd,pc+4);next=d.target;break;case"jalr":put(d.rd,pc+4);next=a+d.imm-(a+d.imm)%2;break;
   default:throw Error("unsupported opcode "+d.name);
  }pc=next;
  if(pc===image.labels.book_done)snapshots.push({stream:regs[21],steps,cycles,input:regs[3],nextInput:regs[18],outputEnd:regs[19]});
 }
 const offsets=[0x2400,0x3000,0x4000];for(let i=0;i<3;i++){const got=[...mem.slice(0xe00000+offsets[i],0xe00000+offsets[i]+expected[i].length)];if(JSON.stringify(got)!==JSON.stringify(expected[i]))throw Error("native output "+i);}
 for(let i=0;i<256;i++)if(mem[0xe00000+i]!==0)throw Error("virtual register slot clobber");
 for(let i=0;i<data.length;i++)if(mem[sourceBase+i]!==data[i])throw Error("source write");
 for(let i=0;i<32;i++)if(mem[i]!==((i*61+19)&255))throw Error("secret write");
 if(regs[22]!==sourceBase+33)throw Error("descriptor handoff");
 return{status:"ACTUAL_HAND_ENCODED_NATIVE_EMULATOR_ROUNDTRIP_PASSED",sourceBase,modelWrites:writes,reads,steps,cycles,operationCounts:counts,books:snapshots,finalPc:pc,descriptorPointer:regs[22],allThreeStreamsExact:true,virtualRegisterSlotsZero:true,sourceUnmodified:true,secretUnmodified:true,remarks:"Ordinary JavaScript RV64IM subset interpreter; not official isolated execution or a Lean proof."};
}
const REPLACEMENT_ASSEMBLY="entry:\naddi x29, x2, 0\naddi x28, x2, 33\naddi x3, x2, 100\nlui x26, 0xe00\naddi x26, x26, 256\nlui x6, 0x1000\naddi x21, x0, 0\nbook_init:\nlhu x20, 0(x3)\nlhu x18, 2(x3)\nlhu x12, 4(x3)\nlhu x7, 6(x3)\nlbu x14, 8(x3)\nlhu x8, 10(x3)\nadd x18, x18, x3\naddi x18, x18, 12\nlui x19, 0xe00\nadd x19, x19, x8\naddi x3, x3, 12\naddi x30, x12, 2\nmul x7, x7, x30\nadd x11, x26, x7\naddi x31, x26, 0\nzero_models:\nsh x0, 0(x31)\naddi x31, x31, 2\nbltu x31, x11, zero_models\nslli x15, x12, 1\nadd x15, x11, x15\naddi x31, x11, 0\naddi x8, x0, 1\nfill_globals:\nsh x8, 0(x31)\naddi x31, x31, 2\nbltu x31, x15, fill_globals\naddi x27, x12, 0\naddi x3, x3, 1\naddi x5, x0, 0\naddi x7, x0, 4\nread_initial:\nlbu x8, 0(x3)\naddi x3, x3, 1\nslli x5, x5, 8\nor x5, x5, x8\naddi x7, x7, -1\nbne x7, x0, read_initial\naddi x4, x0, 1\nslli x4, x4, 32\naddi x4, x4, -1\nlui x22, 0xe02\naddi x22, x22, 1024\naddi x23, x0, 33\naddi x24, x0, 0\naddi x7, x0, 1\nbne x21, x7, select\naddi x24, x0, 3\nselect:\nbeq x21, x0, opcode_context\naddi x7, x0, 1\nbeq x21, x7, register_context\nimmediate_context:\nbne x24, x0, immediate_have_opcode\nimmediate_next_opcode:\nlbu x23, 0(x22)\naddi x22, x22, 1\nadd x7, x28, x23\nlbu x25, 0(x7)\nandi x7, x25, 8\nbeq x7, x0, immediate_next_opcode\nimmediate_have_opcode:\nadd x7, x29, x23\nlbu x10, 0(x7)\nadd x10, x10, x24\njal x0, context_ready\nregister_context:\naddi x7, x0, 3\nbne x24, x7, register_test\nlbu x23, 0(x22)\naddi x22, x22, 1\nadd x7, x28, x23\nlbu x25, 0(x7)\naddi x24, x0, 0\nregister_test:\naddi x7, x0, 1\nsll x7, x7, x24\nand x7, x7, x25\nbne x7, x0, register_chosen\naddi x24, x24, 1\njal x0, register_context\nregister_chosen:\nslli x10, x23, 1\nadd x10, x10, x23\nadd x10, x10, x24\njal x0, context_ready\nopcode_context:\naddi x10, x23, 0\ncontext_ready:\nmul x10, x10, x30\nadd x10, x26, x10\njal x1, decode_symbol\nsb x16, 0(x19)\naddi x19, x19, 1\naddi x20, x20, -1\nbeq x20, x0, book_done\nbeq x21, x0, opcode_update\naddi x7, x0, 1\nbeq x21, x7, register_update\naddi x24, x24, 1\nsltiu x7, x16, 128\nbeq x7, x0, select\naddi x24, x0, 0\njal x0, select\nregister_update:\naddi x24, x24, 1\njal x0, select\nopcode_update:\naddi x23, x16, 0\njal x0, select\nbook_done:\naddi x21, x21, 1\naddi x3, x18, 0\naddi x7, x0, 3\nbltu x21, x7, book_init\naddi x22, x28, 0\njal x0, normalizer_handoff\ndecode_symbol:\nadd x15, x10, x12\nlhu x9, 0(x15)\naddi x13, x0, 1\nsll x13, x13, x14\nadd x9, x9, x13\nmul x9, x9, x27\ndivu x7, x4, x9\ndivu x8, x5, x7\naddi x16, x0, 0\naddi x13, x0, 0\nscan_frequency:\nadd x17, x10, x16\nlbu x9, 0(x17)\nmul x9, x9, x27\nslli x17, x16, 1\nadd x17, x11, x17\nlhu x17, 0(x17)\nsll x17, x17, x14\nadd x9, x9, x17\nadd x17, x13, x9\nbltu x8, x17, symbol_found\naddi x13, x17, 0\naddi x16, x16, 1\njal x0, scan_frequency\nsymbol_found:\nmul x13, x13, x7\nsub x5, x5, x13\nmul x4, x7, x9\nadd x17, x10, x16\nlbu x8, 0(x17)\naddi x8, x8, 1\nsb x8, 0(x17)\nslli x17, x16, 1\nadd x17, x11, x17\nlhu x8, 0(x17)\naddi x8, x8, 1\nsh x8, 0(x17)\nlhu x8, 0(x15)\naddi x8, x8, 1\nsh x8, 0(x15)\naddi x27, x27, 1\nbgeu x4, x6, symbol_return\nrenormalize:\nslli x4, x4, 8\nlbu x8, 0(x3)\naddi x3, x3, 1\nslli x5, x5, 8\nor x5, x5, x8\nbltu x4, x6, renormalize\nsymbol_return:\njalr x0, x1, 0\nnormalizer_handoff:\n";

function runReplacement(source){
 if(sha256(source)!=="313c22b417af6e6f92d53abdccda28f97ca48dbf24444ab5faf254f24d31be28")throw Error("source identity");
 const keys=["vmCode","vmData","descriptors","handlerOffsets","guestData","guestWords","bases"];
 for(let i=0;i<3;i++)keys.push("stream"+i+"Decoded");
 const c=Object.fromEntries(keys.map(k=>[k,parseLiteralList(source,k)]));
 const rm=source.match(/\bdef records : List Record := \[([\s\S]*?)\n\]/);if(!rm)throw Error("records");
 const records=[...rm[1].matchAll(/⟨(\d+), (\d+), (\d+), (\d+), (\d+)⟩/g)].map(m=>{const[op,rd,rs1,rs2,imm]=m.slice(1).map(Number);return{op,rd,rs1,rs2,imm}});
 const rows=records.map(r=>{const descriptor=c.descriptors[r.op],regBytes=[],regFields=[];for(const[field,bit]of[["rd",1],["rs1",2],["rs2",4]])if(descriptor&bit){regBytes.push(r[field]);regFields.push(field);}let immBytes=[];
  if(descriptor&8){const v=(r.imm>=2**31?r.imm-2**32:r.imm)/2**Math.floor(descriptor/16);if(!Number.isInteger(v))throw Error("scale");immBytes=ulebBytes(v>=0?2*v:-2*v-1);}return{...r,descriptor,regBytes,regFields,immBytes};});
 if(records.length!==914||JSON.stringify(records.map(r=>encodeWord(r,c.bases)))!==JSON.stringify(c.guestWords))throw Error("original word roundtrip");
 const generated=[rows.map(r=>r.op),rows.flatMap(r=>r.regBytes),rows.flatMap(r=>r.immBytes)];for(let i=0;i<3;i++)if(JSON.stringify(generated[i])!==JSON.stringify(c["stream"+i+"Decoded"]))throw Error("original stream");
 if(c.vmCode.length!==199||c.vmData.length!==2550||c.vmCode[45]!==0x00e022b7)throw Error("removable boundary");
 const wordBytes=ws=>ws.flatMap(w=>[w&255,w>>>8&255,w>>>16&255,w>>>24&255]);
 if(sha256(wordBytes(c.vmCode))!=="5a1dc320f10a351b19b59770c3b3a8430b69e348c29e1a1f7a000751c5f2ae1a"||sha256(c.vmData)!=="24059d9a508c5fa443ec11e43be61ded005499f74efed395d751fd3e8e337391")throw Error("original image");
 const data=replacementData(rows,c),image=assembleRv64(REPLACEMENT_ASSEMBLY),execution=executeReplacement(image,data.data,generated,dec);
 const sections=[["entry","book_init"],["book_init","select"],["select","context_ready"],["context_ready","decode_symbol"],["decode_symbol","normalizer_handoff"]].map(([from,to])=>({from,to,words:(image.labels[to]-image.labels[from])/4,bytes:image.labels[to]-image.labels[from]}));
 const models=data.books.map(b=>{const q=b.config,localBytes=q.contexts*(q.K+2),globalBytes=2*q.K;return{stream:q.offset,alphabet:q.K,allocatedContexts:q.contexts,activeContexts:b.range.model.contexts,localBytes,globalBytes,start:0xe00100,end:0xe00100+localBytes+globalBytes,localTotalWidth:2,localFrequencyWidth:1,globalFrequencyWidth:2};});
 const N=data.books.reduce((n,b)=>n+b.config.N,0),NK=data.books.reduce((n,b)=>n+b.config.N*b.config.K,0),modelZeroHalfwords=models.reduce((n,m)=>n+m.localBytes/2,0),sumK=models.reduce((n,m)=>n+m.alphabet,0);
 const maxTotal=Math.max(...data.books.map(b=>b.range.model.maxTotal)),minimumRangeUnit=Math.floor(0x1000000/maxTotal),minimumNextRange=minimumRangeUnit*16;
 if(minimumNextRange*65536<0x1000000)throw Error("renormalization bound");
 const symbolStepBound=40*N+13*NK,wrapperStepBound=20*914+(16*2742+8*914+20*1861)+(32*881+8*914),initializationStepBound=7+3*(45+24)+3*modelZeroHalfwords+3*sumK+18;
 const totalStepBound=symbolStepBound+wrapperStepBound+initializationStepBound,cycleBound=4*totalStepBound;
 if(cycleBound>=20000000||execution.steps>totalStepBound||execution.cycles>cycleBound)throw Error("bound check");
 const newEngineBytes=796-180+image.bytes+4,newImageBytes=newEngineBytes+data.dataBytes;
 return{
  status:"Completed negative replacement-codec experiment; selected source unchanged",
  input:{sourceBlob:"48c3a71922c8e8ac805058576ac8b5b5475c73d6",sourceSha256:sha256(source),sourceBytes:utf8(source).length,guestPublicCommit:"54398711633e6cc4ed9c821c6c32f5474100f076"},
  original:{engineBytes:796,dataBytes:2550,totalBytes:3346,removableCodeStart:4096,removableCodeEndExclusive:4276,removableWords:45,removableBytes:180,removableCodeSha256:sha256(wordBytes(c.vmCode.slice(0,45))),normalizerWords:45,normalizerRetained:true},
  encoding:data,
  native:{method:"Hand encoder in JavaScript; no external assembler",image,codeSha256:sha256(wordBytes(image.words)),sections,execution},
  memory:{reserveLo:0xe00000,reserveHi:0xe05000,modelAreaReusedBeforeNormalization:true,models,temporaryOpcodeStart:0xe02400,temporaryOpcodeBytes:914,registerStreamStart:0xe03000,registerStreamBytes:1861,immediateStreamStart:0xe04000,immediateStreamBytes:881,virtualRegisterSlotsStart:0xe00000,virtualRegisterSlotsBytes:256,normalizerRecordStart:0xe00100,normalizerRecordBytes:7312,additionalFinalModelEraseRequired:false,reason:"Models are initialized before use and remain inside the existing excluded reserve. Normalization later overwrites record cells. Other residual model cells are outside registers and records, and are not constrained by VmFrame."},
  boundedCost:{scope:"Analytical operational bound for the fixed codec input; not a Lean theorem",symbols:N,weightedAlphabetCount:NK,maxObservedModelTotal:maxTotal,minimumRangeUnit,minimumNextRange,maxRenormalizationBytesPerSymbol:2,symbolStepBound,wrapperStepBound,initializationStepBound,totalStepBound,cycleBound,conservativeRoundedCycleBound:20000000,maximumOrdinaryInstructionCycles:4,noHashInstructions:true,conditions:["The immutable encoded data is the exact fixed container in this result.","Every model is initialized, every interval stays valid, and model maxima match the checked fixed symbol sequence.","All secrets and hash oracles share this codec path because it reads only fixed source data, initialized models and its already decoded streams."],formalObligationsStillOpen:true},
  accounting:{replacementCodeBytes:image.bytes,removedCodeBytes:180,normalizerOpcodePointerAdjustmentBytes:4,newEngineBytes,newDataBytes:data.dataBytes,newImageBytes,baselineImageBytes:3346,netSavingBytes:3346-newImageBytes,newStartupBudgetFor200Net:data.grossDataSavingBytes+180-4-200,newStartupBudgetFor330Net:data.grossDataSavingBytes+180-4-330},
  conclusion:{decision:"Reject this concrete replacement. It grows the keygen by 208 bytes despite removing the old Huffman startup.",notAnOptimalityProof:true,noSelectedCandidateMutation:true,noLeanCertificate:true,noOfficialExecution:true,noNewQualificationJob:true}
 };
}

if(process.argv.length!==3)throw Error("usage: node screen.cjs EXACT_R50Vm.lean");
process.stdout.write(JSON.stringify(runReplacement(fs.readFileSync(process.argv[2],"utf8")),null,2)+"\n");
