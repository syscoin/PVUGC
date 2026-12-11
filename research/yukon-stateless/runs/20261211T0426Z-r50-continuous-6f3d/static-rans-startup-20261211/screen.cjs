#!/usr/bin/env node
"use strict";
// Deterministic static-rANS diagnostic; never edits candidate sources or proof caches.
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
function decodeBook(counts,symbols,payload,n){const lens=[];counts.forEach((k,i)=>{for(let j=0;j<k;j++)lens.push(i+1)});let canonical=[],code=0,prev=0;for(let i=0;i<symbols.length;i++){code*=2**(lens[i]-prev);canonical.push({code,len:lens[i],symbol:symbols[i]});code++;prev=lens[i];}let pos=0,out=[];for(let j=0;j<n;j++){let v=0,found=false;for(let len=1;len<=counts.length;len++){v=2*v+((payload[pos>>3]>>(7-(pos&7)))&1);pos++;let q=canonical.find(z=>z.len===len&&z.code===v);if(q){out.push(q.symbol);found=true;break}}if(!found)throw Error("bad code");}return{out,bitCount:pos,padding:payload.length*8-pos};}
function freqBook(f) {
  const entries=Object.entries(f).map(([s,w])=>({s:+s,w,n:[+s]}));
  if(!entries.length)return{bits:0,symbols:0,max:0,tableBytes:2,lengths:{}};
  const lens={};for(const {s} of entries)lens[s]=0;
  const q=entries.slice();let next=Math.max(256,...entries.map(x=>x.s+1));
  while(q.length>1){q.sort((a,b)=>a.w-b.w||a.s-b.s);const a=q.shift(),b=q.shift(),n=a.n.concat(b.n);for(const s of n)lens[s]++;q.push({s:next++,w:a.w+b.w,n});}
  const bits=entries.reduce((n,x)=>n+x.w*lens[x.s],0),max=Math.max(...Object.values(lens));
  return{bits,symbols:entries.length,max,tableBytes:2+entries.length+max,lengths:lens};
}
function frequencies(a){const f={};for(const v of a)f[v]=(f[v]||0)+1;return f;}
function combine(a,b){const c={...a};for(const[k,v]of Object.entries(b))c[k]=(c[k]||0)+v;return c;}
function ransEncode(events,models,scale){
 const M=2**scale,L=2**23,stack=[];let x=L,maxRenorm=0,renorm=0;
 for(let i=events.length-1;i>=0;i--){const {ctx,v}=events[i],m=models[ctx],f=m.frequency[v],cum=m.cumulative[v];if(!(f>0))throw Error("zero frequency");
  const cutoff=(L/M)*256*f;let count=0;while(x>=cutoff){stack.push(x%256);x=Math.floor(x/256);count++;}renorm+=count;maxRenorm=Math.max(maxRenorm,count);
  x=Math.floor(x/f)*M+(x%f)+cum;if(!Number.isSafeInteger(x)||x<0||x>=2**32)throw Error("state");
 }
 const bytes=[x%256,Math.floor(x/256)%256,Math.floor(x/65536)%256,Math.floor(x/16777216)%256,...stack.reverse()];
 return{bytes,renorm,maxRenorm,initialState:x,terminalState:L};
}
function ransReader(bytes,models,scale){
 const M=2**scale,L=2**23;let p=4,x=bytes[0]+256*bytes[1]+65536*bytes[2]+16777216*bytes[3],renorm=0,maxRenorm=0,scans=0;
 return{read(ctx){const m=models[ctx],slot=x%M;let v=0;while(v<m.frequency.length&&slot>=m.cumulative[v]+m.frequency[v]){v++;scans++;}if(v===m.frequency.length||!m.frequency[v])throw Error("uncovered rANS slot");
  x=m.frequency[v]*Math.floor(x/M)+slot-m.cumulative[v];let count=0;while(x<L){if(p===bytes.length)throw Error("rANS overread");x=x*256+bytes[p++];count++;}renorm+=count;maxRenorm=Math.max(maxRenorm,count);return v;},
 info(){return{readBytes:p,availableBytes:bytes.length,finalState:x,renorm,maxRenorm,scans};}};
}
function makeFrequencyModel(frequency){
 let n=0;const cumulative=frequency.map(v=>{const c=n;n+=v;return c;});return{frequency,cumulative,total:n};
}
function normalizeFrequencies(counts,K,scale){
 const M=2**scale,total=Object.values(counts).reduce((n,x)=>n+x,0),f=Array(K).fill(0);for(const[s,n]of Object.entries(counts))f[+s]=Math.max(1,Math.floor(M*n/total));let used=f.reduce((a,b)=>a+b,0);
 while(used<M){let best=-1,gain=-1;for(const[s,n]of Object.entries(counts)){const i=+s,d=n*Math.log2((f[i]+1)/f[i]);if(d>gain){gain=d;best=i;}}f[best]++;used++;}
 while(used>M){let best=-1,loss=Infinity;for(const[s,n]of Object.entries(counts)){const i=+s;if(f[i]>1){const d=n*Math.log2(f[i]/(f[i]-1));if(d<loss){loss=d;best=i;}}}if(best<0)throw Error("normalization alphabet");f[best]--;used--;}
 return makeFrequencyModel(f);
}
function uleb(n){const out=[];do{const b=n%128;n=Math.floor(n/128);out.push(b+(n?128:0));}while(n);return out;}
function globalRansScreen(stream,K,hf){
 const counts={};for(const v of stream)counts[v]=(counts[v]||0)+1;const events=stream.map(v=>({ctx:0,v})),variants=[];
 for(const scale of[8,9,10,11,12]){
  if(Object.keys(counts).length>2**scale)continue;
  const model=normalizeFrequencies(counts,K,scale),encoded=ransEncode(events,[model],scale),reader=ransReader(encoded.bytes,[model],scale),got=events.map(()=>reader.read(0));if(JSON.stringify(got)!==JSON.stringify(stream)||reader.info().finalState!==2**23||reader.info().readBytes!==encoded.bytes.length)throw Error("global roundtrip");
  const present=model.frequency.map((f,s)=>({f,s})).filter(x=>x.f);
  const pairModel=present.flatMap(x=>[x.s,...uleb(x.f)]),bitmap=Array(Math.ceil(K/8)).fill(0);for(const x of present)bitmap[x.s>>3]|=1<<(x.s&7);
  const bitmapModel=[...bitmap,...present.flatMap(x=>uleb(x.f))];
  variants.push({scale,kind:"normalized-pairs",modelBytes:pairModel.length,headerBytes:4,payloadBytes:encoded.bytes.length,totalBytes:4+pairModel.length+encoded.bytes.length,roundtrip:true,model,encoded,read:reader.info()});
  variants.push({scale,kind:"normalized-bitmap",modelBytes:bitmapModel.length,headerBytes:4,payloadBytes:encoded.bytes.length,totalBytes:4+bitmapModel.length+encoded.bytes.length,roundtrip:true,model,encoded,read:reader.info()});
 }
 const h=hf(stream),scale=h.max,frequency=Array(K).fill(0);for(const[s,len]of Object.entries(h.lengths))frequency[+s]=2**(scale-len);
 const model=makeFrequencyModel(frequency),encoded=ransEncode(events,[model],scale),reader=ransReader(encoded.bytes,[model],scale),got=stream.map(()=>reader.read(0));if(JSON.stringify(got)!==JSON.stringify(stream)||reader.info().finalState!==2**23||reader.info().readBytes!==encoded.bytes.length)throw Error("dyadic roundtrip");
 const present=Object.keys(h.lengths).map(Number).sort((a,b)=>a-b),bitmap=Array(Math.ceil(K/8)).fill(0);for(const s of present)bitmap[s>>3]|=1<<(s&7);
 for(const kind of["dyadic-dense","dyadic-bitmap"]){const symbolCount=kind==="dyadic-dense"?K:present.length,modelBytes=Math.ceil(symbolCount/2)+(kind==="dyadic-bitmap"?bitmap.length:0);variants.push({scale,kind,modelBytes,headerBytes:4,payloadBytes:encoded.bytes.length,totalBytes:4+modelBytes+encoded.bytes.length,roundtrip:true,model,encoded,read:reader.info()});}
 variants.sort((a,b)=>a.totalBytes-b.totalBytes);return{best:variants[0],variants};
}
function fewContexts(events,K,contextCount,kind){
 const groups0={};for(const e of events)(groups0[e.ctx]??=[]).push(e.v);
 function makeBook(f){const b=freqBook(f);if(b.symbols===1){const s=+Object.keys(f)[0];b.lengths[s]=1;b.bits=f[s];b.max=1;}return b;}
 function modelSize(b){return kind==="dense"?Math.ceil(K/2):Math.ceil(K/8)+Math.ceil(b.symbols/2);}
 let gs=Object.entries(groups0).map(([key,a])=>{const f=frequencies(a);return{keys:[+key],f,b:makeBook(f)};});const candidates=[];
 while(true){
  if(gs.length<=8){
   const selectors=Array(contextCount).fill(0);gs.forEach((g,i)=>g.keys.forEach(ctx=>selectors[ctx]=i));
   const scale=Math.max(...gs.map(g=>g.b.max)),models=gs.map(g=>{const f=Array(K).fill(0);for(const[s,len]of Object.entries(g.b.lengths))f[+s]=2**(scale-len);return makeFrequencyModel(f);}),ev=events.map(e=>({ctx:selectors[e.ctx],v:e.v})),encoded=ransEncode(ev,models,scale),reader=ransReader(encoded.bytes,models,scale),got=ev.map(e=>reader.read(e.ctx));
   if(JSON.stringify(got)!==JSON.stringify(events.map(e=>e.v))||reader.info().finalState!==2**23||reader.info().readBytes!==encoded.bytes.length)throw Error("context rANS");
   const width=Math.ceil(Math.log2(gs.length)),mapBytes=Math.ceil(contextCount*width/8),modelBytes=gs.reduce((n,g)=>n+modelSize(g.b),0),offsetBytes=kind==="sparse"&&gs.length>1?2*gs.length:0,headerBytes=gs.length>1?8:4,totalBytes=headerBytes+mapBytes+modelBytes+offsetBytes+encoded.bytes.length;
   candidates.push({groups:gs.length,scale,kind,contextCount,headerBytes,mapBytes,selectorWidth:width,modelBytes,offsetBytes,payloadBytes:encoded.bytes.length,totalBytes,roundtrip:true,selectors,clusterKeys:gs.map(g=>g.keys),lengths:gs.map(g=>g.b.lengths),encoded,models,read:reader.info()});
  }
  if(gs.length===1)break;let winner=null;
  for(let i=0;i<gs.length;i++)for(let j=i+1;j<gs.length;j++){const f=combine(gs[i].f,gs[j].f),b=makeBook(f),delta=b.bits/8+modelSize(b)-(gs[i].b.bits/8+modelSize(gs[i].b))-(gs[j].b.bits/8+modelSize(gs[j].b));if(!winner||delta<winner.delta)winner={i,j,f,b,delta};}
  const w=winner,keys=gs[w.i].keys.concat(gs[w.j].keys);gs=gs.filter((_,i)=>i!==w.i&&i!==w.j);gs.push({keys,f:w.f,b:w.b});
 }
 candidates.sort((a,b)=>a.totalBytes-b.totalBytes);return{best:candidates[0],candidates};
}
function serializeBestFew(choices,rows,constants) {
 const books=[];
 for(let stream=0;stream<3;stream++){
  const q=choices[stream],K=[33,32,256][stream],g=q.groups,bitmap=q.kind==="sparse";if(bitmap&&g!==1)throw Error("sparse multi context not selected");
  const width=Math.ceil(Math.log2(g)),mapBits=[];for(const v of q.selectors)for(let bit=width-1;bit>=0;bit--)mapBits.push((v>>bit)&1);while(mapBits.length%8)mapBits.push(0);const map=[];for(let p=0;p<mapBits.length;p+=8)map.push(mapBits.slice(p,p+8).reduce((n,b)=>2*n+b,0));
  const models=[];for(const lengths of q.lengths){const syms=Object.keys(lengths).map(Number).sort((a,b)=>a-b);if(bitmap){const mask=Array(Math.ceil(K/8)).fill(0);for(const s of syms)mask[s>>3]|=1<<(s&7);models.push(...mask);const packed=[];for(let i=0;i<syms.length;i+=2)packed.push((lengths[syms[i]]||0)|((lengths[syms[i+1]]||0)<<4));models.push(...packed);}else{for(let i=0;i<K;i+=2)models.push((lengths[i]||0)|((lengths[i+1]||0)<<4));}}
  const N=[914,1861,881][stream],header=[N&255,N>>8,K-1,q.scale,g|(bitmap?128:0),map.length,models.length&255,models.length>>8],bytes=[...header,...map,...models];const beforeStatePadding=bytes.length;while(bytes.length%4)bytes.push(0);const stateOffset=bytes.length;bytes.push(...q.encoded.bytes);const beforeBookPadding=bytes.length;while(bytes.length%4)bytes.push(0);books.push({header,map,models,stateOffset,statePadding:stateOffset-beforeStatePadding,bookPadding:bytes.length-beforeBookPadding,bytes});
 }
 const data=books.flatMap(b=>b.bytes),descriptorOffset=data.length;data.push(...constants.descriptors,...constants.handlerOffsets);while(data.length%16)data.push(0);const prefixBytes=data.length;data.push(...constants.guestData);
 let ptr=0;const decoded=[],checks=[];
 for(let stream=0;stream<3;stream++){
  const head=data.slice(ptr,ptr+8),N=head[0]+256*head[1],K=head[2]+1,scale=head[3],bitmap=!!(head[4]&128),g=head[4]&127,mapSize=head[5],modelSize=head[6]+256*head[7],width=Math.ceil(Math.log2(g)),map=data.slice(ptr+8,ptr+8+mapSize),raw=data.slice(ptr+8+mapSize,ptr+8+mapSize+modelSize),modelRows=[];
  const select=ctx=>{if(!width)return 0;let v=0;for(let j=0;j<width;j++){const bit=ctx*width+j;v=2*v+((map[bit>>3]>>(7-(bit&7)))&1);}if(v>=g)throw Error("selector");return v;};
  for(let group=0;group<g;group++){const f=Array(K).fill(0);if(bitmap){if(g!==1)throw Error("bitmap format");const off=Math.ceil(K/8);let j=0;for(let s=0;s<K;s++)if((raw[s>>3]>>(s&7))&1){const packed=raw[off+(j>>1)],len=(packed>>((j&1)*4))&15;f[s]=2**(scale-len);j++;}}else{const off=group*Math.ceil(K/2);for(let s=0;s<K;s++){const len=(raw[off+(s>>1)]>>((s&1)*4))&15;if(len)f[s]=2**(scale-len);}}modelRows.push(makeFrequencyModel(f));}
  const state=4*Math.ceil((ptr+8+mapSize+modelSize)/4),reader=ransReader(data.slice(state),modelRows,scale),out=[];
  if(stream===0){for(let i=0;i<N;i++)out.push(reader.read(select(i?out[i-1]:33)));}
  else if(stream===1){for(const op of decoded[0])for(let field=0;field<3;field++)if(constants.descriptors[op]&(1<<field))out.push(reader.read(select(3*op+field)));}
  else{for(const op of decoded[0])if(constants.descriptors[op]&8){let done=false;for(let j=0;j<5;j++){const v=reader.read(select(j));out.push(v);if(v<128){done=true;break}}if(!done)throw Error("immediate");}}
  if(out.length!==N||JSON.stringify(out)!==JSON.stringify(constants["stream"+stream+"Decoded"])||reader.info().finalState!==2**23)throw Error("complete container decode");
  const consumed=reader.info().readBytes,next=4*Math.ceil((state+consumed)/4);checks.push({stream,N,groups:g,bitmap,modelBytes:modelSize,mapBytes:mapSize,payloadBytes:consumed,start:ptr,next,finalState:reader.info().finalState});decoded.push(out);ptr=next;
 }
 if(ptr!==descriptorOffset)throw Error("tail position");
 return{books,data,descriptorOffset,prefixBytes,dataBytes:data.length,grossDataSavingBytes:2550-data.length,checks,roundtrip:true};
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
  else if(["add","sub","and","or","sll","srl","mul","divu"].includes(op)){const[f7,f]={add:[0,0],sub:[32,0],and:[0,7],or:[0,6],sll:[0,1],srl:[0,5],mul:[1,0],divu:[1,5]}[op];w=R(f7,reg(a[2]),reg(a[1]),f,reg(a[0]));}
  else if(["lbu","lhu","lwu"].includes(op)){const m=mem(a[1]);w=I(m.offset,m.rs,op==="lbu"?4:op==="lhu"?5:6,reg(a[0]),3);}
  else if(["sb","sh"].includes(op)){const m=mem(a[1]),v=m.offset&4095;w=(((v>>5)<<25)|(reg(a[0])<<20)|(m.rs<<15)|((op==="sb"?0:1)<<12)|((v&31)<<7)|35)>>>0;}
  else if(["beq","bne","bltu","bgeu"].includes(op)){if(labels[a[2]]===undefined)throw Error("branch label");w=B(labels[a[2]]-pc,reg(a[1]),reg(a[0]),{beq:0,bne:1,bltu:6,bgeu:7}[op]);}
  else if(op==="jal"){if(labels[a[1]]===undefined)throw Error("jump label");w=J(labels[a[1]]-pc,reg(a[0]));}
  else if(op==="jalr")w=I(imm(a[2]),reg(a[1]),0,reg(a[0]),103);
  else throw Error("unsupported assembly "+line);
  words.push(w);listing.push({pc,word:w,assembly:line});
 }
 return{base,labels,words,listing,bytes:4*words.length};
}
function executeRans(image,data,expected,decode,descriptorOffset){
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
   case"and":put(d.rd,(a&b)>>>0);break;case"or":put(d.rd,(a|b)>>>0);break;case"sll":put(d.rd,a*2**(b%64));break;case"srl":put(d.rd,Math.floor(a/2**(b%64)));break;
   case"mul":put(d.rd,a*b);break;case"divu":if(!b)throw Error("division by zero");put(d.rd,Math.floor(a/b));break;
   case"lbu":put(d.rd,load(a+d.imm,1));break;case"lhu":put(d.rd,load(a+d.imm,2));break;case"lwu":put(d.rd,load(a+d.imm,4));break;
   case"sb":store(a+d.imm,1,b);break;case"sh":store(a+d.imm,2,b);break;
   case"beq":if(a===b)next=d.target;break;case"bne":if(a!==b)next=d.target;break;case"bltu":if(a<b)next=d.target;break;case"bgeu":if(a>=b)next=d.target;break;
   case"jal":put(d.rd,pc+4);next=d.target;break;case"jalr":put(d.rd,pc+4);next=a+d.imm-(a+d.imm)%2;break;
   default:throw Error("unsupported opcode "+d.name);
  }pc=next;
  if(pc===image.labels.book_done)snapshots.push({stream:3-regs[13],steps,cycles,bookStart:regs[3],inputEnd:regs[8],nextBookStart:4*Math.ceil(regs[8]/4),outputEnd:regs[12]});
 }
 const offsets=[0x2000,0x3000,0x4000];for(let i=0;i<3;i++){const got=[...mem.slice(0xe00000+offsets[i],0xe00000+offsets[i]+expected[i].length)];if(JSON.stringify(got)!==JSON.stringify(expected[i]))throw Error("native output "+i);}
 for(let i=0;i<256;i++)if(mem[0xe00000+i]!==0)throw Error("virtual register slot clobber");
 for(let i=0;i<data.length;i++)if(mem[sourceBase+i]!==data[i])throw Error("source write");
 for(let i=0;i<32;i++)if(mem[i]!==((i*61+19)&255))throw Error("secret write");
 if(regs[22]!==sourceBase+descriptorOffset)throw Error("descriptor handoff");
 return{status:"ACTUAL_HAND_ENCODED_NATIVE_EMULATOR_ROUNDTRIP_PASSED",sourceBase,writes,reads,steps,cycles,operationCounts:counts,books:snapshots,finalPc:pc,descriptorPointer:regs[22],allThreeStreamsExact:true,virtualRegisterSlotsZero:true,sourceUnmodified:true,secretUnmodified:true,remarks:"Ordinary JavaScript RV64IM subset interpreter; not official isolated execution or a Lean proof."};
}
const STARTUP_ASSEMBLY="entry:\naddi x3, x2, 0\nlui x11, 0x800\nlui x12, 0xe02\naddi x14, x12, 0\naddi x13, x0, 3\nbook_init:\nlhu x4, 0(x3)\nlbu x5, 2(x3)\nlbu x6, 3(x3)\naddi x7, x3, 4\nadd x8, x7, x5\nlwu x9, 0(x8)\naddi x8, x8, 4\naddi x10, x0, 1\nsll x10, x10, x6\naddi x10, x10, -1\nsymbol:\nand x16, x9, x10\naddi x15, x0, 0\nscan_frequency:\nsrli x17, x15, 1\nadd x17, x7, x17\nlbu x18, 0(x17)\nandi x20, x15, 1\nslli x20, x20, 2\nsrl x18, x18, x20\nandi x18, x18, 15\nbeq x18, x0, next_symbol\nsub x20, x6, x18\naddi x19, x0, 1\nsll x19, x19, x20\nbltu x16, x19, symbol_found\nsub x16, x16, x19\nnext_symbol:\naddi x15, x15, 1\njal x0, scan_frequency\nsymbol_found:\nsrl x9, x9, x6\nmul x9, x9, x19\nadd x9, x9, x16\nrenormalize:\nbgeu x9, x11, emit\nlbu x20, 0(x8)\naddi x8, x8, 1\nslli x9, x9, 8\nor x9, x9, x20\njal x0, renormalize\nemit:\nsb x15, 0(x12)\naddi x12, x12, 1\naddi x4, x4, -1\nbne x4, x0, symbol\nbook_done:\naddi x3, x8, 3\nandi x3, x3, -4\nlui x20, 1\nadd x14, x14, x20\naddi x12, x14, 0\naddi x13, x13, -1\nbne x13, x0, book_init\naddi x22, x3, 0\nnormalizer_handoff:\n";
function runRans(source){
 const sourceSha=sha256(source);if(sourceSha!=="313c22b417af6e6f92d53abdccda28f97ca48dbf24444ab5faf254f24d31be28")throw Error("wrong exact source");
 const names=["vmCode","vmData","bases","descriptors","guestWords","guestData","handlerOffsets"];for(let i=0;i<3;i++)for(const suffix of["Counts","Symbols","Payload","Decoded"])names.push("stream"+i+suffix);
 const c=Object.fromEntries(names.map(n=>[n,parseLiteralList(source,n)]));
 const rm=source.match(/\bdef records : List Record := \[([\s\S]*?)\n\]/);if(!rm)throw Error("records");const records=[...rm[1].matchAll(/⟨(\d+), (\d+), (\d+), (\d+), (\d+)⟩/g)].map(m=>{const[op,rd,rs1,rs2,imm]=m.slice(1).map(Number);return{op,rd,rs1,rs2,imm}});
 const rows=records.map(r=>{const descriptor=c.descriptors[r.op],regBytes=[],regFields=[];for(const [field,bit]of[["rd",1],["rs1",2],["rs2",4]])if(descriptor&bit){regBytes.push(r[field]);regFields.push(field);}let immBytes=[];
  if(descriptor&8){const v=(r.imm>=2**31?r.imm-2**32:r.imm)/2**Math.floor(descriptor/16);if(!Number.isInteger(v))throw Error("scale");immBytes=ulebBytes(v>=0?2*v:-2*v-1);}return{...r,descriptor,regBytes,regFields,immBytes};});
 if(records.length!==914||JSON.stringify(records.map(r=>encodeWord(r,c.bases)))!==JSON.stringify(c.guestWords))throw Error("guest reconstruction");
 const generated=[rows.map(r=>r.op),rows.flatMap(r=>r.regBytes),rows.flatMap(r=>r.immBytes)],baseline=[];let dataOffset=0;
 for(let i=0;i<3;i++){const counts=c["stream"+i+"Counts"],symbols=c["stream"+i+"Symbols"],payload=c["stream"+i+"Payload"],decoded=c["stream"+i+"Decoded"],actual=decodeBook(counts,symbols,payload,decoded.length);
  if(JSON.stringify(actual.out)!==JSON.stringify(decoded)||JSON.stringify(generated[i])!==JSON.stringify(decoded))throw Error("stream roundtrip");
  const complete=[decoded.length&255,decoded.length>>8,counts.length,symbols.length,...counts,...symbols,...payload];
  if(JSON.stringify(c.vmData.slice(dataOffset,dataOffset+complete.length))!==JSON.stringify(complete))throw Error("book data slice");
  dataOffset+=complete.length;baseline.push({stream:i,decodedBytes:decoded.length,counts,symbolCount:symbols.length,payloadBytes:payload.length,bitCount:actual.bitCount,paddingBits:actual.padding,bookBytes:complete.length,decodedSha256:sha256(decoded)});
 }
 const tail=[...c.descriptors,...c.handlerOffsets,...c.guestData];if(JSON.stringify(c.vmData.slice(dataOffset))!==JSON.stringify(tail))throw Error("tail mismatch");
 const codeBytes=c.vmCode.flatMap(w=>[w&255,w>>>8&255,w>>>16&255,w>>>24&255]);
 if(codeBytes.length!==796||c.vmData.length!==2550||sha256(codeBytes)!=="5a1dc320f10a351b19b59770c3b3a8430b69e348c29e1a1f7a000751c5f2ae1a"||sha256(c.vmData)!=="24059d9a508c5fa443ec11e43be61ded005499f74efed395d751fd3e8e337391")throw Error("image mismatch");
 const hf=a=>{const b=freqBook(frequencies(a));return{...b,container:Math.ceil(b.bits/8)+b.symbols+b.max+4};};


 const streams=[c.stream0Decoded,c.stream1Decoded,c.stream2Decoded],alphabets=[33,32,256];
 const globals=streams.map((a,i)=>globalRansScreen(a,alphabets[i],hf));
 const eventSets={
  opcode_previous:rows.map((r,i)=>({ctx:i?rows[i-1].op:33,v:r.op})),
  register_opcode_field:rows.flatMap(r=>r.regBytes.map((v,i)=>({ctx:3*r.op+["rd","rs1","rs2"].indexOf(r.regFields[i]),v}))),
  immediate_opcode:rows.flatMap(r=>r.immBytes.map(v=>({ctx:r.op,v}))),
  immediate_opcode_byte:rows.flatMap(r=>r.immBytes.map((v,i)=>({ctx:5*r.op+i,v}))),
  immediate_byte:rows.flatMap(r=>r.immBytes.map((v,i)=>({ctx:i,v})))
 };
 const specs=[["opcode_previous",33,34],["register_opcode_field",32,99],["immediate_opcode",256,33],["immediate_opcode_byte",256,165],["immediate_byte",256,5]],contexts={};
 for(const[name,K,C]of specs)for(const kind of["dense","sparse"])contexts[name+"_"+kind]=fewContexts(eventSets[name],K,C,kind);
 const books=[];
 for(let i=0;i<3;i++){
  const q=globals[i].variants.find(x=>x.kind==="dyadic-dense"),K=alphabets[i],h=hf(streams[i]),model=[];
  for(let s=0;s<K;s+=2)model.push((h.lengths[s]||0)|((h.lengths[s+1]||0)<<4));
  while(model.length%4)model.push(0);
  const header=[streams[i].length&255,streams[i].length>>8,model.length,q.scale],bytes=[...header,...model,...q.encoded.bytes];
  while(bytes.length%4)bytes.push(0);
  books.push({K,decodedBytes:streams[i].length,header,model,encoded:q.encoded,bytes});
 }
 const data=books.flatMap(b=>b.bytes),descriptorOffset=data.length;data.push(...c.descriptors,...c.handlerOffsets);
 const beforePadding=data.length;while(data.length%16)data.push(0);const prefixBytes=data.length;data.push(...c.guestData);
 const nativeData={books,descriptorOffset,prefixBytes,prefixPadding:prefixBytes-beforePadding,data,dataBytes:data.length,grossDataSavingBytes:c.vmData.length-data.length};
 const nativeImage=assembleRv64(STARTUP_ASSEMBLY),execution=executeRans(nativeImage,data,streams,dec,descriptorOffset);
 for(const [i,book]of books.entries())if(execution.books[i].nextBookStart!==execution.sourceBase+books.slice(0,i+1).reduce((n,b)=>n+b.bytes.length,0))throw Error("native boundary");
 const choices=[contexts.opcode_previous_dense.best,contexts.register_opcode_field_dense.best,contexts.immediate_byte_sparse.best];
 const few=serializeBestFew(choices,rows,c);
 const summarize=q=>({scale:q.scale,kind:q.kind,groups:q.groups,contextCount:q.contextCount,headerBytes:q.headerBytes,modelBytes:q.modelBytes,mapBytes:q.mapBytes,offsetBytes:q.offsetBytes,payloadBytes:q.payloadBytes,totalBytes:q.totalBytes,roundtrip:q.roundtrip,read:q.read});
 const sourcePin={repository:"syscoin/PVUGC",blob:"48c3a71922c8e8ac805058576ac8b5b5475c73d6",bytes:utf8(source).length,sha256:sourceSha,guestPublicCommit:"54398711633e6cc4ed9c821c6c32f5474100f076"};
 const nativeBytes=nativeImage.words.flatMap(w=>[w&255,w>>>8&255,w>>>16&255,w>>>24&255]);
 const removableStartupWords=c.vmCode.slice(0,45),removedBytes=4*removableStartupWords.length,retainedEngineBytes=796-removedBytes;
 const boundSteps=57+streams.reduce((n,a,i)=>n+a.length*(22+15*alphabets[i]),0);
 return{
  status:"COMPLETED_BOUNDED_NEGATIVE_PROGRAM_EXPERIMENT",
  source:sourcePin,baseline:{engineWords:c.vmCode.length,engineBytes:796,dataBytes:2550,totalBytes:3346,engineSha256:sha256(codeBytes),dataSha256:sha256(c.vmData),books:baseline,removedStartupWords:removableStartupWords,removedStartupBytes:removedBytes,retainedEngineBytes,unchangedDescriptorBytes:c.descriptors.length,unchangedHandlerMapBytes:c.handlerOffsets.length,unchangedGuestDataBytes:c.guestData.length},
  globalScreens:globals.map(g=>({best:summarize(g.best),variants:g.variants.map(summarize)})),
  contextScreens:Object.fromEntries(Object.entries(contexts).map(([name,q])=>[name,{best:summarize(q.best),candidates:q.candidates.map(summarize)}])),
  globalNative:{image:nativeImage,codeSha256:sha256(nativeBytes),container:nativeData,dataSha256:sha256(data),execution,accounting:{retainedEngineBytes,startupBytes:nativeImage.bytes,dataBytes:data.length,totalBytes:retainedEngineBytes+nativeImage.bytes+data.length,netSavingBytes:3346-retainedEngineBytes-nativeImage.bytes-data.length},costScreen:{scope:"Arithmetic derivation for the fixed valid model/container, not a Lean theorem or official timing",maxFrequencyScanPerOutput:alphabets,maxRenormalizationBytesPerOutput:2,ordinaryStepBound:boundSteps,cycleBound:boundSteps+3*3656,reason:"Each output uses at most 15*K+22 instructions; fixed setup/book overhead <=57. All state values stay below 2^31; the only multi-cycle opcode is MUL, once per output, charged 4 cycles."}},
  fewContext:{choices:choices.map(q=>({groups:q.groups,kind:q.kind,scale:q.scale,contextCount:q.contextCount,selectors:q.selectors,clusterKeys:q.clusterKeys,lengths:q.lengths,frequencyTotals:q.models.map(m=>m.total)})),container:few,dataSha256:sha256(few.data),accounting:{grossDataSavingBytes:2550-few.data.length,entireReplacementStartupCeilingFor200Net:180+2550-few.data.length-200,completeGlobalStartupBytes:nativeImage.bytes,netSavingIfItCouldUseTheSimplerGlobalStartupWithoutAnyAddedLogic:3346-retainedEngineBytes-nativeImage.bytes-few.data.length},nativeStatus:"No context/map/bitmap native engine was assembled or proved."},
  conclusion:{decision:"Reject this tested static-rANS family for a material improvement",observedCompleteGlobalNetSavingBytes:0,measuredFewContextGrossDataSavingBytes:96,requiredFewContextStartupBytesFor200Net:76,reason:"The complete simpler global decoder already needs 212 bytes. The measured few-context container adds selector/context/bitmap behavior and saves only 96 data bytes. No credible hundreds-byte objective remains in this tested design.",limitations:"Greedy clustering and the finite normalized-frequency grid are not a general impossibility theorem. Raw hand-encoded execution is not Lean verification. Full normalizer relocation/source erasure and whole-keygen proofs were not attempted."}
 };
}

if (require.main === module) {
 const fs=require("node:fs"),path=require("node:path");
 if(process.argv.length!==4)throw Error("usage: node screen.cjs exact-R50Vm.lean output-directory");
 const source=fs.readFileSync(process.argv[2],"utf8"),out=process.argv[3],result=runRans(source);
 fs.mkdirSync(out,{recursive:true});
 fs.writeFileSync(path.join(out,"RESULT.json"),JSON.stringify(result,null,2)+"\n");
 fs.writeFileSync(path.join(out,"startup.s"),STARTUP_ASSEMBLY);
 fs.writeFileSync(path.join(out,"global-container.bin"),Buffer.from(result.globalNative.container.data));
 fs.writeFileSync(path.join(out,"few-context-container.bin"),Buffer.from(result.fewContext.container.data));
 console.log(JSON.stringify({status:result.status,global:result.globalNative.accounting,few:result.fewContext.accounting},null,2));
}
module.exports={runRans};
