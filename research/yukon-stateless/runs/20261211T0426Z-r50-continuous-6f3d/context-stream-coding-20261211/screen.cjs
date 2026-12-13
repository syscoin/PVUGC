#!/usr/bin/env node
"use strict";
// Bounded development measurement. No selected-source writes or proof claims.
// Run: node screen.cjs /absolute/path/to/exact/R50Vm.lean > RESULT.replayed.json
const fs = require("node:fs");
function utf8(s){const a=[];for(const ch of s){const x=ch.codePointAt(0);if(x<128)a.push(x);else if(x<2048)a.push(192|(x>>6),128|(x&63));else if(x<65536)a.push(224|(x>>12),128|((x>>6)&63),128|(x&63));else a.push(240|(x>>18),128|((x>>12)&63),128|((x>>6)&63),128|(x&63));}return a;}
function sha256(input){const b=typeof input==="string"?utf8(input):Array.from(input),len=b.length*8,K=[],H=[],ro=(x,n)=>(x>>>n)|(x<<(32-n));let p=2;while(K.length<64){let prime=true;for(let j=2;j*j<=p;j++)if(p%j===0){prime=false;break;}if(prime){if(H.length<8)H.push((Math.sqrt(p)%1*4294967296)|0);K.push((Math.cbrt(p)%1*4294967296)|0);}p++;}b.push(128);while(b.length%64!==56)b.push(0);let hi=Math.floor(len/4294967296),lo=len>>>0;for(let s=24;s>=0;s-=8)b.push(hi>>>s&255);for(let s=24;s>=0;s-=8)b.push(lo>>>s&255);for(let o=0;o<b.length;o+=64){let w=new Array(64);for(let i=0;i<16;i++)w[i]=(b[o+4*i]<<24)|(b[o+4*i+1]<<16)|(b[o+4*i+2]<<8)|b[o+4*i+3];for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ro(x,7)^ro(x,18)^(x>>>3))+w[i-7]+(ro(y,17)^ro(y,19)^(y>>>10)))|0;}let[a,c,d,e,f,g,h,j]=H;for(let i=0;i<64;i++){let t=(j+(ro(f,6)^ro(f,11)^ro(f,25))+((f&g)^(~f&h))+K[i]+w[i])|0,u=((ro(a,2)^ro(a,13)^ro(a,22))+((a&c)^(a&d)^(c&d)))|0;j=h;h=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}const z=[a,c,d,e,f,g,h,j];for(let i=0;i<8;i++)H[i]=(H[i]+z[i])|0;}return H.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");}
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
function cost(g){return g.book.bits/8+g.book.tableBytes+2;}
function mergeContexts(input, mapBytes) {
  let gs=Object.entries(input).map(([key,a])=>{const f=frequencies(a);return{keys:[key],f,book:freqBook(f)};});
  const snapshots=[];
  function record(){
    const bits=gs.reduce((n,g)=>n+g.book.bits,0), tables=gs.reduce((n,g)=>n+g.book.tableBytes,0);
    snapshots.push({groups:gs.length,bits,payloadBytes:Math.ceil(bits/8),tablesBytes:tables,pointersBytes:2*gs.length,mapBytes,totalBytes:Math.ceil(bits/8)+tables+2*gs.length+mapBytes,clusters:gs.map(g=>({keys:g.keys,book:g.book}))});
  }
  record();
  while(gs.length>1){
    let best=null;
    for(let i=0;i<gs.length;i++)for(let j=i+1;j<gs.length;j++){
      const f=combine(gs[i].f,gs[j].f),book=freqBook(f),g={f,book},delta=cost(g)-cost(gs[i])-cost(gs[j]);
      if(best===null||delta<best.delta){best={i,j,f,book,delta};}
    }
    const b=best,keys=gs[b.i].keys.concat(gs[b.j].keys);
    gs=gs.filter((_,i)=>i!==b.i&&i!==b.j);gs.push({keys,f:b.f,book:b.book});record();
  }
  snapshots.sort((a,b)=>a.totalBytes-b.totalBytes||a.groups-b.groups);
  return{best:snapshots[0],curve:snapshots.map(({clusters,...v})=>v).sort((a,b)=>a.groups-b.groups)};
}
function grouped(rows,make){const g={};for(const r of rows)for(const[k,v]of make(r))(g[k]??=[]).push(v);return g;}

function decodeBook(counts,symbols,payload,n){const lens=[];counts.forEach((k,i)=>{for(let j=0;j<k;j++)lens.push(i+1)});let canonical=[],code=0,prev=0;for(let i=0;i<symbols.length;i++){code*=2**(lens[i]-prev);canonical.push({code,len:lens[i],symbol:symbols[i]});code++;prev=lens[i];}let pos=0,out=[];for(let j=0;j<n;j++){let v=0,found=false;for(let len=1;len<=counts.length;len++){v=2*v+((payload[pos>>3]>>(7-(pos&7)))&1);pos++;let q=canonical.find(z=>z.len===len&&z.code===v);if(q){out.push(q.symbol);found=true;break}}if(!found)throw Error("bad code");}return{out,bitCount:pos,padding:payload.length*8-pos};}

function parseLiteralList(source,name) {
 const m=source.match(new RegExp("\\bdef "+name+"\\b[^=\\n]*:=\\s*\\[([\\s\\S]*?)\\]"));if(!m)throw Error("missing literal "+name);
 return [...m[1].matchAll(/(?:0x[0-9a-fA-F]+|\d+)(?:#\d+)?/g)].map(x=>Number(x[0].split("#")[0]));
}
function ulebBytes(n){const a=[];do{let b=n%128;n=Math.floor(n/128);if(n)b+=128;a.push(b);}while(n);return a;}
function entropy(a){const f=frequencies(a);return Object.values(f).reduce((n,k)=>n+k*Math.log2(a.length/k),0);}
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
function jointBook(tuples){
 const ids=new Map(),canonical=[],seq=[];for(const t of tuples){const key=JSON.stringify(t);if(!ids.has(key)){ids.set(key,ids.size);canonical.push(t)}seq.push(ids.get(key));}
 const b=freqBook(frequencies(seq)),entryBytes=canonical.reduce((n,a)=>n+a.length,0);
 return{tokens:seq.length,symbols:canonical.length,bits:b.bits,payloadBytes:Math.ceil(b.bits/8),maxLength:b.max,entryBytes,
   headerBytes:5,countBytes:2*b.max,totalBytes:Math.ceil(b.bits/8)+entryBytes+2*b.max+5};
}
function prequential(a,k,scale){const f={};let total=k,bits=0;for(const v of a){const n=f[v]||1;bits+=Math.log2(total/n);f[v]=n+scale;total+=scale;}return bits;}
function eventsOf(rows,kind){const out=[];for(const r of rows){if(kind==="register")r.regBytes.forEach((v,j)=>out.push({v,op:r.op,field:j,ctx:r.op+"/"+r.regFields[j]}));else r.immBytes.forEach((v,j)=>out.push({v,op:r.op,field:j,ctx:r.op+"/"+j}));}return out;}
function roundFloats(value){if(typeof value==="number")return Number.isInteger(value)?value:Math.round(value*1e6)/1e6;if(Array.isArray(value))return value.map(roundFloats);if(value&&typeof value==="object")return Object.fromEntries(Object.entries(value).map(([k,v])=>[k,roundFloats(v)]));return value;}

function backoff(events,alphabet,alpha,globalScale,key) {
 const global=Array(alphabet).fill(1);let globalTotal=alphabet;const local={};let bits=0;
 for(const e of events){const id=key==="op"?e.op:key==="field"?e.field:e.ctx;const c=local[id]??={counts:Array(alphabet).fill(0),total:0};const num=c.counts[e.v]*globalTotal+alpha*global[e.v],den=(c.total+alpha)*globalTotal;bits+=Math.log2(den/num);c.counts[e.v]++;c.total++;global[e.v]+=globalScale;globalTotal+=globalScale;}
 return bits;
}
function packedRegisterContexts(rows){
 const input={};
 for(const r of rows)for(let i=0;i<r.regBytes.length;i++){const ctx=3*r.op+["rd","rs1","rs2"].indexOf(r.regFields[i]);(input[ctx]??=[]).push(r.regBytes[i]);}
 function book(f){const b=freqBook(f);if(b.symbols===1){const s=+Object.keys(f)[0];b.lengths[s]=1;b.bits=f[s];b.max=1;}b.tableBytes=16;return b;}
 let groups=Object.entries(input).map(([ctx,a])=>{const f=frequencies(a);return{keys:[+ctx],f,book:book(f)}});
 let best=null;const curve=[];
 while(true){
  const bits=groups.reduce((n,g)=>n+g.book.bits,0),width=Math.ceil(Math.log2(groups.length)),tableBytes=16*groups.length,mapBytes=Math.ceil(99*width/8),totalBytes=Math.ceil(bits/8)+tableBytes+mapBytes;
  const point={groups:groups.length,bits,payloadBytes:Math.ceil(bits/8),tableBytes,selectorWidth:width,selectorBytes:mapBytes,totalBytes};curve.push(point);
  if(!best||totalBytes<best.totalBytes)best={...point,clusters:JSON.parse(JSON.stringify(groups.map(g=>({keys:g.keys,lengths:g.book.lengths}))))};
  if(groups.length===1)break;
  let winner=null;for(let i=0;i<groups.length;i++)for(let j=i+1;j<groups.length;j++){const f=combine(groups[i].f,groups[j].f),b=book(f),delta=b.bits/8+b.tableBytes-(groups[i].book.bits/8+16)-(groups[j].book.bits/8+16);if(!winner||delta<winner.delta)winner={i,j,f,book:b,delta};}
  const w=winner,keys=groups[w.i].keys.concat(groups[w.j].keys);groups=groups.filter((_,i)=>i!==w.i&&i!==w.j);groups.push({keys,f:w.f,book:w.book});
 }
 const selectors=Array(99).fill(0);best.clusters.forEach((g,i)=>g.keys.forEach(k=>selectors[k]=i));
 function canonical(lengths){const items=Object.entries(lengths).map(([symbol,length])=>({symbol:+symbol,length})).sort((a,b)=>a.length-b.length||a.symbol-b.symbol);let code=0,prev=0;return items.map(x=>{code*=2**(x.length-prev);const y={...x,code};code++;prev=x.length;return y;});}
 const codebooks=best.clusters.map(g=>canonical(g.lengths)),bits=[];
 for(const r of rows)for(let j=0;j<r.regBytes.length;j++){const ctx=3*r.op+["rd","rs1","rs2"].indexOf(r.regFields[j]),entry=codebooks[selectors[ctx]].find(e=>e.symbol===r.regBytes[j]);for(let i=entry.length-1;i>=0;i--)bits.push((entry.code>>i)&1);}
 const bitLength=bits.length;while(bits.length%8)bits.push(0);const payload=[];for(let p=0;p<bits.length;p+=8)payload.push(bits.slice(p,p+8).reduce((n,v)=>2*n+v,0));
 const sbits=[];for(const v of selectors)for(let i=best.selectorWidth-1;i>=0;i--)sbits.push((v>>i)&1);while(sbits.length%8)sbits.push(0);const selectorBytes=[];for(let p=0;p<sbits.length;p+=8)selectorBytes.push(sbits.slice(p,p+8).reduce((n,v)=>2*n+v,0));
 const tableBytes=best.clusters.flatMap(g=>{const a=[];for(let i=0;i<32;i+=2)a.push((g.lengths[i]||0)|((g.lengths[i+1]||0)<<4));return a;});
 const container=[...selectorBytes,...tableBytes,...payload];
 if(container.length!==best.totalBytes)throw Error("packed accounting");
 const recoveredSelectors=[];for(let i=0;i<99;i++){let x=0;for(let j=0;j<best.selectorWidth;j++){const pos=i*best.selectorWidth+j;x=2*x+((container[pos>>3]>>(7-(pos&7)))&1);}recoveredSelectors.push(x);}
 const recoveredBooks=[];for(let g=0;g<best.groups;g++){const ls={};for(let s=0;s<32;s++){const b=container[best.selectorBytes+16*g+(s>>1)],len=(b>>((s&1)*4))&15;if(len)ls[s]=len;}recoveredBooks.push(canonical(ls));}
 const offset=best.selectorBytes+16*best.groups;let readPos=0;const got=[];
 for(const r of rows)for(let field=0;field<3;field++)if(r.descriptor&(1<<field)){const b=recoveredBooks[recoveredSelectors[r.op*3+field]];let v=0,hit=false;for(let len=1;len<=15;len++){v=2*v+((container[offset+(readPos>>3)]>>(7-(readPos&7)))&1);readPos++;const e=b.find(e=>e.length===len&&e.code===v);if(e){got.push(e.symbol);hit=true;break}}if(!hit)throw Error("Huffman decode");}
 if(JSON.stringify(got)!==JSON.stringify(rows.flatMap(r=>r.regBytes))||readPos!==bitLength)throw Error("packed roundtrip");
 return{best,curve,container,roundtrip:true,readBits:readPos,grossSavingBytes:1080-container.length};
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
function arithmeticEncode(events,alphabet,modelSpec){
 const model=makeModel(alphabet,...modelSpec),TOP=1n<<32n,HALF=TOP>>1n,Q=HALF>>1n,TQ=Q*3n;
 let low=0n,high=TOP-1n,pending=0,bits=[];
 function emit(bit){bits.push(bit);while(pending){bits.push(1-bit);pending--;}}
 for(const {ctx,v} of events){const {cumulative,total}=model.cdf(ctx),range=high-low+1n;
  high=low+range*BigInt(cumulative[v+1])/BigInt(total)-1n;low=low+range*BigInt(cumulative[v])/BigInt(total);
  while(true){if(high<HALF)emit(0);else if(low>=HALF){emit(1);low-=HALF;high-=HALF;}else if(low>=Q&&high<TQ){pending++;low-=Q;high-=Q;}else break;low*=2n;high=2n*high+1n;}
  model.update(ctx,v);
 }
 pending++;emit(low<Q?0:1);const bitLength=bits.length;
 while(bits.length%8)bits.push(0);const bytes=[];for(let p=0;p<bits.length;p+=8)bytes.push(bits.slice(p,p+8).reduce((n,b)=>n*2+b,0));
 bytes.push(0,0,0,0);
 return{payload:bytes,bitLength,paddingBytes:4,container:[bytes.length&255,bytes.length>>8,...bytes],model:model.info()};
}
function arithmeticReader(container,alphabet,modelSpec){
 const length=container[0]+256*container[1];if(length!==container.length-2)throw Error("length");
 const bytes=container.slice(2),model=makeModel(alphabet,...modelSpec),TOP=1n<<32n,HALF=TOP>>1n,Q=HALF>>1n,TQ=Q*3n;
 let pos=0,low=0n,high=TOP-1n,code=0n;const bit=()=>{if(pos>=bytes.length*8)throw Error("arithmetic overread");const b=(bytes[pos>>3]>>(7-(pos&7)))&1;pos++;return BigInt(b);};
 for(let i=0;i<32;i++)code=2n*code+bit();
 return{
  read(ctx){const {cumulative,total}=model.cdf(ctx),range=high-low+1n,scaled=Number(((code-low+1n)*BigInt(total)-1n)/range);let v=0;while(v<alphabet&&cumulative[v+1]<=scaled)v++;if(v===alphabet)throw Error("scaled");
   high=low+range*BigInt(cumulative[v+1])/BigInt(total)-1n;low=low+range*BigInt(cumulative[v])/BigInt(total);
   while(true){if(high<HALF){}else if(low>=HALF){low-=HALF;high-=HALF;code-=HALF;}else if(low>=Q&&high<TQ){low-=Q;high-=Q;code-=Q;}else break;low*=2n;high=2n*high+1n;code=2n*code+bit();}
   model.update(ctx,v);return v;
  },info(){return{readBits:pos,payloadBits:bytes.length*8,model:model.info()};}
 };
}
function adaptiveExperiment(rows,descriptors,specs){
 const registers=[],immediates=[];
 for(const r of rows){for(let j=0;j<r.regBytes.length;j++)registers.push({ctx:r.op*3+["rd","rs1","rs2"].indexOf(r.regFields[j]),v:r.regBytes[j]});r.immBytes.forEach((v,j)=>immediates.push({ctx:r.op*5+j,v}));}
 const encodedR=arithmeticEncode(registers,32,specs.register),encodedI=arithmeticEncode(immediates,256,specs.immediate);
 const rr=arithmeticReader(encodedR.container,32,specs.register),ir=arithmeticReader(encodedI.container,256,specs.immediate);
 const gotR=[],gotI=[];
 for(const r of rows){const d=descriptors[r.op];for(let field=0;field<3;field++)if(d&(1<<field))gotR.push(rr.read(r.op*3+field));
  if(d&8){let terminated=false;for(let j=0;j<5;j++){const v=ir.read(r.op*5+j);gotI.push(v);if(v<128){terminated=true;break;}}if(!terminated)throw Error("ULEB nonterminal");}}
 if(JSON.stringify(gotR)!==JSON.stringify(registers.map(x=>x.v))||JSON.stringify(gotI)!==JSON.stringify(immediates.map(x=>x.v)))throw Error("roundtrip");
 return{register:encodedR,immediate:encodedI,roundtrip:true,registerRead:rr.info(),immediateRead:ir.info(),combinedContainerBytes:encodedR.container.length+encodedI.container.length,grossSavingBytes:1799-encodedR.container.length-encodedI.container.length};
}

function run(source){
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
 const specifications=[
 ["register_opcode",r=>r.regBytes.map(v=>[r.op,v]),33,32],
 ["register_opcode_field",r=>r.regBytes.map((v,i)=>[r.op+"/"+r.regFields[i],v]),99,32],
 ["register_field",r=>r.regBytes.map((v,i)=>[r.regFields[i],v]),3,32],
 ["immediate_opcode",r=>r.immBytes.map(v=>[r.op,v]),33,256],
 ["immediate_opcode_byte",r=>r.immBytes.map((v,i)=>[r.op+"/"+i,v]),99,256],
 ["immediate_byte",r=>r.immBytes.map((v,i)=>[i,v]),3,256]
 ];
 const entropyScreen={},clusters={},adaptivePriors={};
 for(const[name,make,map,alphabet]of specifications){const g=grouped(rows,make);
  entropyScreen[name]={contexts:Object.keys(g).length,entropyBits:Object.values(g).reduce((n,a)=>n+entropy(a),0),huffmanBits:Object.values(g).reduce((n,a)=>n+hf(a).bits,0),naiveBookBytes:Object.values(g).reduce((n,a)=>n+hf(a).container,0)};
  const merged=mergeContexts(g,map);clusters[name]=merged;
  const choices=[1,2,4,8,16,32,64].map(scale=>({scale,alpha:1/scale,bits:Object.values(g).reduce((n,a)=>n+prequential(a,alphabet,scale),0)})).sort((a,b)=>a.bits-b.bits);
  adaptivePriors[name]={best:choices[0],all:choices};
 }
 const packed=packedRegisterContexts(rows),joint={};
 const jointSpecs={
  opcode_first_register:r=>({t:[r.op,...r.regBytes.slice(0,1)],regs:r.regBytes.slice(1),imms:r.immBytes}),
  opcode_all_registers:r=>({t:[r.op,...r.regBytes],regs:[],imms:r.immBytes}),
  opcode_first_immediate:r=>({t:[r.op,...r.immBytes.slice(0,1)],regs:r.regBytes,imms:r.immBytes.slice(1)}),
  opcode_all_immediates:r=>({t:[r.op,...r.immBytes],regs:r.regBytes,imms:[]}),
  opcode_first_register_and_immediate:r=>({t:[r.op,...r.regBytes.slice(0,1),...r.immBytes.slice(0,1)],regs:r.regBytes.slice(1),imms:r.immBytes.slice(1)}),
  opcode_all_registers_and_immediates:r=>({t:[r.op,...r.regBytes,...r.immBytes],regs:[],imms:[]})
 };
 for(const[name,make]of Object.entries(jointSpecs)){const x=rows.map(make),book=jointBook(x.map(r=>r.t)),regs=x.flatMap(r=>r.regs),imms=x.flatMap(r=>r.imms),registerRemainderBytes=regs.length?hf(regs).container:0,immediateRemainderBytes=imms.length?hf(imms).container:0,totalBytes=book.totalBytes+registerRemainderBytes+immediateRemainderBytes;joint[name]={book,registerRemainderBytes,immediateRemainderBytes,totalBytes,grossSavingBytes:2286-totalBytes};}
 const hierarchical={};
 for(const kind of["register","immediate"]){const ev=eventsOf(rows,kind),alphabet=kind==="register"?32:256;for(const key of["op","op_field","field"]){const choices=[];for(const alpha of[1,2,4,8,16,32,64,128])for(const globalScale of[1,2,4,8,16])choices.push({alpha,globalScale,bits:backoff(ev,alphabet,alpha,globalScale,key)});choices.sort((a,b)=>a.bits-b.bits);hierarchical[kind+"_"+key]={best:choices[0],all:choices};}}
 const arithmetic={
  uniform:adaptiveExperiment(rows,c.descriptors,{register:["uniform",4,0],immediate:["uniform",32,0]}),
  hierarchical:adaptiveExperiment(rows,c.descriptors,{register:["hierarchical",1,16],immediate:["hierarchical",1,16]})
 };
 for(const r of Object.values(arithmetic)){r.nativeEngineAllowanceBytes=128;r.projectedNetSavingBytes=r.grossSavingBytes-128;r.maxAddedEngineBytesFor200Net=r.grossSavingBytes-200;r.nativeEngineAssembled=false;r.LeanCertificate=false;}
 return roundFloats({
  scope:"Bounded empirical format screen; no candidate mutation, native engine, Lean proof or qualification",
  source:{repository:"syscoin/PVUGC",blob:"48c3a71922c8e8ac805058576ac8b5b5475c73d6",bytes:utf8(source).length,sha256:sourceSha,guestPublicCommit:"54398711633e6cc4ed9c821c6c32f5474100f076"},
  baseline:{engineWords:c.vmCode.length,engineBytes:codeBytes.length,engineSha256:sha256(codeBytes),dataBytes:c.vmData.length,dataSha256:sha256(c.vmData),totalBytes:codeBytes.length+c.vmData.length,guestWords:c.guestWords.length,books:baseline,descriptorBytes:c.descriptors.length,handlerMapBytes:c.handlerOffsets.length,originalDataBytes:c.guestData.length,allBooksAndGuestReconstructed:true},
  entropyScreen,clusters,packedRegister:packed,
  sizedImmediatePackedSelectors:clusters.immediate_byte.curve.map(x=>({groups:x.groups,bits:x.bits,payloadBytes:x.payloadBytes,tableBytes:x.tablesBytes,pointerBytes:x.pointersBytes,selectorBytes:Math.ceil(5*Math.ceil(Math.log2(x.groups))/8),totalBytes:x.payloadBytes+x.tablesBytes+x.pointersBytes+Math.ceil(5*Math.ceil(Math.log2(x.groups))/8)})).sort((a,b)=>a.totalBytes-b.totalBytes)[0],
  joint,adaptivePriors,hierarchical,arithmetic,
  conclusion:{decision:"Reject this bounded context/cross-stream coding lane for the 200-byte net research objective",bestMeasuredCompleteDataSavingBytes:266,assumedAdditionalNativeEngineBytes:128,projectedNetSavingBytes:138,requiredAdditionalEngineCeilingFor200Net:66,caveat:"Greedy codebook clustering and the finite tested model grid are not a general impossibility theorem. The 128-byte native increment is a screening allowance, not a measured implementation."}
 });
}

if (process.argv.length !== 3) throw Error("usage: node screen.cjs EXACT_R50Vm.lean");
process.stdout.write(JSON.stringify(run(fs.readFileSync(process.argv[2], "utf8")), null, 2) + "\n");
