#!/usr/bin/env node
"use strict";
function utf8(s){const a=[];for(const ch of s){const x=ch.codePointAt(0);if(x<128)a.push(x);else if(x<2048)a.push(192|(x>>6),128|(x&63));else if(x<65536)a.push(224|(x>>12),128|((x>>6)&63),128|(x&63));else a.push(240|(x>>18),128|((x>>12)&63),128|((x>>6)&63),128|(x&63));}return a;}
function sha256(input){const b=typeof input==="string"?utf8(input):Array.from(input),len=b.length*8,K=[],H=[],ro=(x,n)=>(x>>>n)|(x<<(32-n));let p=2;while(K.length<64){let prime=true;for(let j=2;j*j<=p;j++)if(p%j===0){prime=false;break;}if(prime){if(H.length<8)H.push((Math.sqrt(p)%1*4294967296)|0);K.push((Math.cbrt(p)%1*4294967296)|0);}p++;}b.push(128);while(b.length%64!==56)b.push(0);let hi=Math.floor(len/4294967296),lo=len>>>0;for(let s=24;s>=0;s-=8)b.push(hi>>>s&255);for(let s=24;s>=0;s-=8)b.push(lo>>>s&255);for(let o=0;o<b.length;o+=64){let w=new Array(64);for(let i=0;i<16;i++)w[i]=(b[o+4*i]<<24)|(b[o+4*i+1]<<16)|(b[o+4*i+2]<<8)|b[o+4*i+3];for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ro(x,7)^ro(x,18)^(x>>>3))+w[i-7]+(ro(y,17)^ro(y,19)^(y>>>10)))|0;}let[a,c,d,e,f,g,h,j]=H;for(let i=0;i<64;i++){let t=(j+(ro(f,6)^ro(f,11)^ro(f,25))+((f&g)^(~f&h))+K[i]+w[i])|0,u=((ro(a,2)^ro(a,13)^ro(a,22))+((a&c)^(a&d)^(c&d)))|0;j=h;h=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}const z=[a,c,d,e,f,g,h,j];for(let i=0;i<8;i++)H[i]=(H[i]+z[i])|0;}return H.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");}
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

function longestMatches(a,maxLength=258){
 const all=Array.from({length:a.length},()=>[]);
 for(let p=1;p<a.length;p++)for(let q=p-1;q>=0;q--){
  if(a[p]!==a[q]||a[p+1]!==a[q+1]||a[p+2]!==a[q+2])continue;
  let n=3;while(n<maxLength&&p+n<a.length&&a[p+n]===a[q+n])n++;
  all[p].push({distance:p-q,length:n});
 }
 return all;
}
function lzDecode(tokens,marker,distanceBytes){
 const out=[],copies=[];let p=0;
 while(p<tokens.length){
  const v=tokens[p++];if(v!==marker){out.push(v);continue;}
  if(p+1+distanceBytes>tokens.length)throw Error("short copy");
  const len=tokens[p++]+3;let d=0;for(let j=0;j<distanceBytes;j++)d+=tokens[p++]*2**(8*j);d++;
  if(d>out.length)throw Error("copy before start");
  const at=out.length;for(let j=0;j<len;j++)out.push(out[out.length-d]);copies.push({at,length:len,distance:d});
 }
 return{out,copies};
}
function encodeHuffman(a){
 const h=freqBook(frequencies(a));if(h.symbols===1)throw Error("single-symbol book");
 const sorted=Object.keys(h.lengths).map(Number).sort((x,y)=>h.lengths[x]-h.lengths[y]||x-y),counts=Array(h.max).fill(0),codes={};let word=0,prior=0;
 for(const s of sorted){const len=h.lengths[s];word*=2**(len-prior);codes[s]={word,len};counts[len-1]++;word++;prior=len;}
 if(sorted.length>255||counts.some(x=>x>255))throw Error("byte header overflow");
 const bits=[];for(const s of a){const q=codes[s];for(let j=q.len-1;j>=0;j--)bits.push((q.word>>j)&1);}
 const bitLength=bits.length;while(bits.length%8)bits.push(0);const payload=[];for(let p=0;p<bits.length;p+=8)payload.push(bits.slice(p,p+8).reduce((v,b)=>2*v+b,0));
 const data=[a.length&255,a.length>>8,counts.length,sorted.length,...counts,...sorted,...payload],again=decodeBook(counts,sorted,payload,a.length);
 if(JSON.stringify(again.out)!==JSON.stringify(a))throw Error("Huffman roundtrip");
 return{counts,symbols:sorted,payload,tokenCount:a.length,bitLength,bytes:data.length,data,lengths:h.lengths,headerBytes:4,modelBytes:counts.length+sorted.length,payloadBytes:payload.length};
}
function weightedParse(a,matches,marker,distanceBytes,window,maxLength,weights){
 const n=a.length,cost=Array(n+1).fill(Infinity),choice=Array(n);cost[n]=0;
 const w=v=>weights[v]??12;
 for(let p=n-1;p>=0;p--){
  cost[p]=w(a[p])+cost[p+1];choice[p]={literal:a[p]};
  const limit=Math.min(maxLength,n-p),best=Array(limit+1).fill(null);
  for(const m of matches[p]){
   if(m.distance>window)continue;const length=Math.min(m.length,limit);if(length<3)continue;
   let v=m.distance-1,price=0;for(let j=0;j<distanceBytes;j++){price+=w(v&255);v=Math.floor(v/256);}
   if(v)throw Error("distance format");
   const old=best[length];if(!old||price<old.price||(price===old.price&&m.distance<old.distance))best[length]={price,distance:m.distance};
  }
  let current=null;
  for(let length=limit;length>=3;length--){
   const q=best[length];if(q&&(!current||q.price<current.price||(q.price===current.price&&q.distance<current.distance)))current=q;
   if(!current)continue;const v=w(marker)+w(length-3)+current.price+cost[p+length];
   if(v<cost[p]){cost[p]=v;choice[p]={length,distance:current.distance};}
  }
 }
 const tokens=[],parse=[];let p=0;
 while(p<n){const q=choice[p];if(q.literal!==undefined){tokens.push(q.literal);parse.push({at:p,literal:q.literal});p++;}
  else{tokens.push(marker,q.length-3);let d=q.distance-1;for(let j=0;j<distanceBytes;j++){tokens.push(d&255);d=Math.floor(d/256);}parse.push({at:p,length:q.length,distance:q.distance});p+=q.length;}
 }
 const decoded=lzDecode(tokens,marker,distanceBytes);if(JSON.stringify(decoded.out)!==JSON.stringify(a))throw Error("LZ roundtrip");
 return{tokens,parse,copies:decoded.copies,costBits:cost[0]};
}
function searchLz(a,matches,marker,distanceBytes,window,maxLength){
 const baseline=freqBook(frequencies(a)),seeds=[
  {name:"uniform8",weights:Array(256).fill(8)},
  {name:"baseline",weights:Array.from({length:256},(_,i)=>baseline.lengths[i]??8)},
  {name:"copy-friendly",weights:Array.from({length:256},(_,i)=>i===marker?3:(baseline.lengths[i]??7))}
 ];
 let best=null;const trials=[];
 for(const seed of seeds){let weights=seed.weights,seen=new Set;
  for(let iteration=0;iteration<7;iteration++){
   const parsed=weightedParse(a,matches,marker,distanceBytes,window,maxLength,weights),key=JSON.stringify(parsed.tokens);if(seen.has(key))break;seen.add(key);
   const book=encodeHuffman(parsed.tokens),row={seed:seed.name,iteration,window,maxLength,distanceBytes,tokenBytes:parsed.tokens.length,copyCount:parsed.copies.length,copiedBytes:parsed.copies.reduce((n,q)=>n+q.length,0),bookBytes:book.bytes,modelBytes:book.modelBytes,payloadBytes:book.payloadBytes};
   trials.push(row);const candidate={...row,book,parse:parsed.parse,copies:parsed.copies,tokens:parsed.tokens};if(!best||candidate.bookBytes<best.bookBytes)best=candidate;
   weights=Array.from({length:256},(_,i)=>book.lengths[i]??12);
  }
 }
 return{best,trials};
}

function distanceBitCount(distance,format){const d=distance-1;if(format.kind==="fixed")return format.bits;if(format.kind==="short")return 1+(d<2**format.shortBits?format.shortBits:format.bits);if(format.kind==="rice")return Math.floor(d/2**format.rice)+1+format.rice;throw Error("distance format");}

function distanceBits(distance,format){
 const d=distance-1,B=format.bits;
 if(format.kind==="fixed")return Array.from({length:B},(_,i)=>(d>>(B-1-i))&1);
 if(format.kind==="short"){const short=d<2**format.shortBits,k=short?format.shortBits:B;return[short?0:1,...Array.from({length:k},(_,i)=>(d>>(k-1-i))&1)];}
 if(format.kind==="rice"){const q=Math.floor(d/2**format.rice),r=d%2**format.rice;return[...Array(q).fill(1),0,...Array.from({length:format.rice},(_,i)=>(r>>(format.rice-1-i))&1)];}
 throw Error("distance format");
}
function readDistance(read,format){
 let d=0;if(format.kind==="fixed")for(let i=0;i<format.bits;i++)d=2*d+read();
 else if(format.kind==="short"){const k=read()?format.bits:format.shortBits;for(let i=0;i<k;i++)d=2*d+read();}
 else{let q=0;while(read())if(++q>2048)throw Error("rice overrun");for(let i=0;i<format.rice;i++)d=2*d+read();d+=q*2**format.rice;}
 return d+1;
}
function directParse(a,matches,marker,mode,K,lengthBits,format,maxLength,weights){
 const n=a.length,cost=Array(n+1).fill(Infinity),choice=Array(n);cost[n]=0;const window=2**format.bits,w=v=>weights[v]??12;
 for(let p=n-1;p>=0;p--){
  cost[p]=w(a[p])+cost[p+1];choice[p]={literal:a[p]};
  const limit=Math.min(maxLength,n-p),best=Array(limit+1).fill(null);
  for(const m of matches[p]){if(m.distance>window)continue;const length=Math.min(m.length,limit);if(length<3)continue;const price=distanceBitCount(m.distance,format),q=best[length];if(!q||price<q.price||(price===q.price&&m.distance<q.distance))best[length]={price,distance:m.distance};}
  let current=null;for(let length=limit;length>=3;length--){
   const q=best[length];if(q&&(!current||q.price<current.price||(q.price===current.price&&q.distance<current.distance)))current=q;
   if(!current)continue;const tag=mode==="length"?K+length-3:marker,v=w(tag)+(mode==="length"?0:lengthBits)+current.price+cost[p+length];
   if(v<cost[p]){cost[p]=v;choice[p]={length,distance:current.distance,tag};}
  }
 }
 const tokens=[];let p=0;while(p<n){const q=choice[p];tokens.push({...q,at:p});p+=q.literal!==undefined?1:q.length;}return{tokens,costBits:cost[0]};
}
function directBook(a,parsed,marker,mode,K,lengthBits,format){
 const symbols=parsed.tokens.map(q=>q.literal===undefined?q.tag:q.literal),h=freqBook(frequencies(symbols)),sorted=Object.keys(h.lengths).map(Number).sort((x,y)=>h.lengths[x]-h.lengths[y]||x-y),counts=Array(h.max).fill(0),codes={};let word=0,prior=0;
 if(sorted.length>255)throw Error("model alphabet");
 for(const s of sorted){const len=h.lengths[s];word*=2**(len-prior);codes[s]={word,len};counts[len-1]++;word++;prior=len;}
 const bits=[];for(const q of parsed.tokens){const s=q.literal===undefined?q.tag:q.literal,c=codes[s];for(let j=c.len-1;j>=0;j--)bits.push((c.word>>j)&1);if(q.literal===undefined){if(mode!=="length")for(let j=lengthBits-1;j>=0;j--)bits.push(((q.length-3)>>j)&1);bits.push(...distanceBits(q.distance,format));}}
 const usedBits=bits.length;while(bits.length%8)bits.push(0);const payload=[];for(let p=0;p<bits.length;p+=8)payload.push(bits.slice(p,p+8).reduce((v,b)=>2*v+b,0));
 let ptr=0,scans=0;const read=()=>{if(ptr>=usedBits)throw Error("bit overread");const b=(payload[ptr>>3]>>(7-(ptr&7)))&1;ptr++;return b;},out=[],copies=[];
 while(out.length<a.length){let v=0,s=null;for(let len=1;len<=counts.length;len++){v=2*v+read();const match=sorted.find(z=>codes[z].len===len&&codes[z].word===v);if(match!==undefined){s=match;break;}}if(s===null)throw Error("symbol");
  if((mode==="length"&&s<K)||(mode!=="length"&&s!==marker))out.push(s);
  else{let len=mode==="length"?s-K:0;if(mode!=="length")for(let i=0;i<lengthBits;i++)len=2*len+read();len+=3;const d=readDistance(read,format),at=out.length;if(d>at||at+len>a.length)throw Error("direct range");for(let j=0;j<len;j++)out.push(out[out.length-d]);copies.push({at,length:len,distance:d});}
 }
 if(JSON.stringify(out)!==JSON.stringify(a)||ptr!==usedBits)throw Error("direct reconstruction");
 const data=[a.length&255,a.length>>8,counts.length,sorted.length,...counts,...sorted,...payload];
 return{counts,symbols:sorted,payload,usedBits,bytes:data.length,data,lengths:h.lengths,modelBytes:counts.length+sorted.length,payloadBytes:payload.length,copyCount:copies.length,copiedBytes:copies.reduce((n,q)=>n+q.length,0),copies,roundtrip:true};
}
function searchDirect(a,matches,marker,mode,K,lengthBits,format,maxLength){
 const bh=freqBook(frequencies(a)),seeds=[["uniform8",Array(256).fill(8)],["baseline",Array.from({length:256},(_,i)=>bh.lengths[i]??6)],["copy-friendly",Array.from({length:256},(_,i)=>(mode==="length"&&i>=K)||i===marker?3:(bh.lengths[i]??8))]];
 let best=null;const trials=[];for(const[name,seed]of seeds){let weights=seed,seen=new Set;
  for(let iteration=0;iteration<6;iteration++){
   const parsed=directParse(a,matches,marker,mode,K,lengthBits,format,maxLength,weights),key=JSON.stringify(parsed.tokens);if(seen.has(key))break;seen.add(key);
   const book=directBook(a,parsed,marker,mode,K,lengthBits,format),row={seed:name,iteration,mode,K,lengthBits,format,maxLength,bookBytes:book.bytes,modelBytes:book.modelBytes,payloadBytes:book.payloadBytes,copyCount:book.copyCount,copiedBytes:book.copiedBytes,tokenCount:parsed.tokens.length,roundtrip:true};
   trials.push(row);if(!best||row.bookBytes<best.bookBytes)best={...row,book,tokens:parsed.tokens};
   weights=Array.from({length:256},(_,i)=>book.lengths[i]??12);
  }
 }return{best,trials};
}


function selectedContainer(selected,c,marker){
 const books=selected.map(q=>{
  if(q.mode==="marker"&&q.lengthBits!==4)throw Error("chosen length field differs");
  const f=q.format,tag=f.kind==="fixed"?f.bits:f.kind==="short"?(64|f.shortBits):(128|f.rice);
  const h=q.book,data=[h.data[0],h.data[1],h.counts.length,h.symbols.length,q.mode==="length"?q.K:0,tag,...h.counts,...h.symbols,...h.payload];
  return{header:data.slice(0,6),data,bytes:data.length,modelBytes:h.modelBytes,payloadBytes:h.payloadBytes,usedBits:h.usedBits};
 });
 const data=books.flatMap(b=>b.data),descriptorOffset=data.length;data.push(...c.descriptors,...c.handlerOffsets);const beforePad=data.length;while(data.length%16)data.push(0);const prefixBytes=data.length;data.push(...c.guestData);
 const decoded=[],checks=[];let p=0;
 for(let stream=0;stream<3;stream++){
  const start=p,N=data[p]+256*data[p+1],maxLen=data[p+2],num=data[p+3],K=data[p+4],fmt=data[p+5];p+=6;
  const counts=data.slice(p,p+maxLen);p+=maxLen;const syms=data.slice(p,p+num);p+=num;const payloadStart=p;
  const format=fmt<64?{kind:"fixed",bits:fmt}:fmt<128?{kind:"short",bits:11,shortBits:fmt&63}:{kind:"rice",bits:11,rice:fmt&63};
  let bit=0;const read=()=>{if(payloadStart+(bit>>3)>=data.length)throw Error("source overflow");const v=(data[payloadStart+(bit>>3)]>>(7-(bit&7)))&1;bit++;return v;},out=[],trace=[];
  while(out.length<N){
   let v=0,base=0,s=null;for(let length=1;length<=maxLen;length++){v=2*v+read();const count=counts[length-1];if(v<count){s=syms[base+v];break;}v-=count;base+=count;}
   if(s===null)throw Error("Huffman code");
   if(K?s<K:s!==marker){out.push(s);trace.push({literal:s});}
   else{let length=K?s-K:0;if(!K)for(let i=0;i<4;i++)length=2*length+read();length+=3;const distance=readDistance(read,format);if(distance>out.length||out.length+length>N)throw Error("copy range");const at=out.length;for(let i=0;i<length;i++)out.push(out[out.length-distance]);trace.push({at,length,distance});}
  }
  p=payloadStart+Math.ceil(bit/8);if(bit!==books[stream].usedBits||JSON.stringify(out)!==JSON.stringify(c["stream"+stream+"Decoded"]))throw Error("complete book mismatch");
  decoded.push(out);checks.push({stream,start,end:p,outputBytes:out.length,tokenCount:trace.length,copyCount:trace.filter(q=>q.length!==undefined).length,copiedBytes:trace.reduce((n,q)=>n+(q.length||0),0),payloadBits:bit,format,allRangesValid:true});
 }
 if(p!==descriptorOffset)throw Error("tail pointer");
 let rp=0,ip=0;const records=[],words=[];
 for(const op of decoded[0]){
  const descriptor=c.descriptors[op],r={op,rd:0,rs1:0,rs2:0,imm:0};
  for(const[field,b]of[["rd",1],["rs1",2],["rs2",4]])if(descriptor&b)r[field]=decoded[1][rp++];
  if(descriptor&8){let value=0,shift=0,done=false;for(let j=0;j<5;j++){const b=decoded[2][ip++];if(b===undefined)throw Error("immediate EOF");value+=(b&127)*2**shift;if(b<128){done=true;break;}shift+=7;}if(!done)throw Error("immediate runaway");const signed=value%2?-(value+1)/2:value/2;r.imm=(signed*2**Math.floor(descriptor/16)+2**32)%2**32;}
  records.push(r);words.push(encodeWord(r,c.bases));
 }
 if(rp!==decoded[1].length||ip!==decoded[2].length||JSON.stringify(words)!==JSON.stringify(c.guestWords))throw Error("914 guest reconstruction");
 return{books,data,descriptorOffset,prefixBytes,prefixPadding:prefixBytes-beforePad,dataBytes:data.length,dataSavingBytes:2550-data.length,checks,decodedStreams:decoded,reconstructedGuestWords:words,records,exactAll914GuestWords:true};
}

function runLz(source){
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


 const streams=[c.stream0Decoded,c.stream1Decoded,c.stream2Decoded],used=new Set(streams.flat()),marker=Array.from({length:256},(_,i)=>i).find(i=>!used.has(i));if(marker===undefined)throw Error("no marker");
 const matches=streams.map(a=>longestMatches(a)),first=[],direct=[],extended=[],formats=[];
 for(let i=0;i<3;i++){const variants=[];for(const[distanceBytes,window]of[[1,256],[2,512],[2,1024],[2,2048]])for(const maxLength of[18,34,66,130,258])variants.push(searchLz(streams[i],matches[i],marker,distanceBytes,window,maxLength));variants.sort((a,b)=>a.best.bookBytes-b.best.bookBytes);first.push({stream:i,best:variants[0].best,variants});}
 for(let i=0;i<3;i++){const variants=[];for(const B of[8,9,10,11])for(const lengthBits of[4,5,6,8]){variants.push(searchDirect(streams[i],matches[i],marker,"marker",[33,32,256][i],lengthBits,{kind:"fixed",bits:B},Math.min(258,2**lengthBits+2)));if(i<2)variants.push(searchDirect(streams[i],matches[i],marker,"length",[33,32][i],0,{kind:"fixed",bits:B},Math.min(258-[33,32][i],2**lengthBits+2)));}variants.sort((a,b)=>a.best.bookBytes-b.best.bookBytes);direct.push({stream:i,best:variants[0].best,variants});}
 for(const B of[4,5,6,7])formats.push({kind:"fixed",bits:B});for(const shortBits of[4,5,6,7,8])formats.push({kind:"short",bits:11,shortBits});for(const rice of[1,2,3,4,5,6,7,8])formats.push({kind:"rice",bits:11,rice});
 for(let i=0;i<3;i++){const variants=[];for(const format of formats)for(const lengthBits of[4,5,6]){variants.push(searchDirect(streams[i],matches[i],marker,"marker",[33,32,256][i],lengthBits,format,2**lengthBits+2));if(i<2)variants.push(searchDirect(streams[i],matches[i],marker,"length",[33,32][i],0,format,2**lengthBits+2));}variants.sort((a,b)=>a.best.bookBytes-b.best.bookBytes);extended.push({stream:i,best:variants[0].best,variants});}
 const selected=direct.map((q,i)=>[q.best,extended[i].best].sort((a,b)=>a.bookBytes-b.bookBytes)[0]),container=selectedContainer(selected,c,marker);
 const shallow=q=>Object.fromEntries(Object.entries(q).filter(([k])=>!["book","parse","copies","tokens"].includes(k)));
 const summarizeGroup=group=>group.map(q=>({stream:q.stream,best:shallow(q.best),profiles:q.variants.map(v=>({...shallow(v.best),actualParseRoundtrips:v.trials.length}))}));
 const counts=group=>({profiles:group.reduce((n,q)=>n+q.variants.length,0),actualParseRoundtrips:group.reduce((n,q)=>n+q.variants.reduce((s,v)=>s+v.trials.length,0),0)});
 return{
  status:"COMPLETED_BOUNDED_NEGATIVE_LZ_SEMANTIC_STREAM_EXPERIMENT",
  source:{repository:"syscoin/PVUGC",blob:"48c3a71922c8e8ac805058576ac8b5b5475c73d6",bytes:utf8(source).length,sha256:sourceSha,guestPublicCommit:"54398711633e6cc4ed9c821c6c32f5474100f076"},
  baseline:{engineWords:c.vmCode.length,engineBytes:796,dataBytes:2550,totalBytes:3346,engineSha256:sha256(codeBytes),dataSha256:sha256(c.vmData),books:baseline,descriptorBytes:c.descriptors.length,handlerMapBytes:c.handlerOffsets.length,guestDataBytes:c.guestData.length,allOriginalBooksAnd914WordsReconstructed:true},
  marker,maximumPriorExactMatchLength:matches.map(m=>Math.max(...m.flat().map(x=>x.length))),
  counts:{byteTokens:counts(first),integratedFixed:counts(direct),integratedExtended:counts(extended)},
  byteTokenScreens:summarizeGroup(first),integratedFixedScreens:summarizeGroup(direct),integratedExtendedScreens:summarizeGroup(extended),
  selected:selected.map(q=>({...shallow(q),book:q.book,tokens:q.tokens})),container,dataSha256:sha256(container.data),
  accounting:{oldDataBytes:2550,newDataBytes:container.dataBytes,grossDataSavingBytes:container.dataSavingBytes,oldCanonicalDecoderRetainedBytes:180,remainingEngineRetainedBytes:616,additionalNativeBytesImplemented:0,additionalNativeImplementationStatus:"NOT_ATTEMPTED_AFTER_GROSS_RESOURCE_REJECTION",optimisticWholeKeygenBytesIfAllAddedNativeLogicWereFree:796+container.dataBytes,optimisticMaximumNetSavingBytes:container.dataSavingBytes,missingNativeCosts:["header fields and format dispatch","literal/length/marker dispatch","raw/short/Rice distance reader","length reader","overlapping byte-copy loop and source pointer","output counter/frame composition"]},
  conclusion:{decision:"Reject this tested LZ family for a >=200-byte net improvement",bestCompleteDataSavingBytes:64,rawBestBooksSavingBytes:73,maximumRepeatedRuns:[7,12,6],reason:"Even free additional native logic would save only64 bytes. Actual copies are short and their model/length/distance charges consume the motif repetition.",notAnImpossibilityTheorem:true,scope:"395 configured profiles,3645 actual parse/Huffman/LZ roundtrips; deterministic finite search, not exhaustive optimization of all parsings/codebooks.",selectedSourceChanged:false,leanCompiled:false,officialInterpreter:false,newJob:false}
 };
}

if(require.main===module){
 const fs=require("node:fs"),path=require("node:path");
 if(process.argv.length!==4)throw Error("usage: node screen.cjs exact-R50Vm.lean output-directory");
 const result=runLz(fs.readFileSync(process.argv[2],"utf8")),out=process.argv[3];
 fs.mkdirSync(out,{recursive:true});
 fs.writeFileSync(path.join(out,"RESULT.json"),JSON.stringify(result,null,2)+"\n");
 fs.writeFileSync(path.join(out,"complete-container.bin"),Buffer.from(result.container.data));
 console.log(JSON.stringify({status:result.status,counts:result.counts,accounting:result.accounting},null,2));
}
module.exports={runLz};
