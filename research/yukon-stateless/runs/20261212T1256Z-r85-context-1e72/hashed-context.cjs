function replay(s,sign,io){
const name=sign?"sgUopsOpt":"kgUops64",dname=sign?"vmSgData":"vmKgData",i=s.indexOf("def "+name+" "),j=s.indexOf("def "+dname+" ");
const a=s.slice(i,s.indexOf("]",i)+1).match(/(?:0x[0-9a-f]+#64|none)/g).map(x=>x==="none"?null:BigInt(x.slice(0,-3)));
const data=s.slice(j,s.indexOf("]",j)+1).match(/(?:0x[0-9a-f]+|\d+)#8/g).map(x=>Number(x.slice(0,-2)));
const get=x=>Number(s.match(new RegExp("abbrev "+(sign?"SG_":"")+x+" : Nat := (\\d+)"))[1]);
const max=get("MAX_HLEN"),tr=get("OFF_T_REG"),ti=get("OFF_T_IMM"),tg=get("OFF_TAG_INFO"),bs=get("OFF_BS");
let pos=bs*8,raw=0,events=[],out=[],lastTag=0,role=0,op=0,fl=0;
function bits(k,track=true){if(track)raw+=k;let x=0;while(k--){let v=0;if(!io||!io.decode){if(pos>=data.length*8)throw Error('EOF');v=(data[pos>>3]>>(pos&7))&1;pos++}x=2*x+(io&&track?io.bit(null,v):v)}return x}
function huf(start,kind){let v=0,n=0,node=1;for(let l=0;l<max;l++){let z=io?io.bit({kind,op,fl,lastTag,role,node},bits(1,false)):bits(1,false);node=node*2+z;v=2*v+z;if(v<data[start+l]){let rank=n+v,sym=kind===0?rank:data[start+max+rank];events.push({kind,sym,rank,op,fl,lastTag,role,len:l+1});return sym}v-=data[start+l];n+=data[start+l]}throw Error("huff "+sign+" "+out.length)}
const sext=(v,k)=>v>=2**(k-1)?v-2**k:v;
while(out.length<a.length){let tag=huf(0,0);op=data[tg+2*tag];fl=data[tg+2*tag+1];lastTag=tag;
if(fl&128){let d=bits(fl&15)+1,len=op&15;if(sign&&len===0){while(d--)out.push(null);continue}let bias=BigInt(op>>4)<<35n|BigInt((fl>>4)&1)<<11n|BigInt((fl>>6)&1)<<27n;while(len--){let x=out[out.length-d];if(x==null)throw Error("bad copy");out.push(BigInt.asUintN(64,x+bias))}continue}
role=0;let rd=sign?(fl&16?huf(tr,1):(fl&96)===64?8:0):(fl&1?huf(tr,1):0);role=1;
let rs1=sign?(!(fl&16)&&(fl&96)===64?0:fl&64?(fl&32?(out.at(-1)==null?0:Number((out.at(-1)>>16n)&255n)):rd):fl&32?huf(tr,1):0):((fl&1)&&(fl&32)?rd:fl&16?huf(tr,1):0);
role=2;let rs2=(sign?fl&1:fl&64)?huf(tr,1):0;role=3;let imm=0;
if(fl&14){let v=huf(ti,2);imm=sign?(v>128&&v<161?sext(bits(v-128),v-128):sext(v,8)):(v>=128?sext(bits(v-128),v-128):v);imm=imm*2**((776>>>(fl&14))%64)}
out.push(BigInt(imm>>>0)<<32n|BigInt(rs2)<<24n|BigInt(rs1)<<16n|BigInt(rd)<<8n|BigInt(op));
}
if(out.length!==a.length||out.some((x,i)=>x!==a[i]))throw Error("mismatch "+out.findIndex((x,i)=>x!==a[i]));
return {events,raw,pos,header:bs,n:a.length,tagBytes:bs-tg};
}

function arithmetic(opt,input=null){
let lo=0,hi=65535,code=0,under=0,at=0,buf=[],maps=new Map(),ops=0;
const decode=input!==null,read=()=>input[at++]??0,emit=b=>{buf.push(b);while(under){buf.push(1-b);under--}};
if(decode)for(let i=0;i<16;i++)code=code*2+read();
function bit(e,b){
 let p=2048,keys=[],ps=[];
 if(e){let base=e.kind*65536+e.node,ctx=e.kind===0?e.lastTag:e.kind===1?e.role*256+e.op:e.op;
 keys=[base,base*1024+ctx+2000000000];
 if(opt.mode&1)keys[1]=base*1024+(e.kind===0?e.lastTag:e.kind===1?e.role:e.op)+2000000000;
 if(opt.mode&2)keys.push(base*1024+(e.kind===0?e.lastTag:e.op)+4000000000);
 keys=keys.map((k,i)=>i*opt.buckets+((Math.imul((k^(k>>>16))>>>0,0x9e3779b1)>>>0) >>> (32-Math.log2(opt.buckets))));
 for(let k of keys){let c=maps.get(k)||[0,0];let n=c[0]+c[1];let w=opt.prior;
 p=Math.floor((w*p+4096*c[0])/(w+n));ps.push(c);}
 p=Math.max(1,Math.min(4095,p));
 }
 let cut=lo+Math.floor((hi-lo+1)*p/4096)-1;if(decode)b=+(code>cut);
 if(b)lo=cut+1;else hi=cut;
 if(e){ops++;for(let i=0;i<keys.length;i++){let c=ps[i];c[b]++;if(c[0]+c[1]>=opt.cap){c[0]=c[0]>>1;c[1]=c[1]>>1}maps.set(keys[i],c)}}
 while(true){if(hi<32768){if(!decode)emit(0)}else if(lo>=32768){if(!decode)emit(1);else code-=32768;lo-=32768;hi-=32768}else if(lo>=16384&&hi<49152){if(!decode)under++;else code-=16384;lo-=16384;hi-=16384}else break;lo*=2;hi=hi*2+1;if(decode)code=code*2+read()}
 return b;
}
return {decode,bit,finish(){if(!decode){under++;emit(lo>=16384?1:0)}return {bits:buf,contexts:maps.size,ops}}};
}
function screen(s,sign){
let base=replay(s,sign),rows=[];
for(let buckets of [128,256,512,1024,2048,4096,8192])for(let prior of [4,8,16,32])for(let cap of [32,64])for(let mode=0;mode<2;mode++){
 let opt={prior,cap,mode,buckets},enc=arithmetic(opt),e=replay(s,sign,enc),a=enc.finish(),dec=arithmetic(opt,a.bits),z=replay(s,sign,dec),b=dec.finish();
 if(z.events.length!==e.events.length||z.raw!==e.raw||z.events.some((x,i)=>x.sym!==e.events[i].sym||x.kind!==e.events[i].kind)||a.ops!==b.ops)throw Error('roundtrip mismatch');
 rows.push({...opt,bytes:base.header+Math.ceil(a.bits.length/8),padded:Math.ceil((base.header+Math.ceil(a.bits.length/8))/8)*8,contexts:a.contexts,ops:a.ops});
}rows.sort((a,b)=>a.bytes-b.bytes);
return {kind:sign?'sign':'keygen',slots:base.n,original:Math.ceil(base.pos/8),originalPadded:Math.ceil(base.pos/64)*8,header:base.header,rows};
}


const fs=require('fs');for(let i=0;i<2;i++)console.log(JSON.stringify(screen(fs.readFileSync(process.argv[i+2],'utf8'),!!i)));
