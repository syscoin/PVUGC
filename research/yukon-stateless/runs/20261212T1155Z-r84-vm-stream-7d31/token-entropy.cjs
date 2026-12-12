function replay(s,sign){
const name=sign?"sgUopsOpt":"kgUops64",dname=sign?"vmSgData":"vmKgData",i=s.indexOf("def "+name+" "),j=s.indexOf("def "+dname+" ");
const a=s.slice(i,s.indexOf("]",i)+1).match(/(?:0x[0-9a-f]+#64|none)/g).map(x=>x==="none"?null:BigInt(x.slice(0,-3)));
const data=s.slice(j,s.indexOf("]",j)+1).match(/(?:0x[0-9a-f]+|\d+)#8/g).map(x=>Number(x.slice(0,-2)));
const get=x=>Number(s.match(new RegExp("abbrev "+(sign?"SG_":"")+x+" : Nat := (\\d+)"))[1]);
const max=get("MAX_HLEN"),tr=get("OFF_T_REG"),ti=get("OFF_T_IMM"),tg=get("OFF_TAG_INFO"),bs=get("OFF_BS");
let pos=bs*8,raw=0,events=[],out=[],lastTag=0,role=0,op=0,fl=0;
function bits(k,track=true){if(track)raw+=k;let x=0;while(k--){if(pos>=data.length*8)throw Error("EOF");x=2*x+((data[pos>>3]>>(pos&7))&1);pos++}return x}
function huf(start,kind){let v=0,n=0;for(let l=0;l<max;l++){v=2*v+bits(1,false);if(v<data[start+l]){let rank=n+v,sym=kind===0?rank:data[start+max+rank];events.push({kind,sym,rank,op,fl,lastTag,role,len:l+1});return sym}v-=data[start+l];n+=data[start+l]}throw Error("huff "+sign+" "+out.length)}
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
function measure(r){
const entropy=counts=>{let n=[...counts.values()].reduce((a,b)=>a+b,0);return [...counts.values()].reduce((a,b)=>a+b*Math.log2(n/b),0)};
let rows=[];
for(let mode=0;mode<8;mode++){let groups=new Map;for(let e of r.events){let ctx=e.kind===0?(mode&1?"t:"+e.lastTag:"t"):e.kind===1?"r"+(mode&2?":"+e.role:"")+(mode&4?":"+e.op:""):"i"+(mode&4?":"+e.op:"");if(!groups.has(ctx))groups.set(ctx,new Map);let m=groups.get(ctx);m.set(e.sym,(m.get(e.sym)||0)+1)}let ideal=[...groups.values()].reduce((a,b)=>a+entropy(b),0);let entries=[...groups.values()].reduce((a,b)=>a+b.size,0);rows.push({mode,groups:groups.size,entries,idealPayloadBytes:Math.ceil((ideal+r.raw)/8),frequencyPairBytes:2*entries,illustrativeTotal:Math.ceil((ideal+r.raw)/8)+2*entries+groups.size+r.tagBytes});}
return {n:r.n,tokens:r.events.length,raw:r.raw,endBit:r.pos,oldBytes:Math.ceil(r.pos/8),header:r.header,huffmanBits:r.events.reduce((a,b)=>a+b.len,0),tagBytes:r.tagBytes,rows};
}
const fs=require('fs');for(let i=0;i<2;i++) console.log(JSON.stringify(measure(replay(fs.readFileSync(process.argv[i+2],'utf8'),!!i))));
