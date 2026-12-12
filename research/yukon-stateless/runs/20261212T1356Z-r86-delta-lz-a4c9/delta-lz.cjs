function screen(s,kind){
 const sign=kind==="oldsign",modern=kind==="newkg", nm=sign?"sgUopsOpt":"kgUops64",dm=sign?"vmSgData":"vmKgData";
 function list(n,re){let i=s.indexOf("def "+n+" ");if(i<0)throw Error(n);return s.slice(i,s.indexOf("]",i)+1).match(re)}
 let expected=list(nm,/(?:0x[0-9a-f]+#64|none)/g).map(x=>x==="none"?null:BigInt(x.slice(0,-3)));
 const data=list(dm,/(?:0x[0-9a-f]+|\d+)#8/g).map(x=>Number(x.slice(0,-2)));
 if(modern){let jtab=list("vmKgJtab",/\d+#8/g).map(x=>Number(x.slice(0,-2)));expected=expected.map(w=>(w&~255n)|BigInt(4*jtab[Number(w&127n)]+Number((w>>7n)&1n)))}
 const get=x=>Number(s.match(new RegExp("abbrev "+(sign?"SG_":"")+x+" : Nat := (\\d+)"))[1]);
 const max=get("MAX_HLEN"),tr=get("OFF_T_REG"),ti=get("OFF_T_IMM"),tg=get("OFF_TAG_INFO"),bs=get("OFF_BS");
 let original=[];for(let i=bs;i<data.length;i++)for(let k=0;k<8;k++)original.push((data[i]>>k)&1);
 const sext=(v,k)=>v>=2**(k-1)?v-2**k:v,mask=x=>BigInt.asUintN(64,x);
 function decode(stream,opt=null){let pos=0,out=[],tokens=[];
 function bits(k){let x=0;while(k--){if(pos>=stream.length)throw Error("EOF");x=2*x+stream[pos++]}return x}
 function huf(start,tag=false){let v=0,n=0;for(let l=0;l<max;l++){v=2*v+bits(1);if(v<data[start+l])return tag?n+v:data[start+max+n+v];v-=data[start+l];n+=data[start+l]}throw Error("huff")}
 while(out.length<expected.length){let begin=pos,i=out.length,tag=huf(0,true),tagEnd=pos;
 if(opt&&tag===opt.esc&&bits(1)){let d=bits(opt.db)+1,len=bits(opt.lb)+2,bias=opt.dict[bits(opt.ib)];if(bias===undefined||d>i)throw Error("bad escape");while(len--){let x=out[out.length-d];if(x==null)throw Error("null escape");out.push(mask(x+bias))}}
 else {let op=data[tg+2*tag],fl=data[tg+2*tag+1];if(fl&128){let len,d,bias;if(modern){len=bits(op&3)+1;d=bits(fl&15)+1;bias=BigInt(op&252)<<33n}else{d=bits(fl&15)+1;len=op&15;bias=BigInt(op>>4)<<35n|BigInt((fl>>4)&1)<<11n|BigInt((fl>>6)&1)<<27n}
 if(sign&&len===0){while(d--)out.push(null)}else while(len--){let x=out[out.length-d];if(x==null)throw Error("bad copy");out.push(mask(x+bias))}}
 else {let rd=sign?(fl&16?huf(tr):(fl&96)===64?8:0):(fl&1?huf(tr):0);
 let rs1=sign?(!(fl&16)&&(fl&96)===64?0:fl&64?(fl&32?(out.at(-1)==null?0:Number((out.at(-1)>>16n)&255n)):rd):fl&32?huf(tr):0):((fl&1)&&(fl&32)?rd:fl&16?huf(tr):0);
 let rs2=(sign?fl&1:fl&64)?huf(tr):0,imm=0;
 if(fl&14){let v=huf(ti);imm=modern?(v>=128&&v<=148?sext(bits(v-128),v-128):sext(v,8)):sign?(v>128&&v<161?sext(bits(v-128),v-128):sext(v,8)):(v>=128?sext(bits(v-128),v-128):v);imm=imm*2**(modern?((fl&14)-2+64)%64:(776>>>(fl&14))%64)}
 out.push(BigInt(imm>>>0)<<32n|BigInt(rs2)<<24n|BigInt(rs1)<<16n|BigInt(rd)<<8n|BigInt(op));}}
 tokens.push({i,j:out.length,tag,b:begin,t:tagEnd,e:pos});}
 if(out.length!==expected.length||out.some((x,i)=>x!==expected[i]))throw Error("mismatch "+kind+" "+out.findIndex((x,i)=>x!==expected[i]));
 return {out,tokens,pos};
 }
 let base=decode(original),a=base.out,n=a.length,T=base.tokens,B=new Map(T.map((t,k)=>[t.i,k]));B.set(n,T.length);
 let freq=new Map(),codes=new Map();for(let t of T){freq.set(t.tag,(freq.get(t.tag)||0)+1);codes.set(t.tag,original.slice(t.b,t.t))}
 // Enumerate all 2+ word constant additive-delta matches between old token boundaries.
 let all=Array.from({length:T.length},()=>[]),hist=new Map(),pairs=0;
 for(let k=0;k<T.length;k++){let i=T[k].i;if(a[i]==null)continue;for(let d=1;d<=Math.min(i,2048);d++){if(a[i-d]==null)continue;let delta=mask(a[i]-a[i-d]);if(delta===0n)continue;
 let len=1;while(len<33&&i+len<n&&a[i+len]!=null&&a[i+len-d]!=null&&mask(a[i+len]-a[i+len-d])===delta)len++;
 if(len<2)continue;pairs++;let hit=false;
 for(let l=2;l<=len;l++){let j=B.get(i+l);if(j===undefined)continue;all[k].push({j,d,l,delta});hit=true}
 if(hit)hist.set(delta,(hist.get(delta)||0)+len);
 }}
 let ranked=[...hist].sort((x,y)=>y[1]-x[1]|| (x[0]<y[0]?-1:1)).map(x=>x[0]);
 let escs=[...codes].sort((x,y)=>(freq.get(x[0])+x[1].length*4)-(freq.get(y[0])+y[1].length*4)).slice(0,8);
 let rows=[],best=null;
 for(let [esc,code] of escs)for(let K of [1,2,4,8,16,32])for(let db of [8,10,11])for(let lb of [2,3,4,5]){
 let dict=ranked.slice(0,K);if(dict.length!==K)continue;let ix=new Map(dict.map((d,i)=>[d,i])),ib=Math.log2(K),L=code.length+1+db+lb+ib,dp=Array(T.length+1).fill(0),choice=Array(T.length);
 for(let k=T.length-1;k>=0;k--){let t=T[k];dp[k]=t.e-t.b+(t.tag===esc?1:0)+dp[k+1];choice[k]=null;
 for(let m of all[k])if(m.d<=2**db&&m.l<=2**lb+1&&ix.has(m.delta)&&L+dp[m.j]<dp[k]){dp[k]=L+dp[m.j];choice[k]=m}}
 let extra=4+8*K,bytes=bs+extra+Math.ceil(dp[0]/8),old=bs+Math.ceil(base.pos/8),row={esc,K,db,lb,bytes,old,saved:old-bytes,bitSavings:base.pos-dp[0],metadata:extra};
 rows.push(row);if(!best||bytes<best.row.bytes)best={row,dict,choice,code,ib};
 }
 if(!best)throw Error("no profiles");
 let stream=[],write=(x,w)=>{for(let j=w-1;j>=0;j--)stream.push((x>>j)&1)},used=0;
 for(let k=0;k<T.length;){let t=T[k],m=best.choice[k];if(m){stream.push(...best.code,1);write(m.d-1,best.row.db);write(m.l-2,best.row.lb);write(best.dict.indexOf(m.delta),best.ib);used++;k=m.j}else{stream.push(...original.slice(t.b,t.t));if(t.tag===best.row.esc)stream.push(0);stream.push(...original.slice(t.t,t.e));k++}}
 let check=decode(stream,{esc:best.row.esc,db:best.row.db,lb:best.row.lb,ib:best.ib,dict:best.dict});if(check.pos!==stream.length||base.pos-stream.length!==best.row.bitSavings)throw Error("cost mismatch");
 rows.sort((a,b)=>a.bytes-b.bytes);return {kind,slots:n,oldTokens:T.length,pairs,deltaTypes:hist.size,profiles:rows.length,top:rows.slice(0,8),best:{...best.row,used,dict:best.dict.map(x=>"0x"+x.toString(16)),roundtrip:true},oldPadded:Math.ceil(best.row.old/16)*16,newPadded:Math.ceil(best.row.bytes/16)*16};
}
const fs=require('fs');console.log(JSON.stringify(screen(fs.readFileSync(process.argv[3],'utf8'),process.argv[2]),null,2));
