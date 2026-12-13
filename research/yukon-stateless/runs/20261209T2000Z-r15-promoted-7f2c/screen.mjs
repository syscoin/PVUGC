// R15 codec transfer, attributed to promoted ercw and upstream decoder authors.
// Minimize the sign stream for fixed row predictor (distance >=80) and variable
// literal bias, copy limit, repeat length. Exact shortest suffix for each padding.
function screen(sg,vf){
 const ext=(s,n,b)=>[...s.match(new RegExp("def "+n+" : [^=]+:= \\[([^\\]]+)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g"))].map(m=>BigInt(m[1]));
 const w=[...ext(sg,"msWords",64),...ext(vf,"roWords",64)], orig=ext(sg,"slebBytes",8).map(Number);
 const U=x=>BigInt.asUintN(64,x),I=x=>BigInt.asIntN(64,x),delta=3n<<56n;
 if(w.length!==738||orig.length!==1344)throw Error("shape");
 const enc=(c,B)=>{let n=U(c+128n-BigInt(B)),a=[Number(n&127n)+128];while(n>>=7n)a.unshift(Number(n&127n));return a};
 // use separate unambiguous decoder
 const decode=(a,B,M,K)=>{let i=0,v=[],ends=[],begs=[],dists=[],modes=[],rends=[],re=0xffe8ed;
 const rd=()=>{let j=i,c=0n,b;do{b=a[i++];if(b===undefined)throw Error("EOF");c=U((c<<7n)+BigInt(b<128?b:b-256))}while(b<128);c=U(c+BigInt(B));return {j,c,lit:c<U(BigInt(b-256))}};
 while(v.length<720){let t=rd(),n=1,rep=false;if(!t.lit&&I(t.c)<-BigInt(M)){n=Number(-I(t.c)-BigInt(M));if(n<2||n>128-B-M||i-t.j!==1)throw Error("repeat");re=0xffe8f0+8*(v.length+n);t=rd();rep=true}
 for(let q=0;q<n;q++){let d=v.length,k=t.lit?0:Number(I(t.c))+M+1,x=t.c;if(k===1)x=U(v[d-1]+delta);else if(k>=K)x=U(v[d-k]-v[d-k-8]+v[d-8]);else if(k>1)x=v[d-k];if(x!==w[d])throw Error("word "+d);v.push(x);ends.push(i);begs.push(t.j);dists.push(k);modes.push(rep?(q===0?1:2):0);rends.push(re)}}
 if(v.length!==720)throw Error("size");return {consumed:i,ends,begs,dists,modes,rends}};
 if(decode(orig,16,96,80).consumed!==1196)throw Error("baseline");
 let tested=0,best=null,rows=[];
 for(let K of [76,80,81,88,96,97,104]) {
 const refs=w.slice(0,720).map((v,i)=>{let ks=[];for(let k=1;k<=126&&k<=i;k++){let x=k===1?U(w[i-1]+delta):k>=K?(i>=k+8?U(w[i-k]-w[i-k-8]+w[i-8]):-1n):w[i-k];if(x===v)ks.push(k)}return ks});
 for(let B of [0,4,8,12,16,20,24,28,32,40,48,56,64])for(let M=72;M<=124-B;M+=4){
 if(K>M+1)continue;let R=128-B-M;
 const opts=w.slice(0,720).map((v,i)=>{let b=enc(v,B);let z=v<U(BigInt(b[b.length-1]-256))?[{id:"L"+v,b}]:[];for(let k of refs[i])if(k<=M)z.push({id:"K"+k,b:enc(BigInt(k-M-1),B)});return z});
 if(opts.some(z=>!z.length))continue;tested++;
 // compute optimal suffix ignoring alignment, then validate selected packing.
 let dp=Array(721).fill(Infinity),pick=Array(720);dp[720]=0;
 for(let i=719;i>=0;i--)for(let o of opts[i])for(let n=1;n<=R&&i+n<=720;n++){
 if(n>1&&!opts[i+n-1].some(x=>x.id===o.id))break;
 let j=i+n;if(j<720&&dp[j]>8*(720-j))continue;
 let cost=o.b.length+(n>1?1:0)+dp[j];if(cost<dp[i]){dp[i]=cost;pick[i]={j,b:n>1?[...enc(BigInt(-M-n),B),...o.b]:o.b}}}
 if(!isFinite(dp[0]))continue;
 let bytes=[];for(let i=0;i<720;){let z=pick[i];bytes.push(...z.b);i=z.j}
 let p=(16-bytes.length%16)%16,info=decode(bytes,B,M,K),margin=Infinity;
 for(let d=0;d<719;d++)margin=Math.min(margin,8*(720-d-1)-p-(bytes.length-info.ends[d]));
 let row={B,M,K,R,stream:bytes.length,p,data:bytes.length+p+144,margin};rows.push(row);
 if(margin>=0&&(!best||row.data<best.data||row.data===best.data&&row.stream<best.stream))best={...row,bytes,info};
 }}
 rows.sort((a,b)=>a.data-b.data||a.stream-b.stream);return {tested,best,top:rows.slice(0,20)};
}

import fs from "node:fs";
const p=process.argv[2]+"/submission/ShrincsGolfCandidate/Match/Machine/";console.log(JSON.stringify(screen(fs.readFileSync(p+"ImgSign.lean","utf8"),fs.readFileSync(p+"Img.lean","utf8")),null,2));
