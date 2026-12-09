function search(sg,vf){
const ext=(s,n,b)=>[...s.match(new RegExp("def "+n+" : [^=]+:= \\[([^\\]]+)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g"))].map(m=>BigInt(m[1]));
const w=[...ext(sg,"msWords",64),...ext(vf,"roWords",64)].slice(0,720), U=x=>BigInt.asUintN(64,x),I=x=>BigInt.asIntN(64,x);
const D=3n<<56n;
const enc=(c,B)=>{let n=U(c+128n-BigInt(B)),a=[Number(n&127n)+128];while(n>>=7n)a.unshift(Number(n&127n));return a};
const dec=(bytes,B,M,K,stride,delta)=>{let i=0,v=[],ends=[];const rd=()=>{let x=0n,b;do{b=bytes[i++];if(b===undefined)throw Error("eof");x=U((x<<7n)+BigInt(b<128?b:b-256))}while(b<128);x=U(x+BigInt(B));return {x,lit:x<U(BigInt(b-256))}};
while(v.length<720){let t=rd(),n=1;if(!t.lit&&I(t.x)<-BigInt(M)){n=Number(-I(t.x)-BigInt(M));t=rd();}for(let j=0;j<n;j++){let d=v.length,k=t.lit?0:Number(I(t.x))+M+1;let x=k===1?U(v[d-1]+delta):k>=K?U(v[d-k]-v[d-k-stride]+v[d-stride]):k>1?v[d-k]:t.x;if(x!==w[d])throw Error("word "+d);v.push(x);ends.push(i)}}
return {consumed:i,ends}};
const orig=ext(sg,"slebBytes",8).map(Number);if(dec(orig,16,96,80,8,D).consumed!==1196)throw Error("baseline");
let best=null,rows=[],tested=0;const N=720;
for(let stride of [4,8,16])for(let K of [72,76,80,84,88,96,104,112]){
 const refs=w.map((v,i)=>{let ks=[];for(let k=1;k<=126&&k<=i;k++){let x=k===1?U(w[i-1]+D):k>=K?(i>=k+stride?U(w[i-k]-w[i-k-stride]+w[i-stride]):-1n):w[i-k];if(x===v)ks.push(k)}return ks});
 // fixed stride/threshold, cover each integer M/B near prior best.
 for(let B=8;B<=24;B++)for(let M=Math.max(K-1,84);M<=Math.min(112,126-B);M++){
 let R=128-B-M,opts=w.map((v,i)=>{let b=enc(v,B);let z=v<U(BigInt(b[b.length-1]-256))?[{id:0,b}]:[];for(let k of refs[i])if(k<=M)z.push({id:k,b:enc(BigInt(k-M-1),B)});return z});
 if(opts.some(z=>!z.length))continue;tested++;
 let dp=Array(N+1).fill(Infinity),pick=Array(N);dp[N]=0;
 for(let i=N-1;i>=0;i--)for(let o of opts[i])for(let n=1;n<=Math.max(1,R)&&i+n<=N;n++){
 if(n>1&&!(o.id?refs[i+n-1].includes(o.id):w[i+n-1]===w[i]))break;
 let j=i+n,c=o.b.length+(n>1?1:0)+dp[j];if(c<dp[i]){dp[i]=c;pick[i]={j,o,n}}}
 if(!isFinite(dp[0]))continue;
 if(best&&dp[0]>best.stream+16)continue;
 let bytes=[];for(let i=0;i<N;){let {j,o,n}=pick[i];bytes.push(...(n>1?enc(BigInt(-M-n),B):[]),...o.b);i=j}
 let info=dec(bytes,B,M,K,stride,D),pad=(16-bytes.length%16)%16,margin=Infinity;
 // Decoder requires t1 < unread ptr for another iteration; equality stops.
 for(let d=0;d<N-1;d++)margin=Math.min(margin,8*(N-d-1)-pad-(bytes.length-info.ends[d])-1);
 let row={B,M,K,stride,R,stream:bytes.length,pad,data:bytes.length+pad+144,margin};
 rows.push(row);if(margin>=0&&(!best||row.data<best.data||row.data===best.data&&row.stream<best.stream))best={...row,bytes,info};
 }}
 rows.sort((a,b)=>a.data-b.data||a.stream-b.stream);return {tested,best,top:rows.slice(0,20)};
}
import fs from 'node:fs';const p=process.argv[2]+'/submission/ShrincsGolfCandidate/Match/Machine/';console.log(JSON.stringify(search(fs.readFileSync(p+'ImgSign.lean','utf8'),fs.readFileSync(p+'Img.lean','utf8')),null,2));
