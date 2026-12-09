// All-image stream search. Run on pinned checkout using node search.mjs /path/to/checkout.
import fs from 'node:fs'; import path from 'node:path';
function search(v,k,s){
const ex=(s,n,b)=>Array.from(s.match(new RegExp("def "+n+" : [^\\n]+:= \\[([\\s\\S]*?)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|[0-9]+)#"+b,"g")),m=>BigInt(m[1]));
const M=1n<<64n,mod=x=>x&(M-1n);
function enc(z,B,copy){let g=mod(z-BigInt(B)+128n),a=[];do{a.unshift(Number(g%128n));g/=128n;}while(g);a[a.length-1]+=128;return (z>=mod(BigInt(a.at(-1))-256n))===copy?a:null;}
function decode(bytes,n,B,D){let off=0,w=[],dist=[],offs=[0];for(let i=0;i<n;i++){let g=0n,b;do{if(off>=bytes.length)throw Error("stream end");b=bytes[off++];g=mod((g<<7n)+BigInt(b>=128?b-256:b));}while(b<128);let z=mod(g+BigInt(B)),j=0;if(z>=mod(BigInt(b-256))){j=Number(M-z);if(j<1||j>i)throw Error("invalid copy");z=mod(w[i-j]+(j===1?D:0n));}w.push(z);dist.push(j);offs.push(off);}return {w,dist,offs};}
function run(name,w,data,n,anchor,dest,D,variable){
let oldpad=anchor-(0x1000000-Math.ceil(data.length/16)*16),tail=data.slice(oldpad);
let old=decode(data,n,63,D);if(old.w.some((x,i)=>x!==w[i]))throw Error(name+" baseline");const steps=(n,bytes,dist)=>6*n+5*bytes+dist.reduce((a,b)=>a+(b===0?0:b===1?6:5),0);
let oldsteps=steps(n,old.offs.at(-1),old.dist),results=[],best;
const deltas=new Map([[D,{}]]);if(variable)for(let i=1;i<n;i++){let x=mod(w[i]-w[i-1]);for(let sh=0;sh<64;sh++){if((x&((1n<<BigInt(sh))-1n))!==0n)continue;let imm=BigInt.asIntN(64,x)>>BigInt(sh);if(imm>=-2048n&&imm<=2047n&&mod(imm<<BigInt(sh))===x){deltas.set(x,{imm:Number(imm),sh});break;}}}
for(let B=0;B<128;B++){let bc=Array.from({length:129},(_,j)=>enc(M-BigInt(j),B,true));
let init=w.slice(0,n).map((z,i)=>{let a=enc(z,B,false),j0=0;for(let j=2;j<=Math.min(i,128);j++)if(w[i-j]===z&&bc[j]&&(!a||bc[j].length<a.length)){a=bc[j];j0=j;}return {a,j0}});
for(const [delta,ops] of deltas){let bytes=[],offs=[0],dist=[],bad=false;
for(let i=0;i<n;i++){let {a,j0}=init[i];if(i&&mod(w[i-1]+delta)===w[i]&&bc[1]&&(!a||bc[1].length<a.length)){a=bc[1];j0=1;}if(!a){bad=true;break;}bytes.push(...a);offs.push(bytes.length);dist.push(j0);}
if(bad)continue;let pad=Math.ceil(bytes.length/16)*16,base=anchor-pad,margin=Math.min(...offs.slice(1,-1).map((x,i)=>base+x-(dest+8*(i+1)))),newsteps=steps(n,bytes.length,dist);if(margin<0||newsteps>oldsteps)continue;
let candidate=decode(bytes,n,B,delta);if(candidate.w.some((x,i)=>x!==w[i]))throw Error("mismatch");if(tail.length&&tail.some((x,i)=>x!==Number(w[n+Math.floor(i/8)]>>BigInt(8*(i%8))&255n)))throw Error("tail mismatch");
let full=tail.length?[...bytes,...Array(pad-bytes.length).fill(0),...tail]:bytes;
let row={B,delta:delta.toString(16),...ops,stream:bytes.length,pad,base:base.toString(16),margin,steps:newsteps,actualData:full.length,save:data.length-full.length};results.push(row);if(!best||row.save>best.save||row.save===best.save&&row.steps<best.steps)best={...row,data:full,offs,dist};}}
return {name,old:{data:data.length,stream:old.offs.at(-1),pad:oldpad,steps:oldsteps},deltas:deltas.size,valid:results.length,best,top:results.sort((a,b)=>b.save-a.save||a.steps-b.steps).slice(0,5)};}
const rw=ex(v,"roWords",64);
return [run("verify",rw,ex(v,"vfData",8).map(Number),160,0xffff70,0xfffa70,0x300000000000000n,true),run("keygen",ex(k,"kroWords",64),ex(k,"kgData",8).map(Number),96,0x1000000,0xfffd00,mod(-0x311fffn),false),run("sign",[...ex(s,"msWords",64),...rw],ex(s,"sgData",8).map(Number),720,0xffff70,0xffe8f0,0x300000000000000n,true)];
}
const d=path.join(process.argv[2],'submission/ShrincsGolfCandidate/Match/Machine');
console.log(JSON.stringify(search(...['Img.lean','ImgKeygen.lean','ImgSign.lean'].map(n=>fs.readFileSync(path.join(d,n),'utf8'))),null,2));
