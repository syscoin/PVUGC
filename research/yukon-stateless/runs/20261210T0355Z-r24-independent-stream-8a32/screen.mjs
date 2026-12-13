// Independent arithmetic screen. Upstream table is read from exact pinned source; no copied solver authorship.
import {readFileSync} from 'node:fs';
function screen(sourceText){
 const data=[...sourceText.match(/def kgData[^]*?\]/)[0].matchAll(/(\d+)#8/g)].map(x=>+x[1]);
 const words=[...sourceText.match(/def kroWords[^]*?\]/)[0].matchAll(/0x([0-9a-f]+)#64/g)].map(x=>BigInt("0x"+x[1]));
 const mask=(1n<<64n)-1n;
 function dec(bs,B,m,r,l){let a=0n;for(let b of bs)a=((a<<7n)+BigInt(b>=128?b-256:b))&mask;let v=(a+B)&mask;return (bs.at(-1)&((1<<m)-1))===0?((v>>BigInt(r))<<BigInt(l))&mask:v;}
 function enc(acc,q,m){acc&=mask;let t=Number(acc&127n)+128;if(((t&((1<<m)-1))===0)!==q)return null;let P=((acc+BigInt(256-t))&mask)>>7n;let b=[t];while(P){b.unshift(Number(P&127n));P>>=7n;}return b;}
 function opts(w,B,m,r,l){let out=[];let e=enc(w-B,false,m);if(e)out.push(e);if(w%(1n<<BigInt(l))===0n){let q=w>>BigInt(l),qmax=1n<<BigInt(64-r),qstep=1n<<BigInt(64-l),rm=(1n<<BigInt(m))-1n;for(;q<qmax;q+=qstep){let lo=q<<BigInt(r),hi=lo+(1n<<BigInt(r))-1n;for(let a=lo+((B-lo)&rm);a<=hi;a+=rm+1n){let x=enc(a-B,true,m);if(x)out.push(x);}}}out.sort((a,b)=>a.length-b.length);return out[0];}
 let old=[],a=[];for(let b of data){a.push(b);if(b>=128){old.push(a);a=[];}}
 if(a.length||words.length!==96||data.length!==250||old.length!==96||old.some((b,i)=>dec(b,129n,4,4,7)!==words[i]))throw Error("baseline decode");
 let shorter=old.map((b,i)=>({i,old:b.length,min:opts(words[i],129n,4,4,7).length})).filter(x=>x.min<x.old);
 let checks=0;
 function profile(B,m,r,l){let n=0;for(let w of words){let x=opts(w,BigInt(B),m,r,l);if(!x)return null;if(dec(x,BigInt(B),m,r,l)!==w)throw Error("inverse");checks++;n+=x.length;}return {B,m,r,l,n};}
 let fixed=[];for(let B=-2048;B<=2047;B++){let o=profile(B,4,4,7);if(o)fixed.push(o);}
 let grid=[],total=0;for(let m=1;m<=7;m++)for(let r=1;r<=8;r++)for(let l=r+1;l<=Math.min(r+5,12);l++)for(let B of [1,2,17,32,33,49,63,64,65,66,77,81,97,113,127,128,129,130,145,161,193,255,256,257]){total++;let o=profile(B,m,r,l);if(o)grid.push(o);}
 fixed.sort((a,b)=>a.n-b.n);grid.sort((a,b)=>a.n-b.n);
 return {baseline:{decoded:96,raw:data.length,packed:228,shorterGroups:shorter},fixed:{tested:4096,valid:fixed.length,best:fixed.slice(0,12),negativeBest:fixed.find(x=>x.B<0)},grid:{tested:total,valid:grid.length,best:grid.slice(0,12)},inverseChecks:checks,tail:{lastStored:data.slice(240,244),restored:data.slice(240),source:data.slice(56,64),dataBase:"0xffff10",minLengthSameBase:225,signMinLengthSameBase:577}};
}
console.log(JSON.stringify(screen(readFileSync(process.argv[2],'utf8')),null,2));
