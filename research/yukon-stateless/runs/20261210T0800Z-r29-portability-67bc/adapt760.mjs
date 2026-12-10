function adapt(source,winner){
 const words=[...source.match(/def kroWords[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(0x[0-9a-f]+)#64/g)].map(m=>BigInt(m[1]));
 const code=[...source.match(/def CODE_kg_start[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(0x[0-9a-f]+)#32/g)].map(m=>Number(m[1])).slice(0,17);
 const baseline=[0xe0010293,0x00000313,0x00010383,0x00110113,0x00731313,0x00730333,0xfe03d8e3,0x08130e13,0x00f3f393,0x00039663,0x004e5e13,0x007e1e13,0x01c2b023,0x00828293,0xfc22e6e3,0xd0028113,0x00010793];
 if(JSON.stringify(code)!==JSON.stringify(baseline))throw Error("decoder incompatible");
 const u=x=>BigInt.asUintN(64,x); const bytes=winner.data.concat(Array(winner.zeros).fill(0)); const arr=winner.offsets.slice(0,-1).map((a,i)=>bytes.slice(a,winner.offsets[i+1]));
 function decode(a){let v=0n;for(const x of a)v=u((v<<7n)-BigInt.asIntN(8,BigInt(x)));v=u(v+29n);return (a.at(-1)&15)===0?u((v>>5n)<<8n):v}
 function encode(v){let t=Number((-v)&127n),p=u(v+BigInt(t))/128n;let ds=[];while(p){let d=(p-1n)%128n+1n;ds.push(256-Number(d));p=(p-d)/128n;}ds.reverse();ds.push(t);return ds}
 function find(y){let best=null;function take(v,quot){const a=encode(v);if(((a.at(-1)&15)===0)!==quot||decode(a)!==y)return;if(!best||a.length<best.length)best=a;}
 take(u(y-29n),false);if((y&255n)!==0n)return best;for(let j=0n;j<8n;j++)for(let l=0n;l<32n;l++)take(u((((y>>8n)+(j<<56n))<<5n)+l-29n),true);return best;}
 const changed=[];for(let i=0;i<96;i++)if(decode(arr[i])!==words[i]){const old=arr[i],a=find(words[i]);if(!a)throw Error("unencodable word "+i);arr[i]=a;changed.push({i,old,new:a})}
 let stream=arr.flat(),offsets=[0];for(const a of arr)offsets.push(offsets.at(-1)+a.length);
 let physical=stream.length;while(physical&&stream[physical-1]===0)physical--;
 const strict=arr.every((a,i)=>a.length>0&&a.slice(0,-1).every(x=>x>=128)&&a.at(-1)<128&&decode(a)===words[i]&&(i===95?512+offsets[i+1]<=8*(i+1):512+offsets[i+1]>8*(i+1)));
 const steps=3+arr.reduce((a,x)=>a+7+5*x.length+((x.at(-1)&15)===0?2:0),0);
 return {changed,physical,logical:stream.length,zeros:stream.length-physical,strict,alignment:16*Math.floor((0x1000000-physical)/16),steps,data:stream.slice(0,physical),offsets,code:winner.code,scope:"per-word exact bitvector and in-place continuation conditions; not full instruction replay or Lean"};
}
import {readFileSync} from 'node:fs';
console.log(JSON.stringify(adapt(readFileSync(process.argv[2],'utf8'),JSON.parse(readFileSync(process.argv[3],'utf8')).winner),null,2));
