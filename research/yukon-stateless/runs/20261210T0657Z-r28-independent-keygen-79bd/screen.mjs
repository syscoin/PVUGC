function experiment(source) {
 const words=[...source.match(/def kroWords[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(0x[0-9a-f]+)#64/g)].map(m=>BigInt(m[1]));
 const bytes=[...source.match(/def kgData[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(\d+)#8/g)].map(m=>+m[1]);
 const code=[...source.match(/def CODE_kg_start[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(0x[0-9a-f]+)#32/g)].map(m=>Number(m[1])).slice(0,17);
 const M=1n<<64n, mask=M-1n; const sx=(x,b)=>BigInt.asIntN(b,BigInt(x)); const u=x=>x&mask;
 function enc(v,pol){let t=Number((BigInt(pol)*v)&127n);let p=((-BigInt(pol)*v+BigInt(t))&mask)/128n;if(p===0n)return [t];let ds=[];while(p){let d=(p-1n)%128n+1n;ds.push(256-Number(d));p=(p-d)/128n;}ds.reverse();ds.push(t);return ds}
 function find(y,pol,B,r,sh,m){let best=null;function take(v,quot){const a=enc(v,pol);if(((a.at(-1)&m)===0)!==quot)return;if(!best||a.length<best.length||(a.length===best.length&&a.at(-1)===0))best=a;}
 take((y-B)&mask,false);if((y&((1n<<BigInt(sh))-1n))!==0n)return best;let left=BigInt(sh),right=BigInt(r);for(let j=0n;j<(1n<<BigInt(sh-r));j++){let q=(y>>left)+(j<<(64n-left));for(let l=0n;l<(1n<<right);l++)take(((q<<right)+l-B)&mask,true)}return best}
 function codeFor(p){let c=code.slice();c[5]=p.pol===-1?0x40730333:0x00730333;c[6]=0xfe03c8e3;c[7]=(p.B<<20)|0x00030e13;c[8]=(p.m<<20)|0x0003f393;c[10]=(p.r<<20)|0x000e5e13;c[11]=(p.sh<<20)|0x000e1e13;return c}
 function replay(c,data){const BASE=0xfffd00, TOP=0x1000000, db=16*Math.floor((TOP-data.length)/16);
 if(db!==0xffff00)return {ok:false,reason:"data alignment"};let mem=new Uint8Array(768);mem.set(data,db-BASE);let R=Array(32).fill(0n);R[2]=BigInt(db);let pc=0x1000,steps=0,loads=0,stores=0,trace=[],low=TOP,unreadSafe=true;const read=(a,n)=>{if(a<BASE||a+n>TOP||a%n)throw Error("invalid memory "+a);low=Math.min(low,a);let v=0n;for(let j=0;j<n;j++)v|=BigInt(mem[a-BASE+j])<<BigInt(8*j);return v};const write=(a,n,v)=>{if(a<BASE||a+n>TOP||a%n)throw Error("invalid store "+a);low=Math.min(low,a);for(let j=0;j<n;j++)mem[a-BASE+j]=Number((v>>BigInt(8*j))&255n)};
 while(pc!==0x1044){if(++steps>10000)throw Error("nontermination");let z=c[(pc-0x1000)/4];if(z===undefined)throw Error("bad pc");let op=z&127,rd=(z>>>7)&31,f=(z>>>12)&7,a=(z>>>15)&31,b=(z>>>20)&31,ff=z>>>25,imm=sx(z>>>20,12),next=pc+4,v=0n;
 if(op===0x13){if(f===0)v=R[a]+imm;else if(f===1)v=R[a]<<BigInt((z>>>20)&63);else if(f===5&&z>>>26===0)v=R[a]>>BigInt((z>>>20)&63);else if(f===7)v=R[a]&u(imm);else throw Error("bad immediate");if(rd)R[rd]=u(v);}
 else if(op===0x33&&f===0){if(rd)R[rd]=u(ff===32?R[a]-R[b]:R[a]+R[b]);if(ff!==0&&ff!==32)throw Error("bad ALU");}
 else if(op===3&&f===0){v=read(Number(u(R[a]+imm)),1);if(rd)R[rd]=u(sx(v,8));loads++;}
 else if(op===0x23&&f===3){let off=sx(((z>>>25)<<5)|((z>>>7)&31),12),addr=Number(u(R[a]+off));if(addr+8>Number(R[2])&&stores<95)unreadSafe=false;write(addr,8,R[b]);stores++;trace.push([Number(R[2])-db,addr+8-BASE]);}
 else if(op===0x63){let off=sx(((z>>>31)<<12)|(((z>>>7)&1)<<11)|(((z>>>25)&63)<<5)|(((z>>>8)&15)<<1),13),go=f===0?R[a]===R[b]:f===1?R[a]!==R[b]:f===4?sx(R[a],64)<sx(R[b],64):f===5?sx(R[a],64)>=sx(R[b],64):f===6?R[a]<R[b]:null;if(go===null)throw Error("bad branch");if(go)next=pc+Number(off);}
 else throw Error("bad opcode "+op);pc=next;R[0]=0n;
 }
 let recovered=words.every((x,i)=>read(BASE+8*i,8)===x);
 let guard=trace.every(([r,w],i)=>i===95?512+r<=w:w<512+r);let frame=R.every((v,i)=>[2,5,6,7,15,28].includes(i)||v===0n);
 return {ok:recovered&&guard&&unreadSafe&&frame&&stores===96&&R[2]===BigInt(BASE)&&R[15]===BigInt(BASE),steps,loads,stores,lowAddress:low,finalPC:pc,finalSP:Number(R[2]),frame,guard,unreadSafe,recovered,trace}
 }
 let tested=0,encodable=0,feasible=0,verified=0,top=[];
 let baseline=replay(code,bytes);if(!baseline.ok||baseline.steps!==2005)throw Error("baseline mismatch");
 for(let pol of [-1,1])for(let r=1;r<=5;r++)for(let sh=r;sh<=Math.min(10,r+5);sh++)for(let m of [1,3,7,15,31,63,127])for(let B=0;B<(1<<r);B++){tested++;let arr=[];for(let y of words){let a=find(y,pol,BigInt(B),r,sh,m);if(!a)break;arr.push(a)}if(arr.length!==words.length)continue;encodable++;let stream=arr.flat(),end=stream.length;while(end&&stream[end-1]===0)end--;if(stream.length>256||end>=250||end<=240)continue;feasible++;let p={pol,B,r,sh,m,total:stream.length,physical:end,zeros:stream.length-end};let c=codeFor(p),data=stream.slice(0,end),result=replay(c,data);if(!result.ok)continue;verified++;top.push({...p,steps:result.steps,code:c,data,offsets:[0,...arr.map((_,i)=>arr.slice(0,i+1).flat().length)],replay:result});}
 top.sort((a,b)=>a.physical-b.physical||a.steps-b.steps);let winner=top[0];if(!winner)throw Error("no improvement");return {tested,encodable,feasible,verified,baseline,baselineDataBytes:bytes.length,baselineCode:code.map(x=>x.toString(16)),winner,ranking:top.map(({code,data,offsets,replay,...p})=>p)};
}
import {readFileSync} from "node:fs";
console.log(JSON.stringify(experiment(readFileSync(process.argv[2], "utf8")), null, 2));
