function run(img,sign){
 const list=(src,n,bits)=>[...src.match(new RegExp("def "+n+"[^=]*:= \\[([\\s\\S]*?)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|\\d+)#"+bits,"g"))].map(x=>Number(x[1]));
 const raw=list(img,"roBytes",8),data=list(img,"vfDataQ",8),code=list(img,"CODE_tail_lz",32),signcode=list(sign,"CODE_sg_mt_pad",32);
 const assert=(x,m)=>{if(!x)throw Error(m)};
 assert(raw.length===1424&&data.length===376&&code.length===17&&code.every((v,i)=>signcode[i]===v),"source identity");
 const old=data.slice(255),stream=[...old.slice(0,28),253,137,...old.slice(31)]; // 3 literal bytes [8,9,8] replaced by one match
 assert(old.slice(28,31).join()==="8,9,8"&&stream.length===120,"exact replacement");
 const U=x=>BigInt.asUintN(64,x),sx=(x,n)=>BigInt.asIntN(n,BigInt(x));
 const mask=0xffffffffffffffffn,base=0xfffa70,src=0xffff87,dst=0xfffda8,top=0x1000000;
 function replay(st,pc0,seed){
   let mem=new Uint8Array(top-base);mem.set(raw.slice(0,824));mem.set(st,src-base);
   let rr=Array.from({length:32},(_,i)=>U(BigInt(seed+1)*0x9e3779b97f4a7c15n*BigInt(i+1)));rr[0]=0n;rr[2]=BigInt(src);rr[6]=BigInt(dst);let orig=rr.slice(),pc=pc0,steps=0,reads=0,writes=0,minGap=Infinity,seen=new Set();
   function rd(addr){assert(addr>=base&&addr<top,"read outside high table");reads++;return mem[addr-base]}
   function wr(addr,value){assert(addr>=dst&&addr<top,"write outside tail");assert(addr<Number(rr[2])||Number(rr[2])>=src+st.length,"unread overwrite");writes++;mem[addr-base]=value}
   while(pc<pc0+68){
     assert(pc>=pc0&&(pc-pc0)%4===0&&steps<5000,"pc");
     let i=(pc-pc0)/4,w=code[i]>>>0,op=w&127,rdx=(w>>>7)&31,f=(w>>>12)&7,a=(w>>>15)&31,b=(w>>>20)&31,imm=sx(w>>>20,12),next=pc+4;seen.add(i);
     const set=(r,v)=>{if(r)rr[r]=v&mask};
     if(op===0x37)set(rdx,sx(w&0xfffff000,32));
     else if(op===0x03&&(f===0||f===4)){let v=rd(Number(U(rr[a]+imm)));set(rdx,f===0?sx(v,8):BigInt(v))}
     else if(op===0x13&&f===0)set(rdx,rr[a]+imm);
     else if(op===0x33&&f===0&&(w>>>25)===32)set(rdx,rr[a]-rr[b]);
     else if(op===0x23&&f===0){let k=sx(((w>>>25)<<5)|((w>>>7)&31),12);wr(Number(U(rr[a]+k)),Number(rr[b]&255n))}
     else if(op===0x63){let k=sx(((w>>>31)<<12)|(((w>>>7)&1)<<11)|(((w>>>25)&63)<<5)|(((w>>>8)&15)<<1),13);let take=f===4?sx(rr[a],64)<sx(rr[b],64):f===6?rr[a]<rr[b]:f===1?rr[a]!==rr[b]:null;assert(take!==null,"branch");if(take)next=pc+Number(k)}
     else if(op===0x6f){let k=sx(((w>>>31)<<20)|(((w>>>12)&255)<<12)|(((w>>>20)&1)<<11)|(((w>>>21)&1023)<<1),21);set(rdx,BigInt(pc+4));next=pc+Number(k)}
     else throw Error("instruction "+w.toString(16));
     pc=next;steps++;if(Number(rr[2])<src+st.length)minGap=Math.min(minGap,Number(rr[2])-Number(rr[6]));
   }
   assert(pc===pc0+68&&rr[6]===BigInt(top)&&rr[31]===BigInt(top)&&rr[2]===BigInt(src+st.length),"endpoint");
   assert(raw.every((v,i)=>mem[i]===v),"raw table");
   let changed=rr.map((v,i)=>v===orig[i]?null:i).filter(x=>x!==null);
   assert(changed.every(x=>[2,5,6,29,30,31].includes(x)),"register frame");
   return {steps,reads,writes,changed,minGap,visited:seen.size,sourceEnd:Number(rr[2])}
 }
 let cases=[];for(let pc of [0x24e4,0x1da4])for(let seed=0;seed<65;seed++){let a=replay(old,pc,seed),b=replay(stream,pc,seed);assert(a.steps===3862&&b.steps===3866,"step count");cases.push({pc,seed,old:a,new:b})}
 // Both callers execute the same position-independent decoder; second PC is the sign pad address, validated separately in report.
 return {stream,old,code,cases:cases.length,first:cases[0],last:cases.at(-1),allPassed:true,scope:"concrete fixed decoder subset only; full caller and Lean certificate not checked"};
}
import fs from 'node:fs';
console.log(JSON.stringify(run(fs.readFileSync(process.argv[2],'utf8'),fs.readFileSync(process.argv[3],'utf8')),null,2));
