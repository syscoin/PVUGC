function check(source,proof) {
 const words=[...source.match(/def kroWords[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(0x[0-9a-f]+)#64/g)].map(m=>BigInt(m[1]));
 const bytes=[...source.match(/def kgData[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(\d+)#8/g)].map(m=>+m[1]);
 const offsets=proof.match(/def lebOffs : List Nat := \[([\s\S]*?)\]/)[1].match(/\d+/g).map(Number);
 const code=[...source.match(/def CODE_kg_start[^=]*:= \[([\s\S]*?)\]/)[1].matchAll(/(0x[0-9a-f]+)#32/g)].map(m=>Number(m[1])).slice(0,17);
 const expected=[0xe0010293,0x00000313,0x00010383,0x00110113,0x00731313,0x40730333,0xfe03c8e3,0x01d30e13,0x00f3f393,0x00039663,0x005e5e13,0x008e1e13,0x01c2b023,0x00828293,0xfc22e6e3,0xd0028113,0x00010793];
 if(JSON.stringify(code)!==JSON.stringify(expected))throw Error("unexpected instruction words");
 const u=x=>BigInt.asUintN(64,x), sb=i=>BigInt.asIntN(8,BigInt(bytes[i]??0));
 let failures=[],rows=[],total=0;
 for(let d=0;d<96;d++){let a=offsets[d],b=offsets[d+1],acc=0n;let checks={range:a<b&&b<=253,continuations:Array.from({length:Math.max(0,b-a-1)},(_,i)=>sb(a+i)<0n).every(Boolean),terminal:sb(b-1)>=0n};
 for(let j=a;j<b;j++)acc=u((acc<<7n)-sb(j));
 let quot=(sb(b-1)&15n)===0n, val=u(acc+29n);if(quot)val=u((val>>5n)<<8n);
 checks.value=val===words[d]; checks.exit=d<95?512+b>8*(d+1):512+b<=8*(d+1);
 checks.unread=d===95||8*(d+1)<=512+b;
 let steps=7+5*Math.max(0,b-a)+(quot?2:0);total+=steps;
 rows.push({d,a,b,steps,checks,value:val.toString(16),target:words[d].toString(16)});
 if(Object.values(checks).some(x=>!x))failures.push(d);}
 return {offsetCount:offsets.length,bytes:bytes.length,logicalEnd:offsets.at(-1),words:words.length,failures,loopSteps:total,startupSteps:total+3,rows};
}
import {readFileSync} from 'node:fs';
console.log(JSON.stringify(check(readFileSync(process.argv[2],'utf8'),readFileSync(process.argv[3],'utf8')),null,2));
