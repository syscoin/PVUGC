function screen(s){
function words(name){let i=s.indexOf("def "+name+" ");return s.slice(i,s.indexOf("]",i)+1).match(/0x[0-9a-f]+#32/g).map(x=>parseInt(x.slice(0,-3),16)>>>0)}
const vm=words("vmSgCode"),nat=words("natSgCode"),all=vm.concat(nat),base=vm.length,N=all.length;
const sext=(x,w)=>(x<<(32-w))>>(32-w);
function info(w){let op=w&127,rd=w>>>7&31,a=w>>>15&31,b=w>>>20&31,read=0,write=0,delta=null,kind="next",safe=true;
const reg=x=>x===0?0:1<<x;
switch(op){
case 0x37:write=reg(rd);break;
case 0x17:write=reg(rd);safe=false;break;
case 0x13:case 0x1b:case 3:read=reg(a);write=reg(rd);break;
case 0x33:case 0x3b:read=reg(a)|reg(b);write=reg(rd);break;
case 0x23:read=reg(a)|reg(b);break;
case 0x63:read=reg(a)|reg(b);delta=sext(((w>>>31)<<12)|((w>>>7&1)<<11)|((w>>>25&63)<<5)|((w>>>8&15)<<1),13)/4;kind="branch";safe=false;break;
case 0x6f:write=reg(rd);delta=sext(((w>>>31)<<20)|((w>>>12&255)<<12)|((w>>>20&1)<<11)|((w>>>21&1023)<<1),21)/4;kind=rd?"call":"jump";safe=false;break;
case 0x67:read=reg(a);write=reg(rd);kind="unknown";safe=false;break;
default:kind="unknown";safe=false;break;
}return {read,write,delta,kind,safe}}
const inf=all.map(info),targets=new Set([base]);for(let i=0;i<N;i++){if(inf[i].delta!==null)targets.add(i+inf[i].delta)}
// Exclude all named entry points, including targets referenced by data or VM dispatch.
for(const m of s.matchAll(/abbrev NAT_PC_\w+ : Word := 0x([0-9a-f]+)#64/g))targets.add((parseInt(m[1],16)-0x1000)/4);
let live=Array(N).fill(-2);
for(let round=0;round<N;round++){let changed=0;for(let i=N-1;i>=base;i--){let f=inf[i],next=i+1<N?live[i+1]:-2,tar=f.delta!==null&&i+f.delta>=base&&i+f.delta<N?live[i+f.delta]:-2;
let out=f.kind==="next"?next:f.kind==="branch"?next|tar:f.kind==="jump"?tar:-2;
let v=(out&~f.write)|f.read;if(v!==live[i]){live[i]=v;changed++}}if(!changed)break}
let groups=[];
for(let len=3;len<=24;len++){let map=new Map;for(let i=base;i+len<N;i++){let mask=0,ok=true;for(let j=i;j<i+len;j++){if(!inf[j].safe||(j!==i&&targets.has(j))){ok=false;break}mask|=inf[j].read|inf[j].write}if(!ok)continue;
let dead=(~(mask|live[i+len]))&0xfffffffc; // no x0 or ra; exclude sp below
dead&=~(1<<2);if(!dead)continue;
let k=all.slice(i,i+len).join(",");if(!map.has(k))map.set(k,[]);map.get(k).push({i,dead})}
for(let [k,v] of map){for(let reg=3;reg<32;reg++){let occ=[],end=-1;for(let x of v)if((x.dead&(1<<reg))&&x.i>=end){occ.push(x.i);end=x.i+len}let net=occ.length*(len-1)-len-1;if(net>0)groups.push({len,reg,occ,netWords:net})}}
}
groups.sort((a,b)=>b.netWords-a.netWords);let used=new Set,selected=[];for(let g of groups){let occ=g.occ.filter(i=>Array.from({length:g.len},(_,j)=>i+j).every(x=>!used.has(x)));let net=occ.length*(g.len-1)-g.len-1;if(net<=0)continue;for(let i of occ)for(let j=0;j<g.len;j++)used.add(i+j);selected.push({...g,occ,netWords:net})}
return {vmWords:vm.length,nativeWords:nat.length,targets:targets.size,groups:groups.length,top:groups.slice(0,12),selected,netBytes:4*selected.reduce((a,b)=>a+b.netWords,0),warning:"Direct target and conservative unknown/call liveness screen only. Indirect targets, return addresses, image relocation, PC-relative native references, exact cycle proofs and proof rebuild not established."}
}
console.log(JSON.stringify(screen(require('fs').readFileSync(process.argv[2],'utf8')),null,2));
