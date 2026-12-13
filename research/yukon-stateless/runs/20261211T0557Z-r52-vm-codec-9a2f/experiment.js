// Node.js: node experiment.js VmSpec.lean
// Source pin 8cfcc364f88f48cf296e447fc328f3b68f4e3e50; path submission/ShrincsGolfCandidate/Match/Machine/VmSpec.lean
const fs=require("fs");
function experiment(source) {
 const assert=(b,m)=>{if(!b)throw Error(m)};
 const block=(n)=>source.match(new RegExp("def "+n+"[^=]*:=\\s*\\[([\\s\\S]*?)\\]"))[1];
 const data=[...block("vmKgData").matchAll(/(\d+)#8/g)].map(x=>+x[1]);
 const words=[...block("kgUops64").matchAll(/0x([a-f0-9]+)#64/g)].map(x=>BigInt("0x"+x[1]));
 const code=[...block("vmKgCode").matchAll(/0x([a-f0-9]+)#32/g)].length*4;
 assert(words.length===941 && data.length===2438 && code===932,"source dimensions");
 const dict=(a,b)=>{let cnt=data.slice(a,a+11), syms=data.slice(a+11,b), map=new Map(),rev=new Map(),c=0,i=0;for(let l=1;l<=11;l++){for(let j=0;j<cnt[l-1];j++){let s=syms[i++],bits=(c+j).toString(2).padStart(l,"0");map.set(s,bits);rev.set(bits,s)}c=(c+cnt[l-1])*2}assert(i===syms.length,"table");return {map,rev}};
 const tag=dict(32,106),reg=dict(106,147),imm=dict(147,177),len=dict(177,192),info=data.slice(192,318),ivals=data.slice(318,337);
 const read=(bits)=>{let pos=0;return {get:n=>{let v=0;while(n--) {assert(pos<bits.length,"EOF");v=v*2+ +bits[pos++]}return v},sym:t=>{let x="";for(let k=0;k<11;k++){assert(pos<bits.length,"EOF");x+=bits[pos++];if(t.rev.has(x))return t.rev.get(x)}throw Error("bad huff")},pos:()=>pos}};
 const bin=(n,k)=>n.toString(2).padStart(k,"0");
 const sx=(n,k)=>n>=2**(k-1)?n-2**k:n;
 const pack=(o,r,a,b,i)=>BigInt(o)+ (BigInt(r)<<8n)+(BigInt(a)<<16n)+(BigInt(b)<<24n)+(BigInt.asUintN(32,BigInt(i))<<32n);
 function decode(bits,dread) {let r=read(bits),out=[],tokens=[];while(out.length<words.length){let start=r.pos(),tid=r.sym(tag),o=info[2*tid],f=info[2*tid+1];if(f&128){let l=r.sym(len),d=dread(r);assert(l>0&&d>0&&d<=out.length,"bad copy");for(let j=0;j<l;j++)out.push(out[out.length-d]);tokens.push({kind:"copy",l,d,bits:r.pos()-start})}else {let rd=f&1?r.sym(reg):0,a=f&4?rd:f&2?r.sym(reg):0,b=f&8?r.sym(reg):0,v=0;if(f&16){let t=r.sym(imm),x=ivals[t];v=t<16?sx(x,8):sx(r.get(x),x)}if(f&32)v=4*v-4;else if(f&64)v*=4096;out.push(pack(o,rd,a,b,v));tokens.push({kind:"lit",bits:r.pos()-start})}}assert(out.length===words.length&&out.every((v,i)=>v===words[i]),"roundtrip");return {bits:r.pos(),tokens}}
 const baseline=decode(data.slice(337,2240).map(x=>bin(x,8).split("").reverse().join("")).join(""),r=>r.get(10)+1);
 const literals=words.map(w=>{let o=Number(w&255n),rd=Number(w>>8n&255n),a=Number(w>>16n&255n),b=Number(w>>24n&255n),v=Number(BigInt.asIntN(32,w>>32n)),best=null;for(let t=0;t<63;t++){let f=info[2*t+1];if(o!==info[2*t]||f&128||!tag.map.has(t)||(!(f&1)&&rd)||((f&4)?a!==rd:(!(f&2)&&a))||(!(f&8)&&b))continue;let s=tag.map.get(t);for(let [flag,x] of [[1,rd],[2,a],[8,b]])if((f&flag)&&!(flag===2&&(f&4))){let z=reg.map.get(x);if(z===undefined){s=null;break}s+=z}if(s===null)continue;let u=v;if(f&32){if((v+4)%4)continue;u=(v+4)/4}else if(f&64){if(v%4096)continue;u=v/4096}if(!(f&16)){if(u!==0)continue}else{let ss=null;for(let j=0;j<ivals.length;j++){if(!imm.map.has(j))continue;let x=ivals[j],z=imm.map.get(j);if(j<16){if(sx(x,8)!==u)continue}else{if(u< -(2**(x-1))||u>=2**(x-1))continue;z+=bin((u+2**x)%2**x,x)}if(ss===null||z.length<ss.length)ss=z}if(ss===null)continue;s+=ss}if(best===null||s.length<best.length)best=s}assert(best!==null,"missing literal "+w.toString(16));return best});
 const copytag=[...tag.map.entries()].find(([t])=>info[2*t+1]&128)[1];
 const lengths=[...len.map.keys()].filter(x=>x>0).sort((a,b)=>a-b);
 const matches=words.map((w,i)=>{let m=[];for(let d=1;d<=Math.min(i,1024);d++){let l=0;while(i+l<words.length&&words[i+l]===words[i+l-d]&&l<Math.max(...lengths))l++;if(l>=Math.min(...lengths))m.push([d,l])}return m});
 function solve(name,enc,dec,overhead){let dp=Array(words.length+1).fill(Infinity),choice=[];dp[words.length]=0;for(let i=words.length-1;i>=0;i--){dp[i]=literals[i].length+dp[i+1];choice[i]=[1,literals[i]];for(let [d,max] of matches[i]){let db=enc(d);if(db===null)continue;for(let l of lengths){if(l>max)break;let s=copytag+len.map.get(l)+db,c=s.length+dp[i+l];if(c<dp[i]){dp[i]=c;choice[i]=[l,s]}}}}let bits="",copies=0;for(let i=0;i<words.length;){let [l,s]=choice[i];bits+=s;copies+=+(l>1);i+=l}let checked=decode(bits,dec);assert(checked.bits===bits.length,"length");let bytes=337+Math.ceil(bits.length/8)+overhead;return {name,bits:bits.length,payloadBytes:bytes,delta:2240-bytes,copies,roundtrip:checked.tokens.length,streamHex:bits.padEnd(Math.ceil(bits.length/8)*8,"0").match(/.{8}/g).map(x=>parseInt(x.split("").reverse().join(""),2).toString(16).padStart(2,"0")).join("")}}
 let out=[];
 out.push(solve("fixed10",d=>bin(d-1,10),r=>r.get(10)+1,0));
 for(let k=3;k<=9;k++)out.push(solve("short"+k,d=>d<=2**k?"0"+bin(d-1,k):"1"+bin(d-1,10),r=>r.get(1)?r.get(10)+1:r.get(k)+1,0));
 for(let a=3;a<=7;a++)for(let b=a+1;b<=9;b++)out.push(solve(`three${a}-${b}`,d=>d<=2**a?"0"+bin(d-1,a):d<=2**b?"10"+bin(d-1,b):"11"+bin(d-1,10),r=>!r.get(1)?r.get(a)+1:!r.get(1)?r.get(b)+1:r.get(10)+1,0));
 for(let k=2;k<=7;k++)out.push(solve("rice"+k,d=>{let q=(d-1)>>k;return q>32?null:"1".repeat(q)+"0"+bin((d-1)&(2**k-1),k)},r=>{let q=0;while(r.get(1))q++;return q*2**k+r.get(k)+1},0));
 const ranked=out.sort((a,b)=>a.payloadBytes-b.payloadBytes);return {baseline:{bits:baseline.bits,tokens:baseline.tokens.length,copies:baseline.tokens.filter(x=>x.kind==="copy").length,metadataBytes:337,codeBytes:code,kgData:198},lengths,profiles:ranked.map(({streamHex,...x})=>x),best:ranked[0],fixed:out.find(x=>x.name==="fixed10")};
}
console.log(JSON.stringify(experiment(fs.readFileSync(process.argv[2],"utf8")),null,2));
