// Finite verification recipe; not a Lean or full RV64IM proof.
import {readFileSync} from 'node:fs';
const [img,tl]=process.argv.slice(2).map(p=>readFileSync(p,'utf8'));
const read=(s,n,bits)=>[...s.match(new RegExp('def '+n+'[^=]*:= \\[([\\s\\S]*?)\\]'))[1].matchAll(new RegExp('(0x[0-9a-fA-F]+|\\d+)#'+bits+'\\b','g'))].map(x=>Number(x[1]));
const offs=n=>tl.match(new RegExp('def '+n+' : List Nat := \\[([\\s\\S]*?)\\]'))[1].match(/\d+/g).map(Number);
const raw=read(img,'roBytes',8),st=read(img,'vfDataQ',8).slice(288),ds=offs('tokDsts'),ss=offs('tokSrcs'),m=new Uint8Array(1424);m.set(raw.slice(0,824));m.set(st,1296);
const ck=(b,s)=>{if(!b)throw Error(s)};ck(raw.length===1424&&st.length===124&&ds.length===95&&ss.length===95&&ds[0]===824&&ds[94]===1424&&ss[94]===124,'dimensions');
let l=0,c=0,n=0,min=Infinity,p=[];
for(let k=0;k<94;k++){const d0=ds[k],d1=ds[k+1],s0=ss[k],s1=ss[k+1],b=st[s0];ck(d0>=824&&d0<d1&&d1<=1424&&s0<s1&&s1<=124,'bounds');ck(s1===124||d1<=1296+s1,'unread');ck(m[1296+s0]===b,'token');if(s1<124)min=Math.min(min,1296+s1-d1);if(b>=128){const dist=st[s0+1],len=256-b;ck(m[1296+s0+1]===dist&&s1===s0+2&&d1-d0===len&&dist>=1&&dist<=d0&&len<=128,'match');for(let j=0;j<len;j++){const src=d0+j-dist;if(src<824)p.push(src);ck(raw[d0+j]===raw[src]&&m[src]===raw[src],'copy');m[d0+j]=m[src]}c++;n+=len}else{ck(s1===s0+1&&d1===d0+1&&raw[d0]===b,'literal');m[d0]=b;l++}}
ck(raw.every((v,i)=>m[i]===v)&&l+n===600,'final');console.log(JSON.stringify({tokens:l+c,bytes:raw.length,literals:l,copies:c,copied:n,prefixReads:p,minGap:min,unsplit:1+7*(l+c)+6*n,split:1+6*l+8*c+6*n}));
