// R82: two disjoint fixed-sum constraints with noncontiguous positions.
// Exact conditional direct q2, following R81 mode2 owner predicate.
function run(){
const cache=new Map();
function count(types,s,cap){
 types=types.slice().sort();const key=[types.join(''),s,cap].join(':');if(cache.has(key))return cache.get(key);
 const L=s+1,P=L+1,id=(a,b,c)=>(a*L+b)*L+c,pi=(a,b,c)=>(a*P+b)*P+c;
 let cur=new Float64Array(L**3);cur[0]=1;
 for(let h=0;h<types.length;h++){
  let lo=Math.max(0,s-(types.length-h)*cap),hi=Math.min(s,h*cap),nl=Math.max(0,s-(types.length-h-1)*cap),nh=Math.min(s,(h+1)*cap);
  const pref=new Float64Array(L*P*P),next=new Float64Array(L**3);
  for(let a=lo;a<=hi;a++)for(let b=lo;b<=hi;b++)for(let c=lo;c<=hi;c++)pref[pi(a,b+1,c+1)]=cur[id(a,b,c)]+pref[pi(a,b,c+1)]+pref[pi(a,b+1,c)]-pref[pi(a,b,c)];
  const box=(a,bl,bh,cl,ch)=>{bl=Math.max(bl,lo);bh=Math.min(bh,hi);cl=Math.max(cl,lo);ch=Math.min(ch,hi);return bl>bh||cl>ch?0:pref[pi(a,bh+1,ch+1)]-pref[pi(a,bl,ch+1)]-pref[pi(a,bh+1,cl)]+pref[pi(a,bl,cl)]};
  let t=types[h];
  for(let a=nl;a<=nh;a++)for(let x=Math.max(0,a-hi);x<=Math.min(cap,a-lo);x++)for(let b=nl;b<=nh;b++)for(let c=nl;c<=nh;c++){
   let all=box(a-x,b-cap,b,c-cap,c),v=t===0?all:t===1?box(a-x,b-cap,b-x,c-cap,c):t===2?box(a-x,b-cap,b,c-cap,c-x):all-box(a-x,b-x+1,b,c-x+1,c);
   next[id(a,b,c)]+=v;
  }
  cur=next;
 }
 let v=cur[id(s,s,s)];if(!Number.isSafeInteger(v)||v<0)throw Error('integer range');cache.set(key,BigInt(v));return BigInt(v);
}
function word(n,s,c){let a=Array(s+1).fill(0);a[0]=1;for(let i=0;i<n;i++){let b=Array(s+1).fill(0);for(let x=0;x<=s;x++)for(let j=0;j<=c&&x+j<=s;j++)b[x+j]+=a[x];a=b}return BigInt(a[s])}
function route(d,g,tB,tC,mask){let hist=new Map(),a=[],b=[];
 function rec(h,m){let active=(h>=tB?1:0)|(h>=tC?2:0),na=(h+1>=tB?1:0)|(h+1>=tC?2:0);
  if(h===d){let e=m&active;if(!e)return;for(let j=d;j<d+g;j++)((mask>>j)&1?a:b).push(e);
   let k=a.slice().sort().join('')+':'+b.slice().sort().join('');hist.set(k,(hist.get(k)||0)+1);
   for(let j=d;j<d+g;j++)((mask>>j)&1?a:b).pop();return;
  }
  for(let r=0;r<4;r++){let n=m&~r;if(!n||!(m&na)||!((m&active)||(n&na)))continue;
   let sib=!!(m&na&r),e=n&active;if(!sib&&!e)continue;
   let ar=(mask>>h)&1?a:b;ar.push(sib?0:e);rec(h+1,n);ar.pop();
  }
 }rec(0,3);return hist;
}
function joint(d,g,mask,sA,sB,cap,tB,tC){let total=0n;for(let [k,m] of route(d,g,tB,tC,mask)){let [a,b]=k.split(':').map(s=>s.split('').filter(Boolean).map(Number));total+=BigInt(m)*count(a,sA,cap)*count(b,sB,cap)}return total}
function words(n,s,c){let out=[];function r(a,t){if(a.length===n){if(!t)out.push(a);return}for(let x=0;x<=c&&x<=t;x++)r([...a,x],t-x)}r([],s);return out}
function brute(d,g,mask,sA,sB,cap,B,C,w){
 let n=d+g,all=words(n,sA+sB,cap).filter(a=>a.reduce((s,x,i)=>s+(((mask>>i)&1)?x:0),0)===sA),R=1<<d,mm=(1<<w)-1,z=0n;
 for(let a of all)for(let b of all)for(let c of all)for(let i=0;i<R;i++)for(let j=0;j<R;j++){
  let ob=B,oc=C,ok=true;
  for(let h=0;h<d;h++){let rb=i>>h&1,rc=j>>h&1,nb=((ob<<1)|rb)&mm,nc=((oc<<1)|rc)&mm;
   ok=ok&&((!ob&&(rb||b[h]>=a[h]))||(!oc&&(rc||c[h]>=a[h]))||nb===1||nc===1)&&(!ob||!oc||!nb||!nc);ob=nb;oc=nc}
  for(let h=d;h<n;h++)ok=ok&&((!ob&&b[h]>=a[h])||(!oc&&c[h]>=a[h]));if(ok)z++;
 }return z;
}
let checks=0;for(let d=1;d<=3;d++)for(let g=1;g<=2;g++)for(let mask=1;mask<(1<<(d+g))-1;mask+=3){
 let nA=mask.toString(2).replace(/0/g,'').length,nB=d+g-nA,sA=Math.floor(nA/2),sB=Math.floor(nB/2),w=d;
 let forget=x=>x?w-(31-Math.clz32(x&-x)):0;
 for(let b=0;b<(1<<w);b++)for(let c=0;c<(1<<w);c++){let f=joint(d,g,mask,sA,sB,1,forget(b),forget(c)),v=brute(d,g,mask,sA,sB,1,b,c,w);if(f!==v)throw Error('tiny mismatch '+[d,g,mask,b,c,f,v]);checks++}
}
let profiles=[];for(let mask of [1984,31])for(let total of [35,38,41])for(let sA of [12,15,18,21,24]){
 let nA=mask.toString(2).replace(/0/g,'').length,nB=11-nA;if(nA!==5||nB!==6)throw Error('group size');
 let sB=total-sA,cap=9,N=word(nA,sA,cap)*word(nB,sB,cap),den=N**3n*512n**2n,rows=[];if(N<24086936n)continue;
 for(let a=0;a<=1;a++)for(let b=a;b<=9;b++)rows.push(joint(9,2,mask,sA,sB,cap,a,b).toString());
 profiles.push({mask,sA,sB,cap,N:N.toString(),den:den.toString(),rows,cost:110+total});
}
return {checks,cache:cache.size,profiles};
}


console.log(JSON.stringify(run(),null,2));
