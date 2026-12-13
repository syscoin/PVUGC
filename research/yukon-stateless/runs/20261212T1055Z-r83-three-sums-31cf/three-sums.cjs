// R83 exact direct q2 for disjoint three fixed-sum groups; adapted from R82.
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

function route(d,g,tB,tC,groups){
 const hist=new Map(), ar=Array.from({length:Math.max(...groups)+1},()=>[]);
 function rec(h,m){
  let active=(h>=tB?1:0)|(h>=tC?2:0),na=(h+1>=tB?1:0)|(h+1>=tC?2:0);
  if(h===d){let e=m&active;if(!e)return;for(let j=d;j<d+g;j++)ar[groups[j]].push(e);
   let k=ar.map(a=>a.slice().sort().join('')).join(':');hist.set(k,(hist.get(k)||0)+1);
   for(let j=d;j<d+g;j++)ar[groups[j]].pop();return;}
  for(let r=0;r<4;r++){let n=m&~r;if(!n||!(m&na)||!((m&active)||(n&na)))continue;
   let sib=!!(m&na&r),e=n&active;if(!sib&&!e)continue;
   let a=ar[groups[h]];a.push(sib?0:e);rec(h+1,n);a.pop();}
 }rec(0,3);return [...hist].map(([k,m])=>[k.split(':').map(s=>s.split('').filter(Boolean).map(Number)),BigInt(m)]);
}
function joint(hist,sums,cap){let total=0n;for(let [types,m] of hist){let v=m;for(let i=0;i<sums.length;i++)v*=count(types[i],sums[i],cap);total+=v;}return total;}
function words(groups,sums,cap){let out=[];function r(a,rem){if(a.length===groups.length){if(rem.every(x=>!x))out.push(a);return}let k=groups[a.length];for(let x=0;x<=cap&&x<=rem[k];x++){let rr=rem.slice();rr[k]-=x;r([...a,x],rr)}}r([],sums);return out}
function brute(d,g,groups,sums,cap,B,C,w){let all=words(groups,sums,cap),R=1<<d,mm=(1<<w)-1,z=0n;for(let a of all)for(let b of all)for(let c of all)for(let i=0;i<R;i++)for(let j=0;j<R;j++){let ob=B,oc=C,ok=true;for(let h=0;h<d;h++){let rb=i>>h&1,rc=j>>h&1,nb=((ob<<1)|rb)&mm,nc=((oc<<1)|rc)&mm;ok=ok&&((!ob&&(rb||b[h]>=a[h]))||(!oc&&(rc||c[h]>=a[h]))||nb===1||nc===1)&&(!ob||!oc||!nb||!nc);ob=nb;oc=nc}for(let h=d;h<d+g;h++)ok=ok&&((!ob&&b[h]>=a[h])||(!oc&&c[h]>=a[h]));if(ok)z++;}return z;}
let checks=0;for(let d=1;d<=3;d++)for(let g=2;g<=3;g++){let n=d+g;for(let shift=0;shift<3;shift++){let groups=Array.from({length:n},(_,i)=>(i+shift)%3),sums=[0,1,2].map(k=>Math.floor(groups.filter(x=>x===k).length/2));let forget=x=>x?d-(31-Math.clz32(x&-x)):0;for(let b=0;b<(1<<d);b++)for(let c=0;c<(1<<d);c++){let f=joint(route(d,g,forget(b),forget(c),groups),sums,1),v=brute(d,g,groups,sums,1,b,c,d);if(f!==v)throw Error('tiny mismatch '+[d,g,shift,b,c,f,v]);checks++;}}}
let profiles=[], tested=0;
for(let lens of [[3,4,4],[4,3,4],[4,4,3]]){
 let groups=lens.flatMap((n,i)=>Array(n).fill(i)),hists=[];for(let a=0;a<=1;a++)for(let b=a;b<=9;b++)hists.push(route(9,2,a,b,groups));
 for(let total of [35,38,41])for(let s0 of [8,11,14,17])for(let s1 of [8,11,14,17,20]){
  let s2=total-s0-s1;if(s2<0||s2>9*lens[2]||s0>9*lens[0]||s1>9*lens[1])continue;
  tested++;let sums=[s0,s1,s2],cap=9,N=lens.reduce((p,n,i)=>p*word(n,sums[i],cap),1n);if(N<24086936n)continue;
  let den=N**3n*512n**2n,rows=hists.map(h=>joint(h,sums,cap).toString());
  profiles.push({mask:lens.join('+')+' sums '+sums.join('/'),lens,sums,cap,N:N.toString(),den:den.toString(),rows,cost:110+total});
 }
}
return {checks,tested,cache:cache.size,profiles};}
if(typeof module!=="undefined"&&require.main===module)console.log(JSON.stringify(run(),null,2));
