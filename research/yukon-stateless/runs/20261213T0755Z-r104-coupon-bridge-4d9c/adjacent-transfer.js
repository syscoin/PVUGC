// R104: exact adjacent full-block spacing and two-layer correction transfer.
const assert=(x,m)=>{if(!x)throw Error(m)};
const sum=a=>a.reduce((x,y)=>x+y,0n);
const wt=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7];
const words=[];for(let a=0;a<=8;a++)for(let b=0;b<=8;b++){let c=9-a-b;if(c>=0&&c<=6)words.push([a,b,c]);}
assert(words.length===wt.length&&wt.reduce((a,b)=>a+b,0)===255,"book");
const fact=Array.from({length:15},(_,i)=>{let f=1n;for(let j=2;j<=i;j++)f*=BigInt(j);return f});
const C=(n,k)=>fact[n]/fact[k]/fact[n-k];
const pow=(a,b)=>a**BigInt(b);
const surj=(n,c)=>{let s=0n;for(let k=0;k<=c;k++){let v=C(c,k)*pow(BigInt(k),n);s+=(c-k)%2?-v:v;}return s};
const log=n=>n===0n?null:Math.log2(Number(n>>BigInt(Math.max(0,n.toString(2).length-50))))+Math.max(0,n.toString(2).length-50);
const ratio=(a,b)=>b?Math.exp((log(a)-log(b))*Math.LN2):null;
function spacing(W,A){
 let rows=[],checks=0;
 for(let r=2;r<=13;r++){
  const G=W[r+1]/A[r];
  for(let s=r+1;s<=13;s++){
   const H=W[s+1]/A[s];let max=0, witness=null;
   for(let g=0;g<G;g++){
    let counts=Array(H).fill(0);
    for(let l=0;l<A[r];l++){
     let reach=new Set([A[r]*g+l]);
     for(let j=r+1;j<s;j++){
      let n=new Set();for(let o of reach)for(let y=0;y<A[j];y++)n.add((A[j]*o+y)%W[j+1]);reach=n;
     }
     for(let h of new Set([...reach].map(o=>o%H)))counts[h]++;
    }
    for(let h=0;h<H;h++){checks++;if(counts[h]>max){max=counts[h];witness=[g,h]}}
   }
   rows.push({r,s,maxShared:max,minDisclosures:A[r]+A[s]-max,witness});
  }
 }
 return {checks,rows};
}
const D=3,L=3,a=8,N=4096,owner=8,shift=4,F=7,all=255;
const zero=()=>Array(N).fill(0n);
function wordMask(t,h,x,y){let pref=x===y?3:2-Math.floor(Math.log2(x^y)),m=0;for(let d=0;d<3;d++)if((d<pref&&t[d]<=h[d])||(d===pref&&pref<3))m|=1<<d;return m}
function success(m,x,v=-1){let leaves=m>>shift,known=leaves|(v<0?0:1<<v),w=m&F;
 if(!(m&owner)&&leaves!==all)return false;if(!(known&(1<<x)))return false;
 for(let d=0;d<3;d++){let size=1<<(2-d),lo=((x>>(2-d))^1)*size,block=((1<<size)-1)<<lo;if((known&block)===block)w|=1<<d}
 return w===F;
}
function zeta(a){let v=a.slice();for(let k=1;k<v.length;k*=2)for(let i=0;i<v.length;i++)if(i&k)v[i]+=v[i^k];return v}
function coeff(pred){let v=Array.from({length:N},(_,i)=>pred(i)?1n:0n);for(let k=1;k<N;k*=2)for(let i=0;i<N;i++)if(!(i&k))v[i]-=v[i|k];return v.map((v,i)=>[i,v]).filter(([i,v])=>v!==0n)}
let tableTerms=0;
function table(A,B,pred){
 let ZA=zeta(A),ZB=zeta(B),co=coeff(pred);
 let T=Array.from({length:7},()=>Array(7).fill(0n));
 for(let [i,k] of co){let pa=Array.from({length:7},(_,n)=>pow(ZA[i],n)),pb=Array.from({length:7},(_,n)=>pow(ZB[i],n));for(let x=0;x<=6;x++)for(let y=0;y<=6-x;y++){T[x][y]+=k*pa[x]*pb[y];tableTerms++;}}
 assert(T.every(row=>row.every(x=>x>=0n)),"nonnegative table");return T;
}
function distribution(U,width,r){let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],p=Array(U).fill(1n);
 for(let j=0;j<r;j++){let n=Array(W[j+1]).fill(0n);for(let o=0;o<p.length;o++)for(let y=0;y<A[j];y++)n[(A[j]*o+y)%W[j+1]]+=p[o];p=n}return {W,A,p}}
function one(U,width,r,t,x,i,x2,i2,v){
 let {W,p}=distribution(U,width,r),G=W[r+1]/8,H=W[r+2]/8,g=t%G,t1=8*g+x,gv=(8*g+v)%H,gx=t1%H;
 assert(H>=8&& (v===x)===(gv===gx),"spacing");
 let CC=zero(),BC=zero(),BN=zero(),NN=zero(),R=zero(),E=0n,O=0n,forbid=0n;
 for(let o=0;o<p.length;o++)for(let y=0;y<8;y++){
  let child=8*(o%G)+y,cur=o%G===g,elig=child%H===gv,nxt=child%H===gx,base=p[o];
  if(cur&&y===v){forbid+=base*255n*255n*8n;continue;}
  if(elig){assert(!cur,"eligible outside");E+=base*255n*255n;continue;}
  if(cur){
   let hist=new Map();
   if(o===t){for(let j=0;j<wt.length;j++){let m=(1<<(shift+y))|owner|wordMask(words[i],words[j],x,y);hist.set(m,(hist.get(m)||0n)+base*BigInt(wt[j]));}}
   else hist.set(1<<(shift+y),base*255n);
   for(let [m,w] of hist){R[m]+=w*255n*8n;if(nxt)BC[m]+=w;else CC[m]+=w*255n*8n;}
  }else{
   R[0]+=base*255n*255n*8n;
   if(nxt){assert(child!==t1,"exact target owner only from current block");for(let z=0;z<8;z++)NN[1<<(shift+z)]+=base*255n*255n;}
   else O+=base*255n*255n*8n;
  }
 }
 for(let z=0;z<8;z++)for(let j=0;j<wt.length;j++)BN[(1<<(shift+z))|owner|wordMask(words[i2],words[j],x2,z)]+=BigInt(wt[j]);
 let total=sum(p)*8n*255n*8n*255n;
 assert(sum(R)+8n*E+forbid===total,"partition");
 if(v!==x)assert(sum(CC)+sum(BC)*sum(BN)+sum(NN)+O===sum(R),"factor partition");
 const pred=m=>!(m&(1<<(shift+v)))&&!success(m,x)&&success(m,x,v);
 const Ltab=table(R,zero(),pred);
 let CT,NT;if(v!==x){CT=table(CC,BC,pred);NT=table(NN,BN,m=>success(m,x2));}
 let out=[];
 for(let q=8;q<=14;q++){
  let local=0n,joint=0n;
  for(let k=8;k<=q;k++){
   let m=q-k,fac=C(q,k)*surj(k,8)*pow(E,k);
   local+=fac*Ltab[m][0];
   if(v===x){joint+=fac*Ltab[m][0];continue}
   let n=0n;
   for(let c=0;c<=m;c++)for(let b=0;b<=m-c;b++)for(let d=0;d<=m-c-b;d++){
    let z=m-c-b-d,multi=fact[m]/fact[c]/fact[b]/fact[d]/fact[z];
    n+=multi*pow(O,z)*CT[c][b]*NT[d][b];
   }
   joint+=fac*n;
  }
  assert(joint<=local,"joint subset");out.push({q,local:String(local),joint:String(joint),den:String(pow(total,q))});
 }
 return out;
}
// Small literal check of the general factorized count, independent of geometry.
let tiny=0;
for(let n=0;n<=6;n++)for(let z=0;z<5;z++){
 let c=[1n,2n,0n,BigInt(z)],d=[2n,1n,BigInt(z),1n],b=[1n,BigInt(z),2n,0n],e=[0n,1n,BigInt(z),2n],O=2n;
 let pad=x=>[...x,...Array(N-x.length).fill(0n)];
 let p=x=>(x&3)===3;
 let T=table(pad(c),pad(b),p),U=table(pad(d),pad(e),p);
 let exact=0n,states=new Map([[0,1n]]);
 let choices=[[0,0,O]];for(let i=0;i<4;i++){if(c[i])choices.push([i,0,c[i]]);if(d[i])choices.push([0,i,d[i]]);for(let j=0;j<4;j++)if(b[i]*e[j])choices.push([i,j,b[i]*e[j]])}
 for(let l=0;l<n;l++){let next=new Map();for(let [k,w] of states)for(let [i,j,v] of choices){let h=k|i|(j<<2);next.set(h,(next.get(h)||0n)+w*v);}states=next}
 exact=states.get(15)||0n;let got=0n;
 for(let i=0;i<=n;i++)for(let j=0;j<=n-i;j++)for(let k=0;k<=n-i-j;k++){let l=n-i-j-k;got+=fact[n]/fact[i]/fact[j]/fact[k]/fact[l]*pow(O,l)*T[i][j]*U[k][j];}
 assert(exact===got,"factor tiny");tiny++;
}
let spacings=[];for(let width of [512,368]){let {W,A}=distribution(64,width,2);let s=spacing(W,A);assert(s.rows.filter(x=>x.s===x.r+1).every(x=>x.minDisclosures>=15),"adjacent disjoint");spacings.push({width,...s});}
let rows=[];
for(let width of [512,368])for(let r of [2,7,12])for(let [target,x,i] of [[0,0,23],[-1,7,0]]){
 let {W}=distribution(64,width,r),t=target<0?W[r]-1:target;
 for(let [x2,i2] of [[0,23],[7,0]]){
  let per=Array.from({length:8},(_,v)=>one(64,width,r,t,x,i,x2,i2,v));
  for(let q=8;q<=14;q++){let a=per.map(x=>x[q-8]),local=sum(a.map(x=>BigInt(x.local))),joint=sum(a.map(x=>BigInt(x.joint))),den=BigInt(a[0].den);
   rows.push({width,r,t,x,i,x2,i2,q,local:String(local),joint:String(joint),den:String(den),retained:ratio(joint,local),jointLog2:joint?log(joint)-log(den):null,per:a});
  }
 }
}
const result={scope:"Exact adjacent-layer direct-after-correction event for iid weighted paths, q<=14, middle rounds r=2,7,12 (next middle layer), not full-path/adaptive SUF. Adjacent full-group exclusion makes next direct predicate exact under one-hop closure.",tiny,tableTerms,spacings,rows};
console.log(JSON.stringify(result,null,2));
