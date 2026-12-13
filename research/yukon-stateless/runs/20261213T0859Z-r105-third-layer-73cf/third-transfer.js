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

const onto=surj;
function tableWide(A,B,pred,capA,capB){
 let ZA=zeta(A),ZB=zeta(B),co=coeff(pred);
 let T=Array.from({length:capA+1},()=>Array(capB+1).fill(0n));
 for(let [i,k] of co){let pa=Array.from({length:capA+1},(_,n)=>pow(ZA[i],n)),pb=Array.from({length:capB+1},(_,n)=>pow(ZB[i],n));for(let x=0;x<=capA;x++)for(let y=0;y<=capB;y++){T[x][y]+=k*pa[x]*pb[y];tableTerms++;}}
 assert(T.every(row=>row.every(x=>x>=0n)),"nonnegative");return T;
}
function third(U,width,r,t,x,i,x2,x3,i3){
 let {W,p}=distribution(U,width,r),G=W[r+1]/8,H=W[r+2]/8,J=W[r+3]/8,g=t%G,t1=8*g+x,gx=t1%H,t2=8*gx+x2,g2=t2%J;
 assert(J>=8,"spacing");
 let CC=zero(),BC=zero(),R=zero(),leaf=zero(),own=zero(),E=0n,D=0n,O=0n,forbid=0n;
 for(let z3=0;z3<8;z3++){
  leaf[1<<(shift+z3)]+=255n;
  for(let j=0;j<wt.length;j++)own[(1<<(shift+z3))|owner|wordMask(words[i3],words[j],x3,z3)]+=BigInt(wt[j]);
 }
 const scale=255n*8n;
 for(let o=0;o<p.length;o++)for(let y=0;y<8;y++){
  let child=8*(o%G)+y,cur=o%G===g,elig=child%H===gx,base=p[o];
  if(cur&&y===x){forbid+=base*255n*255n*8n*scale;continue}
  if(elig){assert(!cur,"eligible outside");E+=base*255n*255n;continue}
  let hist=new Map();
  if(cur&&o===t){for(let j=0;j<wt.length;j++){let m=(1<<(shift+y))|owner|wordMask(words[i],words[j],x,y);hist.set(m,(hist.get(m)||0n)+base*BigInt(wt[j]));}}
  else hist.set(cur?1<<(shift+y):0,base*255n);
  for(let z=0;z<8;z++){
   let o2=8*(child%H)+z,hit=o2%J===g2;assert(o2!==t2,"noneligible cannot reach exact third owner");
   for(let [m,w0] of hist){let w=w0*255n;R[m]+=w*scale;
    if(cur){if(hit)BC[m]+=w;else CC[m]+=w*scale;}
    else {if(hit)D+=w;else O+=w*scale;}
   }
  }
 }
 let total=sum(p)*8n*255n*8n*255n*scale;
 assert(sum(R)+8n*E*scale+forbid===total,"partition");
 assert(sum(CC)+sum(BC)*scale+D*scale+O===sum(R),"noneligible partition");
 assert(sum(own)===scale&&sum(leaf)===scale,"leaf weights");
 const pred=m=>!(m&(1<<(shift+x)))&&!success(m,x)&&success(m,x,x);
 let Ltab=table(R,zero(),pred),CT=table(CC,BC,pred),TT=tableWide(leaf,own,m=>success(m,x3),6,14);
 let out=[];
 for(let q=8;q<=14;q++){
  let local=0n,joint=0n;
  for(let k=8;k<=q;k++){
   let m=q-k,fac=C(q,k)*pow(E,k);
   local+=fac*onto(k,8)*pow(scale,k)*Ltab[m][0];
   for(let h=1;h<=k-7;h++){
    let ec=C(k,h)*onto(k-h,7)*pow(scale,k-h),n=0n;
    for(let c=0;c<=m;c++)for(let b=0;b<=m-c;b++)for(let d=0;d<=m-c-b;d++){
     let z=m-c-b-d,multi=fact[m]/fact[c]/fact[b]/fact[d]/fact[z];
     n+=multi*pow(O,z)*pow(D,d)*CT[c][b]*TT[b+d][h];
    }
    joint+=fac*ec*n;
   }
  }
  assert(joint<=local,"joint subset");out.push({q,local:String(local),joint:String(joint),den:String(pow(total,q)),ratio:ratio(joint,local),log2:joint?log(joint)-log(pow(total,q)):null,exactClosure: r<=10&&(q<=13||width===512)});
 }
 return out;
}
// Tiny independent enumeration: coupon multiplicity, weighted OR on the target coupon,
// other coupons have no mask. Compare count to binomial/surjection formula.
let tiny=0;
for(let coupons=2;coupons<=4;coupons++)for(let k=coupons;k<=7;k++)for(let z=1;z<=4;z++){
 let w=[1n,BigInt(z),2n,3n],s=sum(w),dp=new Map([[0,1n]]);
 for(let j=0;j<k;j++){let next=new Map();for(let [state,n] of dp)for(let c=0;c<coupons;c++)for(let m=0;m<4;m++){let key=state|(1<<c)|((c===0?m:0)<<coupons);next.set(key,(next.get(key)||0n)+n*w[m]);}dp=next}
 let exact=dp.get(((1<<coupons)-1)|(3<<coupons))||0n,got=0n;
 for(let h=1;h<=k-coupons+1;h++){let cover=pow(s,h)-pow(w[0]+w[1],h)-pow(w[0]+w[2],h)+pow(w[0],h);got+=C(k,h)*onto(k-h,coupons-1)*pow(s,k-h)*cover;}
 assert(exact===got,"coupon multiplicity tiny");tiny++;
}
let rows=[];
for(let width of [512,368])for(let r of [2,7,11])for(let [target,x,i] of [[0,0,23],[-1,7,0]]){
 let {W}=distribution(64,width,r),t=target<0?W[r]-1:target;
 for(let x2 of [0,7])for(let [x3,i3] of [[0,23],[7,0]]){
  for(let row of third(64,width,r,t,x,i,x2,x3,i3))rows.push({width,r,t,x,i,x2,x3,i3,...row});
 }
}
console.log(JSON.stringify({scope:"Exact iid target-leaf correction AND third-layer direct success; r11 (terminal successor) and q14 width368 direct-only, not full closure; no adaptive proof",tiny,tableTerms,rows}));
