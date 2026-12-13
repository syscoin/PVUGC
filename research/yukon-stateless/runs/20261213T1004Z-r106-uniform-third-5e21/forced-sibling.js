const experiment = function experiment(){
 const assert=(b,m)=>{if(!b)throw Error(m)};
 const sum=a=>a.reduce((a,b)=>a+b,0n);
 const wt=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7];
 const words=[];for(let a=0;a<=8;a++)for(let b=0;b<=8;b++){let c=9-a-b;if(c>=0&&c<=6)words.push([a,b,c])}
 assert(words.length===wt.length&&wt.reduce((a,b)=>a+b,0)===255,"word book");
 const f=Array.from({length:15},(_,i)=>{let v=1n;for(let j=2;j<=i;j++)v*=BigInt(j);return v});
 const C=(n,k)=>f[n]/f[k]/f[n-k], P=(n,k)=>n**BigInt(k);
 const onto=(n,c)=>{let s=0n;for(let k=0;k<=c;k++)s+=((c-k)%2?-1n:1n)*C(c,k)*P(BigInt(k),n);return s};
 const N=4096,scale=2040n,dom=8n*scale;
 function wordMask(t,h,x,y){let pref=x===y?3:2-Math.floor(Math.log2(x^y)),m=0;for(let d=0;d<3;d++)if((d<pref&&t[d]<=h[d])||(d===pref&&pref<3))m|=1<<d;return m}
 function success(m,x){let leaves=m>>4,w=m&7;if(!(m&8)&&leaves!==255)return false;if(!(leaves&(1<<x)))return false;for(let d=0;d<3;d++){let size=1<<(2-d),lo=((x>>(2-d))^1)*size,block=((1<<size)-1)<<lo;if((leaves&block)===block)w|=1<<d}return w===7}
 function zeta(a){let v=a.slice();for(let k=1;k<v.length;k*=2)for(let i=0;i<v.length;i++)if(i&k)v[i]+=v[i^k];return v}
 function coeff(pred){let v=Array.from({length:N},(_,i)=>pred(i)?1n:0n);for(let k=1;k<N;k*=2)for(let i=0;i<N;i++)if(!(i&k))v[i]-=v[i|k];return v.map((v,i)=>[i,v]).filter(([i,v])=>v!==0n)}
 const leaf=Array(N).fill(0n);for(let z=0;z<8;z++)leaf[1<<(4+z)]=255n;
 const mix=leaf.slice();mix[0]=7n*scale;
 const ZM=zeta(mix),ZL=zeta(leaf);
 let tableTerms=0,tiny=0,checks=0,rows=[],maxima={};
 let siblingChecks=0,geometryChecks=0;
 for(let x=0;x<8;x++)for(let y=0;y<8;y++)for(let i=0;i<words.length;i++)for(let j=0;j<words.length;j++){
  if(y!==x && y!==(x^1))assert(!(wordMask(words[i],words[j],x,y)&4),"word bit 2 requires sibling");
  siblingChecks++;
 }
 for(let G of [46,64])for(let g=0;g<G;g++)for(let x=0;x<8;x++)for(let x2=0;x2<8;x2++)for(let z=0;z<8;z++){
  let a=8*g+x,b=8*g+(x^1);
  assert((8*(a%G)+x2)%G!==(8*(b%G)+z)%G,"sibling cannot hit third group");geometryChecks++;
 }
 
 function table(Z,A,co){let T=Array.from({length:7},()=>Array(8).fill(0n));for(const [i,v] of co){let pm=Array.from({length:7},(_,m)=>P(Z[i],m)),ph=Array.from({length:8},(_,h)=>P(A[i],h));for(let m=0;m<=6;m++)for(let h=1;h<=7-m;h++){T[m][h]+=v*pm[m]*ph[h];tableTerms++}}return T}
 // independent OR convolution, actual word masks, two independent mixture/own draws
 function brute(A,B,m,h,x){let d=new Map([[0,1n]]);for(let j=0;j<m+h;j++){let n=new Map(),v=j<m?A:B;for(let [s,w] of d)for(let [t,u] of v)n.set(s|t,(n.get(s|t)||0n)+w*u);d=n}return sum([...d].filter(([s])=>success(s,x)).map(([,w])=>w))}
 for(let x=0;x<8;x++){
  const co=coeff(m=>success(m,x));
  for(let i=0;i<words.length;i++){
   const own=Array(N).fill(0n);for(let z=0;z<8;z++)for(let j=0;j<wt.length;j++)own[(1<<(4+z))|8|wordMask(words[i],words[j],x,z)]+=BigInt(wt[j]);
   assert(sum(own)===scale&&sum(mix)===dom,"masses");
   const ZO=zeta(own),T=table(ZM,ZO,co),L=table(ZL,ZO,co);
   if([0,23,46].includes(i))for(let [m,h] of [[0,1],[1,1],[2,1],[1,2],[0,3]]){const ent=a=>a.map((v,j)=>[j,v]).filter(([,v])=>v);assert(T[m][h]===brute(ent(mix),ent(own),m,h,x),"independent OR");tiny++}
   for(let q=8;q<=14;q++)for(let k=8;k<=q;k++){
    const m=q-k;
    // local correction requires >=1 noneligible path; q=k gives zero local mass
    if(!m)continue;
    const den=onto(k,8)*P(scale,k-7)*P(dom,m-1),denL=onto(k,8)*P(scale,k-7+m-1);
    let num=0n,all=0n;
    for(let h=1;h<=k-7;h++){const coeff=C(k,h)*onto(k-h,7)*P(scale,k-7-h);num+=coeff*T[m-1][h];all+=coeff*L[m-1][h]}
    assert(num*denL<=all*den,"monotone");checks++;
    const key=`${q}/${k}`,row={q,k,m,x,i,num:String(num),den:String(den),all:String(all),denL:String(denL)};
    const old=maxima[key];
    if(!old||num*BigInt(old.den)>BigInt(old.num)*den)maxima[key]=row;
   }
  }
 }
 for(let q=9;q<=14;q++){let best=null;for(let k=8;k<q;k++){let r=maxima[`${q}/${k}`];if(!best||BigInt(r.num)*BigInt(best.den)>BigInt(best.num)*BigInt(r.den))best=r}rows.push({...best,ratio:Number(BigInt(best.num))/Number(BigInt(best.den)),allHitAtMax:Number(BigInt(best.all))/Number(BigInt(best.denL))})}
 return {scope:"Uniform conditional third-layer DIRECT-success bound with one forced sibling disclosure unable to hit third group; H=J=46 or64, r2..10. Exact closure scope q<=13 or width512 q14. No full adaptive theorem.",wordProfiles:8*words.length,tiny,checks,tableTerms,siblingChecks,geometryChecks,rows,maxima}
};
console.log(JSON.stringify(experiment(),null,2));
