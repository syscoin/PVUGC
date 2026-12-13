const experiment=function experiment(){
 const check=(b,m)=>{if(!b)throw Error(m)}, sum=a=>a.reduce((a,b)=>a+b,0n);
 const wt=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7],words=[];
 for(let a=0;a<=8;a++)for(let b=0;b<=8;b++){let c=9-a-b;if(c>=0&&c<=6)words.push([a,b,c])}
 check(words.length===47&&wt.reduce((a,b)=>a+b,0)===255,"book");
 const P=(a,n)=>a**BigInt(n),f=Array.from({length:15},(_,n)=>{let a=1n;for(let i=2;i<=n;i++)a*=BigInt(i);return a}),C=(n,k)=>f[n]/f[k]/f[n-k];
 const onto=(n,c)=>{let s=0n;for(let k=0;k<=c;k++)s+=((c-k)%2?-1n:1n)*C(c,k)*P(BigInt(k),n);return s};
 const N=4096,M=2040n;
 function wm(t,w,x,y){let p=x===y?3:2-Math.floor(Math.log2(x^y)),m=0;for(let d=0;d<3;d++)if((d<p&&t[d]<=w[d])||(d===p&&p<3))m|=1<<d;return m}
 function good(m,x){let l=m>>4,w=m&7;if(!(m&8)&&l!==255)return false;if(!(l&(1<<x)))return false;for(let d=0;d<3;d++){let s=1<<(2-d),lo=((x>>(2-d))^1)*s,block=((1<<s)-1)<<lo;if((l&block)===block)w|=1<<d}return w===7}
 function zeta(a){let v=a.slice();for(let k=1;k<N;k*=2)for(let i=0;i<N;i++)if(i&k)v[i]+=v[i^k];return v}
 function coeff(x){let v=Array.from({length:N},(_,i)=>good(i,x)?1n:0n);for(let k=1;k<N;k*=2)for(let i=0;i<N;i++)if(!(i&k))v[i]-=v[i|k];return v.map((v,i)=>[i,v]).filter(([i,v])=>v)}
 const leaf=Array(N).fill(0n);for(let z=0;z<8;z++)leaf[1<<(4+z)]=255n;const ZL=zeta(leaf);
 let geometry=[],spacing=[],geomChecks=0,spaceChecks=0;
 for(let G of [46,64]){
  let hits=0,profiles=0;
  for(let g=0;g<G;g++)for(let x=0;x<8;x++)for(let v=0;v<8;v++)if(v!==x)for(let x2=0;x2<8;x2++){
   let target=8*((8*g+x)%G)+x2, arr=[];
   for(let c=0;c<8;c++){let o=8*((8*g+v)%G)+c;check(o!==target,"eligible cannot reach exact target owner");if(o%G===target%G)arr.push(c);geomChecks++}
   check(arr.length<=1,"one coupon at most");hits+=arr.length;profiles++;
  }
  if(G===64)check(hits===0,"512 no third group overlap");geometry.push({G,hits,profiles});
  for(let L of [G,64].filter((v,i,a)=>a.indexOf(v)===i)){
   let max=0, counts=[0,0,0];
   for(let g=0;g<G;g++)for(let l=0;l<L;l++){
    let eligible=0;
    for(let c=0;c<8;c++){let o=8*g+c, n=0;for(let z=0;z<8;z++){if((8*(o%G)+z)%L===l)n++;spaceChecks++}check(n<=1,"one digit per group");if(n)eligible++}
    check(eligible<=2,"gap two bound");counts[eligible]++;max=Math.max(max,eligible);
   }
   spacing.push({G,L,max,counts});
  }
 }
 let terms=0,tiny=0,profiles=0,monotone=0,maxima={};
 function brute(A,B,m,h,x){let d=new Map([[0,1n]]);for(let j=0;j<m+h;j++){let n=new Map(),v=j<m?A:B;for(let [s,w] of d)for(let [t,u] of v)n.set(s|t,(n.get(s|t)||0n)+w*u);d=n}return sum([...d].filter(([s])=>good(s,x)).map(([,w])=>w))}
 for(let x=0;x<8;x++){
  let co=coeff(x);
  for(let i=0;i<47;i++){
   let own=Array(N).fill(0n);for(let z=0;z<8;z++)for(let j=0;j<47;j++)own[(1<<(4+z))|8|wm(words[i],words[j],x,z)]+=BigInt(wt[j]);
   check(sum(own)===M,"mass");let ZO=zeta(own),T=Array.from({length:7},()=>Array(8).fill(0n));
   for(let [s,a] of co){let po=Array.from({length:7},(_,n)=>P(ZO[s],n)),pl=Array.from({length:8},(_,n)=>P(ZL[s],n));for(let m=1;m<=6;m++)for(let h=0;h<=7-m;h++){T[m][h]+=a*po[m]*pl[h];terms++}}
   if([0,23,46].includes(i))for(let [m,h] of [[1,0],[1,1],[2,0],[2,1],[1,2]]){let ent=a=>a.map((v,i)=>[i,v]).filter(([i,v])=>v);check(T[m][h]===brute(ent(own),ent(leaf),m,h,x),"OR brute");tiny++}
   for(let q=9;q<=14;q++)for(let k=8;k<q;k++){
    let m=q-k,den0=P(M,m),num0=T[m][0],num=0n,den=onto(k,8)*P(M,m+k-7);
    for(let h=1;h<=k-7;h++)num+=C(k,h)*onto(k-h,7)*P(M,k-7-h)*T[m][h];
    check(num*den0>=num0*den,"monotonic");monotone++;
    for(let G of [64,46]){
     let n=G===64?num0:num,d=G===64?den0:den,key=`${G}/${q}`,prev=maxima[key];
     if(!prev||n*BigInt(prev.den)>BigInt(prev.num)*d)maxima[key]={G,q,k,x,i,num:String(n),den:String(d),ratio:Number(n)/Number(d)};
    }
    profiles++;
   }
  }
 }
 // Conditional on first two rounds' full block and all coupon identities, pick one representative per coupon.
 // At q=14, for a fixed group at r+3, <=2 reps and 6 remaining paths can reach it.
 // All 8 must hit and supply all 8 distinct fourth digits. Exact uniform bound per relevant group.
 const exceptionNum=8n*f[8],exceptionDen=P(8n,16);
 return {scope:"iid fixed target v!=x conditional third direct-success after local correction and second direct success; q<=14. For r2..10, q14 modular exception bounded separately; terminal excluded. No adaptive proof.",geometry,spacing,geomChecks,spaceChecks,terms,tiny,profiles,monotone,maxima,exception:{num:String(exceptionNum),den:String(exceptionDen),ratio:Number(exceptionNum)/Number(exceptionDen)}}
};
console.log(JSON.stringify(experiment(),null,2));
