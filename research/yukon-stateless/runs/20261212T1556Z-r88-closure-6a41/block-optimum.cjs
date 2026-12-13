"use strict";
function experiment(){
 function optimize(D,K){
 const ix=(a,b,c)=>a*D*D+b*D+c,W=D**3;
 const F=[];
 for(let s=0;s<=D;s++){
 let best=null;
 for(let n0=0;n0<=D;n0++)for(let nk=0;nk<=D-n0;nk++){
 let nd=D-n0-nk;
 let v=K*(D*n0+(D-K)*nk)+s*(K*(nk+nd)+(D-K)*Math.min(K,nd)+D*D)+(D-s)*(2*D*K-K*Math.max(0,K-nk-nd));
 if(!best||v>best.v)best={v,n0,nk,nd,s};
 } F.push(best);
 }
 let dp=new Map([[0,{v:0,ss:[]}]]);
 for(let c=0;c<D;c++){let a=new Map;for(let [k,x] of dp)for(let f of F)if(k+f.s<=D*K){let i=k+f.s,v=x.v+f.v;if(!a.has(i)||a.get(i).v<v)a.set(i,{v,ss:[...x.ss,f.s]})}dp=a}
 let best=[...dp.values()].reduce((a,b)=>a.v>=b.v?a:b);
 let p=Array.from({length:5},()=>Array(W).fill(0)),cur=0,cols=Array(D).fill(0);p[4].fill(2);
 for(let c=0;c<D;c++){
 let {n0,nk,nd,s}=F[best.ss[c]],selected=Array(D).fill(false);
 for(let j=0;j<s;j++){selected[cur%D]=true;cols[cur%D]++;cur++}
 for(let b=0;b<D;b++){let l=b<n0?0:b<n0+nk?K:D;for(let a=0;a<D;a++)p[1][ix(a,b,c)]=Number(a>=l)}
 for(let d=0;d<D;d++){
 if(selected[d]){for(let b=0;b<D;b++)p[2][ix(b,c,d)]=b>=n0+nk&&b<n0+nk+Math.min(K,nd)?0:1}
 else{let order=[...Array(D).keys()].sort((a,b)=>Number(a<n0)-Number(b<n0));for(let b=0;b<D;b++)p[2][ix(b,c,d)]=order.indexOf(b)<K?1:2}
 for(let e=0;e<D;e++)p[3][ix(c,d,e)]=selected[d]?1:2;
 }}
 if(Math.max(...cols)>K)throw Error("column cap");
 let f=Array.from({length:5},()=>Array(W).fill(0)),rounds=[],masks=[];
 for(let r=1;r<=4;r++){let n=0,row=[];for(let t=0;t<W;t++){let z=0,mask=0;for(let j=0;j<D;j++){let u=Math.floor(t/D)+D*D*j;if(p[r][t]<p[r-1][u])throw Error("monotonicity");let take=z<K&&p[r][t]>p[r-1][u];if(take){z++;mask+=2**j}f[r][t]=Math.max(f[r][t],f[r-1][u]+Number(take))}n+=z;row.push(mask)}rounds.push(n);masks.push(row)}
 if(rounds.reduce((a,b)=>a+b,0)!==best.v||Math.max(...f[4])>2)throw Error("witness");
 return {D,K,F,best,cols,rounds,maxPath:Math.max(...f[4]),masks};
 }
 function brute(D,K){let W=D**3,ix=(a,b,c)=>a*D*D+b*D+c,max=-1,cases=0;
 for(let i=0;i<3**W;i++){let n=i,p=Array.from({length:W},()=>{let v=n%3;n=Math.floor(n/3);return v}),s=0;
 for(let b=0;b<D;b++)for(let c=0;c<D;c++){let best=-1;for(let l=0;l<=D;l++){let q=K*(D-l),ok=true;for(let d=0;d<D;d++){let v=p[ix(b,c,d)];if(v===0&&l<D)ok=false;q+=v===2?K:v===1?Math.min(K,l):0}if(ok)best=Math.max(best,q)}s+=best}
 for(let d=0;d<D;d++){let best=-1;for(let mask=0;mask<2**D;mask++){let q=0,low=0,ok=true;for(let c=0;c<D;c++){let z=0,t=0;for(let b=0;b<D;b++){let v=p[ix(b,c,d)];z+=v===0;t+=v===2}if(mask&(1<<c)){low++;if(t)ok=false;q+=Math.min(K,z)}else q+=Math.min(K,D-t)}if(ok)best=Math.max(best,D*q+D*D*Math.min(K,low))}s+=best}
 max=Math.max(max,s);cases++}
 return {D,K,cases,max};}
 let checks=[brute(2,1),brute(2,2)];
 for(let q of checks)if(optimize(q.D,q.K).best.v!==q.max)throw Error("tiny optimum");
 const profiles=[];for(let D of [2,3,4,8])for(let K=1;K<=D;K++){let o=optimize(D,K);if(D!==8||K!==3)delete o.masks;profiles.push(o)}
 const main=profiles.find(x=>x.D===8&&x.K===3);
 if(main.best.v!==5442)throw Error("baseline");
 // In the perfect bijective 4-raw/8-node local model, let p=1/T.
 // Need p - 34p^2 > 0. Exact integer certificate.
 const T=1n<<128n;
 if(T<=34n)throw Error("local inequality");
 return {checks,profiles,localObstruction:{p:"2^-128",positiveGapLowerNumerator:(T-34n).toString(),denominator:(T*T).toString(),scope:"per-group additive guess plus union-of-eight collision bill, not full-game impossibility"}};
}
console.log(JSON.stringify(experiment(),null,2));
