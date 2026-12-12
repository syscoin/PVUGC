// R90 exact position-relaxation experiment; node position.js
const experiment = function(){
const NA=(3651275060837418759234603033940030n*124275n+131071n)/131072n, NB=(3149627373765904546993620726510918n*124275n+131071n)/131072n;
const P=512n*992n*512n*412n, B=395263n,W=2437008n;
const M=1663, Lmax=86;
const choose=Array.from({length:M+Lmax+1},(_,n)=>{const a=[1n];for(let k=1;k<=Math.min(n,Lmax);k++)a[k]=a[k-1]*BigInt(n-k+1)/BigInt(k);return a});
const bin=(n,k)=>n<0||k<0||n<k?0n:choose[n][k];
function coef(l,v,c){let q=Math.floor(c/l),r=c%l,ans=0n;for(let i=0;i<=l-r&&i*(q+1)<=v;i++)for(let j=0;j<=r&&i*(q+1)+j*(q+2)<=v;j++){const term=bin(l-r,i)*bin(r,j)*bin(v-i*(q+1)-j*(q+2)+l-1,l-1);ans+=(i+j)%2?-term:term;}return ans}
let checks=0;for(let l=1;l<=5;l++)for(let c=0;c<=20;c++){let d=[1n],q=Math.floor(c/l),r=c%l;for(let i=0;i<l;i++){let e=Array(d.length+q+(i<r?1:0)).fill(0n);for(let j=0;j<d.length;j++)for(let k=0;k<=q+(i<r?1:0);k++)e[j+k]+=d[j];d=e;}for(let v=0;v<=c;v++){if(coef(l,v,c)!==d[v])throw Error("coef");checks++}}
const Ns=[NA,NB], minV=Ns.map(N=>Array.from({length:Lmax+1},(_,l)=>{if(l<2||bin(M+l-1,l-1)<N)return Infinity;let a=0,b=M;while(a<b){let v=(a+b)>>1;if(bin(v+l-1,l-1)>=N)b=v;else a=v+1;}return a;}));
const minOther=(t)=>{let a=Array(Lmax+1).fill(Infinity);a[0]=0;for(let u of t){let b=Array(Lmax+1).fill(Infinity);for(let k=0;k<=Lmax;k++)for(let l=1;l<=k;l++)b[k]=Math.min(b[k],a[k-l]+minV[u][l]);a=b;}return a};
let others=[minOther([0,1,1]),minOther([0,0,1])], profiles=[[],[]], count=0,calls=0;
for(let t=0;t<2;t++)for(let l=1;l<=Lmax;l++){let maxV=-1;for(let k of [83,84,85,86])maxV=Math.max(maxV,({83:1637,84:1650,85:1663,86:1663})[k]-(others[t][k-l]??Infinity));if(!Number.isFinite(minV[t][l])||maxV<minV[t][l])continue;let row=[];for(let v=minV[t][l];v<=maxV;v++){let a=v,b=v*l;while(a<b){let c=(a+b)>>1;calls++;if(coef(l,v,c)>=Ns[t])b=c;else a=c+1;}row.push([v,a]);count++;}profiles[t].push({l,row});}
const pairs=Array.from({length:Lmax+1},()=>Array(M+1).fill(null));let trans=0;
for(let a of profiles[0])for(let b of profiles[1]){let k=a.l+b.l;if(k>Lmax)continue;let arr=pairs[k];for(let [v,c] of a.row)for(let [w,d] of b.row){if(v+w>M)break;let z=c*d,old=arr[v+w];if(!old||z<old.p)arr[v+w]={p:z,a:[a.l,v,c],b:[b.l,w,d]};trans++;}}
const best={};for(let [k,V] of [[83,1637],[84,1650],[85,1663],[86,1663]]){let x=null;for(let l=1;l<k;l++)for(let v=0;v<=V;v++){let a=pairs[l][v];if(!a)continue;for(let w=0;w<=V-v;w++){let b=pairs[k-l][w];if(!b)continue;let p=BigInt(a.p)*BigInt(b.p);if(!x||p<x.p)x={p,a,b,v:v+w};}}if(!x){best[k]=null;continue;}let T=P*x.p;const cutoff=B**4n;let impossible=T>cutoff?27n*T>B*(W-B)**3n:256n*T>W**4n;let g=Math.pow(Number(T),.25),lower=g>Number(B)?Number(B)+3*Math.cbrt(Number(T)/Number(B)):4*g;best[k]={product:String(x.p),weightedProduct:String(T),v:x.v,tuple:[x.a.a,x.a.b,x.b.a,x.b.b],lower,impossibleAtW:impossible};}
return {checks,count,calls,trans,positionProduct:String(P),W:String(W),B:String(B),ranges:profiles.map(p=>p.map(x=>[x.l,x.row[0][0],x.row.at(-1)[0]])),best};
};

console.log(JSON.stringify(experiment(),null,2));
