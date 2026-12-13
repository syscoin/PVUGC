const weights = [[5,3,2,2,2,2,3,6,5,3,2,1,1,1,2,3,5,3,2,1,1,1,1,2,3,2,2,1,1,1,1,2,2,1,1,1,1,2,2,2,1,2,2,3,2,2,3,5,2,2,1,1,1,2,2,5,2,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,3,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2],[2,2,3,2,2,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,1,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,2,2,2,2,2,2,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,2,2,2,1,1,2,2,1,1,1,2,1,1,2,1,2,2,2,2,2,2,1,1,2,1,2],[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7],[3,3,3,2,2,2,2,2,1,1,1,1,1,0,4,3,3,3,3,2,2,2,2,2,1,1,1,1,1,3,3,3,3,3,2,2,2,2,2,2,1,1,1,1,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,1,2,2,2,2,2,2,2,2,2,2,1,0,0,1,1,1,1,2,2,2,2,2,2,2,3,0,0,0,0,1,1,1,2,2,2,2,3,3,0,0,0,0,1,1,1,2,2,2,3,3]];
function run(weights){
const caps=[[4,6,8,8],[6,7,7,4],[8,8,6],[9,14,19]],E=[9,9,9,20],D=[4,4,3,2];
function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let z of words(c.slice(1),e-x))a.push([x,...z]);return a}
function table(i){let d=D[i],m=1<<d,k=i===3?3:d,F=(1<<k)-1,W=words(caps[i],E[i]).map((x,j)=>[x,weights[i][j]]).filter(x=>x[1]);let tab=[];
function mask(t,h,l){if(l===m)return 0;let z=0;for(let j=0;j<k;j++){let agr=(l>>Math.max(d-j,0))===0,nagr=(l>>Math.max(d-j-1,0))!==0;if(agr&&(nagr||t[j]<=h[j])||i===3&&j===2&&t[2]===0&&(l>>1)===0&&h[1]===caps[i][1])z|=1<<j}return z}
for(let a=0;a<=m;a++)for(let b=a;b<=m;b++){let z=new Array(F+1).fill(0);for(let [t,wt] of W){let A=new Array(F+1).fill(0),B=A.slice();for(let [h,wh] of W){A[mask(t,h,a)]+=wh;B[mask(t,h,b)]+=wh}for(let x=0;x<=F;x++)if(A[x])for(let y=0;y<=F;y++)if(B[y])z[x|y]+=wt*A[x]*B[y]}let q=new Array(F+1).fill(0);for(let need=0;need<=F;need++)for(let x=0;x<=F;x++)if((x&need)===need)q[need]+=z[x];tab[a*(m+1)+b]=q;tab[b*(m+1)+a]=q}
return {d,m,F,tab}}
const T=caps.map((_,i)=>table(i));
function calc(U,width,rounds){
 const N=width===0?2:2**width; let den=BigInt(U*U),dp=new Map([[0,1n]]);if(width===0){dp.set(1,BigInt(2*(U-1)))}else for(let b=1;b<U;b++)dp.set(b,2n);
 // symmetric state (0,b); both orientations aggregated. Infinite-prefix quotient b=1 means forever different.
 let peak=0;
 for(let r=0;r<rounds;r++){let i=r<2?r:r===rounds-1?3:2,{d,m,F,tab}=T[i],last=r===rounds-1,nd=new Map(),total=0n;den*=BigInt(m*m*255**3);
 for(let [b,p] of dp)for(let x=0;x<m;x++)for(let y=0;y<m;y++){
 let cx=x,cy=width===0?(b?m:y):((b*m+y)%N);
 if(!last&&cx&&cy)continue;
 let known=0;if(!last){if(cx===1||cy===1)known|=1<<(d-1);if((cx===2&&cy===3)||(cx===3&&cy===2))known|=1<<(d-2)}
 let w=tab[x*(m+1)+(b===0?y:m)][F^known];if(!w)continue;let z=p*BigInt(w);if(last)total+=z;else{let k=cx||cy;if(width===0&&k)k=1;nd.set(k,(nd.get(k)||0n)+z)}
 }
 if(last)return {U,width,rounds,numerator:total.toString(),denominator:den.toString(),bits:Math.log2(Number(total))-Math.log2(Number(den)),peak};
 dp=nd;peak=Math.max(peak,dp.size);
 }}
 let out=[];for(let width of [7,8,9,10,11,12,0])for(let U of [16,32,64])for(let rounds of [14,15])out.push(calc(U,width,rounds));
 return out;
}
console.log(JSON.stringify(run(weights),null,2));
