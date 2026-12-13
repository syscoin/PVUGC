const weights = [[5,3,2,2,2,2,3,6,5,3,2,1,1,1,2,3,5,3,2,1,1,1,1,2,3,2,2,1,1,1,1,2,2,1,1,1,1,2,2,2,1,2,2,3,2,2,3,5,2,2,1,1,1,2,2,5,2,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,3,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2],[2,2,3,2,2,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,1,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,2,2,2,2,2,2,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,2,2,2,1,1,2,2,1,1,1,2,1,1,2,1,2,2,2,2,2,2,1,1,2,1,2],[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7],[3,3,3,2,2,2,2,2,1,1,1,1,1,0,4,3,3,3,3,2,2,2,2,2,1,1,1,1,1,3,3,3,3,3,2,2,2,2,2,2,1,1,1,1,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,1,2,2,2,2,2,2,2,2,2,2,1,0,0,1,1,1,1,2,2,2,2,2,2,2,3,0,0,0,0,1,1,1,2,2,2,2,3,3,0,0,0,0,1,1,1,2,2,2,3,3]];
function experiment(weights) {
function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let z of words(c.slice(1),e-x))a.push([x,...z]);return a}
function book(c,e,w){let W=words(c,e);if(!w)w=W.map(()=>1);if(W.length!==w.length)throw Error("weight length");return W.map((v,i)=>[v,w[i]]).filter(x=>x[1])}
function middle(c,e,w){
 let d=c.length,m=2**d,F=m-1,W=book(c,e,w),R=W.reduce((s,x)=>s+x[1],0),a=0,b=0,cc=0;
 for(let [t,wt] of W){
  let A=new Array(m).fill(0);
  for(let [h,wh] of W){let x=0;for(let j=0;j<d;j++)if(t[j]<=h[j])x|=1<<j;A[x]+=wh}
  let sup=A.slice();for(let j=0;j<d;j++)for(let x=0;x<m;x++)if(!(x&(1<<j)))sup[x]+=sup[x|1<<j];
  a+=wt*A[F];for(let x=0;x<m;x++)b+=wt*A[x]*sup[F^x];
  for(let j=0;j<d;j++){let k=(1<<j)-1;for(let x=0;x<m;x++){let z=(x&k)|(1<<j);cc+=2**(d-j-1)*wt*A[x]*sup[F^z]}}
 }
 let den=m*m*R**3; let n11=a*m*R,n22=b,n21=2*cc;
 return {c,e,d,R,distinct:W.length,cost:c.reduce((a,b)=>a+b,0)+e+d,build:c.reduce((s,x,j)=>s+x*2**(j+1),0),n11,n22,n21,den,p:n11/den,r:n22/den,q:n21/den}
}
function final(){
 let W=book([9,14,19],20,weights[3]),R=255,m=4,F=7,a=0,b=0;
 for(let [t,wt] of W){
 let A=new Array(8).fill(0);for(let l=0;l<m;l++)for(let [h,wh] of W){let x=0;for(let j=0;j<3;j++){let agr=(l>>Math.max(2-j,0))===0,nagr=(l>>Math.max(1-j,0))!==0;if(agr&&(nagr||t[j]<=h[j])||j===2&&t[2]===0&&(l>>1)===0&&h[1]===14)x|=1<<j;}A[x]+=wh}
 a+=wt*A[F];for(let x=0;x<8;x++)for(let y=0;y<8;y++)if((x|y)===F)b+=wt*A[x]*A[y];
 }return {n1:a*m*R,n2:b,den:m*m*R**3}
}
const first=[middle([4,6,8,8],9,weights[0]),middle([6,7,7,4],9,weights[1])],base=middle([8,8,6],9,weights[2]),end=final();
function exact(U,seq){let a=BigInt(2*(U-1)),b=1n,den=BigInt(U*U);for(let r of [...first,...seq]){a=a*BigInt(r.n11)+b*BigInt(r.n21);b*=BigInt(r.n22);den*=BigInt(r.den)}let n=a*BigInt(end.n1)+b*BigInt(end.n2);den*=BigInt(end.den);return {U,numerator:String(n),denominator:String(den),bits:Math.log2(Number(n))-Math.log2(Number(den))}}
function test(seq,U=16){let a=2*(U-1)/(U*U),b=1/(U*U);for(let r of [...first,...seq]){a=a*r.p+b*r.q;b*=r.r;}return Math.log2((a*end.n1+b*end.n2)/end.den)}
let reference=[];for(let U of [16,32,64])for(let k of [11,12])reference.push({rounds:k+3,...exact(U,Array(k).fill(base))});
let all=[];for(let d of [2,3,4])for(let k=4;k<=10;k++)for(let s of [-2,0,2])for(let z of [-1,0,1]){
 let c=Array(d).fill(k);c[0]+=s;c[d-1]-=s;let e=Math.floor(d*k/2)+z;if(c.some(x=>x<1)||e<1)continue;
 let W=words(c,e);if(W.length<2||W.length>512)continue;
 let x=middle(c,e);if(x.cost>15*d||x.build>250)continue;all.push(x);
}
all.push(base);
const front=all.filter((x,i)=>!all.some((y,j)=>i!==j&&x.d===y.d&&y.cost<=x.cost&&y.build<=x.build&&y.p<=x.p&&y.q<=x.q&&y.r<=x.r&&y.R>=x.R&&(y.cost<x.cost||y.build<x.build||y.p<x.p||y.q<x.q||y.r<x.r||y.R>x.R)));
let best=[],screened=0,feasible=0,ordered=0;
function consider(x,y,n,k){if(n*x.d+k*y.d!==33)return;screened++;let cost=n*x.cost+k*y.cost,build=n*x.build+k*y.build;if(cost>374||build>1152)return;feasible++;
 let a=Array(n).fill(x),b=Array(k).fill(y),inter=[];for(let i=0;i<Math.max(n,k);i++){if(i<n)inter.push(x);if(i<k)inter.push(y)}
 for(let seq of [a.concat(b),b.concat(a),inter]){ordered++;let val=test(seq);let row={x,y,n,k,cost,build,bits:val,rankBits:n*Math.log2(x.R)+k*Math.log2(y.R),seq:seq.map(t=>t===x?0:1)};if(best.length<10||val<best[best.length-1].bits){best.push(row);best.sort((a,b)=>a.bits-b.bits);if(best.length>10)best.pop()}}
}
for(let i=0;i<front.length;i++)for(let j=i;j<front.length;j++)for(let n=0;n<=16;n++){let x=front[i],y=front[j],k=(33-n*x.d)/y.d;if(k>=0&&Number.isInteger(k))consider(x,y,n,k)}
for(let row of best){let seq=row.seq.map(i=>i?row.y:row.x);row.exact=[16,32,64].map(U=>exact(U,seq));row.q1MiddleBits=seq.reduce((s,t)=>s+Math.log2(t.p),0)}
return {reference,first,base,end,profiles:all.length,front:front.length,screened,feasible,ordered,best,scope:"Nonmerging iid q2 only. Build counts weighted edge work, uncharged common overhead. No finite graph, digest mapping or formal security."}
}
console.log(JSON.stringify(experiment(weights),null,2));
