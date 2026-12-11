const weights = [5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7];
function screen(weights){
 let W=[];for(let x=0;x<=8;x++)for(let y=0;y<=8;y++){let z=9-x-y;if(z>=0&&z<=6)W.push([x,y,z])}
 let slots=[];weights.forEach((w,i)=>{for(let j=0;j<w;j++)slots.push(i)});if(slots.length!==255||W.length!==weights.length)throw Error("book mismatch");
 let masks=W.map(t=>W.map(h=>t.reduce((s,x,j)=>s+(x<=h[j]?1<<j:0),0)));
 let seed=571109;function rand(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed}
 function shuffled(x){x=x.slice();for(let j=x.length-1;j>0;j--){let a=rand()%(j+1);[x[a],x[j]]=[x[j],x[a]]}return x}
 function part(k,type){let L=255/k,s=slots.slice();if(type==="shuffle")s=shuffled(s);else if(type==="x")s.sort((a,b)=>W[a][0]-W[b][0]||W[a][1]-W[b][1]);else if(type==="y")s.sort((a,b)=>W[a][1]-W[b][1]||W[a][2]-W[b][2]);else if(type==="z")s.sort((a,b)=>W[a][2]-W[b][2]||W[a][0]-W[b][0]);let out=Array.from({length:k},()=>Array(W.length).fill(0));s.forEach((v,i)=>out[type==="stripe"?i%k:Math.floor(i/L)][v]++);return out}
 function kernel(P){
 let k=P.length,L=255/k,p=Array(k*k).fill(0),r=Array(k**3).fill(0),q=Array(k**3).fill(0);
 for(let t=0;t<W.length;t++){
 let A=P.map(row=>{let a=Array(8).fill(0);row.forEach((w,h)=>a[masks[t][h]]+=w);return a});let sup=A.map(a=>a.map((_,x)=>a.reduce((s,v,y)=>s+((x&y)===x?v:0),0)));
 for(let a=0;a<k;a++)for(let b=0;b<k;b++){
 let R=0,Q=0;for(let x=0;x<8;x++){R+=A[a][x]*sup[b][7^x];for(let j=0;j<3;j++)Q+=2**(2-j)*A[a][x]*sup[b][7^((x&((1<<j)-1))|(1<<j))]}
 for(let c=0;c<k;c++){let i=(c*k+a)*k+b;r[i]+=P[c][t]*R;q[i]+=P[c][t]*Q}
 }
 for(let c=0;c<k;c++)for(let a=0;a<k;a++)p[c*k+a]+=P[c][t]*A[a][7]
 }return {k,L,p,r,q,dp:8*L**2,dr:64*L**3}
 }
 function block(A,B,perm){
 let {k}=A;let pn=0n,rn=0n,qn=0n;const P=BigInt(A.dp),D=BigInt(A.dr);
 for(let c=0;c<k;c++)for(let a=0;a<k;a++){pn+=BigInt(A.p[c*k+a])*BigInt(B.p[perm[c]*k+perm[a]]);
 for(let b=0;b<k;b++){let i=(c*k+a)*k+b,j=(perm[c]*k+perm[a])*k+perm[b];rn+=BigInt(A.r[i])*BigInt(B.r[j]);qn+=BigInt(A.q[i])*BigInt(B.p[perm[c]*k+perm[b]])*D+BigInt(A.r[i])*BigInt(B.q[j])*P;}}
 let pd=P*P*BigInt(k*k),rd=D*D*BigInt(k**3),qd=D*D*P*BigInt(k**3);qn*=2n;
 return {pn:String(pn),pd:String(pd),rn:String(rn),rd:String(rd),qn:String(qn),qd:String(qd),p:Number(pn)/Number(pd),r:Number(rn)/Number(rd),q:Number(qn)/Number(qd)}
 }
 let K=kernel(part(1,"x")),old={p:K.p[0]/K.dp,r:K.r[0]/K.dr,q:2*K.q[0]/K.dr},ref=block(K,K,[0]);
 if(Math.abs(old.p-0.002773933102652826)>1e-15||Math.abs(old.r-0.0037085217978002427)>1e-15||Math.abs(old.q-0.06862658969777838)>1e-15)throw Error("reference");
 if(Math.abs(ref.p-old.p**2)>1e-15||Math.abs(ref.r-old.r**2)>1e-15||Math.abs(ref.q-old.q*(old.p+old.r))>1e-15)throw Error("composition");
 function total(seq,U=16){let a=2*(U-1)/(U*U),b=1/(U*U);for(let v of [{p:2109360/4244832000,r:2308151/4244832000,q:59516542/4244832000},{p:1807440/4244832000,r:2460069/4244832000,q:74996546/4244832000},...seq]){a=a*v.p+b*v.q;b*=v.r}return Math.log2((a*563040+b*20957534)/265302000)}
 let results=[],n=0;for(let k of [3,5,15,17]){
 let parts=["x","y","z","stripe","shuffle","shuffle","shuffle","shuffle"].map(type=>({type,P:part(k,type)}));let kernels=parts.map(x=>kernel(x.P));
 for(let i=0;i<parts.length;i++)for(let j=0;j<parts.length;j++)for(let rep=0;rep<8;rep++){
 let perm=Array.from({length:k},(_,x)=>x);if(rep===1)perm.reverse();else if(rep>1)perm=shuffled(perm);let v=block(kernels[i],kernels[j],perm);let bits=total([...Array(5).fill(v),old]);n++;results.push({k,i,j,rep,perm,bits,rankLoss:5*Math.log2(k),...v})
 }
 }
 results.sort((a,b)=>a.bits-b.bits);let best=results.slice(0,12).map(x=>({...x,gainVsDeleted:total(Array(11).fill(old))-x.bits}));let byK=[3,5,15,17].map(k=>results.find(x=>x.k===k));return {seedStart:571109,seedEnd:seed,profiles:n,old,ref,reference14:total(Array(11).fill(old)),reference15:total(Array(12).fill(old)),best,byK,scope:"Exact integer block counts for iid class-correlated rank slots, independent leaves, ideal nonmerging owner paths. Numeric ranking, not adaptive SUF. Rank entropy loss uncharged; no new digest map."}
}
console.log(JSON.stringify(screen(weights),null,2));
