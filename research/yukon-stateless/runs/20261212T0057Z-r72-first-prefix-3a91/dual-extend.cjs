function extend(){
 function words(d,e,c){if(!d)return e===0?[[]]:[];let r=[];for(let x=0;x<=Math.min(e,c);x++)for(const y of words(d-1,e-x,c))r.push([x,...y]);return r}
 const B=words(5,15,7),n=B.length,R=32,D=R*65025,scale=256,old=0.00007643513474322493;
 let I=[],J=[];for(let i=0;i<n;i++)for(let j=0;j<n;j++){let ok=true;for(let k=0;k<4;k++)if(B[j][k]<B[i][k]){ok=false;break}if(ok){I.push(i);J.push(j)}}
 const E=I.length,a=Math.floor(D/(R*n)),b=D%(R*n),diag=(R*n-b)*a*a+b*(a+1)**2;
 function evaluate(m,l){let cap=R*m,deg=new Int32Array(n),total=0;for(let e=0;e<E;e++){let x=l[e];if(x>scale)throw Error("dual infeasible");total+=x;deg[I[e]]+=x;deg[J[e]]+=x}let ix=Array.from({length:n},(_,i)=>i).sort((i,j)=>deg[i]-deg[j]||i-j),left=D,num=0,w=new Int32Array(n);for(let i of ix){let t=Math.min(cap,left);w[i]=t;num+=t*deg[i];left-=t;if(!left)break}let z=m*(num-cap*total);if(left||!Number.isSafeInteger(z))throw Error("invalid");return{z,w}}
 function run(m){let l=new Uint16Array(E).fill(scale),best=-Infinity,bl,bestAt;for(let it=0;it<260;it++){let {z,w}=evaluate(m,l);if(z>best){best=z;bl=l.slice();bestAt=it}let step=Math.max(1,Math.floor(32/Math.sqrt(1+it/5)));for(let e=0;e<E;e++){let v=w[I[e]]+w[J[e]]-R*m;if(v>0)l[e]=Math.min(scale,l[e]+step);else if(v<0)l[e]=Math.max(0,l[e]-step)}}
 if(evaluate(m,bl).z!==best)throw Error("certificate replay");let numerator=diag+Math.max(0,Math.ceil(best/scale)),ratio=numerator/(D*D)/old;return{m,bestAt,best,numerator,denominator:D*D,ratio,bl}}
 let profiles=[];let cert;for(let m=50;m<=60;m++){let r=run(m);if(r.ratio>1)cert=r;let {bl,...p}=r;profiles.push(p)}
 // Packed hex with fixed-width 3 hex digits per lambda; no compression claims.
 const hex=Array.from(cert.bl,x=>x.toString(16).padStart(3,"0")).join("");
 let replay=Uint16Array.from({length:E},(_,e)=>parseInt(hex.slice(3*e,3*e+3),16));if(evaluate(cert.m,replay).z!==cert.best)throw Error("hex replay");let {bl,...c}=cert;return{profiles,certificate:{...c,scale,E,encoding:"3 hex digits per lambda, ordered by target word then source word, lexicographic fixed sum enumeration",hex},scope:"Exact feasible dual lower bound on direct q1; heuristic optimization only"}
}
console.log(JSON.stringify(extend(),null,2));
