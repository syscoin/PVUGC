function dualScreen(){
 function words(d,e,c){if(!d)return e===0?[[]]:[];let r=[];for(let x=0;x<=Math.min(e,c);x++)for(const y of words(d-1,e-x,c))r.push([x,...y]);return r}
 const B=words(5,15,7),n=B.length,R=32,D=R*65025,scale=256,old=0.00007643513474322493;
 let I=[],J=[];for(let i=0;i<n;i++)for(let j=0;j<n;j++){let ok=true;for(let k=0;k<4;k++)if(B[j][k]<B[i][k]){ok=false;break}if(ok){I.push(i);J.push(j)}}
 const E=I.length,a=Math.floor(D/(R*n)),b=D%(R*n),diag=(R*n-b)*a*a+b*(a+1)**2;
 function run(m,rounds){const cap=R*m,l=new Uint16Array(E).fill(scale),deg=new Int32Array(n),w=new Int32Array(n),ix=Array.from({length:n},(_,i)=>i);let best=-Infinity,bestAt=-1,initial=0,improvements=[];
 for(let it=0;it<rounds;it++){deg.fill(0);let total=0;for(let e=0;e<E;e++){let x=l[e];total+=x;deg[I[e]]+=x;deg[J[e]]+=x}
 ix.sort((i,j)=>deg[i]-deg[j]||i-j);let left=D,num=0;w.fill(0);for(let i of ix){let t=Math.min(cap,left);w[i]=t;num+=t*deg[i];left-=t;if(!left)break}if(left)throw Error("capacity");
 let z=m*(num-cap*total);if(!Number.isSafeInteger(z))throw Error("integer");if(it===0)initial=z;if(z>best){best=z;bestAt=it;improvements.push([it,z])}
 let step=Math.max(1,Math.floor(32/Math.sqrt(1+it/5)));for(let e=0;e<E;e++){let v=w[I[e]]+w[J[e]]-cap;if(v>0)l[e]=Math.min(scale,l[e]+step);else if(v<0)l[e]=Math.max(0,l[e]-step)}
 }
 let numerator=diag+Math.max(0,Math.ceil(best/scale));return{m,rounds,initial,scale,best,bestAt,diag,numerator,denominator:D*D,ratio:numerator/(D*D)/old,improvements}}
 let profiles=[];for(let m=39;m<=50;m++)profiles.push(run(m,260));return {scope:"Arbitrary joint route weights; conditional q1 only. Dual feasible integer edge multipliers on per-edge nonnegative Fréchet product lower bounds. Optimizer not certified optimal, every reported bound exact.",E,n,profiles}
}
console.log(JSON.stringify(dualScreen(),null,2));
