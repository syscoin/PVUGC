const weights = [[5,3,2,2,2,2,3,6,5,3,2,1,1,1,2,3,5,3,2,1,1,1,1,2,3,2,2,1,1,1,1,2,2,1,1,1,1,2,2,2,1,2,2,3,2,2,3,5,2,2,1,1,1,2,2,5,2,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,3,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2],[2,2,3,2,2,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,1,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,2,2,2,2,2,2,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,2,2,2,1,1,2,2,1,1,1,2,1,1,2,1,2,2,2,2,2,2,1,1,2,1,2],[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7],[3,3,3,2,2,2,2,2,1,1,1,1,1,0,4,3,3,3,3,2,2,2,2,2,1,1,1,1,1,3,3,3,3,3,2,2,2,2,2,2,1,1,1,1,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,1,2,2,2,2,2,2,2,2,2,2,1,0,0,1,1,1,1,2,2,2,2,2,2,2,3,0,0,0,0,1,1,1,2,2,2,2,3,3,0,0,0,0,1,1,1,2,2,2,3,3]];
function screen(weights){
 const caps=[[4,6,8,8],[6,7,7,4],[8,8,6],[9,14,19]],E=[9,9,9,20],D=[4,4,3,2];
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let z of words(c.slice(1),e-x))a.push([x,...z]);return a}
 function book(i){let w=words(caps[i],E[i]);if(w.length!==weights[i].length||weights[i].reduce((a,b)=>a+b,0)!==255)throw Error("book mismatch");return w.map((x,j)=>[x,weights[i][j]]).filter(x=>x[1])}
 // Counts by missing-edge mask. All three words drawn independently from 255 ranks.
 function table(i){let d=D[i],m=1<<d,k=i===3?3:d,F=(1<<k)-1,W=book(i),size=m+1, tab=new Array(size*size);
 function mask(t,h,l){if(l===m)return 0;let z=0;for(let j=0;j<k;j++){let agr=(l>>Math.max(d-j,0))===0,nagr=(l>>Math.max(d-j-1,0))!==0;if(agr&&(nagr||t[j]<=h[j])||i===3&&j===2&&t[2]===0&&(l>>1)===0&&h[1]===caps[i][1])z|=1<<j}return z}
 for(let a=0;a<=m;a++)for(let b=a;b<=m;b++){let z=new Array(F+1).fill(0);
 for(let [t,wt] of W){let A=new Array(F+1).fill(0),B=A.slice();for(let [h,wh] of W){A[mask(t,h,a)]+=wh;B[mask(t,h,b)]+=wh}for(let x=0;x<=F;x++)if(A[x])for(let y=0;y<=F;y++)if(B[y])z[x|y]+=wt*A[x]*B[y]}
 let q=new Array(F+1).fill(0);for(let need=0;need<=F;need++)for(let x=0;x<=F;x++)if((x&need)===need)q[need]+=z[x];tab[a*size+b]=q;tab[b*size+a]=q;}
 // Independently direct enumerate all unique word triples for a few selected cases.
 let checks=0;for(let [a,b,need] of [[0,0,F],[1,m,F],[0,1,F],[m,m,0]]){let v=0;for(let [t,wt] of W)for(let [h,wh] of W)for(let [g,wg] of W)if(((mask(t,h,a)|mask(t,g,b))&need)===need)v+=wt*wh*wg;if(v!==tab[a*size+b][need])throw Error("local enumeration mismatch");checks++}
 return {d,m,k,F,tab,checks};}
 const T=caps.map((_,i)=>table(i));
 // A relative owner is XOR of its bits with target's bits. child is a linear map
 // with 3 or 4 fresh bits, so normalize target leaf to zero.
 function child(r,o,l,mode){let d=r<2?4:3;if(r<2)return ((o<<d)|l)&511;
 let rot=mode==="baseline"?0:mode==="retain"?3:mode==="rot1"?1:mode==="rot2"?2:mode==="alternating"?(r%2?3:0):mode==="rot4"?4:mode==="rot5"?5:0;
 let v=((o<<rot)|(o>>(9-rot)))&511;
 return ((v<<d)|l)&511;}
 function calc(U,mode,rounds){let den=BigInt(U*U),dp=new Map();for(let a=0;a<U;a++)for(let b=0;b<U;b++)if(a===0||b===0)dp.set(a*512+b,1n);let states=[];
 for(let r=0;r<rounds;r++){let i=r<2?r:r===rounds-1?3:2,{d,m,F,tab}=T[i],last=r===rounds-1,nd=new Map();let total=0n;den*=BigInt(m*m*255**3);
 for(let [key,p] of dp){let a=key>>9,b=key&511;
 for(let x=0;x<m;x++)for(let y=0;y<m;y++){let cx=last?0:child(r,a,x,mode),cy=last?0:child(r,b,y,mode);if(!last&&cx&&cy)continue;let known=0;
 if(!last){ // sibling at deepest level has 1 leaf, previous has 2; larger sets impossible with q=2.
 if(cx===1||cy===1)known|=1<<(d-1);if((cx===2&&cy===3)||(cx===3&&cy===2))known|=1<<(d-2);}
 let w=tab[(a===0?x:m)*(m+1)+(b===0?y:m)][F^known];if(!w)continue;
 let z=p*BigInt(w);if(last)total+=z;else{let key2=cx*512+cy;nd.set(key2,(nd.get(key2)||0n)+z)}
 }}
 if(last){return {U,mode,rounds,numerator:total.toString(),denominator:den.toString(),bits:Math.log2(Number(total))-Math.log2(Number(den)),states};}
 dp=nd;states.push(dp.size);
 }}
 let results=[];for(let U of [16,32,64])for(let mode of ["baseline","retain","rot1","rot2","alternating","rot4","rot5"])for(let rounds of [15,14])results.push(calc(U,mode,rounds));
 return {local_checks:T.reduce((a,t)=>a+t.checks,0),results};
}
console.log(JSON.stringify(screen(weights),null,2));
