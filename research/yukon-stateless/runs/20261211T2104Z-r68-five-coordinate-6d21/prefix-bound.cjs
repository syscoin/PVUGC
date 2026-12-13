function lowerBound(){
let qualifies=[],seen=0;
function caps(d,min,remain,p){if(!d){let s=p.reduce((a,b)=>a+b,0),a=[1];for(let k of p){let b=Array(a.length+k).fill(0);for(let i=0;i<a.length;i++)for(let j=0;j<=k;j++)b[i+j]+=a[i];a=b}for(let e=0;e<a.length&&s+e+5<=55;e++){seen++;if(a[e]>=2209)qualifies.push({caps:p,sum:e,count:a[e]})}return}for(let x=min;x*d<=remain;x++)caps(d-1,x,remain-x,[...p,x])}
caps(5,0,50,[]);
function words(c,e){if(!c.length)return e===0?[[]]:[];let o=[];for(let i=0;i<=Math.min(c[0],e);i++)for(let w of words(c.slice(1),e-i))o.push([i,...w]);return o}
let checks=0,results=[];
for(let p of qualifies){let b=words(p.caps,p.sum);let D=Array(b.length).fill(0),E=0;for(let i=0;i<b.length;i++)for(let j=0;j<b.length;j++){checks++;if(b[i].slice(0,4).every((v,k)=>v<=b[j][k])){E++;D[i]++;D[j]++}}let remove=b.length-2209;let bound=E-D.sort((a,b)=>b-a).slice(0,remove).reduce((a,b)=>a+b,0);let minWt=Math.floor(65025/b.length);let num=BigInt(minWt*minWt)*BigInt(bound+2209),den=32n*65025n**2n;results.push({...p,edges:E,remove,maxDegreeSum:E-bound,remainingEdgesLower:bound,minWt,lower:{n:num.toString(),d:den.toString()},relativeToOld:Number(num)/Number(den)/(20683962/270608040000)})}
return {seen,checks,qualifies,results}}
console.log(JSON.stringify(lowerBound(),null,2));
