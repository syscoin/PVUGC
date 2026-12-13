function screen(){
const profiles=[];let scanned=0;
function parts(n,lo=1){if(!n)return [[]];let a=[];for(let i=lo;i<=n;i++)for(let p of parts(n-i,i))a.push([i,...p]);return a}
function wordsCount(caps){let v=[1];for(let c of caps){let a=Array(v.length+c).fill(0);for(let i=0;i<v.length;i++)for(let j=0;j<=c;j++)a[i+j]+=v[i];v=a}return v}
for(let coords of [4,5,6]){
const tops=parts(coords).filter(x=>Math.max(...x)<=3).map(x=>({arity:x.map(y=>y+1),merges:x.reduce((a,y)=>a+(y===3?2:1),0),routes:x.reduce((a,y)=>a*(y+1),1)}));
for(let t of tops){
let best=null,bestRank=null,eligible=0;
function rec(caps,min,sum){if(caps.length===coords){let v=wordsCount(caps);for(let d=0;d<v.length&&sum+d+t.merges<=55;d++){scanned++;let n=v[d], capacity=n*t.routes;if(!best||capacity>best.capacity)best={caps:caps.slice(),d,n,capacity,cost:sum+d+t.merges};if(n>=2209)eligible++;if(n>=2209&&(!bestRank||capacity>bestRank.capacity))bestRank={caps:caps.slice(),d,n,capacity,cost:sum+d+t.merges}}return}
for(let c=min;c<=Math.floor((55-t.merges-sum)/(coords-caps.length));c++)rec([...caps,c],c,sum+c)}
rec([],0,0);profiles.push({coords,...t,best,bestRank,eligible})}
}
return {scanned,profiles};
}
console.log(JSON.stringify(screen(),null,2));
