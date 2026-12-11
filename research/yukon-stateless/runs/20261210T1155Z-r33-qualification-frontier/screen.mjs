function screen(img){
 const get=n=>[...img.match(new RegExp("def "+n+"[^=]*:= \\[([\\s\\S]*?)\\]"))[1].matchAll(/(0x[0-9a-fA-F]+|\d+)#8/g)].map(x=>Number(x[1]));
 const raw=get("roBytes"),data=get("vfDataQ"),prefix=824,N=600,gap=479,cap=121;
 const need=(b,m)=>{if(!b)throw Error(m)};
 need(raw.length===1424&&data.length===376,"dimensions");
 function replay(stream,allowPrefix){
  const mem=new Uint8Array(1424);mem.set(raw.slice(0,prefix));mem.set(stream,prefix+gap);
  let p=0,s=0,c=0,l=0,min=Infinity,back=0,offsets=[[0,0]];
  while(p<N){
   need(s<stream.length&&mem[prefix+gap+s]===stream[s],"input");
   const b=mem[prefix+gap+s++];
   if(b<128){mem[prefix+p++]=b;l++}
   else {need(s<stream.length&&mem[prefix+gap+s]===stream[s],"dist");const d=mem[prefix+gap+s++],n=256-b;need(d>=1&&d<=p+(allowPrefix?prefix:0)&&p+n<=N,"copy");if(d>p)back++;for(let i=0;i<n;i++){mem[prefix+p]=mem[prefix+p-d];p++}c++}
   if(p<N){need(p<=gap+s,"unread overlap");min=Math.min(min,gap+s-p)}
   offsets.push([p,s]);
  }
  need(s===stream.length&&raw.every((v,i)=>mem[i]===v),"end");
  return {bytes:s,literals:l,copies:c,tokens:c+l,splitSteps:3600+8*c,unsplitSteps:3600+l+7*c,minUnreadGap:min,prefixCopies:back,offsets};
 }
 function dp(allowPrefix){
  const edges=Array.from({length:N},(_,p)=>{
   const byLen=new Int16Array(129);for(let d=1;d<=Math.min(255,p+(allowPrefix?prefix:0));d++){let k=0;while(k<128&&p+k<N&&raw[prefix+p+k]===raw[prefix+p+k-d])k++;for(let n=1;n<=k;n++)if(!byLen[n])byLen[n]=d}
   let e=[];if(raw[prefix+p]<128)e.push([1,1,raw[prefix+p],0]);for(let n=1;n<=128;n++)if(byLen[n])e.push([n,2,256-n,byLen[n]]);return e;
  });
  const dp=Array.from({length:N+1},()=>new Int16Array(cap+1).fill(32767)),prev=Array.from({length:N+1},()=>Array(cap+1));dp[0][0]=0;let states=0,transitions=0;
  for(let p=0;p<N;p++)for(let s=0;s<=cap;s++)if(dp[p][s]!==32767){states++;for(const [n,b,x,d] of edges[p]){let q=p+n,t=s+b;if(t>cap||(q<N&&q>gap+t))continue;transitions++;const c=dp[p][s]+(b===2?1:0);if(c<dp[q][t]){dp[q][t]=c;prev[q][t]=[p,s,x,d,b]}}}
  const scores=[];for(let s=0;s<=cap;s++)if(dp[N][s]!==32767)scores.push({bytes:s,copies:dp[N][s],splitSteps:3600+8*dp[N][s],unsplitSteps:3600+s+5*dp[N][s]});
  const streamFor=s=>{let p=N,a=[];while(p){let [q,t,x,d,b]=prev[p][s];a.push(b===1?[x]:[x,d]);p=q;s=t}return a.reverse().flat()};
  const first=scores[0];need(first,"no path");const stream=streamFor(first.bytes);return {states,transitions,frontier:scores,stream,replay:replay(stream,allowPrefix)};
 }
 return {baseline:replay(data.slice(255),false),tailOnly:dp(false),prefixDictionary:dp(true),scope:"exact token DP and in-place byte replay, not machine or Lean proof"};
}
import fs from 'node:fs';
console.log(JSON.stringify(screen(fs.readFileSync(process.argv[2],'utf8')),null,2));
