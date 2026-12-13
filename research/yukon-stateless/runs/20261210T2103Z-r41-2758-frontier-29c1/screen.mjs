import {readFileSync} from 'node:fs';
function screen(img) {
 const read=(n)=>[...img.match(new RegExp("def "+n+"[^=]*:= \\[([\\s\\S]*?)\\]"))[1].matchAll(/(0x[0-9a-fA-F]+|\d+)#8/g)].map(x=>Number(x[1]));
 const raw=read("roBytes"),packed=read("vfDataQ"),prefix=824,gap=472,n=600,old=packed.slice(288);
 if(raw.length!==1424||old.length!==125)throw Error("source dimensions");
 function replay(stream,allowPrefix=true){
  const mem=new Uint8Array(1424);mem.set(raw.slice(0,prefix));mem.set(stream,prefix+gap);
  let p=0,s=0,l=0,c=0,min=Infinity,offsets=[[0,0]],prefixReads=[],cycles=0;
  while(p<n){if(s>=stream.length||mem[prefix+gap+s]!==stream[s])throw Error("unread byte");let b=mem[prefix+gap+s++];
   if(b<128){if(raw[prefix+p]!==b)throw Error("literal");mem[prefix+p++]=b;l++;cycles+=7;}
   else{if(s>=stream.length||mem[prefix+gap+s]!==stream[s])throw Error("distance byte");let d=mem[prefix+gap+s++],k=256-b;if(d<1||d>p+(allowPrefix?prefix:0)||p+k>n)throw Error("bounds");for(let i=0;i<k;i++){let from=prefix+p-d;if(from<prefix)prefixReads.push(from);let v=mem[from];if(v!==raw[prefix+p])throw Error("copy mismatch");mem[prefix+p++]=v;}c++;cycles+=7+6*k;}
   if(p<n){min=Math.min(min,gap+s-p);if(p>gap+s)throw Error("overwrite");}offsets.push([p,s]);
  }
  if(s!==stream.length||raw.some((v,i)=>mem[i]!==v))throw Error("final bytes");
  return {bytes:s,literals:l,copies:c,tokens:l+c,cycles,splitCycles:6*l+8*c+6*(n-l),minUnreadGap:min,offsets,prefixReads,stream};
 }
 const baseline=replay(old,false);if(baseline.cycles!==3870||baseline.tokens!==96)throw Error("baseline proof mismatch");
 function solve(allowPrefix){
  const cap=125,dp=Array.from({length:n+1},()=>Array(cap+1).fill(null));dp[0][0]={c:0};let transitions=0;
  for(let p=0;p<n;p++){
   let opts=[];if(raw[prefix+p]<128)opts.push({len:1,enc:[raw[prefix+p]],cost:7});
   let best=Array(129).fill(0);for(let d=1;d<=Math.min(255,p+(allowPrefix?prefix:0));d++){let k=0;while(k<128&&p+k<n&&raw[prefix+p+k]===raw[prefix+p+k-d])k++;for(let j=1;j<=k;j++)if(!best[j])best[j]=d;}
   for(let k=1;k<=128;k++)if(best[k])opts.push({len:k,enc:[256-k,best[k]],cost:7+6*k});
   for(let s=0;s<=cap;s++){let a=dp[p][s];if(!a)continue;for(let o of opts){transitions++;let q=p+o.len,t=s+o.enc.length,c=a.c+o.cost;if(t>cap||(q<n&&q>gap+t)||c>3953)continue;let v=dp[q][t];if(!v||v.c>c)dp[q][t]={c,prev:[p,s],enc:o.enc};}}
  }
  let frontier=[];for(let s=0;s<=cap;s++)if(dp[n][s])frontier.push([s,dp[n][s].c]);
  let first=frontier[0];if(!first)throw Error("no path");let p=n,s=first[0],rev=[];while(p){let v=dp[p][s];rev.push(v.enc);[p,s]=v.prev;}
  let result=replay(rev.reverse().flat(),allowPrefix);if(result.cycles!==first[1])throw Error("cycle mismatch");return {allowPrefix,transitions,frontier,result};
 }
 return {baseline,restricted:solve(false),extended:solve(true)};
}
console.log(JSON.stringify(screen(readFileSync(process.argv[2],'utf8')),null,2));
