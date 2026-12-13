const input=JSON.parse(require('fs').readFileSync(process.argv[2],'utf8'));
function solve(raw,old,ds,ss){
 const P=824,N=600,base=0xffff87,out=0xfffda8;
 function replay(stream,allowPrefix){let mem=new Map(),d=0,s=0,steps=0,offsets=[[0,0]],minGap=Infinity,reads=0;for(let i=0;i<P;i++)mem.set(out-P+i,raw[i]);for(let i=0;i<stream.length;i++)mem.set(base+i,stream[i]);while(d<N){let b=mem.get(base+s++);if(b===undefined)throw Error("source");if(b<128){mem.set(out+d++,b);steps+=7}else{let n=256-b,dist=mem.get(base+s++);if(!dist||(!allowPrefix&&dist>d)||dist>d+P||d+n>N)throw Error("dist");steps+=7+6*n;for(let j=0;j<n;j++){let a=out+d-dist;if(a<out)reads++;let v=mem.get(a);if(v===undefined)throw Error("uninit");mem.set(out+d++,v)}}if(s<stream.length){let gap=base+s-(out+d);minGap=Math.min(minGap,gap);if(gap<0)throw Error("unread overwrite")}offsets.push([d,s])}if(s!==stream.length)throw Error("length");for(let i=0;i<raw.length;i++)if(mem.get(out-P+i)!==raw[i])throw Error("raw mismatch "+i);return {steps,offsets,minGap,reads};}
 const baseline=replay(old,false);if(JSON.stringify(baseline.offsets)!==JSON.stringify(ds.map((v,i)=>[v,ss[i]])))throw Error("Lean offsets mismatch");
 let results=[];for(const prefix of [false,true]){let dp=Array.from({length:N+1},()=>Array(old.length+1).fill(null));dp[0][0]={cost:0};let transitions=0;
 for(let d=0;d<N;d++){let edges=[];if(raw[P+d]<128)edges.push([1,[raw[P+d]],7]);let maxDist=Math.min(255,d+(prefix?P:0));let bestDist=Array(129).fill(0);
 for(let dist=1;dist<=maxDist;dist++){let n=0;while(n<128&&d+n<N&&raw[P+d+n]===raw[P+d+n-dist])n++;for(let k=1;k<=n;k++)if(!bestDist[k])bestDist[k]=dist;}
 for(let k=1;k<=128;k++)if(bestDist[k])edges.push([k,[256-k,bestDist[k]],7+6*k]);
 for(let l=0;l<=old.length;l++){let st=dp[d][l];if(!st)continue;for(let [n,bs,c] of edges){transitions++;let nd=d+n,nl=l+bs.length;if(nl>old.length)continue;if(nd<N&&out+nd>0xffff7f+nl)continue;let cost=st.cost+c,prev=dp[nd][nl];if(!prev||cost<prev.cost)dp[nd][nl]={cost,d,l,bs};}}}
 let l=dp[N].findIndex(x=>x);if(l<0)throw Error("no encoding");let best=l,stream=[],d=N;while(d){let st=dp[d][l];stream.unshift(...st.bs);d=st.d;l=st.l;}let check=replay(stream,prefix);results.push({prefix,transitions,bytes:best,stream,check});}
 return {baseline,results};
}
console.log(JSON.stringify(solve(input.raw,input.old,input.ds,input.ss),null,2));
