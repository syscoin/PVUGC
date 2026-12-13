function experiment(){
 const W=512, R=12, choices=[];
 // A block of <=4 rounds; s_i raw savings = number of synthesized lanes,
 // the chosen set [0,s_i). A group is enabled iff fewer than b later lane digits are synthesized.
 function block(s,b){
 let total=0,counts=[];
 for(let i=0;i<s.length;i++){let count=0;for(let t=0;t<W;t++){let later=0;for(let j=i+1;j<s.length;j++){let digit=Math.floor(t/8**(3-(j-i)))%8;if(digit<s[j])later++}if(later<b)count++}counts.push(count);total+=count*s[i]}
 return {s,b,total,counts};
 }
 let tests=0;
 for(let len=1;len<=4;len++)for(let k=0;k<4**len;k++){let s=Array.from({length:len},(_,i)=>(k>>(2*i))&3);for(let b=0;b<=len;b++){let z=block(s,b);choices.push(z);tests++}}
 // exact path verification per candidate winner: compute cost over each of all 8^len possible lane sequences.
 function verify(z){let max=0;for(let k=0;k<8**z.s.length;k++){let l=Array.from({length:z.s.length},(_,i)=>Math.floor(k/8**i)%8),p=0;for(let i=0;i<l.length;i++){if(l[i]<z.s[i]&&l.slice(i+1).filter((v,j)=>v<z.s[i+j+1]).length<z.b)p++}max=Math.max(max,p)}return max}
 let best=new Map();for(let z of choices){let key=z.s.length+":"+z.b;if(!best.has(key)||best.get(key).total<z.total)best.set(key,z)}
 const dp=Array.from({length:R+1},()=>Array(13).fill(null));dp[0][0]={total:0,blocks:[]};
 for(let r=0;r<R;r++)for(let b=0;b<=12;b++)if(dp[r][b])for(let z of best.values()){let nr=r+z.s.length,nb=b+z.b;if(nr>R||nb>12)continue;let total=dp[r][b].total+z.total;if(!dp[nr][nb]||total>dp[nr][nb].total)dp[nr][nb]={total,blocks:[...dp[r][b].blocks,z]}}
 let profiles=dp[R].map((x,b)=>({b,...x,maxPath:x.blocks.reduce((t,z)=>t+verify(z),0)}));
 let base=block([3,3,3,3],2);if(base.total*3!==16326)throw Error("baseline count mismatch");
 const T=2n**256n,M=135n*2n**121n;
 // For any deterministic map from four raw oracle answers to eight M-ary values,
 // the max likelihood relative to uniform is at least M^8/T^4.
 let exactNumer=135n**8n,exactDenom=128n**8n;
 return {tests,base,profiles,entropyFourRaw:{Mto8OverTto4Numer:exactNumer.toString(),denom:exactDenom.toString(),lowerRatio:Number(exactNumer)/Number(exactDenom),extraBits:8*Math.log2(135/128),note:"Pigeonhole support/point-mass bound for full joint eight-output law, not a full game impossibility. Four raw cannot produce near-uniform eight-node joint law at current radix. Five raw is not excluded."}};
}
console.log(JSON.stringify(experiment(),null,2));
