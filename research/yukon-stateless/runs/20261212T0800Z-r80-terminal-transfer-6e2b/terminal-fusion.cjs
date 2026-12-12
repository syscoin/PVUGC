// R80 terminal fusion capacity screen; q1 conditional only for d=9.
function screen(src){
 const build=(caps,s,name)=>{let a=[];function rec(v,n){if(v.length===caps.length){if(!n)a.push(v);return}for(let x=0;x<=Math.min(n,caps[v.length]);x++)rec([...v,x],n-x)}rec([],s);let w=JSON.parse(src.match(new RegExp("def "+name+" : List Nat := (\\[[^\\]]+\\])"))[1]);if(a.length!==w.length||w.reduce((x,y)=>x+y,0)!==255)throw Error("book");return a.map((v,j)=>[v,w[j]]).filter(x=>x[1])};
 const mid=build([8,8,6],9,"wtM"), last=build([9,12,19],19,"wt14");
 let term=0;for(const [t,w] of last)for(const [b,z] of last)for(let x=0;x<4;x++){let ok=true;for(let j=0;j<3;j++){let ag=(x>>Math.max(0,2-j))===0,sub=(x>>Math.max(0,1-j))===0;if(!((ag&&(!sub||t[j]<=b[j]))||(j===2&&t[2]===0&&(x>>1)===0&&b[1]===12)))ok=false}if(ok)term+=w*z}
 let eq=mid.reduce((s,[_,w])=>s+w*w,0);const oldQ1=(eq/(255**2*8))**3*term/(255**2*4);
 let profiles=0,out=[];
 // 3 middle + terminal: 12 fields, 11 route bits. Fused d=9 => 10 fields, d=10 => 11.
 // d=10 exceeds width9, q1 equality argument no longer automatically applies: screen capacity only.
 for(const d of [9,10]){
 const fields=d+1,removed=12-fields,S=2757-16*removed,refund=2261-Math.floor(4121*S/5024),costMax=3*34+62-refund,slots=255n**4n*2n**BigInt(11-d);
 let best={};
 for(let lo=0;lo<=14;lo++)for(let hiCount=0;hiCount<d;hiCount++)for(let g=0;g<=24;g++){
  let c=Array.from({length:d},(_,j)=>j<d-hiCount?lo:lo+1).concat(g),sum=c.reduce((a,b)=>a+b,0);
  if(sum+fields>costMax)continue;
  let poly=[1n];for(let cap of c){let a=Array(poly.length+cap).fill(0n);for(let i=0;i<poly.length;i++)for(let j=0;j<=cap;j++)a[i+j]+=poly[i];poly=a}
  for(let s=0;s<poly.length;s++){let cost=sum+s+fields;if(cost>costMax)break;profiles++;let N=poly[s];if(N<1n)continue;
   let distinctFloor=BigInt(mid.length**3*last.length)*2n**BigInt(11-d);if(N<distinctFloor)continue;
   let cap=(slots+N-1n)/N,mass=Number(cap)/Number(slots);
   let q1Upper=d===9?mass/2**d:null;
   let v={d,c,s,S,cost,costMax,N:String(N),rankSlots:String(slots),maxMultiplicity:String(cap),q1RatioUpper:q1Upper===null?null:q1Upper/oldQ1,distinctFloor:String(distinctFloor)};
   let key=String(cost);if(!best[key]||BigInt(best[key].N)<N)best[key]=v;
  }
 }
 out.push({d,profiles:Object.values(best).sort((a,b)=>a.cost-b.cost),best:Object.values(best).sort((a,b)=>Number(BigInt(b.N)-BigInt(a.N)))[0]});
 }
 return {profiles,oldQ1,oldMiddleEqual:eq,oldTerminalQ1Numerator:term,oldTerminalQ1Denominator:255**2*4,oldTerminalPositiveWords:last.length,results:out};
}
const fs=require('fs');console.log(JSON.stringify(screen(fs.readFileSync(process.argv[2],'utf8')),null,2));
