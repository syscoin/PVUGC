function experiment(){
const assert=(b,m)=>{if(!b)throw Error(m)};
let checks=0,tailChecks=0,rows=[];
for(let width of [368,512]){
 const q=width===368?19:20;
 const A=[16,16,...Array(12).fill(8)],H=width===368?[6,3,...Array(10).fill(2)]:[4,2,...Array(10).fill(1)];
 // Inductive invariant F <=2: if following two counts <=2,
 // any count >=3 violates adjacent direct-support bound, even with minimum arity 8.
 for(let b=0;b<=2;b++)for(let c=0;c<=2;c++){
  const lower=3*(8-b)+b*(8-c);assert(lower>q,"induction");checks++;
 }
 let min=Infinity,witness=null;
 // A last triple of a contiguous run has f_nextnextnext=0.
 // For 1..2 full groups in each, adjacent/triple inequalities imply required q.
 for(let r=0;r<=A.length-3;r++)for(let a=1;a<=2;a++)for(let b=1;b<=2;b++)for(let c=1;c<=2;c++){
  const sa=a*(A[r]-b),sb=b*(A[r+1]-c),sc=c*A[r+2];
  const m=Math.max(sa+sb,sb+sc,sa+sb+sc-Math.min(sa,sc,H[r]*a*c));
  assert(m>q,"last triple impossible");tailChecks++;
  if(m<min){min=m;witness={r,a,b,c,sa,sb,sc}}
 }
 rows.push({width,q,minimumRequiredByLastTriple:min,witness});
}
return {checks,tailChecks,rows};
}
console.log(JSON.stringify(experiment(),null,2));
