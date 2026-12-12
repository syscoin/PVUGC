const weights = [[5,3,2,2,2,2,3,6,5,3,2,1,1,1,2,3,5,3,2,1,1,1,1,2,3,2,2,1,1,1,1,2,2,1,1,1,1,2,2,2,1,2,2,3,2,2,3,5,2,2,1,1,1,2,2,5,2,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,3,1,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2],[2,2,3,2,2,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,1,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,2,2,2,2,2,2,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,2,2,2,1,1,2,2,1,1,1,2,1,1,2,1,2,2,2,2,2,2,1,1,2,1,2],[5,5,5,5,6,8,7,5,5,5,5,7,9,7,6,4,4,5,5,7,6,6,4,4,4,5,6,6,5,4,4,4,5,5,5,5,4,5,6,5,5,5,6,6,6,7,7],[3,3,3,2,2,2,2,2,1,1,1,1,1,0,4,3,3,3,3,2,2,2,2,2,1,1,1,1,1,3,3,3,3,3,2,2,2,2,2,2,1,1,1,1,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,1,2,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,1,2,2,2,2,2,2,2,2,2,2,1,0,0,1,1,1,1,2,2,2,2,2,2,2,3,0,0,0,0,1,1,1,2,2,2,2,3,3,0,0,0,0,1,1,1,2,2,2,3,3]];
const refs = [{"U":16,"mode":"baseline","rounds":15,"numerator":"7875949870720646774417544820958009372298706977500116101646753114632366587219051622693164615823369246","denominator":"2496362706228576081946268778017766112061244608588150322856960255474443853780654460099748691968000000000000000000000000000000000000000000000","bits":-127.89756933607589,"states":[511,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023]},{"U":32,"mode":"baseline","rounds":15,"numerator":"8737001469853459108214175674378808629923716494660720950987562935216286861848293059687919287873526846","denominator":"9985450824914304327785075112071064448244978434352601291427841021897775415122617840398994767872000000000000000000000000000000000000000000000","bits":-129.74788503162085,"states":[1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023]},{"U":64,"mode":"baseline","rounds":15,"numerator":"11242554979194743652235520965375449672191701984631128682921314183032953471571080767416937238817443166","denominator":"39941803299657217311140300448284257792979913737410405165711364087591101660490471361595979071488000000000000000000000000000000000000000000000","bits":-131.3841252307115,"states":[1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023,1023]}];
function experiment(weights,refs){
 const caps=[[4,6,8,8],[6,7,7,4],[8,8,6],[9,14,19]], sums=[9,9,9,20], R=255, Ds=[4,4,...Array(12).fill(3),2];
 const assert=(v,m)=>{if(!v)throw Error(m)};
 function words(c,e){if(!c.length)return e===0?[[]]:[];let out=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let z of words(c.slice(1),e-x))out.push([x,...z]);return out}
 const books=caps.map((c,i)=>{let w=words(c,sums[i]);assert(w.length===weights[i].length&&weights[i].reduce((a,b)=>a+b,0)===R,"book");return w.map((x,j)=>[x,weights[i][j]]).filter(a=>a[1])});
 function meet(t,h,x,d,last){let z=0;for(let j=0;j<(last?3:d);j++)if(((x>>Math.max(d-j,0))===0&&((x>>Math.max(d-j-1,0))!==0||t[j]<=h[j]))||(last&&j===2&&t[2]===0&&(x>>1)===0&&h[1]===14))z|=1<<j;return z}
 const pop=x=>{let n=0;for(;x;x&=x-1)n++;return n};
 const comp=(q,k)=>k===1?[[q]]:Array.from({length:q+1},(_,a)=>comp(q-a,k-1).map(c=>[a,...c])).flat();
 const enc=c=>c.reduce((a,n,i)=>a+n*8**i,0);
 const poly=(p,l)=>{let out=new Map();for(let [k,v] of p)for(let i=0;i<l.length;i++)if(l[i]){let k2=k+8**i;out.set(k2,(out.get(k2)||0n)+v*BigInt(l[i]))}return out};
 const bitlog=n=>{let s=n.toString(2),k=Math.max(0,s.length-52);return Math.log2(Number(n>>BigInt(k)))+k};
 let checks=0,termsCount=0, transitions=0, result=[];
 // Partition all relative owners backwards using their exact observables.
 function partition(Ws){
  let maps=Array(15), reps=Array(15);
  maps[14]=Array.from({length:Ws[14]},(_,o)=>o===0?0:1);reps[14]=[0,1];
  for(let r=13;r>=0;r--){let m=2**Ds[r],W=Ws[r+1],map=new Map(),a=[],rep=[];
   for(let o=0;o<Ws[r];o++){let group=(o*m)%W===0;let key=JSON.stringify([o===0,group,Array.from({length:m},(_,x)=>maps[r+1][(o*m+x)%W])]);let c=map.get(key);if(c===undefined){c=map.size;map.set(key,c);rep.push(o)}a.push(c)}
   maps[r]=a;reps[r]=rep;
   for(let o=0;o<Ws[r];o++){let v=rep[a[o]];for(let x=0;x<m;x++){assert((o===0)===(v===0)&&((o*m)%W===0)===((v*m)%W===0)&&maps[r+1][(o*m+x)%W]===maps[r+1][(v*m+x)%W],"partition");checks++}}
  }
  return {maps,reps};
 }
 // Each signed term is a product of class-specific linear polynomials.
 // For depth4, q<=6 cannot open all 8 top sibling leaves: enforce top meet.
 function terms(r,Ws,P,book=books[r<2?r:2]){
  let d=Ds[r],m=2**d,W=Ws[r+1],cs=P.reps[r],k=P.reps[r+1].length,RR=book.reduce((a,v)=>a+v[1],0);
  let aggregate=new Map(),large=d===4?1:0;
  const masks=Array.from({length:d},(_,j)=>{let n=2**(d-j-1);return ((1<<n)-1)<<n});
  for(let [t,wt] of book){
   const allowed=Array.from({length:1<<d},(_,lev)=>Array.from({length:m},(_,x)=>book.reduce((a,[v,w])=>a+((meet(t,v,x,d,false)&lev)?0:w),0)));
   for(let T=0;T<256;T+=2){let lev=masks.reduce((a,b,j)=>a|((T&b)?1<<j:0),0),sign=(pop(T)%2?-1:1)*wt;
    for(let extra=0;extra<=large;extra++){
     let ll=lev|(extra?1:0),lins=cs.map(o=>{let row=Array(k).fill(0);for(let x=0;x<m;x++){let child=(o*m+x)%W;if(child<m&&(T>>child&1))continue;row[P.maps[r+1][child]]+=o===0?allowed[ll][x]:RR}return row});
     let key=JSON.stringify(lins);aggregate.set(key,(aggregate.get(key)||0)+sign*(extra?-1:1));
    }
   }
  }
  const result=[...aggregate].filter(a=>a[1]).map(([k,w])=>[JSON.parse(k),w]);termsCount+=result.length;return result;
 }
 function terminal(s,q,book=books[3]){
   let RR=book.reduce((a,v)=>a+v[1],0),out=0n;
   for(let [t,wt] of book)for(let miss=0;miss<8;miss++){
    let cnt=0;for(let [v,w] of book)for(let x=0;x<4;x++)if(!(meet(t,v,x,2,true)&miss))cnt+=w;
    out+=BigInt((pop(miss)%2?-1:1)*wt)*BigInt(cnt)**BigInt(s)*BigInt(4*RR)**BigInt(q-s);
   }return out;
 }
 // Tiny independent checks using explicit labeled disclosures.
 let bruteChecks=0;
 function tinyBrute(r,Ws,P,book,counts){
   let cs=counts.flatMap((n,i)=>Array(n).fill(P.reps[r][i])),m=2**Ds[r],W=Ws[r+1],d=Ds[r],out=new Map();
   for(let [t,wt] of book){function visit(i,E,L,ns,v){if(i===cs.length){let good=true;for(let j=0;j<d;j++){let z=2**(d-j-1),b=((1<<z)-1)<<z;if(!(E>>j&1)&&(L&b)!==b)good=false}if(good&&(counts[0]||L&1)){let k=enc(ns);out.set(k,(out.get(k)||0n)+v)}return}
    let o=cs[i];for(let x=0;x<m;x++)for(let [h,wh] of book){let c=(o*m+x)%W,ns2=ns.slice();ns2[P.maps[r+1][c]]++;visit(i+1,E|(o===0?meet(t,h,x,d,false):0),L|(c<m?1<<c:0),ns2,v*BigInt(wh))}}
    visit(0,0,0,Array(P.reps[r+1].length).fill(0),BigInt(wt));
   }return out;
 }
 function test(Ws,P){
  for(let r of [0,1,2,13]){let d=Ds[r],book=[[Array(d).fill(1),1],[Array.from({length:d},(_,i)=>i%2?2:0),2]],tt=terms(r,Ws,P,book);
   for(let c of comp(2,P.reps[r].length).filter(c=>c[0])){
    let exact=bruteTinyKernel(c,tt),brute=tinyBrute(r,Ws,P,book,c);
    for(let k of new Set([...exact.keys(),...brute.keys()]))assert((exact.get(k)||0n)===(brute.get(k)||0n),"tiny mismatch");
    bruteChecks++;
   }
  }
 }
 function bruteTinyKernel(c,tt){let out=new Map();for(let [ls,w] of tt){let p=new Map([[0,1n]]);for(let i=0;i<c.length;i++)for(let j=0;j<c[i];j++)p=poly(p,ls[i]);for(let [k,v] of p)out.set(k,(out.get(k)||0n)+BigInt(w)*v)}return out}
 const cache=new Map();
 for(let W of [512,256]){
   const Ws=Array(15).fill(W),P=partition(Ws);test(Ws,P);
   let TT=[];
   for(let r=0;r<14;r++){let key=JSON.stringify([Ds[r],r<2?r:2,P.reps[r].map(o=>[o===0,(o*2**Ds[r])%W===0,Array.from({length:2**Ds[r]},(_,x)=>P.maps[r+1][(o*2**Ds[r]+x)%W])]),P.reps[r+1].length]);
    if(!cache.has(key))cache.set(key,terms(r,Ws,P));TT.push(cache.get(key));}
   for(let q=2;q<=4;q++){
    let F=new Map();for(let c of comp(q,2))if(c[0])F.set(enc(c),terminal(c[0],q));
    let den=BigInt(R)*BigInt(4*R)**BigInt(q);
    for(let r=13;r>=0;r--){
     let states=comp(q,P.reps[r].length).filter(c=>c[0]),G=new Map(states.map(c=>[enc(c),0n]));
     for(let [ls,w] of TT[r]){
      const pc=new Map([[0,new Map([[0,1n]])]]);
      function get(c){let key=enc(c);if(!pc.has(key)){let i=c.findIndex(n=>n>0),a=c.slice();a[i]--;pc.set(key,poly(get(a),ls[i]))}return pc.get(key)}
      for(let c of states){let v=0n;for(let [k,n] of get(c)){let f=F.get(k);if(f)v+=n*f;transitions++}let k=enc(c);G.set(k,G.get(k)+BigInt(w)*v)}
     }
     den*=BigInt(R)*BigInt(2**Ds[r]*R)**BigInt(q);
     assert([...G.values()].every(x=>x>=0n&&x<=den),"range");
     F=G;
    }
    for(let U of [8,16,32,64]){
     let sizes=Array(P.reps[0].length).fill(0);for(let o=0;o<U;o++)sizes[P.maps[0][o]]++;
     let p=new Map([[0,1n]]);for(let i=0;i<q;i++)p=poly(p,sizes);
     let n=0n;for(let [k,v] of p)n+=v*(F.get(k)||0n);
     let dd=den*BigInt(U)**BigInt(q);
     result.push({W,U,q,numerator:String(n),denominator:String(dd),log2:bitlog(n)-bitlog(dd)});
    }
   }
 }
 for(let r of refs){let s=result.find(a=>a.W===512&&a.U===r.U&&a.q===2);assert(BigInt(s.numerator)*BigInt(r.denominator)===BigInt(r.numerator)*BigInt(s.denominator),"R54 baseline mismatch")}
 const comparisons=[];for(let q=2;q<=4;q++)for(let U of [16,32,64]){let a=result.find(x=>x.W===512&&x.U===U&&x.q===q),b=result.find(x=>x.W===256&&x.U===U&&x.q===q),c=result.find(x=>x.W===256&&x.U===U/2&&x.q===q);comparisons.push({q,U,widthOnlyBits:b.log2-a.log2,halfWidthAndInitialBits:c.log2-a.log2,ratio:2**(c.log2-a.log2),strictIncrease:BigInt(c.numerator)*BigInt(a.denominator)>BigInt(a.numerator)*BigInt(c.denominator)})}
 return {checks,bruteChecks,termsCount,transitions,referenceCrosschecks:refs.length,results:result,comparisons};
}
console.log(JSON.stringify(experiment(weights,refs),null,2));
