function experiment(){
 const assert=(x,m)=>{if(!x)throw Error(m)};
 const words=(caps,s)=>caps.length?Array.from({length:Math.min(caps[0],s)+1},(_,i)=>words(caps.slice(1),s-i).map(w=>[i,...w])).flat():s===0?[[]]:[];
 const wt=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7];
 const real={a:8,ws:words([8,8,6],9),wt},small={a:2,ws:[[0],[1]],wt:[1,2]};
 const mass=b=>BigInt(b.wt.reduce((x,y)=>x+y,0));
 assert(real.ws.length===wt.length&&mass(real)===255n,"book");
 const step=(o,d,a,G)=>a*(o%G)+d;
 // G and H are group counts in successive transitions; H >= a.
 function recover(o,z,a,c,G,H){
  if(z<0||z>=c*H)return null;
  let g=o%G, h=Math.floor(z/c), y=((h-a*g)%H+H)%H;
  if(y>=a)return null;
  return [a*g+y,y,z%c];
 }
 function infer(D,K,a,G,W){
  const n=new Set(D);
  for(let g=0;g<G;g++){
   let full=true;for(let y=0;y<a;y++)if(!K.has(a*g+y)){full=false;break}
   if(full)for(let o=g;o<W;o+=G)n.add(o);
  }return n;
 }
 function wordmask(t,h,x,y,L){
  let p=x===y?L:L-1-Math.floor(Math.log2(x^y)),m=0;
  for(let d=0;d<t.length;d++)if((d<p&&t[d]<=h[d])||(d===p&&p<L))m|=1<<d;
  return m;
 }
 function stage(b,G,t,x,i,inc,digits,knownChildren){
  const L=Math.log2(b.a),F=(1<<L)-1,g=t%G;
  if(!inc.includes(t)&&!Array.from({length:b.a},(_,y)=>knownChildren.has(b.a*g+y)).every(Boolean))return 0n;
  if(!knownChildren.has(b.a*g+x))return 0n;
  let k=0;
  for(let d=0;d<L;d++){
   let s=1<<(L-d-1),lo=((x>>(L-d-1))^1)*s;
   if(Array.from({length:s},(_,y)=>knownChildren.has(b.a*g+lo+y)).every(Boolean))k|=1<<d;
  }
  let p=Array(1<<L).fill(0n);p[k]=1n;
  for(let j=0;j<inc.length;j++){
   let h=Array(1<<L).fill(0n);
   for(let u=0;u<b.ws.length;u++)h[inc[j]===t?wordmask(b.ws[i],b.ws[u],x,digits[j],L):0]+=BigInt(b.wt[u]);
   let n=Array(1<<L).fill(0n);
   for(let s=0;s<=F;s++)for(let v=0;v<=F;v++)n[s|v]+=p[s]*h[v];
   p=n;
  }return p[F];
 }
 // Return integer weight of two local predicates for one fixed endpoint vector.
 // SuffixKnown is exact known set at second outgoing layer, supplied by caller.
 // Omitting it means only direct outgoing owners are available (truncated closure).
 function kernel(b,k,G,H,t,x,i,j,l,inc,out,SuffixKnown){
  let r=inc.map((o,h)=>recover(o,out[h],b.a,k.a,G,H));
  if(r.some(v=>v===null))return 0n;
  let mid=r.map(v=>v[0]),y=r.map(v=>v[1]),z=r.map(v=>v[2]);
  let K2=SuffixKnown??new Set(out);
  assert(out.every(v=>K2.has(v)),"suffix missing direct");
  let K1=infer(mid,K2,k.a,H,b.a*G);
  let t1=step(t,x,b.a,G);
  return stage(b,G,t,x,i,inc,y,K1)*stage(k,H,t1,j,l,mid,z,K2);
 }
 // Independent literal per-word enumeration, same symbolic predicates, no OR DP.
 function literal(b,G,t,x,i,inc,digits,K){
  const L=Math.log2(b.a),g=t%G;
  if(!inc.includes(t)&&!Array.from({length:b.a},(_,y)=>K.has(b.a*g+y)).every(Boolean))return 0n;
  if(!K.has(b.a*g+x))return 0n;
  let ans=0n;
  function go(j,hs,w){
   if(j===inc.length){
    for(let d=0;d<L;d++){
     let s=1<<(L-d-1),lo=((x>>(L-d-1))^1)*s;
     if(Array.from({length:s},(_,y)=>K.has(b.a*g+lo+y)).every(Boolean))continue;
     let ok=false;
     for(let h=0;h<inc.length;h++)if(inc[h]===t){
      let y=digits[h],p=0;while(p<L&&((x>>(L-p-1))&1)===((y>>(L-p-1))&1))p++;
      if((d<p&&b.ws[i][d]<=hs[h][d])||(d===p&&p<L))ok=true;
     }
     if(!ok)return;
    }ans+=w;return;
   }
   for(let h=0;h<b.ws.length;h++)go(j+1,[...hs,b.ws[h]],w*BigInt(b.wt[h]));
  }go(0,[],1n);return ans;
 }
 let bridgeChecks=0, invalidChecks=0, geometry=[];
 for(let U of [16,32,64])for(let width of [368,512]){
  let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)];
  for(let r=0;r<A.length-1;r++){
   let a=A[r],c=A[r+1],G=W[r+1]/a,H=W[r+2]/c;
   assert(H>=a,"geometry");
   for(let o=0;o<W[r];o++){
    let seen=new Set();
    for(let y=0;y<a;y++)for(let z=0;z<c;z++){
     let v=step(o,y,a,G),out=step(v,z,c,H);
     assert(!seen.has(out),"not injective");seen.add(out);
     let f=recover(o,out,a,c,G,H);assert(f[0]===v&&f[1]===y&&f[2]===z,"recover");bridgeChecks++;
    }
    // one invalid endpoint per owner where possible
    for(let z=0;z<c*H;z++)if(!seen.has(z)){assert(recover(o,z,a,c,G,H)===null,"invalid");invalidChecks++;break}
   }
   geometry.push({U,width,r,a,c,G,H});
  }
 }
 let tiny=0, nonzero=0, endpointMass=0n;
 for(let q=1;q<=3;q++)for(let bits=0;bits<(1<<q);bits++){
  let inc=Array.from({length:q},(_,h)=>(bits>>h)&1);
  for(let code=0;code<4**q;code++){
   let d=Array.from({length:q},(_,h)=>Math.floor(code/4**h)%4),y=d.map(v=>v>>1),z=d.map(v=>v&1);
   let mid=inc.map((o,h)=>step(o,y[h],2,2)),out=mid.map((o,h)=>step(o,z[h],2,2));
   let K2=new Set(out),K1=infer(mid,K2,2,2,4);
   for(let t=0;t<2;t++)for(let x=0;x<2;x++)for(let j=0;j<2;j++)for(let i=0;i<2;i++)for(let l=0;l<2;l++){
    let n=kernel(small,small,2,2,t,x,i,j,l,inc,out);
    let a=literal(small,2,t,x,i,inc,y,K1),b=literal(small,2,step(t,x,2,2),j,l,mid,z,K2);
    assert(n===a*b,"tiny literal");tiny++;if(n)nonzero++;endpointMass+=n;
   }
  }
 }
 // A forced q=15 geometry: 7 direct target-block leaves excluding v=0;
 // 8 other-block paths at child H, whose next digits cover the entire v group.
 // Target t=0 is not directly disclosed; choose same-residue incoming G instead.
 let witnesses=[];
 for(let H of [46,64])for(let G of [46,64]){
  let v=0,t=0,x=0;
  let inc=[...Array(7).fill(G),...Array(8).fill(Math.floor(H/8))];
  let y=[1,2,3,4,5,6,7,...Array(8).fill(H%8)],z=[...Array(7).fill(0),0,1,2,3,4,5,6,7];
  let mid=inc.map((o,h)=>step(o,y[h],8,G)),out=mid.map((o,h)=>step(o,z[h],8,H));
  let K2=new Set(out),K1=infer(mid,K2,8,H,8*G);
  assert(!mid.includes(v)&&!inc.includes(t)&&K1.has(v),"forced inference");
  let n=kernel(real,real,G,H,t,x,23,0,0,inc,out);
  let den=mass(real)**30n;assert(n===den,"forced full coverage");
  // no inferred children: first direct owner gate fails
  assert(stage(real,G,t,x,23,inc,y,new Set(mid))===0n,"direct failure");
  witnesses.push({G,H,q:15,incoming:inc,outgoing:out,conditionalJointNumerator:String(n),denominator:String(den),directFirst:0});
 }
 return {scope:"Exact two-stage symbolic middle-word coverage kernel conditional on labelled incoming/outgoing owner vectors and supplied known suffix set; independent fresh digits and words, no adaptive security claim. Default suffix is direct only, not complete closure.",bridgeChecks,invalidChecks,geometry,tiny,nonzero,endpointMass:String(endpointMass),witnesses};
}
console.log(JSON.stringify(experiment(),null,2));
