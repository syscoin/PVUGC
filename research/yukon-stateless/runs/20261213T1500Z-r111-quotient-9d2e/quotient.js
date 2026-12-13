function experiment(){
 const assert=(x,m)=>{if(!x)throw Error(m)};
 const step=(o,y,a,g)=>a*(o%g)+y;
 function make(W,A,t,depth){
  const R=A.length,Q=Array.from({length:R+1},()=>Array.from({length:depth+1},()=>new Set()));
  for(let r=0;r<R;r++){Q[r][depth].add(t[r]);Q[r][0].add(t[r]);for(let y=0;y<A[r];y++)Q[r+1][depth].add(step(t[r],y,A[r],W[r+1]/A[r]));}
  for(let r=0;r<=R;r++)for(let d=depth;d>=1;d--)for(let o of Q[r][d]){Q[r][0].add(o);if(r<R)for(let y=0;y<A[r];y++)Q[r+1][d-1].add(step(o,y,A[r],W[r+1]/A[r]));}
  const classes=[],maps=[];
  for(let r=R;r>=0;r--){let groups=new Map(),map=[];for(let o=0;o<W[r];o++){let edges=r<R?Array.from({length:A[r]},(_,y)=>maps[r+1][step(o,y,A[r],W[r+1]/A[r])]):[];if(o!==t[r])edges.sort((a,b)=>a-b);let key=(Q[r][0].has(o)?`o${o}`:"*")+"|"+edges.join(",");if(!groups.has(key))groups.set(key,[]);groups.get(key).push(o);}classes[r]=[...groups.values()];maps[r]=map;classes[r].forEach((g,i)=>g.forEach(o=>map[o]=i));}
  return {Q,classes,maps};
 }
 let profiles=[],checks=0;
 for(let U of [16,32,64])for(let width of [368,512])for(let depth of [0,1,2])for(let p=0;p<16;p++){
  let W=[U,Math.min(U*16,512),...Array(12).fill(width),512],A=[16,16,...Array(12).fill(8)],t=[p%U];for(let r=0;r<A.length;r++)t.push(step(t[r],(p*(2*r+1)+r*r)%A[r],A[r],W[r+1]/A[r]));
  let {Q,classes,maps}=make(W,A,t,depth);
  for(let r=0;r<A.length;r++)for(let g of classes[r]){const vec=o=>Array.from({length:A[r]},(_,y)=>maps[r+1][step(o,y,A[r],W[r+1]/A[r])]).sort((a,b)=>a-b).join(",");let v=vec(g[0]);for(let o of g){assert(vec(o)===v,"not lumpable");assert(g.length===1||!Q[r][0].has(o),"query lost");checks++;}}
  profiles.push({U,width,depth,p,classes:classes.map(g=>g.length),direct:Q.map(q=>q[0].size),widths:W});
 }
 const words=(caps,s)=>caps.length?Array.from({length:Math.min(caps[0],s)+1},(_,i)=>words(caps.slice(1),s-i).map(w=>[i,...w])).flat():s===0?[[]]:[];
 const real={a:8,ws:words([8,8,6],9),wt:[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7]};
 const tiny={a:2,ws:[[0],[1]],wt:[1,2]};
 assert(real.ws.length===47&&real.wt.reduce((a,b)=>a+b,0)===255,"actual book");
 function solve(W,A,t,digits,wi,q,b,quotient){
  let R=A.length,L=Math.log2(b.a),F=(1<<L)-1,M=BigInt(b.wt.reduce((a,b)=>a+b,0));assert(b.ws.length===b.wt.length,"book");
  let {classes,maps}=make(W,A,t,0);
  if(!quotient){classes=W.map(w=>Array.from({length:w},(_,i)=>[i]));maps=W.map(w=>Array.from({length:w},(_,i)=>i));}
  let dp=new Map(),v=Array(q),states=0,trans=0;
  const add=(m,v,w)=>{let key=v.slice().sort((a,b)=>a-b).join(",");m.set(key,(m.get(key)||0n)+w)};
  function start(j,w){if(j===q){if(v.includes(maps[0][t[0]]))add(dp,v,w);return}for(let c=0;c<classes[0].length;c++){v[j]=c;start(j+1,w*BigInt(classes[0][c].length))}}
  start(0,1n);let stateCounts=[dp.size];
  for(let r=0;r<R;r++){
   const g=W[r+1]/b.a,x=digits[r],target=maps[r][t[r]],goal=maps[r+1][t[r+1]],child=Array.from({length:b.a},(_,y)=>maps[r+1][step(t[r],y,b.a,g)]);
   const edges=classes[r].map(c=>Array.from({length:b.a},(_,y)=>maps[r+1][step(c[0],y,b.a,g)]));
   const wordDist=Array.from({length:b.a},(_,y)=>{let a=Array(1<<L).fill(0n),p=x===y?L:L-1-Math.floor(Math.log2(x^y));for(let u=0;u<b.ws.length;u++){let m=0;for(let d=0;d<L;d++)if((d<p&&b.ws[wi[r]][d]<=b.ws[u][d])||(d===p&&p<L))m|=1<<d;a[m]+=BigInt(b.wt[u]);}return a});
   let next=new Map(),cache=new Map(),nv=Array(q),td=[];
   function mass(){let known=0;for(let d=0;d<L;d++){let s=1<<(L-d-1),lo=((x>>(L-d-1))^1)*s;if(child.slice(lo,lo+s).every(c=>nv.includes(c)))known|=1<<d;}
    let key=known+":"+td.slice().sort((a,b)=>a-b).join(",");if(cache.has(key))return cache.get(key);let p=Array(1<<L).fill(0n);p[known]=1n;
    for(let y of td){let z=Array(1<<L).fill(0n);for(let i=0;i<=F;i++)for(let j=0;j<=F;j++)z[i|j]+=p[i]*wordDist[y][j];p=z}
    let val=p[F]*M**BigInt(q-td.length);cache.set(key,val);return val;
   }
   for(let [key,n] of dp){states++;let v=key.split(",").map(Number);
    function walk(j){if(j===q){trans++;if(!nv.includes(goal))return;let m=mass();if(m)add(next,nv,n*m);return}
     for(let y=0;y<b.a;y++){nv[j]=edges[v[j]][y];if(v[j]===target)td.push(y);walk(j+1);if(v[j]===target)td.pop();}
    }walk(0);
   }
   dp=next;stateCounts.push(dp.size);
  }
  let numerator=[...dp.values()].reduce((a,b)=>a+b,0n),den=BigInt(W[0])**BigInt(q)*(BigInt(b.a)*M)**BigInt(q*R);
  function log2(n){if(!n)return null;let s=n.toString(2),k=Math.min(s.length,53);return s.length-k+Math.log2(parseInt(s.slice(0,k),2))}
  return {numerator:String(numerator),denominator:String(den),log2:numerator?log2(numerator)-log2(den):null,states,trans,stateCounts,classCounts:classes.map(x=>x.length)};
 }
 let tests=[],actual=[];
 for(let w of [4,6,8])for(let q of [1,2,3])for(let p=0;p<4;p++){
  let W=Array(4).fill(w),A=[2,2,2],t=[p%w],ds=[],wi=[];for(let r=0;r<3;r++){ds.push((p>>r)&1);wi.push((p+r)&1);t.push(step(t[r],ds[r],2,w/2));}
  let x=solve(W,A,t,ds,wi,q,tiny,true),y=solve(W,A,t,ds,wi,q,tiny,false);assert(x.numerator===y.numerator&&x.denominator===y.denominator,"quotient mismatch");tests.push({w,q,p,quotientStates:x.states,fullStates:y.states,trans:x.trans,fullTrans:y.trans});
 }
 for(let w of [368,512])for(let q of [2,3])for(let p of [0,1]){
  let W=Array(13).fill(w),A=Array(12).fill(8),t=[p],ds=[],wi=[];for(let r=0;r<12;r++){ds.push((p*(2*r+1)+r*r)%8);wi.push((p*17+r*11)%real.ws.length);t.push(step(t[r],ds[r],8,w/8));}
  let x=solve(W,A,t,ds,wi,q,real,true);actual.push({w,q,p,...x});
 }
 return {scope:"Exact owner relevance projection for depth-limited symbolic closure; exact direct-only iid middle-book transfer (not first/terminal or adaptive). Two-hop relevance saturates. Tiny quotient compared against unprojected count transfer.",checks,profiles,tests,actual};
}
console.log(JSON.stringify(experiment(),null,2));
