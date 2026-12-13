// R95 partial widths: exact q3 absolute-group tensor transfer, sparse outside contractions.
const weights={"wt0":[12,5,3,2,2,2,3,5,8,5,3,2,2,2,2,3,4,3,2,2,1,1,2,3,2,2,1,1,1,2,2,2,1,2,2,2,2,1,3,3,3,3,5,2,2,1,1,2,2,5,3,1,1,1,1,1,2,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,3,3,1,1,1,1,2,2,2,1,1,1,1,1,1,0,0,0,1,1,1,1,1,1,1,1,1,2,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,1,1,1,1,1,2,2,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,1,1,1,1,1,2],"wt1":[1,2,3,1,1,2,3,1,1,1,2,3,1,1,1,1,2,2,1,1,2,2,2,2,1,2,2,2,2,2,2,3,3,3,2,2,2,3,2,1,2,2,3,1,1,1,1,2,2,1,1,1,2,2,1,1,1,2,2,1,1,2,2,2,2,2,2,2,2,2,2,3,2,1,1,1,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,2,1,1,2,2,2,2,1,1,2,2,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,2,1,1,2,1,1,1,2,2,1,1,1,1,2,1,1,1,1,1,1,1,1,1,2,2,1,1,2,2,1,1,1,2,1,1,1,1,1,2,2,2,2,2,1,1,2,1,1],"wtM":[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7],"wt14":[5,4,4,3,3,2,2,2,2,1,1,1,0,4,4,4,3,3,3,2,2,2,2,1,1,1,4,3,3,3,3,3,2,2,2,2,2,2,1,3,3,3,3,3,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,1,2,2,2,2,2,2,2,2,2,2,2,2,0,1,1,2,2,2,2,2,2,2,2,3,3,0,0,1,1,1,2,2,2,2,3,3,3,2,0,0,0,1,1,1,2,2,2,3,3,3,0,0,0,0,1,1,2,2,3,3,3]};
function screen(weights,selected){
const assert=(x,m)=>{if(!x)throw Error(m)},ratio=(a,b)=>Number(a*10n**12n/b)/1e12;
const cfg=[[[5,6,8,8],8,weights.wt0,4],[[6,7,7,4],9,weights.wt1,4],[[8,8,6],9,weights.wtM,3],[[9,12,19],19,weights.wt14,2]];
function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let i=0;i<=Math.min(c[0],e);i++)for(const x of words(c.slice(1),e-i))a.push([i,...x]);return a}
let terms=0,blocks=0,countEntries=0;
function pop(x){let n=0;while(x){x&=x-1;n++}return n}
function book([caps,E,wt,L],last){
 const ws=words(caps,E),a=1<<L,D=caps.length,F=(1<<D)-1;
 assert(ws.length===wt.length&&wt.reduce((a,b)=>a+b,0)===255,"weights");
 function pref(x,y){return x===y?L:L-1-Math.floor(Math.log2(x^y))}
 function mask(t,h,c){let m=0;for(let d=0;d<D;d++)if((d<c&&t[d]<=h[d])||(d===c&&c<L)||(last&&d===2&&c===L&&t[d]<=h[d])||(last&&d===2&&c>=1&&t[2]===0&&h[1]===caps[1]))m|=1<<d;return m}
 let avoid=ws.map(t=>Array.from({length:L+1},(_,c)=>Array.from({length:F+1},(_,s)=>ws.reduce((n,h,j)=>n+((mask(t,h,c)&s)?0:wt[j]),0))));
 let cache=new Map();
 function count(ps,known){
  let key=known+":"+ps.slice().sort((a,b)=>a-b).join(",");if(cache.has(key))return cache.get(key);
  let want=F&~known,n=0;for(let s=want;;s=(s-1)&want){let v=0;for(let i=0;i<ws.length;i++){let x=wt[i];for(let c of ps)x*=avoid[i][c][s];v+=x}n+=(pop(s)&1)?-v:v;if(!s)break}
  n*=255**(3-ps.length);assert(Number.isSafeInteger(n)&&n>=0,"count");cache.set(key,BigInt(n));countEntries++;return BigInt(n);
 }
 function known(x,m){let out=0;for(let d=0;d<L;d++){let sz=1<<(L-d-1),lo=((x>>(L-d-1))^1)*sz,S=((1<<sz)-1)<<lo;if((m&S)===S)out|=1<<d}return out}
 let one=Array.from({length:2},()=>Array(a*a).fill(0n)),both=Array.from({length:3},()=>Array(a*a*a).fill(0n)),terminal=[];
 if(last){for(let k=1;k<=3;k++){let v=0n;for(let x=0;x<a;x++){let ps=[];function visit(i){if(i===k){v+=count(ps,0);return}for(let y=0;y<a;y++){ps.push(pref(x,y));visit(i+1);ps.pop()}}visit(0)}terminal.push(v*BigInt(a)**BigInt(3-k));}}
 else{
  for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){if(y!==x&&z!==x)continue;let v=y===x?z:y,i=x*a+v,m=known(x,(1<<y)|(1<<z));one[0][i]+=count([pref(x,y)],m);one[1][i]+=count([pref(x,y),pref(x,z)],m);}
  for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++)for(let w=0;w<a;w++){if(y!==x&&z!==x&&w!==x)continue;let v=y===x?[z,w]:z===x?[y,w]:[y,z],i=(x*a+v[0])*a+v[1],m=known(x,(1<<y)|(1<<z)|(1<<w)),ps=[pref(x,y),pref(x,z),pref(x,w)];for(let k=0;k<3;k++)both[k][i]+=count(ps.slice(0,k+1),m);}
 }
 return {a,one,both,terminal,outside:count([L],0)};
}
const B=cfg.map((c,i)=>book(c,i===3));
function image(G,none,one,two){
 return {G,none,one,two,get(a,b,c){
 let x=a%G,y=b%G,z=c%G;
 return a===b?(a===c?two[x]:one[x*G+z]):a===c?one[x*G+y]:none[(x*G+y)*G+z];
 }};
}
function step(b,N,next){
 let a=b.a,G=N/a,M=next.G;
 assert(Number.isInteger(G),"group");
 const maps=Array.from({length:G},(_,g)=>Array.from({length:a},(_,x)=>(g*a+x)%M));
 let A=Array(G*M*M).fill(0n),C=Array(G*G*M).fill(0n),none=Array(G*G*G),one=Array(G*G),two=Array(G);
 // Outside/outside case: no equality among target and other owners is possible
 // at next layer. Three independent sparse contractions over child-group map.
 for(let g=0;g<G;g++)for(let i=0;i<M;i++)for(let j=0;j<M;j++){let v=0n;for(let t of maps[g])v+=next.none[(t*M+i)*M+j];A[(g*M+i)*M+j]=v;terms+=a}
 for(let g=0;g<G;g++)for(let h=0;h<G;h++)for(let j=0;j<M;j++){let v=0n;for(let t of maps[h])v+=A[(g*M+t)*M+j];C[(g*G+h)*M+j]=v;terms+=a}
 for(let g=0;g<G;g++)for(let h=0;h<G;h++)if(h!==g)for(let k=0;k<G;k++)if(k!==g){let v=0n;for(let t of maps[k])v+=C[(g*G+h)*M+t];none[(g*G+h)*G+k]=v*b.outside;terms+=a}
 // One inside and one outside: local two-signature coefficient, outside leaf summed.
 for(let g=0;g<G;g++)for(let k=0;k<G;k++)if(g!==k){let v=0n,u=0n;for(let x=0;x<a;x++)for(let y=0;y<a;y++){let i=x*a+y;if(b.one[0][i]===0n&&b.one[1][i]===0n)continue;let t=0n;for(let w=0;w<a;w++)t+=next.get(g*a+x,g*a+y,k*a+w);v+=t*b.one[0][i];u+=t*b.one[1][i];terms+=a}none[(g*G+g)*G+k]=v;none[(g*G+k)*G+g]=v;one[g*G+k]=u;}
 // Both inside: explicit coefficient for three possible same-owner multiplicities.
 for(let g=0;g<G;g++){let v=[0n,0n,0n];for(let x=0;x<a;x++)for(let y=0;y<a;y++)for(let z=0;z<a;z++){let i=(x*a+y)*a+z;if(b.both.every(t=>t[i]===0n))continue;let t=next.get(g*a+x,g*a+y,g*a+z);for(let k=0;k<3;k++)v[k]+=t*b.both[k][i];terms++}none[(g*G+g)*G+g]=v[0];one[g*G+g]=v[1];two[g]=v[2]}
 assert(none.every(x=>typeof x==="bigint")&&one.every(x=>typeof x==="bigint"),"table");blocks++;
 return image(G,none,one,two);
}
function initial(U,dp){let n=0n;for(let a=0;a<U;a++){n+=dp.get(a,a,a);for(let b=0;b<U;b++)if(b!==a){n+=3n*dp.get(a,a,b);for(let c=0;c<U;c++)if(c!==a)n+=3n*dp.get(a,b,c)}}return n;}
function profile(width){
 let W=[0,0,...width,512];
 let q=B[3].terminal,next=image(1,[q[0]],[q[1]],[q[2]]);
 for(let r=13;r>=1;r--)next=step(B[r<2?r:2],W[r+1],next);
 let d16=step(B[0],256,next),d32=step(B[0],512,next);
 return [initial(16,d16),initial(32,d32),initial(64,d32)];
}
let old=["7060379270764277144043594919154110522289695643986046452703277094205615880525798621207667588638125210707335749450502431388675870805185039283723964010987520000000000000","15299292284641141929537864456455252942739546460716389739078245896137601092176522860266323433087501342252323350514263331738022023415286157275804594622955520000000000000","40929430468709194531748529541046103990028935858773796815141088852680012102791648005088894992422695675849010612325759682785512451579592480592018178121400320000000000000"].map((s,i)=>BigInt(s)*BigInt([16,32,64][i]));

let rows=[];for(let {name,width} of selected){let vals=profile(width);if(name==="reference")assert(vals.every((v,i)=>v===old[i]),"q3 baseline");
 rows.push({name,width,numerators:vals.map(String),q3:vals.map((v,i)=>ratio(v,old[i]))})}
return {rows,terms,blocks,countEntries,scope:"Exact iid q3 direct/true coverage for selected same-refund nonuniform owner geometries. No full game or machine proof."};
}
const selected=[{"name":"reference","width":[512,512,512,512,512,512,512,512,512,512,512,512]},{"name":"R95","width":[368,368,368,368,368,368,368,368,368,368,368,368]},{"name":"margin-192","width":[192,384,384,384,384,384,384,384,384,384,384,384]},{"name":"margin-256","width":[256,376,376,376,376,376,376,376,376,384,384,384]},{"name":"margin-320","width":[320,368,368,368,368,368,376,376,376,376,376,376]}];
console.log(JSON.stringify(screen(weights,selected),null,2));
