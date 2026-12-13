// Exact iid first-closure union screen. Deterministic public owner mapping only.
function choose(n,k){let v=1n;for(let j=1;j<=k;j++)v=v*BigInt(n-j+1)/BigInt(j);return v}
function full(D,w,a,q){let n=0n;for(let j=0;j<=a;j++){let v=choose(a,j)*(D-BigInt(j)*w)**BigInt(q);n+=j%2?-v:v}return n}
function maps(U,width,mode){
 let mass=Array(U).fill(1n),den=BigInt(U),rows=[];
 let W=[U,Math.min(U*16,512),...width,512];
 for(let r=0;r<14;r++){
  let a=r<2?16:8,G=W[r+1]/a,m=Array(G).fill(0n),map=[];
  if(mode==="greedy"&&r>=1){
   let order=mass.map((w,i)=>i).sort((i,j)=>mass[i]>mass[j]?-1:mass[i]<mass[j]?1:i-j);
   for(let i of order){let g=0;for(let j=1;j<G;j++)if(m[j]<m[g])g=j;map[i]=g;m[g]+=mass[i]}
  }else if(mode==="spread"&&r>=1){
   for(let i=0;i<mass.length;i++){let g=(i+Math.floor(i/8)*3)%G;map[i]=g;m[g]+=mass[i]}
  }else for(let i=0;i<mass.length;i++){map[i]=i%G;m[map[i]]+=mass[i]}
  den*=BigInt(a);mass=Array.from({length:W[r+1]},(_,x)=>m[Math.floor(x/a)]);
  if(mass.reduce((s,v)=>s+v,0n)!==den)throw Error("mass");
  rows.push({a,G,map,m,den});
 }return rows
}
function union(rows,q){let D=rows.at(-1).den**BigInt(q),n=0n;
 for(let {a,m,den} of rows)if(a<=q){let t=m.reduce((s,w)=>s+full(den,w,a,q),0n);n+=t*(D/den**BigInt(q))}
 return {n,D}
}
function rat(a,b){return Number(a.n*b.D*10n**12n/(a.D*b.n))/1e12}
function run(){
let checks=0;for(let a of [2,3])for(let w of [1n,2n])for(let q=0;q<=5;q++){
 let D=BigInt(a)*w+2n,n=0n;function go(i,mask){if(i===q){if(mask===(1<<a)-1)n++;return}for(let j=0;j<Number(D);j++)go(i+1,mask|(j<Number(BigInt(a)*w)?1<<Math.floor(j/Number(w)):0))}
 go(0,0);if(n!==full(D,w,a,q))throw Error("brute");checks++}
let rows=[];for(let U of [16,32,64]){
 let base=maps(U,Array(12).fill(512),"mod");
 for(let [n,N] of [[0,512],[7,256],[9,328],[12,368]])for(let mode of ["mod","greedy","spread"]){
 let W=Array.from({length:12},(_,i)=>i>=12-n?N:512),p=maps(U,W,mode);
 let qs=[];for(let q=8;q<=15;q++){let v=union(p,q),old=union(base,q);qs.push({q,ratio:rat(v,old),numerator:String(v.n),denominator:String(v.D)})}
 rows.push({U,n,N,mode,emptyGroups:p.reduce((s,r)=>s+r.m.filter(w=>w===0n).length,0),qs});
 }}return {checks,rows,scope:"Exact per-layer complete child block occupancy for q<16 (events disjoint within layer); union bound across layers, iid not adaptive."}
}
console.log(JSON.stringify(run(),null,2));