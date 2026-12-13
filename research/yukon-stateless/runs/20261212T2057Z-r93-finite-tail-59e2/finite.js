// R93 finite-horizon affine envelope, directed fixed-point rounding.
// Reproduce: node finite.js. No candidate or proof claim.
function run(){
const D=10n**35n,gcd=(a,b)=>{while(b){let t=a%b;a=b;b=t}return a<0n?-a:a},ceil=(a,b)=>(a+b-1n)/b;
const R=(a,b=1n)=>{a=BigInt(a);b=BigInt(b);let g=gcd(a,b);return [a/g,b/g]},mul=(a,b)=>R(a[0]*b[0],a[1]*b[1]),add=(a,b)=>R(a[0]*b[1]+b[0]*a[1],a[1]*b[1]),sub=(a,b)=>R(a[0]*b[1]-b[0]*a[1],a[1]*b[1]),div=(a,b)=>R(a[0]*b[1],a[1]*b[0]),num=a=>Number(a[0])/Number(a[1]);
const one=R(1),zr=R(10000029613885n,10n**13n),z0=R(3218120308302n,10n**12n),z15=R(16343438603904n,10n**12n),k=[12100669598231n,505585n,1501926690392654n,10560947689907n,114035855836n].map(x=>R(x,10n**10n));
const acc=R(2n**81n*39n*135n*255n**15n*(2n**62n/255n**6n)*4002n,2n**256n),outer=mul(z0,zr);
let products=0;
function matrix(a,n,ppm=1000000,mode="both"){
 const g=R(ppm,1000000),m=Array.from({length:n+2},()=>Array.from({length:n+2},()=>R(0)));
 for(let j=0;j<n;j++){
 const x=R(6*j,2160),y=R(36*j,512*4992*2160),f=mode==="second"?k[4]:mul(k[4],g),h=mode==="first"?z15:mul(z15,g);
 m[j][j]=mul(zr,add(sub(one,a),mul(a,x)));
 m[j][j+1]=mul(mul(zr,a),add(mul(f,k[1]),mul(mul(y,h),k[3])));
 m[j][n+1]=mul(mul(zr,a),add(mul(f,k[0]),mul(mul(y,h),k[2])));
 }m[n][n]=one;m[n+1][n+1]=one;return m;
}
function power(m,F,up){
 const N=m.length,round=x=>up?ceil(x,D):x/D;
 let A=m.map(row=>row.map(([a,b])=>up?ceil(a*D,b):a*D/b)),v=Array(N).fill(D);
 while(F){
 if(F%2)v=A.map(row=>round(row.reduce((s,a,j)=>s+a*v[j],0n)));
 F=Math.floor(F/2);if(!F)break;
 const B=Array.from({length:N},()=>Array(N).fill(0n));
 for(let i=0;i<N;i++)for(let j=i;j<N;j++){let s=0n;for(let k=i;k<=j;k++)if(A[i][k]&&A[k][j]){s+=A[i][k]*A[k][j];products++;}B[i][j]=round(s);}A=B;
 }return v[0];
}
function finite(a,F,n,ppm=1000000,mode="both"){
 const m=matrix(a,n,ppm,mode),u=power(m,F,true),l=power(m,F,false);
 if(l>u)throw Error("interval");
 return {lower:l*outer[0]/outer[1],upper:ceil(u*outer[0],outer[1])};
}
function steady(a,n,ppm=1000000,mode="both"){
 const m=matrix(a,n,ppm,mode);let u=one;const G=10n**12n;
 for(let j=n-1;j>=0;j--){let d=sub(one,m[j][j]);if(d[0]<=0n)return null;let q=div(add(mul(m[j][j+1],u),m[j][n+1]),d);let x=ceil(q[0]*G,q[1]);u=R(x>G?x:G,G);}
 return mul(u,outer);
}
function threshold(a,n,mode){
 const pass=g=>{let s=steady(a,n,g,mode);return s!==null&&s[0]<=65536n*s[1]};
 let l=0,h=1000000;if(pass(h))return h;if(!pass(l))return null;
 while(h-l>1){let mid=(h+l)>>1;if(pass(mid))l=mid;else h=mid;}return l;
}
let tiny=0;
for(let n=1;n<=4;n++)for(let F=0;F<=8;F++)for(let a of [R(1,5),R(1,100),acc]){
 const m=matrix(a,n);let v=Array(n+2).fill(one);
 for(let s=0;s<F;s++)v=m.map(row=>row.reduce((sum,x,j)=>add(sum,mul(x,v[j])),R(0)));
 const lo=power(m,F,false),hi=power(m,F,true),[x,y]=v[0];
 if(lo*y>x*D||hi*y<x*D)throw Error("tiny");tiny++;
}
const rows=[];
for(const [label,a,F] of [["reference",acc,2**26],["reduced",R(340,2**26),2**26],["more fuel",R(340,75953885),75953885],["relaxed geometry",R(340,100439947),100439947],["tuple relaxed",R(267,186913152),186913152]]){
 const m=finite(a,F,26),s=steady(a,26),row={label,F,accept:num(a),lower:Number(m.lower)/Number(D),upper:Number(m.upper)/Number(D),intervalWidthUnits:String(m.upper-m.lower),steady:s&&num(s),thresholds:{}};
 for(let mode of ["both","first","second"]){const t=threshold(a,26,mode);row.thresholds[mode]=t===null?null:{ppm:t,coefficientReduction:1-t/1e6,equivalentUniformCompressionRefund:t===0?null:-Math.log2(t/1e6)*3744996/16};}
 // Conditional no-hit term, using actual z (not the rounded upper witness).
 // Display-only floating calculation; needs proof of independent fresh offers and reach probability.
 const logNoHit=F*(16/3744996+Math.log1p(-num(a))/Math.LN2);
 row.noHitLog2=logNoHit;row.maxReachProbabilityIfNoHitAlone=2**Math.min(0,16-logNoHit);
 rows.push(row);
}
return {scale:String(D),tiny,products,rows,scope:"Finite-horizon of inherited sufficient affine envelope, not actual moment lower bound. Thresholds use steady-state sufficient witness; coefficient scaling hypothetical. No-hit formula conditional only."};
}
if(typeof process!=="undefined"&&process.versions?.node)console.log(JSON.stringify(run(),null,2));
