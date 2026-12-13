// R92: exact rational arithmetic screens of the #849 inherited numerical sheet.
function run(){
const gcd=(a,b)=>{if(a<0n)a=-a;while(b){let t=a%b;a=b;b=t}return a};
const R=(a,b=1n)=>{a=BigInt(a);b=BigInt(b);if(b<0n){a=-a;b=-b}const g=gcd(a,b);return [a/g,b/g]};
const add=(a,b)=>R(a[0]*b[1]+b[0]*a[1],a[1]*b[1]), neg=a=>[-a[0],a[1]],sub=(a,b)=>add(a,neg(b)),mul=(a,b)=>R(a[0]*b[0],a[1]*b[1]),div=(a,b)=>R(a[0]*b[1],a[1]*b[0]),cmp=(a,b)=>a[0]*b[1]-b[0]*a[1],num=a=>Number(a[0])/Number(a[1]),ceil=a=>(a[0]+a[1]-1n)/a[1];
const one=R(1), zr=R(10000029613885n,10000000000000n), z0=R(2n*1609060154151n,10n**12n),z15=R(16n*1021464912744n,10n**12n);
const k=[12100669598231n,505585n,1501926690392654n,10560947689907n,114035855836n].map(x=>R(x,10n**10n));
const z1=4992n,z3=2160n,Z=2n**18n*z1*z3,D=Z-3n*Z/16n;
const acc=R(2n**81n*39n*135n*255n**15n*(2n**62n/255n**6n)*4002n,2n**256n);
const U=[20314596380n,20401443938n,20489037180n,20577385751n,20666499467n,20756388311n,20847062444n,20938532202n,21030808106n,21123900862n,21217821367n,21312580712n,21408190188n,21504661290n,21602005719n,21700235390n,21799362437n,21899399216n,22000358310n,22102252537n,22205094951n,22308898853n,22413677776n,22519442091n,22625538090n,22607135399n,1000000n];
const den=(a,j)=>sub(one,mul(zr,add(sub(one,a),mul(a,R(6n*BigInt(j),z3)))));
const rhs=(a,j,u)=>mul(mul(zr,a),add(mul(k[4],add(k[0],mul(k[1],u))),mul(mul(R(36n*BigInt(j),512n*z1*z3),z15),add(k[2],mul(k[3],u)))));
const grid=1000000n;function witness(a,n){let u=one;for(let j=n-1;j>=0;j--){let d=den(a,j);if(cmp(d,R(0))<=0n)return null;let v=ceil(mul(div(rhs(a,j,u),d),R(grid)));u=R(v>grid?v:grid,grid)}return mul(mul(z0,zr),u)}
let checks=0;for(let j=0;j<26;j++){if(cmp(mul(den(acc,j),R(U[j],grid)),rhs(acc,j,R(U[j+1],grid)))<0n)throw Error("inherited witness failed "+j);checks++}
const moment=a=>{let v=witness(a,26);return v===null?null:num(v)};
const pass=(a,n)=>{const v=witness(a,n);return v!==null&&cmp(v,R(65536))<=0n};
function threshold(n){let l=0n,h=100000000000n,scale=10n**15n;if(!pass(R(h,scale),n))throw Error("upper threshold");while(h-l>1n){let m=(h+l)/2n;if(pass(R(m,scale),n))h=m;else l=m}return {lower:String(l),upper:String(h),scale:String(scale),value:Number(h)/Number(scale)}}
const wt=[5391361n,336961n,10531n,165n], memo=new Map();function nc(n,j){if(n===0)return 1n;let k=n+","+j;if(!memo.has(k))memo.set(k,(900n+wt[0]+wt[2]+wt[3]+18432n*BigInt(j))*nc(n-1,j)+wt[1]*nc(n-1,j+1));return memo.get(k)}
const lg=x=>{let s=x.toString(2);let n=Math.min(53,s.length);return Math.log2(parseInt(s.slice(0,n),2))+s.length-n};
const top=35*(12*(22*42+3)+13)+101364,trC=35*1098550+1000,over=5000000+600000+360+130*top+trC+67000000+1350000+1000+2000000+238+25,limit=2**36,att=1940930510+238,F=2**26;
let rows=[];for(let n=19;n<=28;n++){let max=Math.floor((limit-1-over-n*att)/238),N=nc(n,0),Q=D**BigInt(n);rows.push({n,max,ratio:max/F,bits:lg(Q)-lg(N),pass483:N*2n**483n<=Q,pass386:N*2n**386n<=Q,threshold:threshold(n)})}
const targets=[1.4966718334051103,3.5578055112686156].flatMap(r=>[340,483*Math.LN2,384*Math.LN2].map(f=>{let need=Math.ceil(F*r*f/340);return {r,f,need,cyclesAt26:need*238+26*att+over,cyclesAtHashOnly:need*130+26*att+over,maxPerDigest:Math.floor((limit-1-over-26*att)/need)}}));
let moments=[340,335,267].flatMap(f=>[F,75953885,100439947,186913152,238760287].map(F=>({F,f,moment:moment(R(f,F))})));
return {sourceChecks:checks,Z:String(Z),acc:num(acc),originalWitness:num(mul(mul(z0,zr),R(U[0],grid))),minimalGridWitness:moment(acc),top,trC,over,baselineCycles:over+26*att+F*238,rows,targets,moments};
}
if(typeof process!=="undefined"&&process.versions?.node)console.log(JSON.stringify(run(),null,2));
