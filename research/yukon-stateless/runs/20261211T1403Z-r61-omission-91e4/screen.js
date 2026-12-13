function screen(){
const pow=(n)=>1n<<BigInt(n), ceil=(a,b)=>(a+b-1n)/b, prod=a=>a.reduce((x,y)=>x*y,1n), log2=x=>{let n=x.toString(2).length;return n-1+Math.log2(Number(x>>BigInt(Math.max(0,n-53)))/2**Math.min(52,n-1))};
const T=108200n, BASE=39n*135n*255n**3n,MID=255n**6n,Q1=pow(50)/BASE,Q2=pow(62)/MID,Q3=pow(63)/MID,K=Q1*Q3/T, den=pow(256), num=pow(81)*BASE*MID**2n*K*Q2;
if(K!==3998n||num*T>den)throw Error("baseline cardinality mismatch");
const R=pow(97), cap=pow(26), high=[],low=[],stride=[], b0=54100n;
const rad=[11n,10n,10n,12n,114n,2624n,194n,167n,194n,164n,32n,512n,143n,...Array(168).fill(135n)];
const old=pow(120*133+4120+4*104+80+88+128)*prod(rad), M=135n*pow(120), Ts=[45635n,53159n,45635n,54132n], rmax=[194n,167n,194n,164n].map(x=>x*pow(104));
const exact=ceil(M/pow(19),T), oldTop=2624n*pow(80), exactRs=Ts.map(t=>ceil(M,t));let tightN=exact*prod(exactRs),tightD=oldTop*prod(rmax);
if(tightN>tightD||exact>oldTop||exactRs.some((x,i)=>x>rmax[i]))throw Error("invalid packing ranges");
if(Math.ceil(log2(old)/8)!==2758)throw Error('baseline wire mismatch');
const limit=Number(4121n*2758n/5024n), capEarly=pow(31)+pow(20);
for(let b=1;b<=32;b++){
let h=pow(b),valid=R/h,starts=valid+cap-1n,n=ceil(cap,h),blocks=ceil(n,b0);
high.push({b,startHitUpperNumerator:starts.toString(),denominator:R.toString(),hitProbabilityUpper:Number(starts)/Number(R)});
low.push({b,offeredTrialsUpper:n.toString(),failureLowerExponent:Number(blocks),simultaneousFailureViolates:Number(blocks)<=382,optimisticFailureLog2:Number(n)*Math.log1p(-Number(num)/Number(den))/Math.LN2});
let mu=pow(31+b);stride.push({b,effectiveSaltBits:97-b,inheritedWorstCaseEarlyMeanUpper:mu.toString(),oldEarlyCap:capEarly.toString(),maxQForOldMean:pow(127-b).toString(),tailExponentBound:Math.min(0,Number(mu)/2048-(Number(capEarly)+1)*(1/2048-1/(2*2048**2))),signatureBytesIfOnlySaltOmitted:Math.ceil((log2(old)-b)/8),verifyCompsMustRemove:limit-Math.floor(4121*Math.ceil((log2(old)-b)/8)/5024)});
}
// exhaustive toy ring cross-check for high interval and low residue counts, including wrap
let checks=0;for(let r=3;r<=9;r++){let M=2**r;for(let t=0;t<=r-1;t++){let n=2**t;for(let b=1;b<=r;b++){let highHits=0,maxLow=0;for(let s=0;s<M;s++){let hit=false,lo=0;for(let i=0;i<n;i++){let x=(s+i)%M;if(x<M/2**b)hit=true;if(x%(2**b)===0)lo++}highHits+=+hit;maxLow=Math.max(maxLow,lo)}if(highHits!==Math.min(M,M/2**b+n-1)||maxLow!==Math.ceil(n/2**b))throw Error("toy mismatch");checks++}}}
const fresh=Array.from({length:129},(_,b)=>({b,capCalls:((pow(36)-1n)/130n).toString(),successUpperLog2:Math.min(0,log2((pow(36)-1n)/130n)-b)}));
return {source:"promoted #813, 41ca6b6c3d415ea5b0849ecc56e4e9dce9b48b84, SkelParams, SkelCodec, CodeWDig, S2795/Params, Cost, Pos",digest:{Q1:String(Q1),Q2:String(Q2),Q3:String(Q3),K:String(K),pNumerator:String(num),pDenominator:String(den),p:Number(num)/Number(den)},packing:{oldBits:log2(old),exactTightenedBits:log2(old)+log2(tightN)-log2(tightD),savingBits:log2(tightD)-log2(tightN),exactTopRadix:String(exact),exactCarryRadices:exactRs.map(String),oldVerifyLimit:limit},toyChecks:checks,high,low,stride,fresh};
}
console.log(JSON.stringify(screen(),null,2));
