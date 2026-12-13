// R63: balanced prefix-blind Wagner screen; exact upper bounds via upward rounding.
const SCALE=1n<<64n;
const divUp=(x,y)=>(x+y-1n)/y;
function opt(k,n,L,bits=128) {
  const d=Math.log2(k);
  let a=Array(bits+1).fill(null); a[0]={v:BigInt(n)*SCALE,w:[]};
  let transitions=0;
  for(let j=0;j<d;j++){
    const b=Array(bits+1).fill(null);
    for(let s=0;s<=bits;s++)if(a[s]){
      for(let w=0;w<=bits-s;w++){
        if(j===d-1 && s+w!==bits)continue;
        let v=divUp(a[s].v*a[s].v,SCALE*(1n<<BigInt(w)));
        if(j<d-1 && v>BigInt(L)*SCALE)v=BigInt(L)*SCALE;
        if(!b[s+w]||v>b[s+w].v)b[s+w]={v,w:[...a[s].w,w]};
        transitions++;
      }
    } a=b;
  }
  return {...a[bits],transitions};
}
function brute(k,n,L,bits){
 let best=0n;
 function f(j,s,v){
  if(j===Math.log2(k)){if(s===bits&&v>best)best=v;return;}
  for(let w=0;w<=bits-s;w++){
   let x=divUp(v*v,SCALE*(1n<<BigInt(w)));
   if(j<Math.log2(k)-1 && x>BigInt(L)*SCALE)x=BigInt(L)*SCALE;
   f(j+1,s+w,x);
  }
 }
 f(0,0,BigInt(n)*SCALE);return best;
}
function run(){
 const rows=[];let transitions=0,checks=0;
 for(const k of [4,8,16])for(const n of [2,3,5])for(const L of [2,4,9])for(const bits of [3,5,8]){
  const r=opt(k,n,L,bits);if(r.v!==brute(k,n,L,bits))throw Error("crosscheck");checks++;
 }
 for(const [phase,B] of [["keygen",395263],["sign",3744996]])for(const k of [8,16,32,64,128,256,512,1024]){
   for(const j of [1,4,8,16,32]){
     const T=Math.floor((16+j)*B/16),n=Math.ceil(T/k);
     // A necessary bound on success conditional on N<=T is not needed:
     // unconditional P(success & N<=T) <= E[rootCount] of the padded cap run.
     const threshold=SCALE-(SCALE>>BigInt(j))-1n; // relaxed 1 - 2^-j - 2^-128
     let low=1,high=2**36; // upper cap tested, not a memory feasibility claim
     const top=opt(k,n,high);transitions+=top.transitions;
     if(top.v<threshold){rows.push({phase,k,j,T,n,minCap:null,upperAt2p36:top.v.toString()});continue;}
     while(low<high){const m=Math.floor((low+high)/2),r=opt(k,n,m);transitions+=r.transitions;if(r.v>=threshold)high=m;else low=m+1;}
     const r=opt(k,n,low);transitions+=r.transitions;
     rows.push({phase,k,j,T,n,minCap:low,widths:r.w,upperScaled:r.v.toString()});
   }
 }
 return {scale:SCALE.toString(),checks,transitions,rows};
}
if(typeof module!=="undefined"&&require.main===module)console.log(JSON.stringify(run(),null,2));
