// R98: exact owner-kernel mixing envelope. Independent uniform leaf digits.
// For each initial owner, count all t-step digit sequences ending at each owner.
// Pointwise max ratio to the unconditional owner law; valid conditional on
// the initial owner, not conditional on coverage or fixed intervening digits.
const profiles=[["old",Array(12).fill(512)],["R95",Array(12).fill(368)],["R97-256",[256,384,384,384,...Array(8).fill(376)]],["R97-320",[320,...Array(6).fill(376),...Array(5).fill(368)]]];
function step(v,w,a){let z=new Float64Array(w);for(let o=0;o<v.length;o++)if(v[o])for(let x=0;x<a;x++)z[(a*o+x)%w]+=v[o];return z}
function brute(o,ws,as){let z=new Float64Array(ws.at(-1));function f(i,v){if(i===ws.length){z[v]++;return}for(let x=0;x<as[i];x++)f(i+1,(as[i]*v+x)%ws[i])}f(0,o);return z}
let checks=0;
for(let w of [8,12,16,24])for(let o=0;o<8;o++)for(let n=1;n<=4;n++){let z=new Float64Array(8);z[o]=1;for(let i=0;i<n;i++)z=step(z,w,2);if(String(z)!==String(brute(o,Array(n).fill(w),Array(n).fill(2))))throw Error("brute");checks++}
let rows=[], transitions=0;
for(let [name,ws] of profiles){
 let W=[64,512,...ws,512];let base=[new Float64Array(64).fill(1)];for(let r=0;r<14;r++)base.push(step(base[r],W[r+1],r<2?16:8));
 let env=Array.from({length:6},(_,i)=>({t:i+1,ratio:0,minRatio:1,uniformRatio:0,witness:null}));
 for(let s=2;s<14;s++)for(let o=0;o<W[s];o++){
  let z=new Float64Array(W[s]);z[o]=1;
  for(let t=1;t<=6&&s+t<=14;t++){
   transitions+=z.length*8;z=step(z,W[s+t],8);
   let D=8**t,B=base[s+t],BD=B.reduce((a,b)=>a+b,0);
   if(z.reduce((a,b)=>a+b,0)!==D)throw Error("mass");
   for(let y=0;y<z.length;y++){
    let ratio=z[y]*BD/(D*B[y]),u=z[y]*z.length/D,e=env[t-1];
    if(ratio>e.ratio){e.ratio=ratio;e.witness={s,o,y,conditionalCount:z[y],conditionalDen:D,unconditionalCount:B[y],unconditionalDen:BD}}
    if(ratio<e.minRatio)e.minRatio=ratio;if(u>e.uniformRatio)e.uniformRatio=u;
   }
  }
 }
 rows.push({name,env});
}
console.log(JSON.stringify({checks,transitions,rows,scope:"Counts exact safe integers (largest unconditional total 64*256*8^12=2^50); ratios displayed as floats, witnesses retain integers; no coverage-conditioned independence or security claim."},null,2));
