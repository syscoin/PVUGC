function leafScreen(){
 const W=135n*2n**120n,carry=[45635n,54132n,45635n,54132n],N=[512,992,512,412],base=[2,1,2,2];
 const ceil=(a,b)=>(a+b-1n)/b;
 const other=10n*9n*9n*12n*156n*(164n*16n)*8n*64n*143n*135n**168n;
 const prod=a=>a.reduce((s,x)=>s*BigInt(x),1n);
 function wire(t){const radix=t.map((x,i)=>ceil(ceil(W,BigInt(x)),carry[i]*2n**104n));const p=other*prod(radix);let bytes=0;while(p>2n**BigInt(8*bytes))bytes++;return{radix:radix.map(String),product:p.toString(),bits:Math.log2(Number(p>>BigInt(Math.max(0,p.toString(2).length-50))))+Math.max(0,p.toString(2).length-50),S:2599+bytes}}
 const anchor=wire(base);if(anchor.S!==2757||anchor.radix.join()!=="97,164,97,82")throw Error("anchor");
 function enumerate(sign,kg){let profiles=0,best=null;for(let d0=0;d0*N[0]<=sign;d0++)for(let d1=0;d0*N[0]+d1*N[1]<=sign;d1++)for(let d2=0;d0*N[0]+d1*N[1]+d2*N[2]<=sign;d2++)for(let d3=0;d3*N[3]<=kg;d3++){let t=[2+d0,1+d1,2+d2,2+d3],w=wire(t),gain=Math.log2(Number(prod(t))/8);profiles++;const z={t,w,idealBitsSaved:gain,extraVerify:d0+d1+d2+d3,extraSign:d0*N[0]+d1*N[1]+d2*N[2],extraKeygen:d3*N[3],otherVerifyCutsNeeded:d0+d1+d2+d3+2261-Math.floor(4121*w.S/5024)};if(!best||w.S<best.w.S||w.S===best.w.S&&w.bits<best.w.bits)best=z}return {sign,kg,profiles,best}}
 // Optimistic bound: expend the ENTIRE honest compression budget on leaf stretches.
 // Completeness permits a negligible 2^-128 fraction of failures. Even dividing by success
 // probability cannot add one integer to either named budget.
 const Bsign=3744996,Bkg=395263;let max=null,profiles=0;
 for(let t1=1;t1*N[1]<=Bsign-2*N[0];t1++){
  let sum=Math.floor((Bsign-t1*N[1])/N[0]),t0=Math.floor(sum/2),t2=sum-t0,t3=Math.floor(Bkg/N[3]),t=[t0,t1,t2,t3],p=prod(t);profiles++;
  if(!max||p>max.p)max={t,p}
 }
 // Cross-check balanced allocations against exhaustive tiny profiles.
 let tiny=0;for(let B=8;B<=80;B++){let best=0,best2=0;for(let a=1;2*a<=B;a++)for(let b=1;2*a+3*b<=B;b++)for(let c=1;2*a+3*b+2*c<=B;c++)best=Math.max(best,a*b*c);for(let b=1;3*b+4<=B;b++){let s=Math.floor((B-3*b)/2);best2=Math.max(best2,Math.floor(s/2)*Math.ceil(s/2)*b)}if(best!==best2)throw Error("balanced");tiny++}
 return{anchor,base,source:"PR821 acc5ad25b1c2f51f6658cbff664661f726305ffe, SkelParams.lean and public note; pending, not accepted",slack:enumerate(1147,487),nominalRefund:enumerate(1147+123904,487),wholeBudget:{t:max.t,product:max.p.toString(),profiles,idealBitsSaved:Math.log2(Number(max.p)/8),fixedCarryWire:wire(max.t)},tiny,scope:"optimistic linear per-target work pricing t (not proved for t>2), all leaves evaluated on honest success, fixed other wire fields; inherited signing slack is submitter-reported; nominal refund not certified"}
}
console.log(JSON.stringify(leafScreen(),null,2));
