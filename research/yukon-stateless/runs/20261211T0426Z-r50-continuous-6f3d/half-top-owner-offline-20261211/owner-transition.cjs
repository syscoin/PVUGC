#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Diagnostic adaptation of public#809 CodeWBase.clsN/nt; see SOURCE-ATTRIBUTION.md.
"use strict";
const start=Date.now();
const result=(function(){
const cls=(r,a,b)=>a===b?0:a%(r<2?32:64)===b%(r<2?32:64)?1:a%(r===0?2:r===1?4:8)===b%(r===0?2:r===1?4:8)?2:3;
const nxt=(r,k,l,x)=>x===l?[0,0,1,2][k]:(x%(r===0?4:8)===l%(r===0?4:8)?2:3);
const initial=[];
for(const U of [8,16,32,64]){
 let expected=null;
 for(let t=0;t<64;t++){
  const row=[0,0,0,0]; for(let u=0;u<64;u++)row[cls(0,u%U,t%U)]++;
  if(expected&&JSON.stringify(row)!==JSON.stringify(expected))throw Error("nonuniform target class");
  expected=row;
 }
 initial.push({U,counts_over_64:expected,target_residues:64,enumerated_pairs:4096});
}
const transitions=[];
for(const [r,width,L] of [[0,8,16],[1,128,16],[2,512,8]]){
 let cases=0;
 for(let a=0;a<width;a++)for(let b=0;b<width;b++)for(let l=0;l<L;l++)for(let x=0;x<L;x++){
  const actual=cls(r+1,(a*L+l)%512,(b*L+x)%512),expected=nxt(r,cls(r,a,b),l,x);
  if(actual!==expected)throw Error("transition mismatch "+JSON.stringify({r,a,b,l,x,actual,expected}));
  cases++;
 }
 transitions.push({round_form:r,owner_width:width,leaf_count:L,checked_cases:cases,passed:true});
}
return {initial,transitions};
})();
process.stdout.write(JSON.stringify({kind:"FINITE_U8_FIRST_OWNER_TRANSITION_CHECK_NOT_LEAN",observed_utc:new Date().toISOString(),seconds:(Date.now()-start)/1000,...result},null,2)+"\n");
