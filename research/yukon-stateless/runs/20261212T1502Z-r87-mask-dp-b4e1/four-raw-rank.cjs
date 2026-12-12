"use strict";
// Four raw answers -> eight 128-bit values, low halves direct, high halves
// mixed along a cycle over GF(2^128). This is a proposed primitive only.
const P=(1n<<128n)|0x87n, M=(1n<<128n)-1n;
function mul(a,b){let v=0n;for(;b;b>>=1n){if(b&1n)v^=a;a<<=1n;if(a>>128n)a^=P}return v&M}
function inv(a){if(!a)throw Error("zero inverse");let b=(1n<<128n)-2n,v=1n;for(;b;b>>=1n){if(b&1n)v=mul(v,a);a=mul(a,a)}return v}
function rank(rows){
 rows=rows.map(r=>[...r]);let n=0;
 for(let j=0;j<4;j++){let k=rows.findIndex((r,i)=>i>=n&&r[j]!==0n);if(k<0)continue;
 [rows[k],rows[n]]=[rows[n],rows[k]];let a=inv(rows[n][j]);
 rows[n]=rows[n].map(x=>mul(x,a));
 for(let i=n+1;i<rows.length;i++){let b=rows[i][j];if(b)rows[i]=rows[i].map((x,k)=>x^mul(b,rows[n][k]))}
 n++;
 }return n
}
function pop(n){let c=0;for(;n;n>>=1)c+=n&1;return c}
function experiment(){
 let raw=Array.from({length:4},(_,i)=>Array.from({length:4},(_,j)=>i===j?1n:0n));
 let syn=Array.from({length:4},(_,i)=>Array.from({length:4},(_,j)=>i===j?1n:(i+1)%4===j?2n:0n));
 if(rank(syn)!==4)throw Error("noninvertible");
 let cases=0,determined=0,extra=0,byRaw=Array.from({length:5},()=>({cases:0,determined:0,extra:0})),witness=null;
 for(let a=0;a<16;a++)for(let b=0;b<16;b++){
  let rows=[...raw.filter((_,i)=>(a>>i)&1),...syn.filter((_,i)=>(b>>i)&1)],k=rank(rows);
  for(let i=0;i<4;i++)if(!((b>>i)&1)){
   let det=rank([...rows,syn[i]])===k,ends=!!((a>>i)&1)&&!!((a>>((i+1)%4))&1);
   cases++;byRaw[pop(a)].cases++;
   if(det){determined++;byRaw[pop(a)].determined++;if(!ends){extra++;byRaw[pop(a)].extra++;if(!witness)witness={rawMask:a,knownSynMask:b,target:i}}}
   if(ends&&!det)throw Error("endpoint consistency");
  }
 }
 return {fieldPolynomial:P.toString(16),synRank:rank(syn),cases,determined,determinedWithoutBothEndpoints:extra,byRaw,witness};
}
console.log(JSON.stringify(experiment(),null,2));
