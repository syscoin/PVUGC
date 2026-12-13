// R79 exact old weighted 3-round direct mean under iid uniform owners.
// CodeWBase live blob 44ca1989e91e28af6c85c91d01ac1d0fda311338.
// Counts child-open reconstruction per coveredD for the depth-three middle round.
function run(){
const wt=[4,4,4,5,6,8,7,5,5,5,6,7,9,7,6,5,5,5,5,7,7,6,5,4,4,5,5,6,5,4,4,4,5,5,5,5,4,5,5,5,5,5,6,6,6,7,7];
const W=[];for(let a=0;a<=8;a++)for(let b=0;b<=8;b++){let c=9-a-b;if(c>=0&&c<=6)W.push([a,b,c]);}
if(W.length!==47||wt.reduce((a,b)=>a+b,0)!==255)throw Error("book");
const cls=x=>x===0?0:x%64===0?1:x%8===0?2:3;
const size=[1,7,56,448];let checks=0;
for(let o=0;o<512;o++)for(let x=0;x<8;x++){let c=cls(o),n=cls((8*o+x)%512),e=x===0?[0,0,1,2][c]:3;if(n!==e)throw Error("class");checks++;}
const meet=(a,b,x)=>{let m=0;for(let h=0;h<3;h++){if(x&(1<<(2-h))){m|=1<<h;break;}if(b[h]>=a[h])m|=1<<h;}return m;};
const table=Array.from({length:8},()=>Array.from({length:8},()=>Array(64).fill(0)));
for(let i=0;i<W.length;i++){const arr=Array.from({length:8},(_,x)=>W.map(b=>meet(W[i],b,x)));for(let j=0;j<W.length;j++)for(let k=0;k<W.length;k++){const z=wt[i]*wt[j]*wt[k];for(let x=0;x<8;x++)for(let y=0;y<8;y++)table[x][y][8*arr[x][j]+arr[y][k]]+=z;}}
const M=Array.from({length:16},()=>Array(16).fill(0n));
for(let i=0;i<4;i++)for(let j=0;j<4;j++)for(let x=0;x<8;x++)for(let y=0;y<8;y++){
let leaves=(i<=1?1<<x:0)|(j<=1?1<<y:0), childMask=((leaves&240)===240?1:0)|((leaves&12)===12?2:0)|((leaves&2)===2?4:0);
let ni=x===0?[0,0,1,2][i]:3,nj=y===0?[0,0,1,2][j]:3;
if(i!==0&&j!==0&&ni!==0&&nj!==0)continue;
for(let a=0;a<8;a++)for(let b=0;b<8;b++)if(((i===0?a:0)|(j===0?b:0)|childMask)===7)M[4*i+j][4*ni+nj]+=BigInt(table[x][y][8*a+b]);
}
let v=Array.from({length:16},(_,i)=>BigInt(size[i>>2]*size[i&3])),D=512n**2n,den=255n**3n*64n;let rows=[];
for(let r=1;r<=12;r++){let u=Array(16).fill(0n);for(let i=0;i<16;i++)for(let j=0;j<16;j++)u[j]+=v[i]*M[i][j];v=u;D*=den;let n=v.reduce((a,b)=>a+b,0n);rows.push({round:r,num:String(n),den:String(D),p:Number(n)/Number(D),log2:Math.log2(Number(n)/Number(D))});}
return {checks,rows,matrix:M.map(row=>row.map(String))};}
if(typeof module!=="undefined"&&require.main===module)console.log(JSON.stringify(run(),null,2));
