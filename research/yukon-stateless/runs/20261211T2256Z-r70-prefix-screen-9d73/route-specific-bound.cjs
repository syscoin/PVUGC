function bound(){
 function words(c,e){if(!c.length)return e===0?[[]]:[];let a=[];for(let x=0;x<=Math.min(c[0],e);x++)for(let v of words(c.slice(1),e-x))a.push([x,...v]);return a}
 const book=words([7,7,7,7,7],15),n=book.length,W=65025, row=Array(n).fill(0),col=Array(n).fill(0);let E=0;
 for(let i=0;i<n;i++)for(let j=0;j<n;j++){if(book[j].slice(0,4).every((x,k)=>x>=book[i][k])){row[i]++;col[j]++;E++}}
 // Integer optimal linear deficit bound over 0 <= x_i <= cap, sum x_i = deficit.
 function maxLoss(degrees,cap,deficit){let d=degrees.slice().sort((a,b)=>b-a),z=0;for(let x of d){let a=Math.min(cap,deficit);z+=x*a;deficit-=a;if(!deficit)break}if(deficit)throw Error("deficit");return z}
 const old=20683962/270608040000;
 let a=Math.floor(W/n),k=W%n,minDiag=(n-k)*a*a+k*(a+1)*(a+1);
 let profiles=[];for(let m=Math.ceil(W/n);m<=60;m++){let D=n*m-W,loss1=maxLoss(row,m,D),loss2=maxLoss(col,m,D),cross=Math.max(0,m*m*E-m*(loss1+loss2)),num=minDiag+cross,den=32*W*W;profiles.push({cap:m,deficit:D,loss1,loss2,minDiag,cross,num,den,ratio:num/den/old})}
 // Exhaustive small integer weights validate the greedy linear bound and the product inequality.
 let checks=0;for(let d=2;d<=3;d++)for(let e=0;e<=2;e++){let b=words(Array(d).fill(1),e),n=b.length,edges=[],row=Array(n).fill(0),col=Array(n).fill(0);for(let i=0;i<n;i++)for(let j=0;j<n;j++)if(b[j].slice(0,d-1).every((x,k)=>x>=b[i][k])){edges.push([i,j]);row[i]++;col[j]++}
 for(let m=1;m<=3;m++)for(let W=1;W<=m*n;W++){let all=words(Array(n).fill(m),W),D=n*m-W,L=Math.max(0,m*m*edges.length-m*(maxLoss(row,m,D)+maxLoss(col,m,D)));for(let a of all)for(let b of all){let s=edges.reduce((t,[i,j])=>t+a[i]*b[j],0);if(s<L)throw Error("invalid bound");checks++}}}
 return {n,W,E,minDiag,pairs:n*n,checks,profiles,scope:"all 32 routes uniform, each route independent arbitrary rank map over same fixed-sum book with max per-word rank multiplicity m and total 65025; bounds direct q1 only, no adaptive security result"}
}
console.log(JSON.stringify(bound(),null,2));
