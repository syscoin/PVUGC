function adapt(source){
 const s=source.indexOf(" let G=transfer.slice"),e=source.indexOf(" let out=[];",s),end=source.indexOf("const fs=require");
 if(s<0||e<s||end<e)throw Error("R81 source mismatch");
 return source.slice(0,s)+`let G=transfer.profiles.map(p=>{let N=BigInt(p.N),den=BigInt(p.den),m=Array(100).fill(0n),i=0;for(let a=0;a<=1;a++)for(let b=a;b<=9;b++)m[10*a+b]=m[10*b+a]=BigInt(p.rows[i++]);if(i!==p.rows.length||den!==N**3n*512n**2n)throw Error("rows");return {N,den,m,d:9,desc:"partition mask="+p.mask}});\n`+source.slice(e,end);
}
function compose(source,book,results){return Function(adapt(source)+"return run")( )(book,results)}

const fs=require('fs');console.log(JSON.stringify(compose(fs.readFileSync(process.argv[2],'utf8'),fs.readFileSync(process.argv[3],'utf8'),JSON.parse(fs.readFileSync(process.argv[4],'utf8'))),null,2));
