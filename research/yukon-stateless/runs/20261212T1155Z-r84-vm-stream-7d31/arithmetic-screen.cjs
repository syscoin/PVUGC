function extract(s,name){let i=s.indexOf("def "+name+" ");return s.slice(i,s.indexOf("]",i)+1).match(/(?:0x[0-9a-f]+#64|none)/g).map(x=>x==="none"?null:BigInt(x.slice(0,-3)))}
function codec(input,n,opt,decode=false){
  let lo=0,hi=65535,code=0,under=0,at=0,buf=[],prob=new Map(),ops=0,contexts=0;
  const read=()=>input[at++]??0, emit=b=>{buf.push(b);while(under){buf.push(1-b);under--}};
  if(decode)for(let j=0;j<16;j++)code=code*2+read();
  function bit(ctx,b=0){ops++;let p=prob.get(ctx)??2048;let cut=lo+Math.floor((hi-lo+1)*p/4096)-1;
    if(decode)b=+(code>cut);
    if(b)lo=cut+1;else hi=cut;
    let p1=b?p-(p>>opt.rate):p+((4096-p)>>opt.rate);prob.set(ctx,Math.max(1,Math.min(4095,p1)));
    while(true){if(hi<32768){if(!decode)emit(0)}else if(lo>=32768){if(!decode)emit(1);else code-=32768;lo-=32768;hi-=32768}else if(lo>=16384&&hi<49152){if(!decode)under++;else code-=16384;lo-=16384;hi-=16384}else break;lo*=2;hi=hi*2+1;if(decode)code=code*2+read()}
    return b;
  }
  function tree(ctx,k,v=0){let t=1;for(let j=k-1;j>=0;j--)t=t*2+bit(ctx*512+t, (v>>>j)&1);return t-(1<<k)}
  let arr=[],prevOp=0,prevRd=0,prevR1=0,prevR2=0,skip=0,prevI=new Map();
  for(let i=0;i<n;i++){
    let x=decode?null:input[i],isSkip=bit(100000000+skip,+(x===null)); if(isSkip){arr.push(null);skip=Math.min(7,skip+1);continue}skip=0;
    let get=(j)=>decode?0:Number((x>>BigInt(j))&255n);
    let op=tree(1+(opt.context&1?prevOp:0),8,get(0));
    let vals=[get(8)>>3,get(16)>>3,get(24)>>3],reg=[];
    for(let j=0;j<3;j++){
      let old=[prevRd,prevR1,prevR2][j],v=vals[j],ctx=300+j*256+op;
      if(opt.context&2){let same=j===0?old:reg[0];if(bit(200000000+ctx,+(v===same)))v=same;else if(j>0&&bit(210000000+ctx,+(v===old)))v=old;else v=tree(ctx,5,v)}else v=tree(ctx,5,v);
      reg.push(v)
    }
    let imm=decode?0:Number(BigInt.asIntN(32,x>>32n)),pred=prevI.get(op)??0,orig=imm;
    if(opt.mode&1){if(bit(300000000+op,+(imm===pred)))imm=pred;else imm=immEncode(imm,op)}else imm=immEncode(imm,op);
    function immEncode(v,op){
      let c=1300+op,sgn=v<0,mag=sgn?-(v+1):v;
      if(opt.mode&2){let divisible=bit(310000000+op,+(v%8===0));if(divisible){v=decode?0:v/8;sgn=v<0;mag=sgn?-(v+1):v;}let val=encMag(mag,sgn,c+(divisible?256:0));return divisible?val*8:val}
      return encMag(mag,sgn,c);
    }
    function encMag(mag,sgn,c){let z=mag===0?0:32-Math.clz32(mag),len=tree(c,6,z);let m=len===0?0:2**(len-1);for(let j=len-2;j>=0;j--)m+=bit(400000000+c*32+j,(mag>>>j)&1)*2**j;return bit(500000000+c, +sgn)?-m-1:m}
    if(!decode&&imm!==orig)throw Error("imm");
    let word=(BigInt(imm>>>0)<<32n)|BigInt(reg[2]<<3)<<24n|BigInt(reg[1]<<3)<<16n|BigInt(reg[0]<<3)<<8n|BigInt(op);
    if(!decode&&word!==x)throw Error("word "+i+" "+word.toString(16)+" "+x.toString(16));
    arr.push(word);prevOp=op;[prevRd,prevR1,prevR2]=reg;prevI.set(op,imm);
  }
  if(!decode){under++;emit(lo>=16384?1:0)}
  return {bits:buf,arr,contexts:prob.size,ops};
}
// CLI: node screen.cjs VmSpec.lean SgVmSpec.lean
const fs=require('fs'); for(let k=0;k<2;k++){const a=extract(fs.readFileSync(process.argv[k+2],'utf8'),k?'sgUopsOpt':'kgUops64');let rows=[];for(let rate=3;rate<=6;rate++)for(let context=0;context<4;context++)for(let mode=0;mode<4;mode++){let opt={rate,context,mode};let enc=codec(a,a.length,opt);let dec=codec(enc.bits,a.length,opt,true);if(dec.arr.some((v,i)=>v!==a[i]))throw Error('roundtrip');rows.push({...opt,bytes:Math.ceil(enc.bits.length/8),contexts:enc.contexts,ops:enc.ops});}rows.sort((a,b)=>a.bytes-b.bytes);console.log(JSON.stringify({kind:k?'sign':'keygen',count:a.length,rows}));}
