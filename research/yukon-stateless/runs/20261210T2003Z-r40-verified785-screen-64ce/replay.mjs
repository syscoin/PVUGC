function replace(s,a,b){if(s.split(a).length!==2)throw Error("nonunique: "+a.slice(0,100));return s.replace(a,b)}
function imagePort(A,B,C,sign){
 const re=/def vfDataQ : List Byte := \[[\s\S]*?\]/;if(A.match(re)?.[0]!==B.match(re)?.[0])throw Error("stream changed");
 return [replace(replace(A,A.match(re)[0],C.match(re)[0]),"verifyImage.byteSize = 5932","verifyImage.byteSize = 5931"),replace(sign,"signImage.byteSize = 11888","signImage.byteSize = 11887")];
}
function replay(img){
 const read=(s,n,bits)=>[...s.match(new RegExp("def "+n+"[^=]*:= \\[([\\s\\S]*?)\\]"))[1].matchAll(new RegExp("(0x[0-9a-fA-F]+|\\d+)#"+bits,"g"))].map(x=>Number(x[1]));
 const raw=read(img,"roBytes",8),packed=read(img,"vfDataQ",8),stream=packed.slice(255),prefix=824,gap=479,mem=new Uint8Array(1424);
 if(raw.length!==1424)throw Error("raw size");mem.set(raw.slice(0,prefix));mem.set(stream,prefix+gap);
 let p=0,s=0,l=0,c=0,min=Infinity,offsets=[[824,0]],prefixReads=[];
 while(p<600){if(s>=stream.length||mem[prefix+gap+s]!==stream[s])throw Error("read");let b=mem[prefix+gap+s++];if(b<128){if(raw[prefix+p]!==b)throw Error("literal");mem[prefix+p++]=b;l++}else{if(s>=stream.length||mem[prefix+gap+s]!==stream[s])throw Error("dist");let d=mem[prefix+gap+s++],n=256-b;if(d<1||d>p+prefix||p+n>600)throw Error("bounds");for(let i=0;i<n;i++){let from=prefix+p-d;if(from<prefix)prefixReads.push(from);let v=mem[from];if(v!==raw[prefix+p])throw Error("copy equality");mem[prefix+p++]=v}c++}if(p<600){min=Math.min(min,gap+s-p);if(p>gap+s)throw Error("overlap")}offsets.push([prefix+p,s]);}
 if(s!==stream.length||raw.some((v,i)=>mem[i]!==v))throw Error("end");return {stream,packedLength:packed.length,bytes:s,literals:l,copies:c,tokens:c+l,splitSteps:3600+8*c,unsplitSteps:3600+l+7*c,minUnreadGap:min,prefixReads,offsets};
}
export {imagePort,replay};
