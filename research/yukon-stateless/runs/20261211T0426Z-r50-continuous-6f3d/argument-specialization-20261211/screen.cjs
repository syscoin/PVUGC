"use strict";
// Read-only bounded research projection, not an assembled or proved candidate.
// Upstream source pins and Apache-2.0 attribution: public-inputs.json and SOURCE-ATTRIBUTION.md.
function utf8(s){const a=[];for(const ch of s){const x=ch.codePointAt(0);if(x<128)a.push(x);else if(x<2048)a.push(192|(x>>6),128|(x&63));else if(x<65536)a.push(224|(x>>12),128|((x>>6)&63),128|(x&63));else a.push(240|(x>>18),128|((x>>12)&63),128|((x>>6)&63),128|(x&63));}return a;}
function sha256(input){const b=typeof input==="string"?utf8(input):Array.from(input),len=b.length*8,K=[],H=[],ro=(x,n)=>(x>>>n)|(x<<(32-n));let p=2;while(K.length<64){let prime=true;for(let j=2;j*j<=p;j++)if(p%j===0){prime=false;break;}if(prime){if(H.length<8)H.push((Math.sqrt(p)%1*4294967296)|0);K.push((Math.cbrt(p)%1*4294967296)|0);}p++;}b.push(128);while(b.length%64!==56)b.push(0);let hi=Math.floor(len/4294967296),lo=len>>>0;for(let s=24;s>=0;s-=8)b.push(hi>>>s&255);for(let s=24;s>=0;s-=8)b.push(lo>>>s&255);for(let o=0;o<b.length;o+=64){let w=new Array(64);for(let i=0;i<16;i++)w[i]=(b[o+4*i]<<24)|(b[o+4*i+1]<<16)|(b[o+4*i+2]<<8)|b[o+4*i+3];for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ro(x,7)^ro(x,18)^(x>>>3))+w[i-7]+(ro(y,17)^ro(y,19)^(y>>>10)))|0;}let[a,c,d,e,f,g,h,j]=H;for(let i=0;i<64;i++){let t=(j+(ro(f,6)^ro(f,11)^ro(f,25))+((f&g)^(~f&h))+K[i]+w[i])|0,u=((ro(a,2)^ro(a,13)^ro(a,22))+((a&c)^(a&d)^(c&d)))|0;j=h;h=g;g=f;f=(e+t)|0;e=d;d=c;c=a;a=(t+u)|0;}const z=[a,c,d,e,f,g,h,j];for(let i=0;i<8;i++)H[i]=(H[i]+z[i])|0;}return H.map(x=>(x>>>0).toString(16).padStart(8,"0")).join("");}
function sx(x,n){return x>=2**(n-1)?x-2**n:x}
function dec(w,pc){
 const op=w&127,rd=(w>>>7)&31,f=(w>>>12)&7,a=(w>>>15)&31,b=(w>>>20)&31,f7=w>>>25;
 let name="",imm=null,target=null;
 if(op===0x33){name=({0:"add",1:"sll",2:"slt",3:"sltu",4:"xor",5:"srl",6:"or",7:"and"})[f];if(f7===32)name=f===0?"sub":"sra";if(f7===1)name=["mul","mulh","mulhsu","mulhu","div","divu","rem","remu"][f];}
 else if(op===0x13){name=["addi","slli","slti","sltiu","xori","srli","ori","andi"][f];imm=f===1||f===5?((w>>>20)&63):sx(w>>>20,12);if(f===5&&(w>>>26)===16)name="srai";}
 else if(op===3){name=["lb","lh","lw","ld","lbu","lhu","lwu"][f];imm=sx(w>>>20,12);}
 else if(op===35){name=["sb","sh","sw","sd"][f];imm=sx(((w>>>25)*32)+rd,12);}
 else if(op===55){name="lui";imm=sx(w>>>12,20);}
 else if(op===99){name=({0:"beq",1:"bne",4:"blt",5:"bge",6:"bltu",7:"bgeu"})[f];imm=sx(((w>>>31)*4096)+(((w>>>7)&1)*2048)+(((w>>>25)&63)*32)+(((w>>>8)&15)*2),13);target=pc+imm;}
 else if(op===111){name="jal";imm=sx(((w>>>31)*1048576)+(((w>>>12)&255)*4096)+(((w>>>20)&1)*2048)+(((w>>>21)&1023)*2),21);target=pc+imm;}
 else if(op===103){name="jalr";imm=sx(w>>>20,12);}
 else if(w===115)name="ecall";else name="unknown";
 return {pc,hex:w.toString(16).padStart(8,"0"),name,rd,a,b,imm,target};
}
function hf(a){let fs=new Map;for(const x of a)fs.set(x,(fs.get(x)||0)+1);let counter=256,q=[...fs].map(([s,w])=>({s,w,x:[s]})),ls={};for(const[s]of fs)ls[s]=0;while(q.length>1){q.sort((a,b)=>a.w-b.w||a.s-b.s);let x=q.shift(),y=q.shift();for(const s of x.x.concat(y.x))ls[s]++;q.push({s:counter++,w:x.w+y.w,x:x.x.concat(y.x)});}const bits=a.reduce((n,x)=>n+ls[x],0),max=Math.max(...Object.values(ls));return{bits,symbols:fs.size,max,compressed:Math.ceil(bits/8),container:Math.ceil(bits/8)+fs.size+max+4,lengths:ls};}
const leb=(n)=>{const a=[];do{let b=n%128;n=Math.floor(n/128);if(n)b+=128;a.push(b);}while(n);return a;};
const DELETES={
  "CODE_kg_start": [
    4,
    7,
    17
  ],
  "CODE_KG_ms_search": [
    6,
    9
  ],
  "CODE_ms_hjoin": [
    3,
    6,
    10
  ],
  "CODE_ms_htip": [
    5,
    8,
    12,
    13,
    16,
    17,
    18,
    19
  ],
  "CODE_hash_merge_m": [
    0,
    1,
    2,
    3
  ],
  "CODE_KG_ht_tree": [
    25,
    26,
    28
  ],
  "CODE_run_fold": [
    1,
    2,
    28,
    32
  ],
  "CODE_run_chain": [
    0,
    8,
    9,
    10,
    22,
    23,
    38
  ]
};
function run(inputs) {
  for (const x of Object.values(inputs.files)) if (sha256(x.text)!==x.sha256 || utf8(x.text).length!==x.bytes) throw new Error("Source pin mismatch: "+x.file);
  const source=inputs.files["Img.lean"].text+"\n"+inputs.files["ImgKeygen.lean"].text, defs={};
  for(const m of source.matchAll(/def\s+(CODE_[A-Za-z0-9_]+)\s*:\s*List\s*\(BitVec 32\)\s*:=\s*\[([\s\S]*?)\]/g)) defs[m[1]]=[...m[2].matchAll(/0x([0-9a-fA-F]+)#32/g)].map(x=>parseInt(x[1],16));
  const section=inputs.files["ImgKeygen.lean"].text.match(/def keygenCode[\s\S]*?(?=\ndef kroBytes)/)[0], names=[...section.matchAll(/\bCODE_[A-Za-z0-9_]+\b/g)].map(x=>x[0]);
  const census=[],ins=[];let offset=0;
  for(const name of names){if(!defs[name])throw new Error("Missing literal "+name);const ws=defs[name];census.push({name,start:offset,pc:4096+4*offset,count:ws.length,bytes:4*ws.length});for(let j=0;j<ws.length;j++){const x=dec(ws[j],4096+4*(offset+j));if(x.name==="unknown")throw new Error("Unknown instruction");ins.push({...x,routine:name,local:j,index:offset+j});}offset+=ws.length;}
  if(ins.length!==914||names.length!==24)throw new Error("Unexpected base guest");
  const calls=ins.filter(x=>x.name==="jal"&&x.rd!==0).map(x=>{const target=census.find(c=>c.pc<=x.target&&x.target<c.pc+c.bytes);return{sourceRoutine:x.routine,sourceLocal:x.local,sourcePc:x.pc,linkRegister:x.rd,targetPc:x.target,targetRoutine:target?.name||null,targetLocal:target?(x.target-target.pc)/4:null};});
  const deleted=new Set(ins.filter(i=>(DELETES[i.routine]||[]).includes(i.local)).map(i=>i.index)),indexMap={};let n=0;
  for(const x of ins)if(!deleted.has(x.index))indexMap[x.index]=n++;
  const nextIndex=i=>{while(deleted.has(i))i++;if(indexMap[i]===undefined)throw new Error("Missing target "+i);return indexMap[i];};
  const projected=[],replacements=[];
  for(const i of ins){if(deleted.has(i.index))continue;const x={...i},why=[];
    if((i.routine==="CODE_KG_ms_search"&&[179,225].includes(i.local))||(i.routine==="CODE_ms_read"&&i.local===3)){x.a=0;why.push("few mask zero");}
    if(i.routine==="CODE_hash_merge_m"&&i.local===4){x.b=10;why.push("Merkle high bit zero");}
    if(i.routine==="CODE_hash_merge_m"&&i.local===5){x.b=0;why.push("tree0 header");}
    if(i.routine==="CODE_run_fold"&&i.local===3){x.a=0;x.imm=19;why.push("layer3 parity");}
    if(i.routine==="CODE_run_fold"&&[10,34].includes(i.local)){x.a=0;x.imm=10;why.push("layer3 parity");}
    if((i.routine==="CODE_run_fold"&&i.local===14)||(i.routine==="CODE_run_chain"&&i.local===1)){x.b=0;why.push("tree0");}
    if(i.target!==null){x.target=4096+4*nextIndex((i.target-4096)/4);x.imm=x.target-(4096+4*indexMap[i.index]);if(x.imm!==i.imm)why.push("relocation");}
    x.newIndex=indexMap[i.index];if(why.length)replacements.push({index:i.index,routine:i.routine,local:i.local,old:{op:i.name,rd:i.rd,a:i.a,b:i.b,imm:i.imm},new:{op:x.name,rd:x.rd,a:x.a,b:x.b,imm:x.imm},why});projected.push(x);
  }
  const branches=new Set(["beq","bne","bltu","bgeu","blt","bge"]),stores=new Set(["sd","sw","sb"]),loads=new Set(["ld","lwu","lhu","lb"]),rr=new Set(["add","sub","sll","sltu","xor","srl","or","and","mul","mulhu","divu","remu"]),ri=new Set(["addi","andi","ori","xori","slli","srli","jalr"]),opnames=[...new Set(ins.map(x=>x.name))].sort();
  function encode(list){const streams=[[],[],[]];for(const i of list){let regs=[],imm=[];
    if(rr.has(i.name))regs=[i.rd,i.a,i.b];else if(ri.has(i.name)||loads.has(i.name))regs=[i.rd,i.a];else if(branches.has(i.name)||stores.has(i.name))regs=[i.a,i.b];else if(["lui","jal"].includes(i.name))regs=[i.rd];
    if(i.imm!==null){let v=i.imm;if(branches.has(i.name)||i.name==="jal")v/=4;else if(["ld","sd","lwu","sw","lhu"].includes(i.name))v/=({ld:8,sd:8,lwu:4,sw:4,lhu:2}[i.name]);if(!Number.isInteger(v))throw new Error("Fractional immediate");imm=leb(v<0?-2*v-1:2*v);}
    streams[0].push(opnames.indexOf(i.name));streams[1].push(...regs);streams[2].push(...imm);
  }const books=streams.map(a=>({decoded:a.length,...hf(a)}));const raw=books.reduce((n,b)=>n+b.container,0)+198+66,padding=raw%2;return{books,streams,raw,padding,data:raw+padding,engine:796,image:796+raw+padding};}
  const before=encode(ins),after=encode(projected),rawBytes=ins.flatMap(x=>{const w=parseInt(x.hex,16);return[w&255,(w>>>8)&255,(w>>>16)&255,(w>>>24)&255];});
  if(before.image!==3346||before.books.map(x=>x.container).join()!=="487,1080,719")throw new Error("Baseline container did not reproduce");
  return {
    kind:"BOUNDED_KEYGEN_ARGUMENT_SPECIALIZATION_SCREEN",status:"REJECTED_AS_MATERIAL_RESEARCH_LANE",source_commit:inputs.revision,
    source_pins:Object.values(inputs.files).map(({text,...x})=>x),
    execution:"Pure JavaScript executed in the functions cloud V8 isolate; no local compiler, candidate build or cache mutation.",
    candidate_status:"Unassembled and unproved source-level size projection. New caller-invariant and full-image proofs remain open.",
    baseline:{routines:census.length,guest_instructions:ins.length,direct_jal_calls:calls.length,guest_code_bytes:rawBytes.length,guest_data_bytes:198,guest_image_bytes:rawBytes.length+198,raw_code_sha256:sha256(rawBytes)},
    projection:{deleted_words:deleted.size,deleted_raw_bytes:4*deleted.size,remaining_words:projected.length,semantic_operand_rewrites:replacements.filter(x=>x.why.some(y=>y!=="relocation")).length,relative_control_flow_relocations:replacements.filter(x=>x.why.includes("relocation")).length,projected_gain_bytes:before.image-after.image,deleted_by_routine:DELETES},
    encoding:{before,after,note:"Size-only canonical Huffman valuation, not byte-identical output. Alphabetic opcode IDs are a bijection. Book headers include four fixed bytes, one byte per symbol and one count per code length. Fixed data overhead is198 original bytes plus33 descriptors and33 handler-map bytes, rounded to even; engine held optimistically at796 bytes."},
    census,calls,instructions:ins,projected_instructions:projected,replacements,
    limitations:[
      "No exact transformed executable, Lean certificate, source-policy gate, official score or acceptance exists for this projection.",
      "Established original caller invariants motivate the projection; their preservation across all transformed calls is an open proof obligation.",
      "Failure, collision, lazy/batch and duplicate-handling paths remain required for arbitrary oracles.",
      "The full914-record and native-boot/image-link facts would need regeneration for880 records.",
      "No conclusion of global impossibility is drawn; the bounded lane lacks a credible200-byte net saving."
    ]
  };
}
if (typeof module !== "undefined") module.exports = {run};
if (typeof require !== "undefined" && require.main === module) {
  const fs = require("node:fs");
  const path = process.argv[2] || "public-inputs.json";
  const inputs = JSON.parse(fs.readFileSync(path, "utf8"));
  process.stdout.write(JSON.stringify(run(inputs), null, 2) + "\n");
}
