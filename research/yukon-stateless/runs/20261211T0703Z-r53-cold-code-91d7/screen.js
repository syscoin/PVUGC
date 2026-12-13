// Inputs: four exact Lean source texts in listed order (results.json).
function screen(src){
const defs={};for(const s of src)for(const m of s.matchAll(/^def (CODE_\w+) : List \(BitVec 32\) := \[([\s\S]*?)\]/gm))defs[m[1]]=[...m[2].matchAll(/0x([0-9a-f]+)#32/g)].map(x=>parseInt(x[1],16)>>>0);
const sign=src[3].match(/def signCode : List \(BitVec 32\) :=([\s\S]*?)\n\n/)[1].match(/CODE_\w+/g);const ranges={};let words=[],owners=[];for(const name of sign){if(!defs[name])throw Error(name);ranges[name]=[words.length,words.length+defs[name].length];words.push(...defs[name]);owners.push(...defs[name].map(()=>name));}
function sx(v,n){return (v<<(32-n))>>(32-n)}
function jump(w){const op=w&127;if(op===111)return sx(((w>>>31)<<20)|(((w>>>12)&255)<<12)|(((w>>>20)&1)<<11)|(((w>>>21)&1023)<<1),21);if(op===99)return sx(((w>>>31)<<12)|(((w>>>7)&1)<<11)|(((w>>>25)&63)<<5)|(((w>>>8)&15)<<1),13);return null}
const edges=[];let indirect=[];for(let i=0;i<words.length;i++){const w=words[i],d=jump(w);if(d!==null){const j=i+d/4;if(!Number.isInteger(j)||j<0||j>=words.length)throw Error("bad target");if(owners[i]!==owners[j])edges.push([i,j,owners[i],owners[j],w&127,(w>>>7)&31]);}if((w&127)===103)indirect.push([i,owners[i],w.toString(16)]);}
const sets=[
["pack_sig","muladd_limbs32","store_le_bytes"],
["pack_sig"],
["ht_sign","hs_path","ht_open3","hs_coefs","hs_leaf","hs_ub","hs_again","hs_pre0"],
["bgs_sign","bgs_build_owner","restore"],
["divmod_128_64","unrank_cw","check_hmsg","decode_hmsg_fields","build_dp0_only","unrank_wots","unrank_half"],
["pack_sig","muladd_limbs32","store_le_bytes","ht_sign","hs_path","ht_open3","hs_coefs","hs_leaf","hs_ub","hs_again","hs_pre0","bgs_sign","bgs_build_owner","restore"],
["pack_sig","muladd_limbs32","store_le_bytes","ht_sign","hs_path","ht_open3","hs_coefs","hs_leaf","hs_ub","hs_again","hs_pre0","bgs_sign","bgs_build_owner","restore","divmod_128_64","unrank_cw","check_hmsg","decode_hmsg_fields","build_dp0_only","unrank_wots","unrank_half"]
].map(a=>a.map(n=>"CODE_"+n));
function pop(x){x>>>=0;let n=0;while(x){x=(x&(x-1))>>>0;n++}return n}
function group(w,profile){const op=w&127;let mask=127;if(profile>=1&&![0x37,0x17,0x6f].includes(op))mask|=0x7000;if(profile>=2&&[0x33,0x3b].includes(op))mask|=0xfe000000;if(profile>=2&&[0x13,0x1b].includes(op)&&[1,5].includes((w>>>12)&7))mask|=0xfc000000;if(profile>=3&&[0x03,0x23,0x13].includes(op))mask|=0x000f8000;if(profile>=4&&[0x03,0x23,0x13,0x33,0x3b].includes(op))mask|=op===0x23?0x01f00000:0x00000f80;return (w&mask)>>>0}
function codec(ws,profile,dictMin){const by=new Map(),freq=new Map();for(const w of ws)freq.set(w,(freq.get(w)||0)+1);const dict=new Set([...freq].filter(([w,c])=>c>=dictMin).map(([w])=>w));for(const w of ws){const k=dict.has(w)?"d"+w:"g"+group(w,profile);if(!by.has(k))by.set(k,[]);by.get(k).push(w)}
const entries=[...by.values()].map(a=>{let v=0;for(const w of a)v=(v|(w^a[0]))>>>0;return {v,base:(a[0]&~v)>>>0,n:a.length,a}});
const tags=new Map();for(let i=0;i<entries.length;i++)for(const w of entries[i].a)tags.set(w,i);
const tagBits=Math.ceil(Math.log2(entries.length));let bits=[];function put(v,n){for(let j=0;j<n;j++)bits.push((v>>>j)&1)}for(const w of ws){let k=tags.get(w),e=entries[k];put(k,tagBits);for(let j=0;j<32;j++)if((e.v>>>j)&1)put(w>>>j,1)}
let pos=0;function get(n){let v=0;for(let j=0;j<n;j++)v|=bits[pos++]<<j;return v>>>0}for(const w of ws){let e=entries[get(tagBits)],r=e.base;for(let j=0;j<32;j++)if((e.v>>>j)&1)r|=get(1)<<j;if((r>>>0)!==w)throw Error("roundtrip");}if(pos!==bits.length)throw Error("length");
return {profile,dictMin,entries:entries.length,tagBits,payloadBits:bits.length,tableBytes:8*entries.length,container:Math.ceil(bits.length/8)+8*entries.length+4}}
const results=[];for(const set of sets){const chosen=new Set(set),ws=words.filter((w,i)=>chosen.has(owners[i]));const inbound=edges.filter(e=>!chosen.has(e[2])&&chosen.has(e[3])),outbound=edges.filter(e=>chosen.has(e[2])&&!chosen.has(e[3]));const inTargets=[...new Set(inbound.map(e=>e[1]))],outTargets=[...new Set(outbound.map(e=>e[1]))];const profiles=[];for(let pr=0;pr<5;pr++)for(const dm of [2,3,4,6,8,12,100000])profiles.push(codec(ws,pr,dm));profiles.sort((a,b)=>a.container-b.container);let best=profiles[0],gross=4*ws.length-best.container;
results.push({set,words:ws.length,inbound:inbound.length,inTargets,outbound:outbound.length,outTargets,indirect:indirect.filter(e=>chosen.has(e[1])),best,gross,engineBudgetFor500:gross-500,profiles});}
return {wordCount:words.length,rangeCount:sign.length,expectedWords:2557,edges:edges.length,indirect,ranges,results}}
// Node invocation: node screen.js source1 source2 source3 source4
const fs=require('fs');console.log(JSON.stringify(screen(process.argv.slice(2).map(p=>fs.readFileSync(p,'utf8'))),null,2));
