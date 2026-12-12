function balanced(w,t){return Array.from({length:w},(_,i)=>Math.floor(t/w)+(i<t%w?1:0))}

function coeff(caps){let a=[1n];for(const c of caps){const b=Array(a.length+c).fill(0n);let s=0n;for(let i=0;i<b.length;i++){if(i<a.length)s+=a[i];if(i-c-1>=0&&i-c-1<a.length)s-=a[i-c-1];b[i]=s;}a=b;}return a}

function log(n){return n===0n?null:Math.log2(Number(n))}

function screen(){const rows=[];for(const [name,w,t,v,k] of [["top",21,950,399,3307506442500997944281898101581310n],["top_reference_work",21,946,399,3307506442500997944281898101581310n],["lower",20,1134,444,3930526883419144316374457391066171n],["lower_unlimited_relax",20,8880,444,3930526883419144316374457391066171n]]){let a=coeff(balanced(w,t));let rank=a.findIndex(x=>x>=k);rows.push({name,w,t,v,cap_counts:balanced(w,t),count:String(a[v]),bits:log(a[v]),required_bits:log(k),first_rank:rank,pass:a[v]>=k,at_central:log(a[Math.floor(t/2)]),central_pass:a[Math.floor(t/2)]>=k});}return rows}

function ideals(w,g){const n=g.length,all=(1<<n)-1,req=g.map((x,i)=>{let p=0;for(let j=0;j<i;j++)if(x&g[j])p|=1<<j;return p});let out=[];for(let a=0;a<=all;a++){if(req.every((p,i)=>!(a>>i&1)||(a&p)===p))out.push(all^a)}return out}

function pc(x){let n=0;while(x){x&=x-1;n++}return n}

function tuple(w,g,u){let a=Array(w).fill(0);for(let i=0;i<g.length;i++)if(u>>i&1)a[31-Math.clz32(g[i]&-g[i])]++;return a}

function coverage(words){let hits=0;for(const a of words)for(const b of words)for(const c of words)if((c&(a|b))===c)hits++;return {words:words.length,hits,total:words.length**3,exponent:words.length?-Math.log2(hits/words.length**3):null}}

function verify(){let schedules=0,cuts=0,comparisons=0,meets=0;const masks=[1,2,4,3,5,6];for(let n=0;n<=6;n++)for(let j=0;j<6**n;j++){let k=j;const g=Array.from({length:n},()=>{let m=masks[k%6];k=Math.floor(k/6);return m});let a=ideals(3,g),r=Array(n+1).fill(0);let seen=new Set();let t=a.map(u=>tuple(3,g,u));let b=coeff(balanced(3,n));for(let i=0;i<a.length;i++){let u=a[i],v=t[i];if(v.reduce((x,y)=>x+y,0)!==pc(u))throw Error("rank");if(seen.has(v.join(",")))throw Error("inject");seen.add(v.join(","));r[pc(u)]++;for(let q=0;q<a.length;q++){if(((u&a[q])===u)!==v.every((x,z)=>x<=t[q][z]))throw Error("order");comparisons++;if(!a.includes(u|a[q]))throw Error("union");meets++;}}if(r.some((x,i)=>BigInt(x)>b[i]))throw Error("capacity");schedules++;cuts+=a.length;}return {schedules,cuts,comparisons,union_checks:meets}}

function examples(){return [[1,2,4,1,2,4,1,2,4],[1,2,4,3,6,5,1,2,4],[1,2,4,8,3,12,6,9,1,2,4,8],[1,2,4,8,1,2,4,8,1,2,4,8]].map(g=>({g,rank:Math.floor(g.length/2),...coverage(ideals(4,g).filter(u=>pc(u)===Math.floor(g.length/2)))}))}
console.log(JSON.stringify({screen:screen(),validation:verify(),examples:examples()},null,2));
