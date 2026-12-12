# Global determinant release preflight — 2026-12-05

NONQUALIFYING. Concrete candidate and repair regression; no original-source WKEM or security claim.

## Selection and provenance

Actual PR #1 open/draft/unmerged, syscoin/PVUGC branch research/pq-wkem-validation-20260918, start b261d183dc7916dfca2fcca96592bc4cc35d8dfc. Read PR metadata, latest substantive discussion through R225, exact-head NONCOMMUTATIVE_OCCURRENCE_CHECKSUM_PREFLIGHT_20261205_2246ada.md (blob d40d7113002c2aaebea325a1822e42d4856519da), and JOINT_FSS_COMPOSITION_PREFLIGHT_20261205_8d44934.md. Scoped commit searches for "determinant" and "matrix pencil" returned no results; this is not a comprehensive historical novelty claim. No new Core claim or read necessary; no web, external literature, other repositories, agents, or native/source consensus tests. Note path returned 404 and head was rechecked unchanged immediately before preservation.

Missing original operation: serialized classical-PPT Build(x_W,S) before future qualifying ORIGINAL witnesses, public Open(C,w)=S for EVERY such witness, same frozen safe native cancellation capability. Arbitrary full-public FALSE/hard-TRUE QPT recovery/accepted native forgery reduction remains required. All three independently sufficient OR grounds, authentic/relevant source admission and actual depth, R225 endpoint scope, malicious setup and network premises unchanged.

Mathematical change selected before finite implementation: replace invertible row frames/occurrence-checksum group words with a single globally evaluated, possibly singular affine matrix pencil, whose determinant enforces the conjunction of all constraints and hides one small-field output symbol behind dense unknown left/right frames. Each trace bit is an input variable shared across the entire pencil, not a selectable independent gate label. Encode Booleanity algebraically over a small field, so even nonbinary input to the specified evaluator yields zero. This targets a complete serialized public scalar evaluator, not independent local secret factors or a new basis for R327's private-coefficient additive evaluator. The prior explicit inverse-commutator word does not apply to singular pencils. Check whether the entire serialized matrix representation, rather than only its specified evaluator on the base field, leaks the output. We found an extension-field attack and tested a multiplicative off-domain repair in the same iteration.

## Candidate construction

For a bounded complete verifier trace t, define public P(t) as a product of local constraint polynomials, including authentic source checks, fixed public inputs and accepting output. On Boolean inputs P(t)=1 iff the trace is valid, else 0. Work over F3. A constant-arity Boolean predicate has a constant-size polynomial expression; the conjunction is represented as a product, not an expanded monomial list. For each t_i include a Booleanity factor B(t_i)=1-(t_i(t_i-1))^2. Over F3, B(0)=B(1)=1 and B(2)=0. Include those factors in P. We investigate representing P by an affine matrix pencil A(t) with determinant P(t). For simple products of bounded local formulas one can use block diagonal determinant gadgets; no claim that a full original verifier compilation was implemented. The explicit false fixture below has an exact 6x6 pencil. The proposed Build publishes all coefficient matrices of A'(t)=R A(t) S for independent private invertible frames R,S chosen so det(R)det(S)=k in {1,2}, encoding one secret bit. For a vector of secret bits publish a corresponding pencil per bit. Use independent frames and bind context and final DEM/native bytes. Open computes the entire actual trace from the original witness, evaluates each pencil at t, and recovers k by its determinant. Any accepting trace would return the same k, without independent output labels or ordered group inverses. Invalid base-field inputs give determinant zero. No independent cryptographic secrecy of frames or determinant output assumed.

The public coefficients are field elements. An adversary is free to interpret those same coefficients in an extension F_(3^m), where the determinant polynomial identity remains exact. For any a with formal P(a) != 0,

    k = det(A'(a)) / P(a).

This needs neither frame recovery nor an accepting trace, not even an input in the advertised field. No hash break. Since the product of nonzero local constraint polynomials in a polynomial ring over a field is nonzero, a globally false Boolean conjunction need not have zero formal P. In fact random evaluation in a sufficiently large extension avoids the zeros of any nonzero P of polynomial total degree with probability at least 1-deg(P)/|F|. Extension arithmetic and determinant evaluation are polynomial time at such a field size. If a local factor is identically zero, this specific attack does not apply; that does not secure the architecture on globally inconsistent but individually satisfiable constraints. We do not assert the real bridge verifier has a particular FALSE instance in this exact encoding without constructing it.

### Explicit fixture and base-domain enforcement

Take FALSE Boolean formula x AND NOT x:

    P(x)=x(1-x)[1-(x(x-1))^2].

Over F3 this is zero for EVERY input, including 2. A(x) is block diagonal: scalar x, scalar 1-x, and a 4x4 identity with off-diagonal cycle entries -x, -(x-1), -x, -(x-1) at positions (1,2),(2,3),(3,4),(4,1) within that block. The cycle determinant is 1-x^2(x-1)^2, by the identity and cycle terms of the determinant expansion. Therefore det A=P. All entries are affine in x. The determinant of dense framed A' is kP. In F9=F3[a]/(a^2+1), P(a)=2a !=0, so k is recoverable despite there being no admissible base-field input at all. This is full-public inspection of actual coefficient matrices, not a claim about secrecy of an ideal evaluation interface.

### Attempted repair: private multiplicative off-domain masks

To prevent division by the known P from directly recovering k, augment A by another determinant block whose polynomial M(x) is private, and equals 1 on all Boolean inputs. For the explicit repair use M(x)=1+u x(x-1), u private in F3, encoded by the block [[1,u x],[-(x-1),1]]. Dense frames hide block decomposition and u. The public determinant now equals kP(x)M(x). Division yields the masked kM(a), not necessarily k. This is a genuinely different proposed correction from publishing a known Booleanity factor alone, but fails even with all mask coefficients hidden.

On a line t=t0+zv through ANY Boolean point t0, including a rejecting point, evaluate the public determinant at sufficiently many extension points where P(t0+zv) !=0. Divide by known P there. The ratio is the univariate polynomial k M(t0+zv), of degree at most deg(M), independent of whether P(t0)=0. Interpolation at z=0 gives k, because M(t0)=1 by completeness design of this repair. For nonzero formal P, a direction v with a nonzero restriction exists and random v works with probability at least 1-deg(P)/|F|: P(t0+v) !=0 suffices. Choose field size > deg(P)+deg(M)+1 with adequate margin so enough distinct nonroot points remain. Interpolation is polynomial for polynomial degree M, including a global multivariate M represented by a polynomial-size pencil (whose determinant degree is bounded by its dimension); no need to recover a full multivariate expansion or the private frames. The same attack on each independently framed output symbol recovers the whole encoded secret. This argument is restricted to polynomial multiplicative masks normalized at all Boolean points; if normalized only on accepting traces, evaluating at a rejecting t0 does not give k, and one must construct the hidden mask that normalizes on all accepting traces without assuming the source release. It is not an impossibility theorem for arbitrary nonalgebraic hash programs.

Adding known low-degree Booleanity factors cannot repair extension evaluation: a nonzero polynomial over F3 cannot vanish everywhere outside the Boolean cube in its infinite algebraic closure. Increasing the number of small-field equations or adding a public evaluator guard does not alter the serialized coefficients. A possible continuation would need to prevent extension access with a genuine nonalgebraic representation *and* maintain global witness consistency and common secret output. Simply replacing public coefficient arithmetic by separately selectable hash-garbled local operation labels is the known splice problem, so reject that substitution without implementing it. Additive low-degree private-coefficient corrections are already rejected by R327, and are not re-tested here. No constructed simulator for arbitrary nonlinear masked determinant circuits or a hash-only common-value evaluator.

## Exact executed checker

V8 JavaScript, deterministic fixture frames (not a security sampler), field elements encoded a+3b for a+b*alpha, alpha^2=2. The attack consumes only the serialized affine coefficients from build, public P, and extension arithmetic, not hidden frames or mask u. The F3 evaluator is checked at all three inputs, and the masked repair is broken by interpolation. No hash or native signature execution needed to demonstrate exact scalar leakage before the hash/DEM.

```js
const mod=x=>(x%3+3)%3,add=(x,y)=>mod(x%3+y%3)+3*mod((x/3|0)+(y/3|0)),neg=x=>mod(-(x%3))+3*mod(-(x/3|0)),sub=(x,y)=>add(x,neg(y)),mul=(x,y)=>{const a=x%3,b=x/3|0,c=y%3,d=y/3|0;return mod(a*c+2*b*d)+3*mod(a*d+b*c)};
const pow=(x,k)=>{let r=1;while(k){if(k&1)r=mul(r,x);x=mul(x,x);k>>=1}return r},inv=x=>{if(!x)throw Error("zero");return pow(x,7)};
const zero=n=>Array.from({length:n},()=>Array(n).fill(0)),I=n=>zero(n).map((r,i)=>r.map((_,j)=>+(i===j))),mm=(a,b)=>a.map(r=>b[0].map((_,j)=>r.reduce((s,x,k)=>add(s,mul(x,b[k][j])),0)));
function det(m){let a=m.map(r=>r.slice()),d=1;for(let i=0;i<a.length;i++){let j=i;while(j<a.length&&!a[j][i])j++;if(j===a.length)return 0;if(j!==i){[a[i],a[j]]=[a[j],a[i]];d=neg(d)}const p=a[i][i];d=mul(d,p);for(let k=i+1;k<a.length;k++){const q=mul(a[k][i],inv(p));for(let l=i;l<a.length;l++)a[k][l]=sub(a[k][l],mul(q,a[i][l]))}}return d}
function plain(x,masked){const n=masked?8:6,a=I(n);a[0][0]=x;a[1][1]=sub(1,x);a[2][3]=neg(x);a[3][4]=neg(sub(x,1));a[4][5]=neg(x);a[5][2]=neg(sub(x,1));if(masked){a[6][7]=mul(2,x);a[7][6]=neg(sub(x,1))}return a}
function frame(n,seed,flip){const a=I(n);let z=seed;for(let k=0;k<6*n;k++){z=(z*73+41)%997;const i=z%n;z=(z*73+41)%997;const j=z%n;if(i!==j)a[i]=a[i].map((v,l)=>add(v,mul(1+z%2,a[j][l])))}if(flip)a[0]=a[0].map(v=>mul(2,v));return a}
function build(masked){const n=masked?8:6,R=frame(n,17,true),S=frame(n,43,false),at=x=>mm(mm(R,plain(x,masked)),S),a=at(0),b=at(1);return {a,c:b.map((r,i)=>r.map((v,j)=>sub(v,a[i][j])))}}
const evalp=({a,c},x)=>det(a.map((r,i)=>r.map((v,j)=>add(v,mul(x,c[i][j])))));
const P=x=>mul(mul(x,sub(1,x)),sub(1,pow(mul(x,sub(x,1)),2)));
const C=build(false),D=build(true);
const base=[0,1,2].map(x=>[x,evalp(C,x),evalp(D,x)]);
const t=3,unmaskedRecovery=mul(evalp(C,t),inv(P(t)));
const points=[];for(let x=1;x<9&&points.length<3;x++)if(P(x))points.push([x,mul(evalp(D,x),inv(P(x)))]);
let recovered=0;for(let i=0;i<points.length;i++){let [x,y]=points[i],l=1;for(let j=0;j<points.length;j++)if(i!==j)l=mul(l,mul(neg(points[j][0]),inv(sub(x,points[j][0]))));recovered=add(recovered,mul(y,l))}
if(base.some(r=>r[1]||r[2])||unmaskedRecovery!==2||recovered!==2)throw Error("failure");
text({base,extensionPoint:t,publicP:P(t),unmaskedRecovery,maskedInterpolationPoints:points,maskedRecoveryAtBooleanZero:recovered});
```

Captured output:
```json
{"base":[[0,0,0],[1,0,0],[2,0,0]],"extensionPoint":3,"publicP":6,"unmaskedRecovery":2,"maskedInterpolationPoints":[[3,7],[4,4],[6,4]],"maskedRecoveryAtBooleanZero":2}
```

## Handoff

Reject further determinant-frame, small-field Booleanity, and normalized multiplicative polynomial mask variants with public linear coefficients: increasing field size or matrix dimension does not avoid the extension/line recovery. This preflight does NOT construct the missing source-dependent release, establish security of any variant, demonstrate a real Core fault, or close native endpoint, setup, auxiliary/multi-capsule or network obligations. No ordinary PR comment or notification-qualifying result. The next candidate must supply a truly nonalgebraic global normalization or another explicitly constructed hash-only mechanism that cannot be evaluated on incompatible artificial traces or lifted to an algebraic superdomain, while supporting every authentic future original witness and joint simulation.
