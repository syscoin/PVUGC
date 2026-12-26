# Whole-trace authenticated arithmetic preprocessing — source release preflight (2026-12-06)

NONQUALIFYING. Static construction/repair iteration, not a completed ORIGINAL WKEM or security proof.

## Selection and provenance

Actual syscoin/PVUGC#1 open/draft/unmerged, head repo syscoin/PVUGC, branch research/pq-wkem-validation-20260918, start 5185310f2ce72bf1b1106849ef341229370b4d2f. Read latest exact SOURCE_NATIVE_ROOT_GRAFT_PREFLIGHT_20261206_d4171ce.md (blob 366e59e6289f3475f77f48db3889132e1e4ca75b), SOURCE_OR_TRANSCRIPT_SWITCH_PREFLIGHT_20261206_5fe1458.md, SOURCE_CONTINUATION_COALESCENCE_PREFLIGHT_20261206_d293b5b.md, R327 blob ab7602bfc54403bf68294034557206f62d69a5dc, latest substantive PR comments including R225. Narrow Beaver commit search returned no matches; not a novelty guarantee. No web, new Core facts or source verification claims. Re-read unchanged head and checked unique destination absent (404).

Missing operation: witness-free serialized classical-PPT Build_inc(x,S), Open_inc(C,w)=S for every qualifying ORIGINAL certificate, with arbitrary full-public FALSE/hard-TRUE QPT recovery and accepted native forgery security. S is the identical frozen safe native capability. Closest failures R289 (mixed local labels), R327 (raw low-degree evaluator), and previous session-rekey/complete-state corrections. Mathematical change considered: use one globally authenticated arithmetic execution, with offline multiplication preprocessing and a single transcript-wide authentication constraint. Not a new basis/degree of R327, nor an independent label proof. Test whether authenticated arithmetic can eliminate the need for a public source-to-label switcher; specifically whether the aggregate authentication can be carried through public multiplication without revealing the authentication secret. The candidate must not depend on running a secret online party or a single-use public program. Reject before implementing fixtures if the published gate or correction already admits a chosen-input attack.

## 1. Offline arithmetic candidate and necessary public multiplication

Compile the full deterministic ORIGINAL verifier, with all three independent OR grounds, into a Boolean circuit over F=GF(2^lambda), using multiplication for AND and addition for XOR. This is a symbolic compilation, not a claim about the deployed source or an actual compiled circuit. Every original input bit is available to Open; Build has no future w. End-of-input, chain/claim/context and actual maturity checks are part of that circuit. Choose independent uniform additive masks u_i for wires. Let the public running masked value be d_i=v_i+u_i. Addition is immediate given the correction u_i+u_j+u_k, or by correlated masks at addition gates. A multiplication gate k=i*j needs

    d_k = d_i*d_j + u_j*d_i + u_i*d_j + u_i*u_j + u_k.

One might distribute these corrections using Beaver triples among the offline setup participants. The desired public capsule would compute the sum of their corrections, so no online party opens shares. A global authentication key (instead of independent per-gate secrets) would prevent combining locally computed values from incompatible complete inputs. Ideally a final opening would expose a frozen mask only if the global trace has an authenticated accept value, and a single final ciphertext unwraps S. Security must include arbitrary inspection of the serialized combined public evaluator, not just a prescribed honest evaluation.

First reject ordinary raw arithmetic preprocessing: if an evaluator E(d,e) returns the displayed masked product, even an opaque one, E(0,0) gives c=u_i*u_j+u_k, E(1,0)+c gives u_j, and E(0,1)+c gives u_i. Then u_k=c+u_i*u_j. These are three explicit field queries, independent of an original witness. If the implementation only exposes individual correction shares in a public representation, their sum gives the same expression. If it exposes a nonlinear composed program with no intermediate interface, this particular three-query argument does NOT by itself apply; such a program needs actual serialization hiding intermediates. This is the R327-style raw-evaluator problem at a single gate, not a new general hardness result. Do not run a larger arithmetic fixture.

## 2. Attempt a globally authenticated preprocessing repair before exposing any raw product

Use an SPDZ-like algebraic invariant (only the displayed equations, not a claim about a specific protocol): choose a global hidden nonzero alpha in F and a per-wire hidden beta_i. A masked value d carries a tag

    T_i(d) = alpha*d + beta_i.

The tag is intended to prove that the masked input was produced by this execution and is not an arbitrary raw product query. For addition, a fixed beta correction suffices. For multiplication, assume a public token interpreter can consume (d_i,T_i),(d_j,T_j) and emit a tagged d_k. The identity needed for the output is

    T_k(d_k) = alpha*d_i*d_j
                + alpha*u_j*d_i + alpha*u_i*d_j
                + alpha*(u_i*u_j+u_k) + beta_k.

This is why simple public Beaver correction alone is not a solution: verification of input tags and output generation both need hidden correlations. In particular, exposing an honest-code tag comparison followed by the raw E is not cryptographic access control. An ordinary actively secure secret-sharing protocol relies on parties retaining secret shares and fresh checking randomness; publishing the complete evaluator is a different experiment.

Try using complete-trace authentication to avoid R289. If tags are scoped merely by wire and a fixed capsule key, the two permitted ORIGINAL input bits yield d_i(0)=u_i and d_i(1)=u_i+1. Every-bit completeness in a relation with unrestricted future evidence requires public input encoding for both bit values (or a genuinely source-authenticated input encoder, which is not yet built). Their two tags differ by exactly alpha. Even if the raw d values are encoded as field elements under a different public bijection, as soon as both tags and both d values are available, alpha = (T_i(d0)-T_i(d1))/(d0-d1). Then beta_i=T_i(d0)-alpha*d0, and any value at that wire can be authenticated. For other wires one legitimately acquired tag reveals the corresponding beta. This attacks the intended global authenticator before the source predicate is considered. It is a conditional attack on this exact reusable-tag construction, not on an honest multi-party protocol, nor a claim that every original instance has both bit values for every position.

Allow independent per-wire alpha_i to avoid recovering a global key. For a multiplication gate with unmasked inputs X=(T_i-beta_i)/alpha_i-u_i and Y=(T_j-beta_j)/alpha_j-u_j, the tag polynomial is

    T_k = alpha_k * [(T_i-beta_i-alpha_i*u_i)/alpha_i]
                  * [(T_j-beta_j-alpha_j*u_j)/alpha_j]
                  + alpha_k*u_k + beta_k.

This is a degree-two polynomial in the two tags. If evaluated in the clear it is another raw correction; if it is implemented as four hash-encrypted rows for the two bit-label possibilities, it falls back to ordinary reusable garbling unless the input tokens already carry unforgeable *whole-trace* scope. R289 applies to the latter unscoped form unchanged. No such table is implemented.

## 3. Real attempted repair: independent trace-specific MAC, with shared accept capsule

Let t=H("whole-trace",ctx,enc(w)) be a namespace for the *entire canonical original certificate*, not a user-supplied partial trace. Choose a secret root r and set alpha_t=F_r("mac",t), beta_(i,t)=F_r("mask",i,t), independently domain-separated. F is a candidate hash-based PRF, not a claim about concrete SHA/QROM security. The desired per-trace tokens obey

    T_(i,t)(d_i)=alpha_t*d_i+beta_(i,t).

This is different from publishing a shared reusable alpha: in an ideal PRF experiment cross-trace differences no longer expose a common alpha. For one trace with only the actual input bits supplied, the two-tag attack also does not follow immediately. Cross-namespace mixing would require a valid reauthentication to the SAME t, rather than simply reusing a different trace's token. But these properties assume precisely the unavailable source input/trace encoder. Build must enable all future qualified w, without knowing t, without retaining an online secret.

Attempt to instantiate that encoder by publishing a key delegation per original input bit. If the delegation yields alpha_t and beta_(i,t) to Open, the recipient can authenticate any alternate masked input at that t. If it yields only the corresponding tag, it must be constrained to the entire w preimage of t and to its actual bit at i. With a public t and i this is not ordinary prefix-constrained PRF evaluation; the namespace t has no publicly usable prefix structure that certifies the bit of enc(w). A delegation over enc(w) rather than t can restrict a bit by prefix splitting, but the same complete w then needs a separate evaluator that translates that prefix-derived secret into the common trace-specific alpha_t,beta_(i,t). Public roots or independently reusable wire labels do not implement that translator. This is a specific input-token equation missing before any multiplication gate; not a request to try more PRF trees or larger test circuits.

A separate output issue remains even granting trace authentication: if K is a fixed wrapping key and D=S+H("unwrap",ctx,K), an authenticated accept token has t-dependent alpha_t, beta_(out,t). It is not K. A useful public aggregate correction must obey

    Corr(t, authenticated full accepting execution) = K

for every qualifying original w and be unusable on arbitrary nonqualifying inputs. A constant public aggregate cancellation cannot depend on whether the authenticating trace actually accepts. For example the affine equation that would align every accepting tag to K is J_t=K+alpha_t*d_accept+beta_(out,t), with K extracted by adding J_t to the accept tag. Publishing J_t as a function of t, or computing it from a public PRF root, needs a separate guarded token issuer to avoid allowing arbitrary t and forged accept tags. Keeping the root hidden leaves J_t and the trace encoder unspecified; publishing a secret evaluator is not a serialized implementation. This repair is not another additive-mask evaluator proposed as a solution: the attempted globally authenticated interface fails before it is instantiated. Do not treat a secret PRF/multiplication party or a public if-VerifyOriginal wrapper as a completed repair.

## 4. Composition and precise next operation

An actual candidate would need a public offline multiplication/encoding system whose globally authenticated input tags and aggregate output correction are computed from ORIGINAL evidence and cannot be minted for arbitrary same-namespace inputs. It needs one jointly simulatable serialized distribution; a proof for individually independent ideal tags is insufficient. No extraction of original witnesses from arbitrary recovered S/accepted native forgery follows from the algebraic MAC identities. The native VK/message, source commitments, malicious source-coin retention, sibling capsules/selective openings and malformed setup remain part of that experiment. No claim that generic hash-only WE is impossible. No changed source relation or native endpoint assumptions. Preserve the R225 activation-specific/native-message versus slot-global choice, all-contributor opening and correctness/DA before irreversible funding. R316 remains a coverage regression only. This iteration used static algebra and the listed GitHub reads; no agent, executable checker, native signing test, or QROM experiment was invoked. No qualifying notification or ordinary PR comment.

Next selection: do not retry raw public triple evaluation, per-wire affine MAC variants, per-trace public root rekey, or another isolated tag-independence lemma. Only pursue an authenticated preprocessing construction if it specifies how the original future evidence determines the actual guarded token and fixed aggregate correction without the secret MAC/PRF evaluator. Otherwise select a mathematically distinct primitive and test its source-dependent release equation first.
