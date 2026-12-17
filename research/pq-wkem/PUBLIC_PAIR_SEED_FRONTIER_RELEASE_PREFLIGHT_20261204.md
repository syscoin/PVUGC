# Public-pair seed frontier as an ORIGINAL release carrier (2026-12-04)

NONQUALIFYING. No secure polynomial ORIGINAL release algorithm or full-public QPT reduction.

## Selection and provenance

Actual syscoin/PVUGC PR #1 open/draft/unmerged, branch research/pq-wkem-validation-20260918, starting and last reread head 376aa00c5325e43bb63baf423502baffab4e5e21. Read actual metadata, five latest returned substantive comments (through R225), exact head SAME_COMMITMENT_BRANCH_SWITCH_RELEASE_PREFLIGHT_20261204.md (blob 5128f20e4d2863e9d5af1b16851c1ebb001ef816), and CERTIFICATE_SALTED_ONE_WAY_REKEY_PREFLIGHT_20261204.md at that head. Narrow commit search for "function secret sharing" returned no matches, not proof of novelty. Exact destination lookup at the reread head returned NOT_FOUND/404. No Core reads or new consensus claims; no external literature or web.

Missing operation: witness-independent serialized classical-PPT Build(x,S), public Open(C,w)=S for EVERY qualifying ORIGINAL certificate, with cryptographic recovery controlled by original authentication. S is the same fixed native capability, not a new signature chosen by the witness. V_x is notation for the complete original bounded verifier (all three independently sufficient OR branches, actual header/ancestry/PoW/target/claim/LC maturity/burn checks), not a substitute easier relation. Pad canonical original certificates to a fixed n-bit encoding with a length field and reject noncanonical encodings. ctx must bind the full claim, native message and VK, outpoint/reserve, amount/recipient/burn/replay status, anchors, window/LC depth, deadlines/reset, capsule ID, chain and protocol IDs.

Mathematical change from the closest R289 splice and certificate-salted transport attempts: use a pair of hash-expanded seed states along one entire input prefix, whose equality forces *identical future evaluation*, rather than transportable individual gate labels. Both keys are public in the intended setting. The proposed repair is cancellation on nonaccepting subtrees, and a common terminal correction across the surviving paths. Test the joint-key distribution and seed normalization itself before considering any implementation. No claim about ordinary single-key FSS security.

## Explicit two-state compiler with exact frontier

Write G(ctx,p,b,s)=(v,u), with v a lambda-bit seed and u a bit, using a domain-separated hash expander. p is the full prefix and b the next bit. Include p and lengths in domains; all transition data is common public data. Root states (s_0,0),(s_1,1) have independently sampled distinct seeds. For each prefix p, define activity A(p)=1 iff some canonical original witness extends p. The root may be provisionally active even on FALSE; descendants must have exact activity. For an active parent, the two control bits t_0,t_1 differ. Expand each seed on branch b to get (v_i,u_i). Choose a nonzero delta_b if A(pb)=1, and delta_b=0 otherwise. Publish one correction pair for this edge:

    c_b = v_0 xor v_1 xor delta_b
    d_b = u_0 xor u_1 xor A(pb).

The two evaluations use identical update rules, each with its own t_i:

    s_i' = v_i xor (t_i * c_b)
    t_i' = u_i xor (t_i * d_b),

where multiplication by a bit means selecting the all-zero string or the correction. Direct substitution gives

    s_0' xor s_1' = delta_b,
    t_0' xor t_1' = A(pb).

Thus an inactive child has identical full state in both evaluations. Subsequent public deterministic transitions with common corrections cannot separate equal states. Missing corrections in inactive subtrees can be defined to be zero. Every active child retains unequal seeds and different flags. For active leaves p=w publish

    z_w = S xor H_L("terminal",ctx,w,s_0(w))
            xor H_L("terminal",ctx,w,s_1(w)).

Each evaluation returns H_L("terminal",ctx,w,s_i(w)) xor (t_i(w)*z_w), with z_w=0 for inactive leaves. XOR the evaluations. This returns S on every accepted original certificate and zero otherwise, without an optional honest-code V_x branch at the end. All state transformations are explicit; no secret evaluator was smuggled into these equations. It is not a practical algorithm: the activity calculation and corrections can require exponential work and space. This is an analytical candidate, not executed software.

## Joint-key inspection prevents the intended exact-frontier compression

The above equality mechanism does prevent the specific local-fragment splice *as a correctness invariant for a single path*. It is not a security proof about arbitrary inspection of public bytes. Both evaluators are public. A joint reader can test activity of a child directly by XORing the two computed control bits; no terminal pad, extraction of a private representation or breaking a hash is necessary. Starting at the root, compute both children. If neither is active then the relation is false (assuming n>0); otherwise select an active child and repeat. Exact A guarantees a child exists at every nonterminal active node. At depth n the selected prefix is a qualifying ORIGINAL certificate. The algorithm uses at most 2n pairs of branch evaluations, plus reading the corresponding correction entries. It is classical, hence also available to QPT attackers.

If the exact correction data were generated by witness-independent PPT Build and accessed in PPT, their composition would be a PPT search/decision procedure for the original bounded relation, not merely a method that validates a given witness. This is a conditional implication for this exact frontier design, not an assertion that the real source relation is generically NP-hard or that all public pair-function schemes reveal a witness. On easy TRUE this may be acceptable, but it cannot explain a hard-TRUE release for instances requiring genuine future original evidence. On FALSE the explicit exact-frontier construction does not contain S at any active leaf, so hiding there is trivial and gives no evidence of a useful construction. The source's future existence and qualification cannot be decided by an unimplemented prefix oracle.

## Attempted repair: remove all lookahead, generate correction paths lazily

Instead take A(p)=1 at every nonterminal prefix, and calculate A(w)=V_x(w) only at the complete leaf. This removes the need to solve an extension search at setup. Public branch generation could derive deterministic delta_b from a public seed and p, then compute c_b,d_b from the publicly evolved pair. Since both states are public, this is indeed an implementable classical algorithm independent of S. However it has no release capability by itself. The missing data is now *only* the accepting terminal correction.

Try one global correction z in place of all z_w. The exact condition is

    H_L("terminal",ctx,w,s_0(w))
      xor H_L("terminal",ctx,w,s_1(w)) = S xor z

for every qualifying w. For two distinct original witnesses and distinct terminal oracle inputs, a fresh ideal hash expansion gives independent L-bit masks when the four inputs and their evaluation transcript are fixed independently of those terminal values. This follows by domain separation; it is not a QPT bound for arbitrary adaptive encoders. One global z cannot normalize both masks unless the two masks coincide. In that limited ideal experiment the equality probability is 2^(-L). An adaptive Build could search for correlated masks; no such efficient algorithm or security reduction is given. If instead a public leaf generator computes z_w with an embedded S, inspection of that generator reveals S. Replacing the literal by an encrypted program simply leaves the protected-evaluation problem unimplemented.

A second repair is to make every accepting leaf end in one common unordered seed pair (a,b), with different flags. Remove w from the terminal hash domain, still retain ctx. Build could publish the common correction z=S xor H_L(ctx,a) xor H_L(ctx,b). The common pair must remain unavailable except via a real qualifying source path. Consider adding a common seed correction k to both evaluations in addition to a differential correction c:

    s_i'=v_i xor k xor (t_i*c).

With t_0=0,t_1=1 and desired ordered target (a,b), the unique corrections are

    k=v_0 xor a,
    c=v_1 xor b xor k.

For reversed flags exchange the target labels. These equations do normalize a pair at a leaf, and can be checked by substitution. But the lazy public generator must compute k,c from the actual leaf pair and the hidden targets without making a,b available from its public representation or on an unauthorized leaf. Publishing the targets makes the common output mask recoverable without a certificate. Publishing the corrections for every accepted path gives the original explicit exponential tree. If corrections are generated only after an honest V_x check, the secret constants in the serialized generator are still accessible; a proof that the check passed is not a protected evaluation of these constants. No independent hash-only method for this hidden-target correction generation was found. If a future proposal generates k,c without exposing the target pair, it must also show that arbitrary native recovery/forgery, not just a supplied correct path, implies original evidence or a justified independent break. Mere joint-key FSS privacy cannot be invoked.

This candidate replaces transportable labels with paired prefix evolution, but the exact pruning repair reveals the continuation relation and the no-lookahead repair leaves the original cryptographic normalization operation missing. A complete-state or full-leaf table is already excluded by the user's practical PPT requirement. Reject before implementing another exponential fixture or terminal-pad experiment. Do not optimize seed lengths, trie compression, PRG domains, rank or packing here. The next distinct candidate needs an actual compact protected cross-path normalization that is not a secret evaluator or a public exact-support oracle, and a simulator for both keys jointly, not one-key marginals.

## Security status

No executed checker, timing, agents, concrete SHA security proof or generic impossibility claim. The identities above are symbolic; the one fresh-hash diagnostic is explicitly restricted. No FALSE/hard-TRUE full-public reduction for a practical capsule, no arbitrary QPT original-certificate extractor, native same-message forgery argument, auxiliary/sibling-capsule and retained-source-coins simulation, or malicious pre-funding setup proof. No new accepted security claim requiring correction. Keep R316 coverage-only and R225 explicit slot-global veto versus activation-specific native binding, all original source grounds, LC depth, and no online issuer or new source quorum. No change to deployment assumptions. Notification gate not met. Unique new path; contents create lacks expected-head lease; no overwrite or force push. No ordinary PR comment.
