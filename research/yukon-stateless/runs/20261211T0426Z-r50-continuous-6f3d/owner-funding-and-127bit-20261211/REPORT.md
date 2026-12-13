# Owner funding, high-load coverage and 127-bit packing

## Result and scope

The wider owner co-design is not excluded by the construction-cost screen. Halving only the initial owner counts cannot fund the necessary longer two-cover-free block under the retained signing witness. Halving all middle owner counts from512 to256 provides more construction room, but changes the owner-merger law and needs a new adaptive-disclosure analysis. Direct reuse of the current serial chain verifier presents a separate lower bound: retaining2209 universally two-cover-free words in five ordered coordinates requires a maximum digit sum of at least64, hence at least128 chain calls before merge hashes. At the deliberately looser2744-byte wire bound, at least71 other compressions must be removed after crediting one saved top authentication hash. Counting both the earlier nominal14-byte top-owner reduction and a further16-byte field reduction suggests2728bytes and raises this bound to84 other calls; no candidate size is claimed.

The distinct127-bit range screen was absent from the inspected R61–R63 reports. Exact rectangular cardinalities give a conditional17-byte chain-only saving or18-byte chain-and-node saving. The inherited same-site input-plus-output charge for a127-bit chain becomes2 in units of2^-127. The proof already partitions query domains, and that partition does not split the two events of a single query. Node-only packing saves no complete byte and also fails the inherited closing witness at the exact127-bit boundary. These are certificate obstructions, not attacks or global impossibility results.

Selected96fe source and images are unchanged. [PR820](https://github.com/Layr-Labs/shrincs.golf/pull/820) is submitted and validating; no additional upload or job was started.

## Actual computation

The complete core actually ran in cloud V8 in0.081seconds. It reproduced all26 original signing-moment inequalities and the exact accepted value65364.608650236987068212779919051705 against65536. It evaluated16 new complete26-level recurrences; checked387 tiny exchangeability profiles over10863 enumerated target/disclosure tuples; and recomputed four exact wire-domain byte ceilings. Integer/rational comparisons establish those results; logarithms are display diagnostics.

Reproduce with `node screen.cjs INPUT.json`. An optional third output path preserves earlier receipts. The Node wrapper was syntax checked but not executed because the local workspace was offline; the identical compute core actually executed. REPLAY.json records this distinction. SOURCE-PINS.json binds eleven source modules at accepted#809 and the preceding U8 witness. No Lean compilation occurred.

## 1. Refundable work is in signing

The actual Next60Num definitions are
tr(c,n)=sum_j c_j*2^(j+1)+2n-2
and FS(u)=u-2+255u+190min(16u,512)+512(12*110+154).
The few-time construction runs in signing. The unchanged top-keygen tree and its search allowance still cost394537 against395263. No keygen refund is claimed.

The preceding projection argument gave658 calls per owner as a necessary lower bound for2209 distinct universally two-cover-free words in a five-coordinate3+2 block. It did not construct a book at that cost. Replacing two110-call rounds adds at least438 calls per owner:224256 at512 owners,112128 at256.

Initial owner counts16,32,64 currently cost807422,860158,868350. Halving only those initial counts gives781054,807422,860158: refunds26368,52736,8192.

For a hypothetical middle width W and block cost C, the direct construction ledger is
FS(u,W,C)=u-2+255u+190min(16u,W)+W(12*110+154+C-220).

| Initial owners | Middle width | Block cost | Three FS counts | Moment at K3998 |
|---|---:|---:|---|---:|
|16,32,64|512|658|1031678,1084414,1092606|130805.2811877494|
|8,16,32|512|658|1005310,1031678,1084414|118031.1215391006|
|8,16,32|256|658|515838,542206,546302|27618.7610206147|
|8,16,32|256|220|403710,430078,434174|19813.0890228745|

The256-owner longer-block row also gives35744.0482545450 atK2698, below65536. Initial-only halving fails every tested K3998,3459,3150,2698.

These exact recurrences retain the previously computed U8 profile V=[441,397,441,397], X=[33071,35924,30620,12478,7572,13517,15074] and its search/hard-cap witnesses hypothetically. The changed owner width and joint book require new search laws, caps, and proofs. Granting the necessary658 minimum also does not show it is attainable. This is a conditional positive resource screen, not a valid new exponential-moment certificate. It does not pay the verifier deficit below.

## 2. High-load exchangeability needs valid conditioning

For a target and q iid disclosed words on d ordered coordinates, the target is uncovered only if it is strictly larger than every disclosure in some coordinate. By exchangeability, at most one of the q+1 samples is a strict maximum at a fixed coordinate; ties reduce its probability. Thus
P(covered)>=max(0,1-d/(q+1)).
This holds for nonuniform books and does not depend on fixed digit sums or two-cover-freeness.

At d5 and local q15..20, this gives11/16,12/17,13/18,14/19,15/20,16/21:0.6875 through0.7619048. Exact mask enumeration for the two old independent weighted47-word books on the same fixed route gives0.8214367 through0.8879868. A longer five-coordinate book therefore cannot make conditional high-load coverage negligible, but the bound still permits a material improvement and does not reject the broader co-design.

The387 enumerated toy profiles include ties and repeated draws. Crucially, q here counts disclosures in the same owner and complete joint leaf route. It is not total position load. Halving middle width changes local-count distributions and owner-equivalence classes; conditioning on other path successes may correlate choices. No whole-graph six-load floor, pair/path/firewall bound, or final security bill was computed for this new256-owner geometry.

## 3. Per-input verification remains a large deficit

Partition the five coordinates into3 and2. Every target in a universal two-cover-free book has a projection undominated by every other word on at least one side; otherwise one word covers each side and the pair covers the target. Assign each word to one such side. Both assigned projection families are antichains, and dropping one coordinate is injective on each antichain.

If all full words have nonnegative coordinates with total at most K, this yields
N<=binomial(K+2,2)+(K+1)=(K+1)(K+4)/2.
The bounds are2144 atK63 and2210 atK64. Retaining47^2=2209 distinct words forcesK>=64. This is a necessary bound, not a construction.

The existing serial FTS climb runs a cap-length chain and a digit-length chain at each coordinate; FtsVerLevel.wk accumulates cap+digit. Caps admitting a word of sumK also total at leastK. Direct reuse therefore needs at least2K>=128 chain calls for the new block before merge hashes. The old two ordinary rounds together cost68 total calls.

The deliberately looser2744-byte comparison allows floor(4121*2744/5024)=2250 calls, versus2262 currently. Even crediting one fewer initial-owner authentication hash, the required other savings are at least128-68-1+(2262-2250)=71 calls. Halving middle owner width alone does not shorten per-signature paths. Counting both the prior nominal14-byte top-owner reduction and a further16-byte field reduction suggests2728bytes: floor(4121*2728/5024)=2237 and the analogous necessary other-call savings rise to84. That is only an arithmetic target, not a wire proof or candidate. A different verifier primitive would need its own analysis.

## 4. Exact127-bit range and proof audit

The inspected R61 report covers salt/window and carried-radix omission; R62 covers matched-tree/fixed-pool entropy; R63 covers balanced Wagner caps. None tests this exact range change.

Actual literal ranges—not stale comments—are ordinary chains135*2^121=2^128.0768156, Merkle nodes135*2^120=2^127.0768156, and guard step1 range143*2^121. The exposed public key remains16bytes.

The actual codec has132 ordinary chain values, one guard,36 node high digits, and carried/salt/nonce fields. Restricting chains to2^127 saves1.0768156 bits each; nodes save only0.0768156 bits each. Ideal whole-domain repacking with all other rectangular bounds unchanged gives:

| Changed fields | Conditional bytes | Saved bytes | Required fewer verify calls |
|---|---:|---:|---:|
|132 ordinary chains|2741|17|14|
|36 nodes|2758|0|0|
|Chains plus nodes|2740|18|15|
|Chains, nodes and guard|2740|18|15|

The current exact rectangular domain needs2758bytes and has log2 cardinality22063.8846659507. This is not a canonical parser or reachable-tuple proof. Carried ranges were left unchanged.

Current Match/RedPkESite defines nC=1/CHAIN_RADIX+2^-185 and proves chain_chain:nC+nC<=cE. Both terms belong to one chain site. Match/RedBillLaw3.query_price already distinguishes site, matched-node and other query frames. S2795/Cost.runO_phiH_le combines the detached message-hash coverage charge with other-query charge using max. Splitting total Q by domains does not replace the two events of one chain query with two separately charged queries.

Current c*2^127=128/135+2^-52=0.94814814814814837. Even granting perfect uniform127-bit chain outputs and zero modular bias, the inherited same-site union bound is2*2^-127. A uniform127-bit node has normalized mass1 before positive hidden-input terms. The unchanged closing multiplier(1+5/2^24)(1+2^-80)=1.00000029802322387695... already exceeds1 at base site charge1; other nonnegative terms cannot fix it.

This does not show a2/M attack or tightness of the union bound. A distinct next proof question is whether same-site input-guess and output-hit events overlap enough for a tighter bound, or a tiny exact finite-oracle game produces a matching factor2 attack. No factor2 improvement is assumed. Adaptive disclosures, all-message completeness, canonical strong unforgeability, changed range laws and the required15 verification-call savings remain open.

## Concrete continuation

Preserve the256-owner resource possibility. Before building a long book, derive exact owner-transition and conditional local-count laws; apply exchangeability only after justified conditioning; recompute the six-load and full mean bill; and jointly account for the at-least71-call looser verifier deficit (84 at the nominal combined2728-byte target) and changed search moments. Keep this as a restricted co-design, not a claim that cover-free constructions are globally impossible.

Separately test same-site input/output overlap with a tiny finite-oracle model before implementing127-bit packing. No new selected candidate resulted. The next competition action is to follow existingPR820 and its official receipt.
