# R55 — owner-width screen and topology-independent nonmerging lower bound

Read official RULES.md, Match/SkelParams.lean and Match/CodeWBase.lean at promoted 3dc6b80aaa36d7f705ade67877332897bd537c56. Verified #804 S2758/A20140/C551600, score 185086267052, contract 93f4b4519bf3466926d39ceea04ca5993f0bcc9e: https://github.com/Layr-Labs/shrincs.golf/pull/804#issuecomment-7613592291 . #809 and #813 discussion still contains dispatch only. R50 S2758/A19300 remains frozen and unqualified; no duplicate compiler or submission started. Local shell has no lean/lake or previous workspace/toolchain.

## New exact calculation and mathematical scope

For each U=16,32,64, retain exact published weighted round codebooks and calculate the iid q=2 direct-coverage mean for 14 or 15 rounds. Six finite owner widths (7..12) plus a nonmerging ideal prefix tree, 42 profiles. Use symmetry to aggregate the two orientations of relative owner pair (0,b). The other states have no same-owner signature and cannot cover the root half at a depth>=3 round with only two opened children, or the last guard. A nonmerging state needs only distinguish b=0 vs b!=0: an already different prefix never meets target again and never opens one of its children. In the exact code, m is the nonmatching-child sentinel in this case. Integer fractions for all six width-9 reference cases exactly equal R54 (cross multiplication, not merely floating comparison).

A useful lower bound extends beyond finite-width shift schedules: unfold *any* deterministic owner-transition graph with the same initial U, local word books, leaf arities and direct-coverage predicate to the tree of complete route prefixes. Map each prefix to its actual owner. Same-owner witnesses and opened sibling children in the unfolded graph map to valid same-owner witnesses and opened sibling children in the original graph. The round disjunction and final guard are preserved; the additional direct-coverage opened-owner-or-child clause is preserved as well. Hence every covered triple in the nonmerging graph is covered in the merged graph. This is a mathematical coupling for the specified direct-coverage model, not a Lean-checked lemma. It does not require injectivity between owners, and even an unrealistically unbounded owner namespace cannot do better on this statistic. It does not rule out altered words, digest sampling, position charging or security analyses.

| U | 15 rounds width9 | 14 rounds width12 | 14 rounds nonmerging lower bound | loss vs 15 width9 | coverage ratio |
|---|---:|---:|---:|---:|---:|
|16|-127.897569|-120.454701|-120.514250|7.383320|166.9555|
|32|-129.747885|-122.420040|-122.502792|7.245093|151.7017|
|64|-131.384125|-124.353121|-124.480145|6.903980|119.7582|

Entries are log2 probabilities except ratio; larger is worse. All three comparisons strictly worse by exact integer cross multiplication. Widening alone therefore cannot restore even the old q2 direct-coverage statistic after a round deletion for these U, even before accounting for potentially enormous signing tree construction and unchanged 256-bit digest constraints. This does NOT establish that matching the original q2 mean is necessary for every full proof, or prove an attack against the actual complete scheme. It is a strong reason not to spend another run tuning owner transitions while keeping these local books. A viable deletion must change the local disclosure mechanism, rank distribution/depth, or position/load charging; quantify its full adaptive q, path/pair/firewall, all-message completeness, signing moment and verifier bounds before implementing.

Reproduce: node screen.js (executed run(weights) in JS connector runtime). Results.json contains exact numerator/denominator, width, U, rounds and state peak. No new signature bytes or executable images, no Lean/source-policy pass, no upstream submission. No authentication change.

## Continuation

R50 remains the nearest material exact-program opportunity (516 own bytes, 324 inherited versus #804, conditional 840 total). Its latest read milestone 0857 has 97 genuine durable guest modules, ten actual VM2 components, strict hosted missing external prerequisite repair pending normal-Lake validation. Do not duplicate that work. Next structural screen: couple replacement local codebooks of different depths and rank multiplicities with the nonmerging floor first; reject candidates that cannot meet a selected necessary coverage budget even with no merging, then evaluate finite owner graph and full resource ledger. Preserve all R47/R49/R54 negatives.
