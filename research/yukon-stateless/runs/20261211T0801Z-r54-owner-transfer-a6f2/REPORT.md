# R54 — exact two-disclosure direct-coverage transfer screen

Verified #804, S2758/A20140/C551600, score 185086267052, accepted source 93f4b4519bf3466926d39ceea04ca5993f0bcc9e, promoted/contract read 3dc6b80aaa36d7f705ade67877332897bd537c56. Receipt https://github.com/Layr-Labs/shrincs.golf/pull/804#issuecomment-7613592291. #813 A19332 and #809 A19816 still running, not scored. R42 completed failure, R43 cancelled; neither is a candidate for re-upload. R50 active exact A19300 proof work remains separately owned.

## Experiment

Read unchanged RULES.md, SkelParams, CodeWBase and BudCount at promoted pin. Rather than repeat fixed-codebook weight search, vary the owner graph. Exact integer transfer on relative XOR owner pairs for two independent uniformly drawn disclosure choices and a uniform target; target leaf can be normalized to zero because the transitions are linear over bits. For middle rounds replace the baseline shift by a rotation of retained owner bits followed by the same leaf insertion. Seven schedules (baseline, rot1, rot2, rot3/retain, rot4, rot5, alternating rot3/0), three initial owner counts U=16,32,64, and 15/14 rounds: 42 profiles. Word-mask counts use actual published 255-rank weights, not uniform unique words. At depth >=3, two disclosed children cannot fill the root sibling half, hence a same-owner disclosure is necessary. Likewise the terminal guard requires a same-owner disclosure. This permits pruning both-nonzero states without dropping any covered path in this direct model. For each transition account for the single- and double-child sibling subtrees and terminal leafSent. Sixteen local weighted word-triple enumeration comparisons confirm the mask aggregation; they use the same local predicate and are not an independent Lean proof. Up to 1023 states per round. All numerators and denominators are saved as integers; displayed log2 is approximate.

| U | 15-round baseline log2 | 14-round baseline log2 | loss |
|---|---:|---:|---:|
|16|-127.897569|-119.885024|8.012546|
|32|-129.747885|-121.734862|8.013023|
|64|-131.384125|-123.370482|8.013643|

Every tested rotation schedule is worse than baseline at both round counts for every U. This is a scoped negative result for the same codebooks, not a theorem about all owner graphs. It concerns covDir with two iid choices, not recursive known, adaptive selection, path/pair moments, firewall, security query charging, or a complete 2710-byte wire. No new signer, Lean proof, policy check, or candidate submission. The 48-byte removal still requires a material disclosure-primitive/position-load change rather than these retention schedules. Next experiment: jointly alter owner width and round depth, use this relative-state transfer as one exact filter, then evaluate higher q, recursive coverage and complete resource/security bill for any surviving profile. Do not relaunch stale marginal verification. No change to the R50 ownership or authentication route.

Reproduce: node screen.js (actual JS execution completed in connector runtime; 42 profiles and 16 checks). Exact results in results.json. No local Lean execution in this partition.
