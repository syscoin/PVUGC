# R78 — exact root-local shared-guard projection screen (unqualified)

## Official baseline
Re-read README, RULES and master claim; listed open PRs. Master 5d0bb8489c862bb8818c3db515ddc6af2685cbe6, #826 verified/promoted S2757/A18802/C551400 score185019156850, contract bcb8c15bd9ec14bc41762f7013ea8d8e2080451a; https://github.com/Layr-Labs/shrincs.golf/pull/826#issuecomment-7644595787. #827 A18714 dispatch-only; #51 scored much worse, #756 no receipt; #829–831 not found. #820 verified S2758/A19300 score185086266212, gap67109362, not promoted (https://github.com/Layr-Labs/shrincs.golf/pull/820#issuecomment-7637952599). No new submission, no authentication problem.

## Model and exact recurrence
Keep R77's uniform fixed-sum words and independent uniform routes, but share a secret guard chain among leaves with equal selected route bits **within the same starting root**. A source can supply the guard if its projected route equals target and its guard digit dominates; internal path availability retains R77's first divergence rule. No cross-root aliasing, internal owner remergers, recursive reconstruction or adaptive bias included. This is an optimistic direct-coverage screen, not an upper bound on full attacks. If E_B (E_C) means source B (C) supplies the guard and all internal coordinates are covered, then exact count is 2 count(E_B)-count(E_B intersect E_C) by symmetry. DP accumulates three digit sums and two-bit live-prefix mask. For required guard sources, disallow mismatch on each selected route bit even after earlier divergence. At terminal coordinate require the selected guard digit dominances. The full-bit projection reproduces R77's independent-guard numerators exactly. Use unsigned128; unrestricted raw triple counts for these profiles fit (<2^128). Ratios only display long-double values; integer numerators are exact.

Completed 60 prefix/suffix cases across three R77 books and all128 coordinate projections of the seven-bit route in the r3 book (some repeated prefix/suffix cases), with 172+158 exhaustive tiny comparisons. For each k, retaining the last k bits is a minimizing mask (ties not separately counted); retaining the first k bits is the reported maximum among those 128 masks. No claim beyond this enumerated book/projection family.

r3 caps [6,7,7,7,7,7,7,8],sum24,N834031,89 modeled verification calls. Denominator9505315112754410143744. k, best mask, exact numerator, ratio to current R77 weighted baseline, guard-only deterministic minimum per512 roots:
0 0 3065389373321574435 21.6375625825649 69632
1 64 1411298250481777513 9.96188428237898 73728
2 96 826315124689177733 5.83268324050079 81920
3 112 543386165675589041 3.83558195530812 98304
4 120 409580162185220939 2.89108994406698 131072
5 124 348683873799034485 2.46124332736319 196608
6 126 322824913673701777 2.27871354080441 327680
7 127 313862155047933879 2.21544841293345 589824

Worst prefix at k4 numerator1908861208994721987, ratio13.474015480878. Thus suffix projection is materially preferable to prefix at equal guard construction cost in this model. k4 uses 16 shared chains per root instead of128; 458752 fewer guard-only compressions than fully independent guards. Its direct q2 rises by 0.384 bits relative to independent guard, and 1.532 bits relative to old weighted book. Guard cost =512*(2^d+capGuard*2^k), excluding guard seed derivation, internal edges and other signing work. q1 retains R77 equality condition when final route bit is retained: no single disclosure may diverge at last internal step and still supply guard; fixed sum forces all digits equal. k=0 does not inherit that q1.

r4 sum34 full projection q2 ratio2.38852888540246; suffix k8 ratio2.41738992755787, guard-only1572864 vs4718592; k6 ratio2.6136586543805, guard-only786432; k4 ratio3.57625776231202, guard-only589824. Low-cost r4 sum24 suffix k4 ratio6.19643759083863. Guard-only saving is not total signing cost.

## Construction caveat / next experiment
If using full binary trees with each internal edge built at cap+1 compression costs (same eager edge accounting that gives 110 per old [8,8,6] tree), 512 roots cost 512*sum_h 2^(h+1)*(cap_h+1) even before guards: r3 1039360, r4 sum34 8379392, r4 sum24 6282240. In this particular eager implementation, both r4 variants exceed the full signing budget deterministically even without guard work, and r3 suffix k4 costs 1170432 including guard-only lower bound versus old three blocks168960. The 458752 saving is relative to an expensive independent-guard design, not relative to the verified scheme. This is not an impossibility theorem for a shared DAG.

Next: replace full trees by fixed-width shift-register owner DAG (9-bit owner state, transition ((owner<<1)|bit)&511). Count direct q2 by tracking relative owner differences of both disclosures at every internal coordinate, including loss and recovery of eligibility via merging; guard labels projected from final owner, not merely root-local route. Compare exact single/multi-disclosure coverage across initial relative owners and target/source digit sums, then assess reconstruction and adaptive terms. Enumerate width schedules and account edges and leaf bindings once per actual distinct owner. Reject before expensive builds if whole security/resource screen fails. No executable wire format, full Lean proof, source-policy, or official verification for R78.

## Reproduce
g++ -O3 -std=c++17 shared.cpp -o shared
/usr/bin/time -f 'elapsed=%e maxrss_kib=%M' ./shared < profiles.txt > results.txt
g++ -O3 -std=c++17 projection.cpp -o projection
/usr/bin/time -f 'elapsed=%e maxrss_kib=%M' ./projection > projection-results.txt

Actual final runs exit0: shared 19.01s maxRSS7124KiB; projection16.71s maxRSS3584KiB. Initial display-only typo in r4 baseline denominator (factor1000) corrected and rerun; exact counts unchanged. SHA256 shared.cpp 552d78d41eb8513012ad3f9c64b2406f4db9a990909465b50c6e86ee8ab9b1ad, projection.cpp efcb07ea5f061ddc7d63f2a646fcb86b016f13d74219493d1915b05ee0df39ab, profiles.txt 15e272c969384e9997e5c04c900929e6cae98b250ce9de023985fc9d6b84ec14, results.txt 6783046024b84d12d8a300c04b92b3917ad15cf8a0fb837c5e1c80ed2515f8a7, projection-results.txt 9cd14bfd85e778cb6be6e7214959477b29601d4f6a17b939e2758455ed67c27c. Source blobs remote match actual local git hashes. Raw outputs generated locally; selected integer results and deterministic source preserved here. No Lean executable or historical workspace; local git network unavailable, GitHub connector succeeds. Additive contents commits and blob-checked summary updates rather than atomic expected-head transaction (connector commit view does not expose base tree). No duplicate expensive jobs.
