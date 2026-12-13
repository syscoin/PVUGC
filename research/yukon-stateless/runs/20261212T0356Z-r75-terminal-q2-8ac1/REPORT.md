# R75 — exact two-disclosure screen of cap-zero fusion (unqualified)
Live rules README/RULES unchanged, master claim S2757/A38388/C551400. #821 officially scored 185019176436 at https://github.com/Layr-Labs/shrincs.golf/pull/821#issuecomment-7641136531. All open entries scanned: #826/827/828 dispatch-only, #51 scored far worse, #756 unscored, #25/26 nonentries. #828 claims S2757/A28378 (score185019166426). #827 A18714 and #826 A18802 pending. #820 verified score185086266212, gap67089776, not promoted. No new upload or build.

## Exact new experiment
DP state is three partial fixed-sum totals and the two-bit mask of disclosures still sharing the target route prefix. For each digit triple and two route bits: a live diverging source exposes the sibling and becomes dead; live matching source covers if its digit is >= target. Dead sources have free route choices but do not cover. Reject any step with no coverage; state zero cannot continue. Count all terminal states with all sums equal to t. Denominator N^3*4^d (target route fixed by symmetry). This is the same conditional direct-coverage model as R74, not the full adaptive game. Independent small brute enumeration passed 15 cases. Old weighted47-word book block transition matrix:
0 0 0 0
26297640 2943720 0 0
26297640 0 2943720 0
129223159 36413543 36413543 3935513
Denominator per block 1061208000. Exact old q2 for r=2:2940222667900814/1126162419264000000; r=3:17840121842987452898782/1195092568622310912000000000; r=4:88663733202529599906263509166/1268241794562545318301696000000000.
23 evaluated profiles including 2 repeats. R74 nominal 2741-byte models:
- 8^7,0 sum25: 97887201548025224/1024319521227903860736 =6.4016834x old q2.
- 7,8^6,0 sum24: 62714997873395024/676485798533719916544 =6.2103554x.
- 7,7,8^8,0 sum34: 2600518522863127893769456/5986155876558640216520261632000 =6.2139532x.
- 5^3,6^7,0 sum25: 2763672429165920225264/4004767201711701457478090752 =9.8710952x.
Seven placements of lone cap7 range6.2103554–6.7221811x; ten cyclic placements of three cap5 range9.8710952–12.8927027x. Lower cap early best in these tested orders only. Two plain zero guard candidates with caps8^9,0,0 sum27 and 9^9,0,0 sum26 passed distinct-capacity gate but have q2 penalties19.7682122x and19.3656412x respectively. Their exact counts are 6427547523990459395340/4650867312436057917456646144 and 8967314146496157987820/6623484901979666268624519168. No three-round two-guard profile passes this specific uniform-cap screen. These results invalidate the simple expectation that the q1 gain carries over to q2; do not imply impossibility or prove an attack. All counts exact unsigned128; unconstrained count bound for largest tested profile at most 10^(3*9)*4^11 <2^128; single guard max 9^(3*10)*4^11 <2^128. Decimal ratios display only.
## Reproduce
g++ -O3 -std=c++17 q2.cpp -o q2 && /usr/bin/time -f 'elapsed=%e maxrss_kib=%M' ./q2
Actual local final run exit0, 4.58s, maxRSS8960 KiB. Source uploaded manually from local script; no remote recompile yet. 15 assertions. No actual new wire format, images, Lean, source-policy check or submission. Next: compare whole-graph weighted q1/q2 paths rather than demanding local q2 dominance; if security charge remains too high, screen independent guards with an owner transition reset instead of one contiguous route, including its capacity/field cost. Need q3+ and exact integer rank mapping, all-message completeness and resource proof before executable qualification. No duplicate qualification jobs started.
