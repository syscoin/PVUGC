# R76 — partitioned fixed sums, guard relocation and live-prefix transfers

## Live competition
Re-read upstream README, RULES and master claim. Constants unchanged. Master 5d0bb8489c862bb8818c3db515ddc6af2685cbe6, #826 officially verified and promoted S2757/A18802/C551400 score185019156850; https://github.com/Layr-Labs/shrincs.golf/pull/826#issuecomment-7644595787, contract bcb8c15bd9ec14bc41762f7013ea8d8e2080451a. #827 dispatch only, #828 benchmark failed https://github.com/Layr-Labs/shrincs.golf/pull/828#issuecomment-7644266054; #51 verified worse, #756 unscored; #829–831 not found. Our #820 remains verified S2758/A19300 score185086266212, gap 67109362. No qualifying candidate, no upstream upload or expensive qualification job.

## New work
Divide the proposed fused block into two independently fixed-sum rank books while keeping the same contiguous authenticated route (no owner reset). The transfer state is the exact subset of disclosures sharing the target prefix. Each group uses R75's recurrence but retains the four terminal-mask counts. Independent words permit matrix multiplication, not multiplication of scalar coverage probabilities. The separate hypothetical full eligibility reset is modeled by multiplying scalar row sums, which ignores the extra authentication cost and is not a proposed protocol.

Capacity bound: for a fixed positive-cap total, balanced caps maximize every coefficient of the fixed-sum polynomial. Indeed coefficient of x^k in (1+...+x^a)(1+...+x^b), a<=b, is min(k+1,a+1,a+b-k+1) on its support, nondecreasing on replacing a,b by a+1,b-1 when b-a>=2. Nonnegative convolution preserves this inequality. Therefore the per-cost capacity maximization over balanced caps is exact for this model (specified number of zeros, two groups each >=2 coordinates). Counts do not assert the actual integer rank mapping, and 2*47^r is the stricter distinct tuple screen from R74, not the actual digest parser.

74 split/zero profiles, 328253 combinations of maximal per-cost profiles. Best capacities for r=3 and 0/1/2 zeros: 147460/56508/11901 versus required 207646. For r=4: 64655265/27146607/6426445 versus 9759362. Thus 3-round splits and 4-round two-zero splits fail the capacity screen for this entire model. Four-round one-zero feasible.

Executed 43 transfer profiles (45 unique cached blocks), including 19 guard-position profiles, followed by all 199 feasible sorted balanced 5+6 one-zero profiles, each run passed 45 tiny brute comparisons. R75 anchors reproduced exactly (q2 ratios 6.2103554491244 and 9.8710951505277). Moving guard anywhere except terminal yields worse q1/q2 in these two tested families. Full independent reset worsens all tested cheapest-split profiles relative to continuous transfer; no selected reset design.

Best tested q2 among 199 refined splits: caps [7,7,7,7,8] sum14 and [8,8,9,9,9,0] sum19; 9881586 words, 123 modeled calls (sum caps79 + sums33 +11 fields), old136, exactly the 13-call refund needed for target S2741. Relative q1 .16803060330393, q2 3.1361687304006 (vs R75 best 6.2103554491244). Exact matrix/denominator:
0 0 0 0
199978479360811008 199978479360811008 0 0
199978479360811008 0 199978479360811008 0
438292465184465808456 221831517384497592968 221831517384497592968 5370569584529377480
den 4047062101919905802851713024.
Hypothetical full reset q1=11.837972661133x/q2=495.27076315251x, so it is not an automatic security repair. For a hypothetical additive bound with identical nonnegative external weights, q1 benefit would compensate this q2 penalty if the old weighted q2 term is <=0.389468015731 times the old weighted q1 term. This is merely a conditional algebraic criterion; no actual whole-game coefficients have been established. q3+, owner transitions, rank-map bias, signing moment, simultaneous completeness, canonical strong unforgeability, exact images and all Lean obligations outstanding. No actual 2741-byte signature or proof. No qualification claim.

## Reproduce
From this directory:
python3 screen.py > capacity.json
python3 generate.py > profiles.txt
python3 refine.py > refined-profiles.txt
g++ -O3 -std=c++17 transfer.cpp -o transfer
/usr/bin/time -f 'elapsed=%e maxrss_kib=%M' ./transfer < profiles.txt > transfer.txt
/usr/bin/time -f 'elapsed=%e maxrss_kib=%M' ./transfer < refined-profiles.txt > refined.txt

Actual first transfer 5.53s, maxRSS5600 KiB, exit0; refined 4.51s, maxRSS2952 KiB, exit0. Python scripts exit0. Output hashes from local run:
capacity.json fe9e8ab3de15c65affa0e215693005360be995220385e53cbccf94d52dcc1a9a
profiles.txt 5300e4dc81cda959a3bb94de0526ed274a20fc9fd206b6a93c31512f7ab14645
refined-profiles.txt c3e63604d59f1b8f9437445e8a1af41582b7c57b774293372391997c4816bed7
transfer.txt bda0c6ace29897f8a388ae299127051a0e365aa0a8454fa4c3128be8d752d4d2
refined.txt bbb692b5f8cf8e8e5577e9bbd620ceb83280f1dd96cca520a98556888b29c18f
source hashes screen.py fa1c8e42c59656531c4b48ac7a3d1e2dd428419b81e82f8820f6dc4733c4e04f; refine.py 7fee2963f3e25853e00c480e4edf7a3bd68e24bb2e20d6517701667f2c884464; transfer.cpp ad6fe1491370a8a10edd122c121e899628f2602dbb159e26c0fcfaa60bba5ca7. Full raw outputs locally preserved; remote stores deterministic generators and the exact selected result. Floating ratios display only. No Lean toolchain or prior worktree in this container. The old weighted matrix is inherited from R75; not independently rebuilt here. Next: compute q3+ with grouped live-count transfer and assess actual whole-graph weights; if q2 coefficient fails the conditional criterion, explore independent sum constraints across noncontiguous coordinates without resetting the authenticated path. Program work deferred to this structural lane.
