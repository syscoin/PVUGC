# 32 / 64 / 256 signing-query deployment search

Started: 2026-12-09T14:28:17Z
Source research head: 2fe979c7b60ffe62d8560355ed827066e2d72ac2
Pinned model: BlockstreamResearch/SPHINCS-Parameters b84af7a921639217e6f5e3368294bca5facd735a

## Goal
Find smaller bounded-use stateless SHA-256 profiles for q=32,64,256, retaining the model's 128-bit classical signature target and separate hidden256 commitment. Yukon2^40 requirements remain unchanged.

## Method
Reproduce baseline and published compact profiles, recording version differences. Search SPHINCS+, WOTS+C/FORS, WOTS+C/FORS+C and WOTS+C/PORS+FP; include d1 and bases16,32,64,128,256. Optimize PORS authentication cutoff beyond upstream heuristic. Use finite-q binomial coverage and exact rational finalist checks. Report all signature fields, keygen, mean signing, worst modeled verification, and rotation keygen+sign. Reference current SHRINCS: expected kg292351/sign1707229/verify2792 (reproduce). Compare unconstrained-small, baseline-performance and relaxed-verification frontiers. Preserve all ranges and outputs.

## Verification and scope
Crosscheck against reviewed upstream arithmetic and published profiles. Check serialized counters/randomizers, grinding tails and exposure accounting. Results remain model-screened research until implementation/security qualification. No production verifier changes or submissions.

## State
Completed. See REPORT.md, progress.json and the reproducible scripts/results. Exact finalist checks and independent 133-row arithmetic review pass; no implemented signer or full security certificate is claimed.

