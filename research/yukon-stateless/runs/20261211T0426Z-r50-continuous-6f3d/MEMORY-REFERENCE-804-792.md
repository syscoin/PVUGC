# Accepted #804 and rejected #792: exact comparator and cache evidence

**The current public TopP closure is byte-for-byte identical to the accepted #804 source in all774 modules.** The official #804 run completed its full Solution build and fresh Lean-kernel replay under the unchanged checker. This is useful evidence about the inherited closure; it does not establish the memory required by the additional VM2/native proof composition.

## Observed outcomes

| Observation | Accepted #804 | Our rejected #792 |
|---|---|---|
| Official run | [48695599343](https://github.com/Layr-Labs/shrincs.golf/actions/runs/48695599343) | [48619733416](https://github.com/Layr-Labs/shrincs.golf/actions/runs/48619733416) |
| Job |149681804425|149414420902|
| Exact source/contract |93f4b4519bf3466926d39ceea04ca5993f0bcc9e|83b4a88ab617e9b335045ef9d03275a8d8b028b7|
| Full Solution build |Completed,9804 jobs|Completed,9786 jobs|
| Final kernel result |Accepted|No accepting result; comparator killed by cgroup OOM|
| VM total memory in console |33,553,888KiB|33,553,888KiB|
| Checker memory cap |24×1024³ bytes|24×1024³ bytes|
| Exported term count/bytes |Not reported|Not reported|
| Comparator peak |Not reported|Not reported as a peak; memory at the kill is recorded|

The #792 console records a **memory-cgroup** kill of comparator PID8818 with25,000,032KiB anonymous RSS,21,760KiB file RSS and30,513,188KiB virtual memory. This was the official32GiB-class VM. It is a different event from the later R42 development run's global host OOM on a smaller host. Neither failure should be used as evidence for the other environment.

Both source trees have the same verifier Git tree `715b6b49caf239161a30139bea6cfadaa316bd13`, rules, toolchain, lakefile and dependency manifest. The pinned `verifier/verify.py` sets the24GiB limit, and the pinned VM launcher requests32GiB. No checker setting was changed during this inspection.

## Exact inherited source comparison

The current #809 public closure is774 modules at `54398711633e6cc4ed9c821c6c32f5474100f076`. Every one matches #804 by Git blob identity. Relative to #792,697 current modules match,48 differ, and29 current module paths were absent. The full mapping is in `SOURCE-COMPARISON.json`; this is source identity, not a claim of compiled-object compatibility.

The accepted #804 receipt is [issuecomment-7613592291](https://github.com/Layr-Labs/shrincs.golf/pull/804#issuecomment-7613592291), and its exact score artifact records S2758/A20140/C551600, score185086267052, verifiedtrue. #792's [failure receipt](https://github.com/Layr-Labs/shrincs.golf/pull/792#issuecomment-7605698947) remains a rejection.

## Exact artifact inventory and cache availability

The accepted #804 run lists exactly two artifacts. The verifier-log ZIP contains only a205,215-byte verification log and a131,224-byte VM console. Its284-byte score ZIP contains only `score.json`. There are **no candidate `.olean`, `.ilean`, `.trace`, object/cache archives, or other candidate build artifacts** in either ZIP. The job's visible cache restoration targets `.cache/trusted.tar.zst`, not a candidate compilation cache. This read-only inventory found no usable completed candidate cache to eliminate the remaining public proof work.

The rejected #792 run lists one49,618-byte verifier-log ZIP, containing only its180,676-byte verification log and131,156-byte VM console. It likewise exposes no candidate objects or traces.

| Evidence | Artifact ID | ZIP SHA256 |
|---|---:|---|
| #804 verifier logs |16496918339|9a780b250e7fa72cb8059f928e4925131c54889c0999bbd3c7d1ed5b8c01a6b8|
| #804 score |16497447347|9da21651668da6b7dd8562e53ec8a43f9e30c24f3be977dd68850402a08a876c|
| #792 verifier logs |16473871467|e1de5e94714df9dec725e5846ff2510cc96fc42b773780f29467ca8f3bcae059|

The original ZIPs, complete inventories, raw API metadata, job logs, source-tree identities, extracted logs and score are preserved in `pr804/` and `pr792/`. `ASSESSMENT.json` pins the exact log hashes and outcome fields. No artifact was adopted and no new job, compiler, checker change or upstream upload was performed.

## Current qualification implication

The accepted774-module inherited source is a stronger reference than the failed older #792 composition. However, the exact complete VM2 certificate has not yet been exported/profiled, and official #804 logs expose no headroom measurement. The selectedA19300 result still needs its genuine full build, axiom/type audit, source-policy and official verification gates. Successful small component replays or these inherited-source comparisons do not establish full-certificate memory use. The authorized hosted submission route remains available once the required exact-source gates pass; this review adds no new local-isolation prerequisite.
