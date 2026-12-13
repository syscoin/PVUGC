# R50 checkpoint — 2026-12-11T09:37:13Z

The original guest batch finished with 112/128 objects and two expected stale proof-literal failures. Its failed receipt is preserved. The three reviewed proof-only repairs were adopted and the 986-module coherent guest-source audit passed. VM2 batch02 has five new genuine passes, including its cycle-budget inequality and repaired memory normalization. Public CI has 87 validated new modules plus 150 recovered modules ready, zero blocked and 537 remaining. Frozen S2758/A19300 remains unchanged and unqualified.

The original guest run lasted 7,762.406 seconds and retained at least 6,298 MiB available RAM. The actual failing modules were TreeLeafFieldPoly and SrFrameSG. All three reviewed proof-argument repairs were applied only after the worker exited. The repaired guest retry still needs 16 objects; no whole guest pass is claimed.

VM2 batch02 has checked VmCycleBudget, NormalizerMemory v2, VmMemoryRelation, VmInvariant and VmFetchBoundsDiagnostic. The cycle-budget inequality took 91.886 seconds and depends only on propext; the memory repair took 11.563 seconds with permitted axioms. These component passes do not establish the full machine simulation or security certificate.

Hosted checkpoints 01 and 02 retain genuine successful Lake receipts, source/import/compiler identities, original traces and hash sidecars. Their 65 and 22 new modules are staged, not adopted. The second validation reused earlier staging in place. Batch03 is running under workflow commit ff3563d3fddf2fe77517b14acccb3917fb824921, run48750398977.

The milestone8 source archive and 111-module normal-Lake recovery archive are durably saved. Artifact01 is also durably saved. Private storage identifiers are omitted. The exact archive hashes are recorded in checkpoint.json.

The last refreshed official floor is #804 S2758/A20140/C551600; #813 A19332 was still pending. The candidate is 840 program bytes smaller than that verified reference: 324 inherited and 516 own. No signature-byte saving is claimed. Complete the repaired guest, exact VM2, signer/verifier and common-security closures, then regenerate and build the full Solution and run the exact type, axiom, source-policy and live-score gates. The authorized official CLI submission follows those gates; no new permission or login is needed.
