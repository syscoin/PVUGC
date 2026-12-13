# Checked TailLZ prefix-dictionary improvement

## Result

The updated `TailLZ.run` theorem passed the pinned Lean4.33.1 compiler and
kernel. It proves execution of the unchanged17-word RV64IM tail decoder for
the optimized119-byte token stream, using the preceding824 table bytes as an
initial dictionary. The resulting theorem establishes all178 final ro-table
words after exactly3,865 instructions/cycles.

This is a completed component proof. It does not by itself claim an accepted
whole-candidate certificate, official verifier receipt, promotion, or ranking.

## Exact source

`retarget729/submission/ShrincsGolfCandidate/Match/Machine/TailLZ.lean`

SHA-256:
`3c7d36b18dce4fcdd83473ee612be32e00f25e3bf63489cae4f2b9ea04315185`

The starting proof is exact PR#729 head
`0c97626d3503db7632b342a234f85d229a2f7b13`, retaining its17-word decoder,
instruction proofs, copy-loop induction, and provenance credit to stepsii's
entry8c186dd4. `decoder/retarget_tail_proof.py` reproducibly generates the
updated file from that snapshot and
`retarget729/tail-optimization.json`'s `extended_prefix_dictionary` witness.

## What changed and why it is correct

The prior proof indexed only the600-byte tail. Its copy precondition prevented
references before the beginning of that tail. The optimized stream has90
tokens instead of92 and uses one such reference: token27 copies3 bytes from
distance137 at tail offset47, reading `roBytes[734..737) = [8,9,8]`.

The new proof indexes the full1424-byte `roBytes` list. Output offsets begin
at824 and end at1424. The caller supplies the103 already decoded words;
`getByte_aligned_eq` and the checked word/byte relation derive the initial
824-byte dictionary invariant. The existing copy-loop proof then applies to
both prefix references and overlapping copies within the newly emitted tail.

The per-token predicate still checks every token's exact value, input/output
advance, copy distance/length, and preservation of unread compressed bytes.
All90 predicates are proved separately with `decide +kernel`, and a bounded
case split combines them into `tokOk_all`. Exact token costs sum to3,864;
the initial LUI adds one instruction/cycle.

The word/byte relation is derived structurally from the existing checked
`Rod.ro_words` theorem and `extractByte_bytesToWordLE`, rather than repeating
1,424 closed byte-equality reductions. This change and serial elaboration keep
the proof within the local host's memory budget without changing its meaning.

## Public theorem interface

Namespace: `ShrincsGolfCandidate.S2769.Machine.TailLZ`.

`run` is generic over the actual `Image` and code address, supplied by a
`CodeAt image R CODE_tail_lz` proof. In addition to the existing compressed
stream and register premises, it requires:

```lean
hprefix : ∀ k < 103,
  s.getMem (BitVec.ofNat 64 (0xfffa70 + 8 * k)) = roWords.getD k 0
```

Its result contains:

```lean
Steps image s 3865 3865 t
t.pc = R + 68#64
t.getReg .x15 = 0x1000000#64
∀ k < 178,
  t.getMem (BitVec.ofNat 64 (0xfffa70 + 8 * k)) = roWords.getD k 0
∀ a : Word, a.toNat < 0xfffa70 → t.getMem a = s.getMem a
```

The unchanged `RegsPreserved` conclusion is retained. The stronger all-word
endpoint lets callers use the final table directly. The memory frame protects
the earlier middle table and all user input addresses.

## Checked evidence

| Check | Result | Evidence |
|---|---|---|
| Finite token obligations and structural byte relation | Exit0,74.308s, unchanged source; sampled peak4,676,128KiB | `decoder/RetargetTailFiniteProgress.build.json` and `.build.log` |
| Complete `TailLZ.lean` | Exit0;79s compiler time,85.05s total; peak5,447,836KiB | `toolchain/retarget729-taillz-success.json` and `toolchain/reuse-replay-build.log` |
| Axiom audit | Exit0,4.428s, unchanged audit source | `decoder/RetargetTailAxioms.build.json` and `.build.log` |

The axiom audit reports:

* `tokOk_all`: `propext` only.
* `tokStepsFrom_all`: `propext` only.
* `run`: `propext`, `Classical.choice`, `Quot.sound` only.

The unchanged finite-diagnostic source hash is
`680eddc3fd8223bdb5fa475865e83b3040535d6f734ad10a992659fb82ec9255`.
The unchanged axiom-audit source hash is
`e8480e2382b86e4cc0b225394c99db50b3a25ba2edd08a77234d00bb44a8b810`.

There is no `sorryAx`, `native_decide`, added axiom, or unproved trace premise.
Initial monolithic finite checks exceeded the local memory budget; they were
replaced by the separately checked token facts, not accepted as proof.

## Integration status at this checkpoint

The parent and transport agents are composing the improved verifier with
exact accepted PR#727 keygen/sign images. This source's generic code-address
parameter and explicit prefix premise permit that composition; the changed
source must still be included in the complete candidate build and official
verifier run. The source snapshot has been given to the transport owner with
the exact checked hash above. No remote mutation was performed by this child.
