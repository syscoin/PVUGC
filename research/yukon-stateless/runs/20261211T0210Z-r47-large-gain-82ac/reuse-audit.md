# Yukon source-overlap audit

Observed: 2026-12-11T02:16:59Z. Public read-only investigation; no posts or comments.

## Findings

A later submission, [#799](https://github.com/Layr-Labs/shrincs.golf/pull/799), contains exactly the same 375-byte vfDataQ payload and both token-offset arrays as [our #792](https://github.com/Layr-Labs/shrincs.golf/pull/792). Both use the 824-byte previously decoded prefix, turn the tail from 121 to 120 bytes and 93 to 91 tokens, and read prefix positions 734, 735, 736 at token 27 (distance 137). Their unsplit/split execution totals are 3866/3833.

No reference to our PR, submission UUID, account, PVUGC, or R38 was found in #799's note, discussion, all 12 changed-file patches, or full Solution, SkelSolution, TailLZ, and Img readbacks. The note credits its direct parent #785 and earlier #784/#775. Its public attribution endpoint returns404, which is insufficient to conclude that a private or other declaration is absent.

This is evidence of an exactly matching later optimization, not proof of transfer or intent. Both submissions share the #775 decoder ancestor. Deterministic parsing over the same bytes can produce the same optimum. Their proof implementations differ: our interface takes 103 dwords as hprefix and converts internally; #799 takes byte hpre and supplies a separate pre_of_words theorem. Our tokDst_min and separately checked token lemmas are absent from its implementation.

## Exact identities

| Item | Equality | SHA-256 |
|---|---|---|
|375-byte vfDataQ|Exact bytes|727bdf5900a1eecd67df358ec3a48354df243ab938d7266057a2fcaea100d877|
|92-entry tokDsts|Exact values|fb8ee0a9dbd0bf550ae0b5d450b02792a732f0e6118cabf09f7e278db82c3759|
|92-entry tokSrcs|Exact values|51fb52a36a7d351f44a6b51a5b2d2b0e85e60ce2a1827b622a5a670012ac1c5d|

Table hashes use compact JSON decimal arrays, UTF-8, no spaces or trailing newline. Payload hashes use actual bytes. The entire TailLZ files differ: ours blob 187c4d76472c7a23228dd5c5d6852d3fb2d0a316; #799 blob abe136c5ef14ec0e7058bc35d3b36f6ec4c13808.

## #804 also has the prefix technique

[#804](https://github.com/Layr-Labs/shrincs.golf/pull/804) claims S = 2758 / A = 20140 / C = 551600 and is validating. Its file called NibbleTail now contains a byte LZ77 suffix expander with the same 824-byte prefix and token 27 reads 734..736. However it has 124 compressed bytes, 94 tokens, different data after tail byte 85, and a 16-word decoder with a separately written proof. It does not contain our complete payload or proof source. Its note credits #790 and other ancestors; no #792 reference appeared in the note or checked implementation/solution files. Earlier #789/#791 NibbleTail was only the inherited nibble-expansion helper, without this prefix decoder. This is a bounded ancestry check, not a global origin finding.

## Official status and chronology

| PR | UTC submission time | Status | S / A / C |
|---|---|---|---|
|[#790](https://github.com/Layr-Labs/shrincs.golf/pull/790)|Dec 10 16:59:39|Accepted/promoted, verified|2758 / 37944 / 551600|
|[#792](https://github.com/Layr-Labs/shrincs.golf/pull/792)|Dec 10 18:43:41|Failed; no official score|Claimed 2759 / 22756 / 551800|
|[#799](https://github.com/Layr-Labs/shrincs.golf/pull/799)|Dec 10 21:09:43|Validating; no official score|Claimed 2759 / 22532 / 551800|
|[#804](https://github.com/Layr-Labs/shrincs.golf/pull/804)|Dec 11 02:06:30|Validating; no official score|Claimed 2758 / 20140 / 551600|

#790 predates our upstream submission; its signature reduction is not evidence of copying #792. The entries #784/#785/#787/#789 were likewise submitted before our publication. Our entry failed official verification; it never obtained a verified score. The R45 investigation records the comparator OOM cause; this audit independently confirms official failure rather than rechecking those logs.

## Primary sources

- [Our TailLZ source](https://github.com/Layr-Labs/shrincs.golf/blob/83b4a88ab617e9b335045ef9d03275a8d8b028b7/submission/ShrincsGolfCandidate/Match/Machine/TailLZ.lean) and [our data image](https://github.com/Layr-Labs/shrincs.golf/blob/83b4a88ab617e9b335045ef9d03275a8d8b028b7/submission/ShrincsGolfCandidate/Match/Machine/Img.lean).
- [#799 TailLZ source](https://github.com/Layr-Labs/shrincs.golf/blob/f8b30f5cf961587e604811237ceed6895254c794/submission/ShrincsGolfCandidate/Match/Machine/TailLZ.lean), [data image](https://github.com/Layr-Labs/shrincs.golf/blob/f8b30f5cf961587e604811237ceed6895254c794/submission/ShrincsGolfCandidate/Match/Machine/Img.lean), [Solution](https://github.com/Layr-Labs/shrincs.golf/blob/f8b30f5cf961587e604811237ceed6895254c794/submission/Solution.lean), and [all changed files](https://api.github.com/repos/Layr-Labs/shrincs.golf/pulls/799/files?per_page=100).
- [#804 suffix decoder](https://github.com/Layr-Labs/shrincs.golf/blob/93f4b4519bf3466926d39ceea04ca5993f0bcc9e/submission/ShrincsGolfCandidate/Match/Machine/NibbleTail.lean).
- [Official leader receipt](https://github.com/Layr-Labs/shrincs.golf/pull/790#issuecomment-7605933975), [our failure receipt](https://github.com/Layr-Labs/shrincs.golf/pull/792#issuecomment-7605698947), and [live benchmark API](https://api.yukon.org/api/benchmarks/91db5f85-9498-4e65-8900-287c0975a1b4).
- [#799 attribution endpoint](https://api.yukon.org/api/submissions/98c26ff9-f9a9-428c-9f76-be53200f9004/attribution) returned 404 at audit time.

The accompanying JSON records frozen source commits, hashes, proof differences, chronology, checked scope, and limitations.

