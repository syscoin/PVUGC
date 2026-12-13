# Attribution and dependency draft

Prepared for the selected A = 23418 candidate. This is working submission-note
text, not a posted message or a completed dependency declaration. The whole
candidate certificate remains unchecked, and upstream #745 is still pending as
of 2026-12-10 04:04:52 UTC.

## Direct published source IDs

| Source actually used | Full published submission ID | Exact source commit | Status at preparation |
|---|---|---|---|
| [ercw, PR #745](https://github.com/Layr-Labs/shrincs.golf/pull/745) | `b813b94b-eb5c-4f07-b6b6-73ca58d63d55` | `fce6f70653e4b22ac2587a5040e8b982af950bba` | Pending; dispatch only |
| [ercw, PR #729](https://github.com/Layr-Labs/shrincs.golf/pull/729) | `f48b4e98-b46e-4022-9998-ba8d9ef0284b` | `0c97626d3503db7632b342a234f85d229a2f7b13` | [Accepted receipt](https://github.com/Layr-Labs/shrincs.golf/pull/729#issuecomment-7573491469) |

The UUIDs were read from the respective published PR bodies. The source commits
identify the material used; a promoted PR's current head can differ from its
accepted input commit.

Yukon dependency eligibility is **publication**, not acceptance or promotion.
The public attribution endpoint for #729 returned HTTP 200. Both attribution
endpoints for #745 returned HTTP 404, although its GitHub source and public
submission metadata were available. The current payload declares #729; the
complete intended payload and separate deferred declaration preserve #745.
Recheck publication before submission and include both as soon as #745 is
eligible, even if its evaluation remains pending. If it remains unpublished,
retain this public credit and add the exact declaration by correction after
both archives are published. This corrects the earlier acceptance-based wording.

## Proposed attribution text

This candidate starts from ercw's PR #745, submission
`b813b94b-eb5c-4f07-b6b6-73ca58d63d55`, at
`fce6f70653e4b22ac2587a5040e8b982af950bba`. Its program layouts, optimized
routines, gap placement, and existing proof development are retained. That
upstream submission was still awaiting its result when this note was prepared.

The Q-table startup and original TailLZ proof come from ercw's accepted PR #729,
submission `f48b4e98-b46e-4022-9998-ba8d9ef0284b`. Those sources were used to
develop the prefix-dictionary extension and are also carried by #745. The
17-word byte decoder and the original loop proof originate with stepsii's
`8c186dd4`.

The additional change uses the already decoded prefix as a dictionary when
encoding the remaining table. The tail stream becomes 119 bytes rather than
120, saving one byte in each of the signing and verification images. The proof
adds the prefix-memory premise and establishes the full decoded table; the
callers and cycle/data-length bounds are adjusted accordingly. The decoder
instruction words and all program code addresses are preserved. Four precise
import headers reduce build dependencies without changing their proof bodies.
Two later consumer headers, PairLaw and PairEval, add the direct imports needed
by their unchanged proofs; their exact builds passed. All six header changes
contribute zero bytes to the algorithm-size saving.

We retain the earlier credits of the direct sources: prasincs (`722b1b0a`),
PRabahy (`8281c265`), bal7hazar (`e204f005`), ty-perbole (`4e516b17`),
suredesigntshirts (`36e957eb`, `746a44d7`), stepsii (`8c186dd4`), jerryfane
(`3431c639`), and ercw's earlier work (`e0111d9b`, `e266c3f1`). The original
attribution comment in `Solution.lean` remains intact.

## Validation wording for the current checkpoint

The generic prefix-aware TailLZ component compiled and passed an axiom audit.
All 14 selected runtime prerequisite modules, including `VfBoot` and
`SignBoot`, subsequently passed on the exact selected source hashes.
The complete selected package passes source policy and exact reconstruction
checks, and its common security sources match the ongoing build. Its full
certificate and official verification are still pending. No accepting-run
instruction or HASH profile is asserted.

These are current checkpoint facts. A later submission note should state only
the verification results actually obtained for its exact final source.

## Later bounded proof restructuring

The selected package also restructures the inherited PairEJ3 finite equality
into checked bounded blocks and rows. Its original literal declarations and
exported theorem type remain unchanged; original authorship and repository
licensing continue to apply. Four helper source files are added. This proof
checking change contributes zero image bytes to the claimed two-byte saving.
The isolated component and its seven-export axiom audit passed; the complete
Solution certificate and final audit are still pending.
