# Dot handoff: fixed-route code repair obstruction

The [structural preflight](../../baselines/2490-structural-preflight/README.md) at the current PR head is the exact experiment done in the Dot session before handoff. Its archived ZIP SHA-256 is `786bbc14e898a8dd260b2546e1b15043af0f5af0cdfcd964ae5076fa1ab1918b`; the branch copy matched it byte for byte. This note adds a new argument, not another import. It complements the separate run on matched-pair availability and public-key security.

## New result: requiring zero two-disclosure coverage on each route loses too much entropy

Let a fixed route's permitted depth words be a finite code C, ordered coordinatewise by disclosure power. Split its coordinates into L and R. If a word w has another word u with the same L projection and another word v with the same R projection, then u and v are distinct, and their coordinatewise maximum dominates w. Thus for a code where no two other words can cover w, w is uniquely identified by at least one of its half-projections. Assign each w a uniquely identifying tagged projection. This is injective, so

`|C| <= product(alphabet sizes on L) + product(alphabet sizes on R)`.

This applies even to nonlinear or globally coupled codes on the same fixed route and does not require independently distributed depth coordinates. It relies on the existing construction's coordinatewise disclosure order and does not exclude other verification graphs.

For the balanced 2,490-byte model, split the 29 seven-choice depth coordinates 15/14 and put the 21-choice guard on the smaller side. The upper bound is exactly `7^15 + 21*7^14` (about 44.11 bits), versus 80.83 bits in the unrestricted depth code. Even allowing 35 route/owner bits and giving a one-compression-per-trial rejection filter the *entire* signing budget, the denominator for the fixed-bottom-key exact-repeat term in this simplified independent model is under 2^101. This is a necessary screen within this model, not a whole-game lower bound under Yukon. Full two-cover-freeness implemented solely as a new code over the same exposed depths is therefore the wrong repair to prioritize. Do not read this as ruling out a low *average* two-cover code or a differently authenticated topology.

## Next independent split

- Keep the 2,761 pair-bundle accounting and contract / device security profiles distinct. The official Yukon gate is classical ideal-oracle strong unforgeability; a concrete quantum deployment review is a separate gate.
- For 2,490, target either a topology with independently authenticated route labels or a **probabilistic** two-cover bound that keeps the code dense. In the balanced model with the old filter and route count, the conditional two-disclosure contribution for even one fixed pair needs to move from about 2^-20.55 to below 2^-39.92, before paying for other terms. A strict two-cover-free code on the same coordinates discards over 36 bits and fails the independent first-disclosure screen.
- Before adding a new repair, identify exactly what independently authenticated value prevents a proof assembled from two earlier disclosures from qualifying; a public label or a plain post-hoc checksum is not that value. Record the byte, hash, key-generation and selection costs at the same time.

Validation in this handoff: exact integer budget arithmetic and exhaustive checks of the half-projection property for all 256 and 4,096 sub-codebooks in two abstract small alphabets. See `projection_bound.py` and `projection-results.txt`. The full preflight Lean theorem remains the arithmetic/antichain proof recorded in the preserved packet. This note does not claim a new Lean proof, completed repair, or a contest submission.
