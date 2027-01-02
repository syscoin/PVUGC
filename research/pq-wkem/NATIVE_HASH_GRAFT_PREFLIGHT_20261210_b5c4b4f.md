# Source-authenticated native hash graft — preflight, 2026-12-10

Research-only rejection of a candidate, not a construction or a new security claim. No ordinary PR comment.

## Continuity and selection

Actual PR #1 at start: b5c4b4f0c17cecc84a59a6bf3fb3f95950333180, open/draft/unmerged, syscoin/PVUGC, research/pq-wkem-validation-20260918. Exact head note SOURCE_FIBER_CONJUGATION_PREFLIGHT_20261210_dec34f2.md, blob da6c2f6b193ca14088d32a2929bfb61cde694616. Read PR metadata, head commit metadata, head changed-file names and exact note, and a bounded request for three discussion comments (returned early September checkpoints, not a current discussion sweep). Re-read unchanged PR head; exact proposed new path returned NOT_FOUND/404. No new Core claim, external literature, historical sweep, agent or fixture. The older R327 pointer is not the current head.

Missing operation: release the SAME precommitted cancellation capability on any complete qualifying original certificate, even when source authentication opens different data, roots and paths. Instead of another secret-dependent quotient transition, attempt a direct graft between an authenticated source hash computation and the hash computations that authenticate the native cancellation capability. The mathematical change is to replace independently usable occurrence labels with a single continuous authenticated path that crosses from source into capsule/native verification. No independent source pad, affine coefficient evaluator or local Boolean gate labels. This would avoid the R289 splice only if the crossing actually transports an unforgeable source-dependent secret, rather than a public digest. Preflight tests that exact requirement before implementing anything.

## A. Concrete composition and its cut

Let ctx bind the whole original statement, all endpoint commitments, scope, replay, and native VK/message. Write a source Merkle/authentication trace as z_0,...,z_l, where each z_(i+1)=H_src(type_i,index_i,z_i,sibling_i) (or the canonical ordered equivalent). This describes a component of an original certificate, not a substitute for the full original verification R_x(w). Let d=z_l be a public authenticated cut. For a fixed d, Build could generate a capsule continuation
    u_0=d
    u_(j+1)=H_cap(ctx,j,u_j,a_j) 
    C=(a_0,...,a_(t-1), Y)
    Y=sigma_cancel XOR Expand(ctx,u_t).
Open would validate the COMPLETE original R_x(w), run the source trace, then the continuation, returning Y XOR Expand(ctx,u_t). All operations here are public PPT; correctness for certificates reaching d follows immediately. But the unauthorized adversary evaluates u_0=d and the exact same continuation without any original certificate, returning the exact signature. It does not invoke the public verifier or supply a fake witness. No native forgery, source hash break or representation extraction is necessary. The attack survives arbitrary nonlinear public continuation, secret-seeded but PUBLICLY serialized continuation code, and any number of additional public hash domains, provided its entire initial input can be reconstructed from the public view. This is a statement about this explicit interface, not a general hash-only impossibility theorem.

Putting a claim-specific authenticated root at the graft is therefore not a repair. If the required cut includes an unknown future root, Build cannot compute the displayed mask from that root. Publishing a separate publicly computable adapter from each future root to u_0 restores the attack whenever the adapter can be started using a public input. Conversely, an adapter that is itself inaccessible without qualifying source evidence is precisely the missing algorithm; do not name it as a primitive.

## B. Attempt to move the cut into a native hash opening

Try to replace the downstream public digest with the preimage used in a native hash-based signature, so the native verifier, rather than an optional honest Open check, would require the authenticated source opening. In an abstract native Merkle/OTS verifier, denote the leaf or chain map by
    L_native(v)=H_native(pk_seed,address,type,v)
and the native upper path by P_native. An accepted component needs L_native(v) at a specific address under the precommitted VK. Proposed graft:
    L_native(v)=d
    v=ExtractBytes(w)
    P_native(d)=native_root.
Publish the native upper path and all other fixed signature components, but omit v. This is a different release representation: a native preimage, not the source digest, would cross the cut; a caller cannot simply input the public d to the native leaf map. The missing mathematical equation is the FIRST equality at that address for every qualifying original certificate, with the same native capability and no secret issuer. Existing source authenticity of d does not establish it.

For independent QROM domains H_src,H_native, even a valid source opening v of a source digest d supplies no specified native preimage of d. A classical PPT attempt to find an accidental equality at a fixed n-bit output has union bound q/2^n for q fresh independent native-domain evaluations with d fixed independently of those outputs. This bound is only for that fixed-target, independent-domain classical search model, not a full QPT or concrete-SHA reduction. Setup cannot program the actual native verifier or change its address/domain encoding. Replacing the native map by the source hash, or treating a digest as an already verified native leaf without requiring the opening, changes the endpoint or reinstates the public-cut attack. For a genuine precommitted sigma_cancel and native VK/message, even an independently valid native opening at another address is not enough.

To test the more favorable case, grant an abstract native map with exactly aligned domains and a fixed digest d that has source openings. The graft could then at most complete a signature component for that d and that address. Original correctness requires every qualified competing Bitcoin history, finite burn refutation, and qualified Syscoin inconsistency to open the same native capability; they are not assumed to furnish preimages of one chosen native leaf. Their roots, semantic contents, and paths can differ. Moreover Build receives an exact precommitted signature; supplying a different source preimage in place of its omitted component need not reconstruct those bytes, even if it were a valid signature. The favorable special case changes the original relation or native capability and is not an admissible construction. Do not implement a fixed-preimage demonstration or call it partial original correctness.

## C. Repair preflight: keep the source preimage as a sidecar

Retain a sidecar v(w)=H_side(ctx,canonical entire w), in addition to d, so that the graft state is now (d,v(w)). The source trace alone does not authorize arbitrary v; a complete original verifier can check it. A direct concrete correction would be
    K = uniform secret
    T_w = K XOR H_cap(ctx,d,v(w))
    Y = sigma_cancel XOR Expand(ctx,K).
If Build could publish T_w for each future qualifying w and only those, this gives the desired same value independent of witness choice. For a finite explicit list of fully known certificates one could construct such entries, but Build has neither all future w nor a polynomial bound on their count. Publishing a common correction T for varying v forces equal H_cap outputs on all qualifying distinct inputs; it is not correctness for arbitrary w. Publishing an ordinary public computation of T_w using K exposes K or requires precisely the original-source-restricted evaluator. A public table indexed by d instead of v again gives a reconstructible cut. An ordinary verification check before selecting or unmasking a public correction is bypassable. This sidecar repair is rejected before implementation: it would return to the existing common-terminal/correction gap. No PRF, larger fixture, hash-domain or Merkle-depth tuning is justified.

## D. Security and next selection

The concrete public-cut candidate fails even FALSE security when its fixed public d is present. The native-opening variant avoids that particular public-cut attack at the native leaf but cannot establish the required source-to-native preimage equation or original completeness. It also cannot be composed with the existing fixed native VK/message and exact signature contract by silently changing native key generation. No joint simulator for public context, related capsules, source coins, selective openings or native data; no hard-TRUE or QPT proof. No new actual source code or maturity/deployment assertions. Preserve R316 corrected coverage interpretation and R225 endpoint binding, all three original independent OR grounds, offline setup and full endpoint premises.

Next selection must supply a public classical-PPT source-dependent bridge across a hidden cut that is neither a public digest nor a prechosen native leaf preimage, and an independent simulator/reduction for that same serialized mechanism. Do not treat the graft, fixed-preimage special case, or public-cut argument as a release advance. Symbolic preflight only; no tests invoked, no qualifying notification.
