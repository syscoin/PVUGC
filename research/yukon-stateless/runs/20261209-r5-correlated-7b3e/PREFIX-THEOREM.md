# Prefix-label correlation cannot repair the independent forest

This is an analytic result about the **conditional sufficient-coverage event of run 4**, not the full Yukon strong-unforgeability experiment. Assume iid histories and target under a common label law, fixed per-lane depth alphabets, uniform independent residual route/depth words conditional on the label vector, and the same carry factor 1/138600. All these are planning assumptions, not established for a signer.

Let lane i have q_i prefix labels (dividing R_i routes), N_i fixed-sum words, and K_i covered ordered triples for the same route. Given three label vectors X,Y,Z (two histories and target), set I_i=[X_i=Z_i], J_i=[Y_i=Z_i]. The lane event is exact repeat by either history OR both routes equal the target and the depth triple is covered. Its conditional probability is

    f_i = a_i(I_i+J_i)+(b_i-2a_i)I_i J_i,
    a_i = q_i/(R_i N_i),
    b_i = [K_i+2(R_i/q_i-1)N_i^2]/[(R_i/q_i)^2 N_i^3].

In particular b_i>=2a_i-a_i^2 from the exact-repeat union. Let e_i=max(0,b_i-2a_i), rho_i=1 if b_i>=2a_i and 1-a_i/2 otherwise. Pointwise

    f_i >= rho_i [a_i(I_i+J_i)+e_i I_i J_i].

All coefficients in the product on the right are nonnegative. For each monomial, with I on A and J on B, iid labels with ANY common joint law P give

    E[prod(I_i, i in A) prod(J_i, i in B)]
       = E_Z[P_A(Z_A) P_B(Z_B)]
       >= 2^(-H(P_A)-H(P_B))
       >= 1/(prod(q_i,i in A) prod(q_i,i in B)).

The first inequality is Jensen for exp of the logarithm (positive almost surely on the sampled support); the second is the finite alphabet entropy bound. The last expression is exactly the monomial expectation under independent uniform labels. Conditional residual independence makes the entire lane event probability E[prod f_i]. Therefore the correlated-label probability is at least (prod rho_i) times the independent-uniform baseline probability; the positive polynomial under uniform labels dominates the baseline. In the case b_i>=2a_i for every lane there is no possible improvement at all. Generally rho_i>=1/2, so at most k bits of improvement for k lanes, regardless of the label distribution, linearity, code structure or bias. If residual alphabets are large, the sharper product bound allows only a negligible change.

Combine with run 4's integer-DP upper bounds on conditional exponents 104.4375,107.375,104.75,101.9375,98.8125 for k=2..6, using the same fixed envelope. Even this very generous correction gives max exponent 110.375, still 16.625 bits below the *planning* 127 screen. Not a full SUF lower bound; no attack claim.

Executed prefix_bound.py using exact rational/integer arithmetic: all 255 nonempty supports of three binary labels for one abstract parameter set; 60 seeded weighted distributions across two to four lanes. All passed; minimum ratios >=1 in these tests. Weighted tests include abstract K values in a necessary interval, not necessarily realizable hash-signature instances. The analytic proof is not based on sampling. Lean unavailable; no formal verification or cryptographic implementation.

This excludes the simple prefix-label-only repair even if the labels are genuinely authenticated through existing binary routes. It does not exclude correlations in the residual depth distribution itself, dependence across lanes conditional on labels, non-iid signing-selection effects, or changed outer/digest/FTS architecture.
