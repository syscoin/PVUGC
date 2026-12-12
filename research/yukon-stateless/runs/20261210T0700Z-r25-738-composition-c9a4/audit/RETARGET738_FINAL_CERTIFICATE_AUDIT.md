# Final export audit for the accepted-keygen / R25 hybrid

Status: prepared source and checks only. No final audit or certificate success is claimed.

The selected source is `retarget738/submission`, tree `91796ded4b7c74e4ec844a21978e257e47809cdb6a2a51aef667bf223b5eb44c`, claiming S = 2760, A = 23356 and C = 552000. The accepted keygen source is PR #738 at `8ff2aff450a5394148651e617c124ec061a68ff8`; the trusted contract is unchanged at `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`.

`Retarget738FinalAxioms.lean` imports the complete `Solution` and asserts the precise types of the submission, signature size, layout, algorithm size and certificate. It prints the axioms of all five exports named by the unchanged trusted comparator configuration. Permitted axioms are exactly `propext`, `Classical.choice` and `Quot.sound`.

`run_retarget738_final_axiom_audit.py --source-only-preflight` validates the separate candidate, audit sources and trusted configuration without assuming the build overlay has been adopted. It starts no compiler. `--preflight` additionally requires every shared overlay source to match the selected candidate. Normal audit execution always requires that overlay match and a genuine successful, exact-tree direct compilation receipt for `checkout/Solution.lean`.

The intended Solution receipt is `toolchain/final-solution738-build.json`. The audit runner checks its source hash, candidate tree, unchanged trusted files, exit status, dependency-build receipt, exact output path, artifact hash and build log. It does not accept a missing artifact, failed build, stale source identity, or a merely asserted compiler success. Its inherited exclusive build lock and memory guard remain the same as the previous R25 audit runner. The previous audit preparation and historical component receipts are untouched.

Example after the selected dependency build and Solution compilation have actually passed:

```sh
python3 decoder/run_retarget738_final_axiom_audit.py --preflight
python3 decoder/run_retarget738_final_axiom_audit.py \
  --solution-build-receipt toolchain/final-solution738-build.json
```

Success in this local diagnostic is distinct from the trusted comparator and the official isolated verifier. Full local Solution, this exact audit, and a passing source-policy check establish upload readiness; hosted acceptance can occur after the normal authorized submission. This preparation does not create a circular requirement for hosted acceptance before uploading.
