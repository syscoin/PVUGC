# Repair plan for the 2,490-byte structural preflight

Status: research plan; no repair is proved or implemented here.

## Inputs and unchanged target

Read [the original preflight](../../baselines/2490-structural-preflight/README.md), its exact counters, and [Asym.lean](../../baselines/2490-structural-preflight/Asym.lean). Pin the current official contract before claiming compatibility. The objective remains a complete fixed signature of at most 2,499 bytes with the original security, signing lifetime, public-key size and all resource bounds.

The 2,490 model has nine bytes before the strict size ceiling, and its modeled verification compression count already equals its reported allowance. The 2,474 alternative has more wire room but also lacks a security pass. A repair must re-optimize the complete construction, not append an uncharged authentication requirement.

## First gate: understand the exact shortfall

Reproduce the fixed-route, two-disclosure coverage counts and small exhaustive cross-checks. Keep the conditional model and its assumptions explicit. The balanced variant's approximately 2^-107.63 contribution is not the full game, and dividing it by a new label-space factor is not a security proof.

State precisely which authenticated values from two prior signatures can jointly cover a fresh depth word. Separate the route-collision event, conditional coverage and filter contribution, including dependencies induced by actual signing and selection. Preserve counterexamples or failed lemmas as regressions.

## Repair candidates to evaluate

1. Add independently authenticated route diversity with a complete derivation of where the entropy enters the verifier's binding. Explore reuse of existing authenticated structure only when the independence claim survives conditioning on the transcript. Count its wire and hash costs.
2. Change the few-time topology or disclosure code so that two disclosures cannot cover another valid codeword under the required bound. Prove the property for the actual permitted disclosure distribution and compose it with authentication.
3. Co-design a revised outer authentication structure that pays for either repair while retaining the strict size and resource target.
4. If a sound scoped bound excludes the promising parameters, record that bound and pivot to another few-time/outer-tree family.

The “roughly ten extra bits” lead in the original packet resolves only one modeled comparison. Do not accept unauthenticated bits, correlated routes, a shorter signing lifetime, or uncounted sibling values as a repair.

## Evidence before advancing a candidate

Save the exact construction, size ledger, hash/cycle ledger, full security decomposition and remaining proof obligations. Recheck adaptive repeated signing, all relevant disclosure multiplicities, canonical encoding and strong unforgeability. Then implement and certify the exact algorithms, completeness, exponential moments and universal machine bounds.

For each run, record the exact next equation or command and search cursor. Preserve partial proofs and failed approaches using RUNBOOK.md.
