# Stack review checkpoint — 2026-12-10

Review in progress; no blanket merge or public-release approval.

## Scope

224 open PRs inventoried in 25 repositories with open work: 205 code/application/dependency PRs, two research PRs, and seventeen older sys-docs PRs. Additional related repos were checked and had no open PRs. Native payment, tank accounting, signatures/restore, finality and proof acceptance receive priority. Broad diff triage is not equivalent to full deep qualification of every parent stack.

## Confirmed actionable results

1. **OS #28 guest liveness blocker:** the bounded PoDA change stores tail digests in an initially empty Vec while the proof allocator forbids grow. The fifth tail digest reaches grow on a 12 MiB framed input within the 64 MiB cap. Preallocate the bounded digest set and use an allocator-faithful test. Pinned source review establishes the path; no local Rust execution was available.
2. **Pali #1653 SDK bootstrap regression:** three workflow allowlists omit the new branch; exact-head jobs skip SDK build and fail on registry 404s before integration tests. Add the branch or use a maintainable equivalent source policy.
3. **Branch composition:** refreshed Core #636 passes isolated scalar/SHA-NI differentials but its Windows fix is absent from later staged Core descendants. New wallet/native fee branches likewise exclude parallel dependency/qualification fixes.
4. **Tank integration fixture gap:** Pali's mock has zero state gas in the paying VERIFY frame, which cannot pay OS #31's ledger approval budget. No active public-send defect established; public custody remains gated. Replace the mock-only claim with one executable shared signed fixture.
5. **BLAKE source fixes verified:** Airbender #20 current head fixes both prior selector findings. Exact-head macOS CI rejects a legacy fixture at PoW; rebuilding the full ten-round proof chain remains outstanding. A new formatter error is also present.

## Positive bounded evidence

- Core current #636: 10,502 WOTS differentials and per-backend 4,096 paired-block cases plus 1,024 D64 batches passed in an isolated local harness.
- Pali current #1653: 31 focused Frame tests passed with exact WASM, with the documented disposable Node-crypto utility substitution. This is not full hosted/mobile/OS integration.
- Tank ledger source keeps reservations in aggregate liabilities, rereads live credit at settlement, and checks reserve=base+tip+refund. Historical v0.24.4 tank contract layout and fund/withdraw/burn accounting are compatible; no live deployment attestation is implied.
- Server direct receipt/finality/publication paths retain canonical block, statement, runtime/key identity, signed-byte and persistence checks. Independent second look is underway.

Reports are read-only with respect to reviewed product repositories. Publication on the new research branch succeeded; updates to existing refs and PR creation are currently returning connector errors, so immutable report commits/branches preserve progress.
