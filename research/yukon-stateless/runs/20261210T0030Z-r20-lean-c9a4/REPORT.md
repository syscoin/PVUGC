# R20 Lean qualification checkpoint

This is active proof work, not a qualified submission. No new Yukon record or official verification is claimed.

The official Lean 4.33.1 toolchain is installed and verified. Its compiler commit is `819816b2e0a3bf405af45ae5c7af2491d8f5bee6`; official archive SHA-256 is `890afd185370f85666025b883914ab4f4b339136f8c96167b69cfb62aecaf235`. All manifest-pinned dependencies were fetched. `lake build ShrincsGolf` completed successfully (2712 jobs). Project toolchain and manifest pins remain unchanged.

`TraceTransport.lean` compiled against the actual pinned `ShrincsGolf.Riscv` semantics. It proves equality of full `OracleComp` executions for all fuel and all hash answers when every reachable instruction fetch agrees between the two images. This is a reusable theorem with an explicit premise, not proof that R19 itself meets that premise.

`FiniteMemory.lean` compiled under the pinned compiler. It proves that checking equality on a finite union of touched memory addresses establishes equality of complete memory overlays, leaving all other addresses arbitrary.

The concrete decoder traces, input-loading bridge, and changed-image program integration remain in progress. The existing program bounds have enough arithmetic margin for R19's 7489/60271 extra cycles; the numeric budget module still needs compilation with the reused candidate imports.

R19's experimental dimensions remain S=2760, A=27859, C=552000. They are unqualified until the complete certificate builds with the permitted axiom set and the project's official verification succeeds.
