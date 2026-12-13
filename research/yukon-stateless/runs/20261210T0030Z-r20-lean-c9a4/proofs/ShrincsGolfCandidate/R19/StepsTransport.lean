import ShrincsGolfCandidate.R19.TraceTransport
import ShrincsGolfCandidate.M167_2832.Machine.Rv

/-! Exact transport of the existing ordinary-instruction `Steps` certificate. -/

namespace ShrincsGolfCandidate.R19

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64 OracleComp OracleSpec
open ShrincsGolfCandidate.M167_2832.Machine.Rv

/-- Every intermediate state of an ordinary-step certificate is reachable. -/
theorem Steps.reachable {image : Image} {s t : MachineState} {steps cycles : Nat}
    (h : Steps image s steps cycles t) : Reachable image s t := by
  induction h with
  | refl => exact .refl
  | step hf hs _ ih =>
    exact Reachable.trans (.step .refl (.ordinary hf hs)) ih

/-- Transport an ordinary-step certificate without changing its states, step
count or cycle count.  Fetch equality is required throughout the source trace. -/
theorem Steps.transport {source target : Image} {s t : MachineState}
    {steps cycles : Nat}
    (h : Steps source s steps cycles t)
    (fetch_eq : ∀ u, Reachable source s u → fetch source u = fetch target u) :
    Steps target s steps cycles t := by
  induction h with
  | refl => exact .refl _
  | @step s t u instruction steps cycles hf hs tail ih =>
    refine .step ((fetch_eq s .refl).symm.trans hf) hs (ih ?_)
    intro v hv
    exact fetch_eq v (Reachable.trans (.step .refl (.ordinary hf hs)) hv)

/-- Compose a certified decoder prefix with continuation transport.
The statement tracks exact interpreter fuel and adds only the prefix cycle
charge.  A `Steps` prefix has no oracle calls or compression charge.

For the concrete R19 application, `decoded` must be the original machine state
after its displaced first instruction, and fetch agreement must be proved for
every original continuation state reachable from there. -/
theorem execute_prefix_transport {source target : Image}
    {initial decoded : MachineState} {prefixSteps prefixCycles : Nat}
    (hprefix : Steps target initial prefixSteps prefixCycles decoded)
    (fetch_eq : ∀ s, Reachable source decoded s →
      fetch source s = fetch target s)
    (fuel : Nat) :
    execute target (fuel + prefixSteps) initial =
      (fun result => result.charge prefixCycles 0) <$>
        execute source fuel decoded := by
  rw [hprefix.execute fuel, ← execute_eq_of_fetch_eq_reachable decoded fetch_eq fuel]

end ShrincsGolfCandidate.R19
