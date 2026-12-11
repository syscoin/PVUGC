import ShrincsGolfCandidate.R19.TraceTransport
import ShrincsGolfCandidate.S2795.Machine.Base

/-!
# Transport when only the image's data payload differs

The initial machine state must already be identical.  These lemmas do not
identify `initialState` for compressed and uncompressed images.  They transfer
the existing complete simulation after the decoder/loading bridge has supplied
the correct machine state.
-/

namespace ShrincsGolfCandidate.R19.ImageDataTransport

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64 OracleComp OracleSpec
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.S2795.Machine.Base

theorem fetch_of_code_eq {source target : Image} (hcode : source.code = target.code)
    (s : MachineState) : fetch source s = fetch target s :=
  fetch_eq_of_word_eq s (by rw [hcode])

theorem execute_of_code_eq {source target : Image} (hcode : source.code = target.code) :
    execute source = execute target := by
  funext fuel s
  exact execute_eq_of_closed (fun _ => True)
    (fun t _ => fetch_of_code_eq hcode t) (fun _ _ => trivial) fuel s trivial

theorem steps_of_code_eq {source target : Image} (hcode : source.code = target.code)
    {s t : MachineState} {steps cycles : Nat} (h : Steps source s steps cycles t) :
    Steps target s steps cycles t := by
  induction h with
  | refl => exact .refl _
  | @step s t u instruction steps cycles hf hs _ ih =>
    exact .step ((fetch_of_code_eq hcode s).symm.trans hf) hs ih

theorem simRun0_of_code_eq {source target : Image} (hcode : source.code = target.code)
    {s : MachineState} {α : Type} {ideal : OracleComp HashSpec α} {maxSteps : Nat}
    {Post : MachineState → α → ExecCost → Prop}
    (h : SimRun0 source s ideal maxSteps Post) : SimRun0 target s ideal maxSteps Post := by
  unfold SimRun0 at h ⊢
  simpa only [execute_of_code_eq hcode] using h

theorem simRun_of_code_eq {source target : Image} (hcode : source.code = target.code)
    {s : MachineState} {α : Type} {ideal : OracleComp HashSpec α} {maxSteps : Nat}
    {Post : MachineState → α → ExecCost → Prop}
    (h : SimRun source s ideal maxSteps Post) : SimRun target s ideal maxSteps Post :=
  simRun0_of_code_eq hcode h

end ShrincsGolfCandidate.R19.ImageDataTransport
