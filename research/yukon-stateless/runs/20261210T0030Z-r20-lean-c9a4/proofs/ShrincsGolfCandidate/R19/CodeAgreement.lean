import ShrincsGolfCandidate.R19.TraceTransport

namespace ShrincsGolfCandidate.R19

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64

/-- R19 changes the entry instruction and appends a decoder.  Every other
original code word is identical, independently of the compressed data bytes. -/
theorem patched_code_getElem? {α : Type} (code : List α) (entry : α)
    (decoder : List α) (index : Nat) (hne : 0 < index) (hlt : index < code.length) :
    ([entry] ++ code.drop 1 ++ decoder)[index]? = code[index]? := by
  cases code with
  | nil => simp at hlt
  | cons first rest =>
    cases index with
    | zero => simp at hne
    | succ index =>
      simp only [List.length_cons, Nat.succ_lt_succ_iff] at hlt
      simpa only [List.drop_succ_cons, List.drop_zero, List.singleton_append,
        List.cons_append, List.nil_append, List.getElem?_cons_succ] using
        (List.getElem?_append_left (l₂ := decoder) hlt)

/-- One concrete code-index obligation, excluding the patched entry and the
appended decoder, is enough to identify the fetched instruction. -/
theorem fetch_eq_of_patched_image {source target : Image}
    (entry : BitVec 32) (decoder : List (BitVec 32))
    (hcode : target.code = [entry] ++ source.code.drop 1 ++ decoder)
    (state : MachineState)
    (hne : 0 < (state.pc.toNat - 0x1000) / 4)
    (hlt : (state.pc.toNat - 0x1000) / 4 < source.code.length) :
    fetch source state = fetch target state := by
  apply fetch_eq_of_word_eq
  rw [hcode]
  exact (patched_code_getElem? source.code entry decoder _ hne hlt).symm

/-- A PC interval is a convenient sufficient condition for the code-index
obligation.  Reachability within this interval remains a separate theorem. -/
theorem fetch_eq_of_patched_image_pc {source target : Image}
    (entry : BitVec 32) (decoder : List (BitVec 32))
    (hcode : target.code = [entry] ++ source.code.drop 1 ++ decoder)
    (state : MachineState)
    (hlo : 0x1004 ≤ state.pc.toNat)
    (hhi : state.pc.toNat < 0x1000 + 4 * source.code.length) :
    fetch source state = fetch target state := by
  apply fetch_eq_of_patched_image entry decoder hcode state <;> omega

theorem execute_eq_of_patched_image_reachable {source target : Image}
    (entry : BitVec 32) (decoder : List (BitVec 32))
    (hcode : target.code = [entry] ++ source.code.drop 1 ++ decoder)
    (start : MachineState)
    (hpc : ∀ state, Reachable source start state →
      0x1004 ≤ state.pc.toNat ∧ state.pc.toNat < 0x1000 + 4 * source.code.length)
    (fuel : Nat) :
    execute source fuel start = execute target fuel start :=
  execute_eq_of_fetch_eq_reachable start (fun state hs =>
    fetch_eq_of_patched_image_pc entry decoder hcode state (hpc state hs).1
      (hpc state hs).2) fuel

end ShrincsGolfCandidate.R19
