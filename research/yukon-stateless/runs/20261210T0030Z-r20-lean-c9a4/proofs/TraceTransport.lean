import ShrincsGolf.Riscv

/-!
# Transport between R19 program images

These lemmas use the pinned contest interpreter, not a separate machine model.
They do not assert that R19's decoder or continuation is correct.  In particular,
the concrete proof must discharge `fetch_eq` for every state reachable from the
post-decoder state, including every possible answer to every oracle query.
-/

namespace ShrincsGolfCandidate.R19

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64 OracleComp OracleSpec

/-- Exactly the transitions through which `Riscv.execute` can recurse.
Hash transitions quantify over all answers; no fixed hash function is assumed. -/
inductive Next (image : Image) : MachineState → MachineState → Prop where
  | ordinary {s t : MachineState} {instruction : Instruction}
      (hf : fetch image s = some instruction)
      (hs : ordinaryStep s instruction = some t) : Next image s t
  | hash {s : MachineState}
      (hf : fetch image s = some (.base .ECALL))
      (hv : (s.getReg .x5 = 0 && hashArgumentsValid s) = true)
      (answer : BitVec 256) : Next image s (writeHash s answer)

/-- Finite reachability in the original image, with arbitrary oracle answers. -/
inductive Reachable (image : Image) (start : MachineState) : MachineState → Prop where
  | refl : Reachable image start start
  | step {s t : MachineState}
      (before : Reachable image start s) (next : Next image s t) :
      Reachable image start t

theorem Reachable.trans {image : Image} {s t u : MachineState}
    (hst : Reachable image s t) (htu : Reachable image t u) :
    Reachable image s u := by
  induction htu with
  | refl => exact hst
  | step _ next ih => exact .step ih next

/-- `fetch` does not read the data image; it reads this one code-list index. -/
theorem fetch_eq_of_word_eq {source target : Image} (state : MachineState)
    (hword : source.code[(state.pc.toNat - 0x1000) / 4]? =
      target.code[(state.pc.toNat - 0x1000) / 4]?) :
    fetch source state = fetch target state := by
  simp only [fetch, hword]

/-- A closed state invariant is enough to transport the complete oracle program.
Equality includes exit, every register and memory word, cycles and compressions,
at exactly the same fuel. -/
theorem execute_eq_of_closed {source target : Image}
    (P : MachineState → Prop)
    (fetch_eq : ∀ s, P s → fetch source s = fetch target s)
    (closed : ∀ {s t}, P s → Next source s t → P t)
    (fuel : Nat) (state : MachineState) (hs : P state) :
    execute source fuel state = execute target fuel state := by
  induction fuel generalizing state with
  | zero => rfl
  | succ fuel ih =>
    have hf := fetch_eq state hs
    simp only [execute, ← hf]
    split
    · rfl
    · rename_i hfetch
      split
      · rename_i hvalid
        have hrec : ∀ answer, execute source fuel (writeHash state answer) =
            execute target fuel (writeHash state answer) :=
          fun answer => ih _ (closed hs (.hash hfetch hvalid answer))
        simp only [hrec]
      · rfl
    · rename_i instruction hfetch
      split
      · rfl
      · rename_i next hstep
        rw [ih next (closed hs (.ordinary hfetch hstep))]

/-- The exact transport obligation after R19 has restored the old machine state.
The premise must exclude every changed instruction at every reachable fetch,
not merely show that the two images agree at the initial continuation PC. -/
theorem execute_eq_of_fetch_eq_reachable {source target : Image}
    (start : MachineState)
    (fetch_eq : ∀ s, Reachable source start s →
      fetch source s = fetch target s)
    (fuel : Nat) :
    execute source fuel start = execute target fuel start :=
  execute_eq_of_closed (Reachable source start) fetch_eq
    (fun hs hnext => .step hs hnext) fuel start .refl

/-- Code agreement is required only at the indices fetched by the original run. -/
theorem execute_eq_of_words_eq_reachable {source target : Image}
    (start : MachineState)
    (word_eq : ∀ s, Reachable source start s →
      source.code[(s.pc.toNat - 0x1000) / 4]? =
      target.code[(s.pc.toNat - 0x1000) / 4]?)
    (fuel : Nat) :
    execute source fuel start = execute target fuel start :=
  execute_eq_of_fetch_eq_reachable start
    (fun s hs => fetch_eq_of_word_eq s (word_eq s hs)) fuel

end ShrincsGolfCandidate.R19
