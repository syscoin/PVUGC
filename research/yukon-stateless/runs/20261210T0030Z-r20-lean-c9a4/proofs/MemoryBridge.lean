import ShrincsGolfCandidate.M167_2832.Machine.Rv
import FiniteMemory

/-! The finite overlay checker connected to the actual upstream symbolic memory.
This bridge is parametric in the entire fallback MachineState.
-/

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19

def literalMem (ws : List (Word × Word)) : SymMem :=
  ws.map fun (a, v) => (⟨none, a⟩, .c v)

def literalWords (ws : SymMem) : List (Word × Word) :=
  ws.map fun (a, e) => (a.off, match e with | .c v => v | _ => 0#64)

theorem memEval_literal (s : MachineState) (ws : List (Word × Word)) (a : Word) :
    memEval s (literalMem ws) a = FiniteMemory.overlay s.getMem ws a := by
  induction ws with
  | nil => rfl
  | cons kv rest ih =>
    obtain ⟨k, v⟩ := kv
    change (if a = k then v else memEval s (literalMem rest) a) =
      (if a = k then some v else FiniteMemory.lookup rest a).getD (s.getMem a)
    by_cases h : a = k
    · simp only [if_pos h, Option.getD_some]
    · simp only [if_neg h]
      exact ih

theorem memEval_eq_of_check (s : MachineState) (xs ys : List (Word × Word))
    (h : FiniteMemory.equalOnSupport xs ys = true) :
    memEval s (literalMem xs) = memEval s (literalMem ys) := by
  funext a
  rw [memEval_literal, memEval_literal]
  exact congrFun (FiniteMemory.overlay_eq_of_check xs ys h s.getMem) a

theorem state_eq_of_check (s : MachineState) (pc : Word)
    (σ τ : SymState) (xs ys : List (Word × Word))
    (hr : σ.regs = τ.regs)
    (hσ : σ.mem = literalMem xs) (hτ : τ.mem = literalMem ys)
    (hm : FiniteMemory.equalOnSupport xs ys = true) :
    σ.toState s pc = τ.toState s pc := by
  apply SymState.toState_congr hr
  rw [hσ, hτ]
  exact memEval_eq_of_check s xs ys hm

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
