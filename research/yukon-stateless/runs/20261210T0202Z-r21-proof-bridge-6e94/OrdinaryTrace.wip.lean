/- R21 qualification bridge, research only, NOT kernel checked.
   Reuses the upstream Rv.Steps and classify_sound; no added axiom.
   Source 3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2.
   Keep upstream authorship and license. -/
import ShrincsGolfCandidate.Match.Machine.R19Loader

namespace ShrincsGolfCandidate.S2769.Machine.R19
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv

/-- Lower 80 bytes are the complete input frame; the aligned word
    containing a byte access must also be outside it. -/
def aboveInputs (a : Word) : Bool :=
  decide (80 ≤ (alignToDword a).toNat)

def publicMicro (s : MachineState) : Micro → Bool
  | .load _ _ rs off => aboveInputs (s.getReg rs + off)
  | .store _ rs _ off => aboveInputs (s.getReg rs + off)
  | _ => true

/-- Execute the official instruction semantics, but accept only ordinary
    classified instructions with a public memory access footprint. -/
def checkedStep (im : Image) (s : MachineState) : Option (MachineState × Nat) := do
  let i ← fetch im s
  let m ← classify i
  if publicMicro s m then
    let t ← ordinaryStep s i
    return (t, instructionCycles i)
  else none

theorem checkedStep_sound {im : Image} {s t : MachineState} {c : Nat}
    (h : checkedStep im s = some (t,c)) :
    Steps im s 1 c t := by
  cases hf : fetch im s with
  | none => simp [checkedStep, hf] at h
  | some i =>
    cases hm : classify i with
    | none => simp [checkedStep, hf, hm] at h
    | some m =>
      cases hp : publicMicro s m with
      | false => simp [checkedStep, hf, hm, hp] at h
      | true =>
        cases ht : ordinaryStep s i with
        | none => simp [checkedStep, hf, hm, hp, ht] at h
        | some u =>
          have hh : (u, instructionCycles i) = (t,c) := by
            simpa [checkedStep, hf, hm, hp, ht] using h
          cases hh
          simpa using (Steps.step hf ht (Steps.refl u))

def checkedRun (im : Image) : Nat → MachineState → Option (MachineState × Nat)
  | 0, s => some (s,0)
  | n+1, s => do
    let (u,c) ← checkedStep im s
    let (t,d) ← checkedRun im n u
    return (t,c+d)

theorem checkedRun_sound (im : Image) (n : Nat) (s t : MachineState) (c : Nat)
    (h : checkedRun im n s = some (t,c)) : Steps im s n c t := by
  induction n generalizing s t c with
  | zero =>
    simp [checkedRun] at h
    obtain ⟨rfl,rfl⟩ := h
    exact Steps.refl _
  | succ n ih =>
    cases hs : checkedStep im s with
    | none => simp [checkedRun, hs] at h
    | some p =>
      rcases p with ⟨u,a⟩
      cases ht : checkedRun im n u with
      | none => simp [checkedRun, hs, ht] at h
      | some q =>
        rcases q with ⟨v,d⟩
        have hh : (v,a+d) = (t,c) := by
          simpa [checkedRun, hs, ht] using h
        cases hh
        exact Steps.of_eq ((checkedStep_sound hs).trans (ih u v d ht))
          (by omega) rfl

/-- An explicit overlay on raw memory words. The actual input loading
    lemmas must establish this relation for both old and new initialState.
    We must prove checkedStep commutes with overlay, using classify_sound,
    aligned byte reads and the store-frame lemmas. No theorem of this
    statement is claimed yet. -/
def inputOverlay (s : MachineState) (inputs : Word → Word) : MachineState :=
  { s with mem := fun a => if a.toNat < 80 then inputs a else s.mem a }

def OverlayStepGoal : Prop :=
  ∀ (im : Image) (s t : MachineState) (inputs : Word → Word) (c : Nat),
    checkedStep im s = some (t,c) →
    checkedStep im (inputOverlay s inputs) = some (inputOverlay t inputs,c)

def OverlayRunGoal : Prop :=
  ∀ (im : Image) (n : Nat) (s t : MachineState) (inputs : Word → Word) (c : Nat),
    checkedRun im n s = some (t,c) →
    checkedRun im n (inputOverlay s inputs) = some (inputOverlay t inputs,c)

/-- Once the one-step memory frame is proved, lift it by induction.
    This theorem is conditional, not an assertion of OverlayStepGoal. -/
theorem overlay_run_of_step (hs : OverlayStepGoal) : OverlayRunGoal := by
  intro im n
  induction n with
  | zero =>
    intro s t inputs c h
    simp [checkedRun] at h
    obtain ⟨rfl,rfl⟩ := h
    rfl
  | succ n ih =>
    intro s t inputs c h
    cases h1 : checkedStep im s with
    | none => simp [checkedRun,h1] at h
    | some p =>
      rcases p with ⟨u,a⟩
      cases h2 : checkedRun im n u with
      | none => simp [checkedRun,h1,h2] at h
      | some q =>
        rcases q with ⟨v,d⟩
        have hh : (v,a+d) = (t,c) := by
          simpa [checkedRun,h1,h2] using h
        cases hh
        simp [checkedRun, hs im s u inputs a h1, ih u v inputs d h2]

end ShrincsGolfCandidate.S2769.Machine.R19
