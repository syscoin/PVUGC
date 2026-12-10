import ShrincsGolf.Programs
import MemoryBridge

/-!
The contest's byte loader connected to finite literal word overlays.

The statements quantify over the entire original machine state. In particular,
they do not specialize the user's secret key, message, or any untouched memory.
The reversed word order records the actual last-write-wins behavior, including
the partially filled final word and possible address wraparound.
-/

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory

theorem overlay_append (s : Word → Word) (xs ys : List (Word × Word)) :
    overlay s (xs ++ ys) = overlay (overlay s ys) xs := by
  funext a
  induction xs with
  | nil => rfl
  | cons kv xs ih =>
    obtain ⟨k, v⟩ := kv
    simp only [List.cons_append, overlay, lookup] at *
    by_cases h : a = k
    · simp only [if_pos h, Option.getD_some]
    · simp only [if_neg h]
      exact ih

theorem overlay_singleton (s : MachineState) (b v : Word) :
    overlay s.getMem [(b, v)] = (s.setMem b v).getMem := by
  funext a
  by_cases h : a = b <;>
    simp [overlay, lookup, MachineState.getMem, MachineState.setMem, h]

/-- Words in order of lookup priority: the last physical write comes first. -/
def byteWords (b : Word) : List (BitVec 8) → List (Word × Word)
  | [] => []
  | x :: xs =>
      byteWords (b + 8) ((x :: xs).drop 8) ++ [(b, bytesToWordLE ((x :: xs).take 8))]
termination_by bs => bs.length

theorem getMem_writeBytes_eq_overlay (s : MachineState) (b : Word)
    (bs : List (BitVec 8)) :
    (s.writeBytesAsWords b bs).getMem = overlay s.getMem (byteWords b bs) := by
  induction bs using WellFounded.induction (measure List.length).wf generalizing s b with
  | h bs ih =>
    cases bs with
    | nil => rw [MachineState.writeBytesAsWords, byteWords]; rfl
    | cons x xs =>
      rw [MachineState.writeBytesAsWords, byteWords, overlay_append,
        overlay_singleton]
      exact ih ((x :: xs).drop 8) (by
        change ((x :: xs).drop 8).length < (x :: xs).length
        simp) _ _

/-- Loading several buffers has the same finite-word semantics. -/
def bufferWords : List (Nat × List (BitVec 8)) → List (Word × Word)
  | [] => []
  | (b, bs) :: rest => bufferWords rest ++ byteWords (BitVec.ofNat 64 b) bs

theorem getMem_loadBuffers_eq_overlay (s : MachineState)
    (buffers : List (Nat × List (BitVec 8))) :
    (buffers.foldl (fun t bv =>
      t.writeBytesAsWords (BitVec.ofNat 64 bv.1) bv.2) s).getMem =
      overlay s.getMem (bufferWords buffers) := by
  induction buffers generalizing s with
  | nil => rfl
  | cons bv rest ih =>
    obtain ⟨b, bs⟩ := bv
    simp only [List.foldl_cons, bufferWords]
    rw [ih, overlay_append, getMem_writeBytes_eq_overlay]

/-- Exact loaded memory, for every program and every declared input. -/
theorem initialState_memory (sub : Submission) (p : Program)
    (input : Input sub.sizes p) :
    (initialState sub p input).getMem =
      overlay (fun _ => 0#64)
        (bufferWords (inputBuffers sub.sizes sub.layout p input) ++
          byteWords (BitVec.ofNat 64 (dataBase (sub.image p))) (sub.image p).data) := by
  change ((inputBuffers sub.sizes sub.layout p input).foldl
        (fun t bv => t.writeBytesAsWords (BitVec.ofNat 64 bv.1) bv.2)
        (initialMachine.writeBytesAsWords
          (BitVec.ofNat 64 (dataBase (sub.image p))) (sub.image p).data)).getMem = _
  rw [getMem_loadBuffers_eq_overlay, getMem_writeBytes_eq_overlay, overlay_append]
  rfl

/-- A finite check that treats absent words as zero. -/
def equalWithZero (xs ys : List (Word × Word)) : Bool :=
  (xs ++ ys).all fun kv => decide
    (overlay (fun _ => 0#64) xs kv.1 = overlay (fun _ => 0#64) ys kv.1)

theorem overlay_eq_of_zero_check (xs ys : List (Word × Word))
    (h : equalWithZero xs ys = true) (fallback : Word → Word)
    (hz : ∀ a v, (a, v) ∈ xs ++ ys → fallback a = 0#64) :
    overlay fallback xs = overlay fallback ys := by
  funext a
  by_cases hm : ∃ v, (a, v) ∈ xs ++ ys
  · obtain ⟨v, hv⟩ := hm
    have hc := of_decide_eq_true (List.all_eq_true.mp h (a, v) hv)
    change (lookup xs a).getD (fallback a) = (lookup ys a).getD (fallback a)
    rw [hz a v hv]
    exact hc
  · have hx : lookup xs a = none := lookup_none_of_absent xs a (by
      intro v hv
      exact hm ⟨v, List.mem_append_left ys hv⟩)
    have hy : lookup ys a = none := lookup_none_of_absent ys a (by
      intro v hv
      exact hm ⟨v, List.mem_append_right xs hv⟩)
    simp only [overlay, hx, hy]

theorem overlay_commute (fallback : Word → Word) (xs ys : List (Word × Word))
    (h : ∀ a, lookup xs a = none ∨ lookup ys a = none) :
    overlay (overlay fallback xs) ys = overlay (overlay fallback ys) xs := by
  funext a
  rcases h a with hx | hy
  · simp only [overlay, hx, Option.getD_none]
  · simp only [overlay, hy, Option.getD_none]

/-- Address support of a byte buffer; independent of its byte values. -/
def wordKeys (b : Word) (n : Nat) : List Word :=
  if n = 0 then [] else wordKeys (b + 8) (n - 8) ++ [b]
termination_by n

theorem byteWords_keys (b : Word) (bs : List (BitVec 8)) :
    (byteWords b bs).map Prod.fst = wordKeys b bs.length := by
  induction bs using WellFounded.induction (measure List.length).wf generalizing b with
  | h bs ih =>
    cases bs with
    | nil => simp [byteWords, wordKeys]
    | cons x xs =>
      rw [byteWords, List.map_append, List.map_singleton]
      rw [ih ((x :: xs).drop 8) (by
        change ((x :: xs).drop 8).length < (x :: xs).length
        simp)]
      conv_rhs => rw [wordKeys]
      simp

theorem lookup_none_of_key_absent (xs : List (Word × Word)) (a : Word)
    (h : a ∉ xs.map Prod.fst) : lookup xs a = none := by
  apply lookup_none_of_absent
  intro v hv
  exact h (List.mem_map.mpr ⟨(a, v), hv, rfl⟩)

theorem lookup_byteWords_none (b a : Word) (bs : List (BitVec 8))
    (h : a ∉ wordKeys b bs.length) : lookup (byteWords b bs) a = none := by
  apply lookup_none_of_key_absent
  rwa [byteWords_keys]

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
