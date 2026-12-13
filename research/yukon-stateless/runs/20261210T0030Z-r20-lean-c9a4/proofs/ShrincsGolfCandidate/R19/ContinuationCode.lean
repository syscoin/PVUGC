import ShrincsGolfCandidate.R19.Relocation

namespace ShrincsGolfCandidate.R19.ContinuationCode

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv

/-- Retain the upstream entry-block indexing while certifying only its unchanged
tail, which begins after the patched entry instruction. -/
theorem piece {image : Image} {code : List (BitVec 32)}
    (h : CodeAt image 0x1004#64 (code.drop 1))
    (index length : Nat) (hi : 0 < index) (hlim : index + length ≤ code.length) :
    CodeAt image (0x1000#64 + BitVec.ofNat 64 (4 * index))
      ((code.drop index).take length) := by
  have hs := Relocation.CodeAt.sub h (index - 1) length (by
    simp only [List.length_drop]
    omega)
  have hb := h.2.2.1
  change 4100 + 4 * (code.drop 1).length < 2 ^ 64 at hb
  rw [List.length_drop] at hb
  have hp : 0x1004#64 + BitVec.ofNat 64 (4 * (index - 1)) =
      0x1000#64 + BitVec.ofNat 64 (4 * index) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
    omega
  rw [hp] at hs
  simpa only [List.drop_drop, show 1 + (index - 1) = index by omega] using hs

theorem fetch_at {image : Image} {code : List (BitVec 32)}
    (h : CodeAt image 0x1004#64 (code.drop 1))
    (index : Nat) (hi : 0 < index) (word : BitVec 32)
    (hw : code[index]? = some word) (s : MachineState)
    (hpc : s.pc = 0x1000#64 + BitVec.ofNat 64 (4 * index)) :
    fetch image s = decodeInstruction word := by
  have hidx : index < code.length := by
    by_contra hge
    rw [List.getElem?_eq_none (Nat.not_lt.mp hge)] at hw
    cases hw
  have hsub := piece h index 1 hi (by omega)
  have htake : (code.drop index).take 1 = [word] := by
    have hget : code[index] = word := by
      rw [List.getElem?_eq_getElem hidx] at hw
      exact Option.some.inj hw
    rw [List.take_one_drop_eq_of_lt_length hidx]
    simpa using hget
  rw [htake] at hsub
  exact CodeAt.fetch hsub s hpc

end ShrincsGolfCandidate.R19.ContinuationCode
