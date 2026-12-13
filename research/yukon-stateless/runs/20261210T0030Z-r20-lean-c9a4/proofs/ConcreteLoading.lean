import LoadingBridge
import DecoderData

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.R19.FiniteMemory
open ShrincsGolfCandidate.M167_2832.Machine.Rv

set_option maxRecDepth 200000
set_option maxHeartbeats 0

def keygenPackedData : List Byte :=
  (keygenPackedWords.flatMap fun w => bytes (n := 8) w).take 280

def signPackedData : List Byte :=
  (signPackedWords.flatMap fun w => bytes (n := 8) w).take 2407

def keygenRawData : List Byte := keygenRawWords.flatMap fun w => bytes (n := 8) w
def signRawData : List Byte := signRawWords.flatMap fun w => bytes (n := 8) w

theorem keygenPackedData_length : keygenPackedData.length = 280 := by decide +kernel
theorem signPackedData_length : signPackedData.length = 2407 := by decide +kernel
theorem keygenRawData_length : keygenRawData.length = 768 := by decide +kernel
theorem signRawData_length : signRawData.length = 6160 := by decide +kernel

def keygenInput (sk : SecretKey) : MachineState :=
  initialMachine.writeBytesAsWords 0#64 (bytes sk)

def signInput (sk : SecretKey) (msg : Message) : MachineState :=
  (keygenInput sk).writeBytesAsWords 48#64 (bytes msg)

theorem bytes_length {n : Nat} (v : Bytes n) : (bytes v).length = n := by
  simp [bytes]

theorem wordKeys_0_small :
    (wordKeys 0#64 32).all (fun a => decide (a.toNat < 80)) = true := by decide +kernel

theorem wordKeys_48_small :
    (wordKeys 48#64 32).all (fun a => decide (a.toNat < 80)) = true := by decide +kernel

theorem keygenInput_memory_zero (sk : SecretKey) (a : Word) (ha : 80 ≤ a.toNat) :
    (keygenInput sk).getMem a = 0#64 := by
  unfold keygenInput
  rw [congrFun (getMem_writeBytes_eq_overlay initialMachine 0#64 (bytes sk)) a]
  have hn : lookup (byteWords 0#64 (bytes sk)) a = none := by
    apply lookup_byteWords_none
    rw [bytes_length]
    intro hm
    have hlt := of_decide_eq_true (List.all_eq_true.mp wordKeys_0_small a hm)
    omega
  simp only [overlay, hn, Option.getD_none]
  rfl

theorem signInput_memory_zero (sk : SecretKey) (msg : Message) (a : Word)
    (ha : 80 ≤ a.toNat) : (signInput sk msg).getMem a = 0#64 := by
  unfold signInput
  rw [congrFun (getMem_writeBytes_eq_overlay (keygenInput sk) 48#64 (bytes msg)) a]
  have hn : lookup (byteWords 48#64 (bytes msg)) a = none := by
    apply lookup_byteWords_none
    rw [bytes_length]
    intro hm
    have hlt := of_decide_eq_true (List.all_eq_true.mp wordKeys_48_small a hm)
    omega
  simp only [overlay, hn, Option.getD_none]
  exact keygenInput_memory_zero sk a ha

theorem lookup_none_of_all_below (xs : List (Word × Word)) (limit : Nat)
    (h : xs.all (fun kv => decide (kv.1.toNat < limit)) = true)
    (a : Word) (ha : limit ≤ a.toNat) : lookup xs a = none := by
  apply lookup_none_of_absent
  intro v hv
  have ht := of_decide_eq_true (List.all_eq_true.mp h (a, v) hv)
  dsimp only at ht
  omega

theorem lookup_none_of_all_above (xs : List (Word × Word)) (limit : Nat)
    (h : xs.all (fun kv => decide (limit ≤ kv.1.toNat)) = true)
    (a : Word) (ha : a.toNat < limit) : lookup xs a = none := by
  apply lookup_none_of_absent
  intro v hv
  have ht := of_decide_eq_true (List.all_eq_true.mp h (a, v) hv)
  dsimp only at ht
  omega

theorem overlay_commute_of_separated (fallback : Word → Word)
    (xs ys : List (Word × Word)) (limit : Nat)
    (hx : xs.all (fun kv => decide (kv.1.toNat < limit)) = true)
    (hy : ys.all (fun kv => decide (limit ≤ kv.1.toNat)) = true) :
    overlay (overlay fallback xs) ys = overlay (overlay fallback ys) xs := by
  apply overlay_commute
  intro a
  by_cases ha : a.toNat < limit
  · exact Or.inr (lookup_none_of_all_above ys limit hy a ha)
  · exact Or.inl (lookup_none_of_all_below xs limit hx a (by omega))

theorem byteWords_below_of_keys (b : Word) (bs : List Byte) (limit : Nat)
    (h : (wordKeys b bs.length).all (fun a => decide (a.toNat < limit)) = true) :
    (byteWords b bs).all (fun kv => decide (kv.1.toNat < limit)) = true := by
  apply List.all_eq_true.mpr
  intro kv hkv
  have hm : kv.1 ∈ wordKeys b bs.length := by
    rw [← byteWords_keys]
    exact List.mem_map.mpr ⟨kv, hkv, rfl⟩
  exact List.all_eq_true.mp h kv.1 hm

theorem keygenInput_words_small (sk : SecretKey) :
    (byteWords 0#64 (bytes sk)).all (fun kv => decide (kv.1.toNat < 80)) = true := by
  apply byteWords_below_of_keys
  rw [bytes_length]
  exact wordKeys_0_small

theorem signInput_message_words_small (msg : Message) :
    (byteWords 48#64 (bytes msg)).all (fun kv => decide (kv.1.toNat < 80)) = true := by
  apply byteWords_below_of_keys
  rw [bytes_length]
  exact wordKeys_48_small

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
