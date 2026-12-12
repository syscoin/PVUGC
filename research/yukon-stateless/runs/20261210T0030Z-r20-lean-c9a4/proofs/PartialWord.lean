import PackedDataSplits

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf RiscvZkvm.Rv64
set_option maxRecDepth 200000
set_option maxHeartbeats 0

theorem byteWords_short (b : Word) (bs : List (BitVec 8))
    (hn : bs ≠ []) (hl : bs.length ≤ 8) :
    byteWords b bs = [(b, bytesToWordLE bs)] := by
  cases bs with
  | nil => exact (hn rfl).elim
  | cons x xs =>
    rw [byteWords]
    have hd : (x :: xs).drop 8 = [] := List.drop_eq_nil_iff.mpr hl
    have ht : (x :: xs).take 8 = x :: xs := List.take_of_length_le hl
    rw [hd, ht, byteWords, List.nil_append]

theorem mixedWrites_congr_tail (b : Word) (ws : List Word)
    (tail tail' : List (BitVec 8))
    (h : ∀ a, byteWords a tail = byteWords a tail') :
    mixedWrites b ws tail = mixedWrites b ws tail' := by
  induction ws generalizing b with
  | nil => exact h b
  | cons w rest ih => simpa only [mixedWrites] using congrArg (· ++ [(b, w)]) (ih (b + 8))

theorem mixedWrites_word_tail (b : Word) (ws : List Word) (w : Word) :
    mixedWrites b ws (bytes (n := 8) w) = mixedWrites b (ws ++ [w]) [] := by
  induction ws generalizing b with
  | nil =>
    change byteWords b (bytes (n := 8) w) = byteWords (b + 8) [] ++ [(b, w)]
    simpa only [List.append_nil] using byteWords_word_append b w []
  | cons x rest ih =>
    simpa only [List.cons_append, mixedWrites] using
      congrArg (· ++ [(b, x)]) (ih (b + 8))

theorem sign_partial_word (b : Word) :
    byteWords b ((bytes (n := 8) (signPackedWords.getD 300 0#64)).take 7) =
      byteWords b (bytes (n := 8) (signPackedWords.getD 300 0#64)) := by
  rw [byteWords_short b _ (by decide +kernel) (by decide +kernel)]
  rw [byteWords_short b _ (by decide +kernel) (by decide +kernel), word_bytes_roundtrip]
  congr 1

theorem sign_mixedWrites_full :
    mixedWrites 0xfff690#64 (signPackedWords.take 300)
      ((bytes (n := 8) (signPackedWords.getD 300 0#64)).take 7) =
    mixedWrites 0xfff690#64 (signPackedWords.take 301) [] := by
  rw [mixedWrites_congr_tail _ _ _ _ sign_partial_word, mixedWrites_word_tail]
  congr 1

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
