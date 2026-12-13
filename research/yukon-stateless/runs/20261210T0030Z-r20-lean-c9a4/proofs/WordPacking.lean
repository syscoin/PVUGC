import ConcreteLoading
namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf RiscvZkvm.Rv64

theorem word_bytes_roundtrip (w : Word) : bytesToWordLE (bytes (n := 8) w) = w := by
  simp only [bytes, bytesToWordLE, List.range_succ, List.range_zero, List.nil_append,
    List.map_append, List.map_cons, List.map_nil, List.cons_append, List.getElem?_cons_zero,
    List.getElem?_cons_succ, List.getElem?_nil, Option.getD_some, Option.getD_none]
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  interval_cases i <;> simp [BitVec.shiftLeft_eq', BitVec.zeroExtend]

theorem byteWords_word_append (b : Word) (w : Word) (tail : List (BitVec 8)) :
    byteWords b (bytes (n := 8) w ++ tail) =
      byteWords (b + 8) tail ++ [(b, w)] := by
  have hl : (bytes (n := 8) w).length = 8 := bytes_length (n := 8) w
  have hd : (bytes (n := 8) w ++ tail).drop 8 = tail := by
    have hh : (bytes (n := 8) w ++ tail).drop (bytes (n := 8) w).length = tail := List.drop_left
    simpa only [hl] using hh
  have ht : (bytes (n := 8) w ++ tail).take 8 = bytes (n := 8) w := by
    have hh : (bytes (n := 8) w ++ tail).take (bytes (n := 8) w).length = bytes (n := 8) w := List.take_left
    simpa only [hl] using hh
  have he : byteWords b (bytes (n := 8) w ++ tail) =
      byteWords (b + 8) ((bytes (n := 8) w ++ tail).drop 8) ++
        [(b, bytesToWordLE ((bytes (n := 8) w ++ tail).take 8))] := by
    cases h : bytes (n := 8) w with
    | nil => simp [h] at hl
    | cons x xs => rw [List.cons_append, byteWords]
  rw [he, hd, ht, word_bytes_roundtrip]

/-- Reflection for whole words followed by a possibly partial final word. -/
def mixedWrites (b : Word) (ws : List Word) (tail : List (BitVec 8)) : List (Word × Word) :=
  match ws with
  | [] => byteWords b tail
  | w :: rest => mixedWrites (b + 8) rest tail ++ [(b, w)]

theorem byteWords_flatMap_append (b : Word) (ws : List Word) (tail : List (BitVec 8)) :
    byteWords b (ws.flatMap (fun w => bytes (n := 8) w) ++ tail) =
      mixedWrites b ws tail := by
  induction ws generalizing b with
  | nil => simp [mixedWrites]
  | cons w rest ih =>
    simp only [List.flatMap_cons, List.append_assoc, mixedWrites]
    rw [byteWords_word_append, ih]

theorem byteWords_flatMap (b : Word) (ws : List Word) :
    byteWords b (ws.flatMap (fun w => bytes (n := 8) w)) = mixedWrites b ws [] := by
  simpa only [List.append_nil] using byteWords_flatMap_append b ws []

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
