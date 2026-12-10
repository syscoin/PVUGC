import ShrincsGolfCandidate.S2795.PairEJ5Row0
import ShrincsGolfCandidate.S2795.PairEJ5Row1
import ShrincsGolfCandidate.S2795.PairEJ5Row2
import ShrincsGolfCandidate.S2795.PairEJ5Row3
import ShrincsGolfCandidate.S2795.PairEJ5Row4
import ShrincsGolfCandidate.S2795.PairEJ5Row5
import ShrincsGolfCandidate.S2795.PairEJ5Row6
import ShrincsGolfCandidate.S2795.PairEJ5Row7
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem tJ0_k : chX 8 1 28 173 B560 P64 Q40 WtJ0 XX0 tJ0 = true := by
  rw [r27_chX_shape, r27_guard]
  change al (r27Row 1 28 173 B560 P64 Q40 XX0 tJ0) (List.range 8) = true
  apply r27_al_intro
  intro a ha
  simp only [List.mem_range] at ha
  interval_cases a
  exacts [r27_row_0, r27_row_1, r27_row_2, r27_row_3, r27_row_4, r27_row_5, r27_row_6, r27_row_7]
theorem tJ0_ok : chX 8 1 28 173 B560 P64 Q40 (wL 0 1024 1434 1024) XX0 tJ0 = true := (by decide +kernel : WtJ0 = wL 0 1024 1434 1024) ▸ tJ0_k
clit tJ0b := gnO 8 29 28 173 1 B560 P64 Q40 WtJ0 R01
theorem tJ0b_k : chO 8 29 28 173 1 B560 P64 Q40 WtJ0 R01 tJ0b = true := by decide +kernel
theorem tJ0b_ok : chO 8 29 28 173 1 B560 P64 Q40 (wL 0 1024 1434 1024) R01 tJ0b = true := (by decide +kernel : WtJ0 = wL 0 1024 1434 1024) ▸ tJ0b_k
end P512G
