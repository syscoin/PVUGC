import ShrincsGolfCandidate.S2795.PairEJ5Cell4_0
import ShrincsGolfCandidate.S2795.PairEJ5Cell4_1
import ShrincsGolfCandidate.S2795.PairEJ5Cell4_2
import ShrincsGolfCandidate.S2795.PairEJ5Cell4_3
import ShrincsGolfCandidate.S2795.PairEJ5Cell4_4
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem r27_row_4 : r27Row 1 28 173 B560 P64 Q40 XX0 tJ0 4 = true := by
  unfold r27Row
  apply r27_al_intro
  intro j hj
  simp only [List.mem_range] at hj
  interval_cases j
  exacts [r27_cell_4_0, r27_cell_4_1, r27_cell_4_2, r27_cell_4_3, r27_cell_4_4]
end P512G
