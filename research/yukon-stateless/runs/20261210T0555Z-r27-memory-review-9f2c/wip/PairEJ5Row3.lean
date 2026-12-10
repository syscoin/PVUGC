import ShrincsGolfCandidate.S2795.PairEJ5Cell3_0
import ShrincsGolfCandidate.S2795.PairEJ5Cell3_1
import ShrincsGolfCandidate.S2795.PairEJ5Cell3_2
import ShrincsGolfCandidate.S2795.PairEJ5Cell3_3
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem r27_row_3 : r27Row 1 28 173 B560 P64 Q40 XX0 tJ0 3 = true := by
  unfold r27Row
  apply r27_al_intro
  intro j hj
  simp only [List.mem_range] at hj
  interval_cases j
  exacts [r27_cell_3_0, r27_cell_3_1, r27_cell_3_2, r27_cell_3_3]
end P512G
