import ShrincsGolfCandidate.S2795.PairEJ5Cell5_0
import ShrincsGolfCandidate.S2795.PairEJ5Cell5_1
import ShrincsGolfCandidate.S2795.PairEJ5Cell5_2
import ShrincsGolfCandidate.S2795.PairEJ5Cell5_3
import ShrincsGolfCandidate.S2795.PairEJ5Cell5_4
import ShrincsGolfCandidate.S2795.PairEJ5Cell5_5
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem r27_row_5 : r27Row 1 28 173 B560 P64 Q40 XX0 tJ0 5 = true := by
  unfold r27Row
  apply r27_al_intro
  intro j hj
  simp only [List.mem_range] at hj
  interval_cases j
  exacts [r27_cell_5_0, r27_cell_5_1, r27_cell_5_2, r27_cell_5_3, r27_cell_5_4, r27_cell_5_5]
end P512G
