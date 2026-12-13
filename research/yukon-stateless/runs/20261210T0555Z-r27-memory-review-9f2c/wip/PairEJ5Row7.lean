import ShrincsGolfCandidate.S2795.PairEJ5Cell7_0
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_1
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_2
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_3
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_4
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_5
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_6
import ShrincsGolfCandidate.S2795.PairEJ5Cell7_7
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem r27_row_7 : r27Row 1 28 173 B560 P64 Q40 XX0 tJ0 7 = true := by
  unfold r27Row
  apply r27_al_intro
  intro j hj
  simp only [List.mem_range] at hj
  interval_cases j
  exacts [r27_cell_7_0, r27_cell_7_1, r27_cell_7_2, r27_cell_7_3, r27_cell_7_4, r27_cell_7_5, r27_cell_7_6, r27_cell_7_7]
end P512G
