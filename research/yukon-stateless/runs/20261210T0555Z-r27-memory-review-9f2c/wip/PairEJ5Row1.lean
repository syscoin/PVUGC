import ShrincsGolfCandidate.S2795.PairEJ5Cell1_0
import ShrincsGolfCandidate.S2795.PairEJ5Cell1_1
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem r27_row_1 : r27Row 1 28 173 B560 P64 Q40 XX0 tJ0 1 = true := by
  unfold r27Row
  apply r27_al_intro
  intro j hj
  simp only [List.mem_range] at hj
  interval_cases j
  exacts [r27_cell_1_0, r27_cell_1_1]
end P512G
