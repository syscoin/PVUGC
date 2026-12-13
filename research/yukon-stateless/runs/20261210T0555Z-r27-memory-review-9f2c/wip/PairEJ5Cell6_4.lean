import ShrincsGolfCandidate.S2795.PairEJ5Data
set_option Elab.async false
namespace P512G
set_option maxRecDepth 1000000
set_option exponentiation.threshold 1000000
set_option maxHeartbeats 4000000
theorem r27_cell_6_4 : r27Cell 1 28 173 B560 P64 Q40 XX0 tJ0 6 4 = true := by decide +kernel
end P512G
