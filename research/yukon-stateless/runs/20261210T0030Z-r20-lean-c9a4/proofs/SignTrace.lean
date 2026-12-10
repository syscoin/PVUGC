import SignValues
import AgreementChunks
import Mathlib.Tactic.IntervalCases

namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0
set_option Elab.async false

theorem sign_final_values :
    FiniteMemory.agreesWith signTargetWords sgGlobalWords470 = true := by
  apply FiniteMemory.agreesWith_of_blocks signTargetWords sgGlobalWords470 16 97
  · simp only [signTargetWords, List.length_append, zeroWordsAt, wordsAt,
      List.length_map, List.length_zipIdx, List.length_replicate, sign_raw_words_length]
    decide
  · intro i hi
    interval_cases i
    · exact signTargetBlock0_checked
    · exact signTargetBlock1_checked
    · exact signTargetBlock2_checked
    · exact signTargetBlock3_checked
    · exact signTargetBlock4_checked
    · exact signTargetBlock5_checked
    · exact signTargetBlock6_checked
    · exact signTargetBlock7_checked
    · exact signTargetBlock8_checked
    · exact signTargetBlock9_checked
    · exact signTargetBlock10_checked
    · exact signTargetBlock11_checked
    · exact signTargetBlock12_checked
    · exact signTargetBlock13_checked
    · exact signTargetBlock14_checked
    · exact signTargetBlock15_checked
    · exact signTargetBlock16_checked
    · exact signTargetBlock17_checked
    · exact signTargetBlock18_checked
    · exact signTargetBlock19_checked
    · exact signTargetBlock20_checked
    · exact signTargetBlock21_checked
    · exact signTargetBlock22_checked
    · exact signTargetBlock23_checked
    · exact signTargetBlock24_checked
    · exact signTargetBlock25_checked
    · exact signTargetBlock26_checked
    · exact signTargetBlock27_checked
    · exact signTargetBlock28_checked
    · exact signTargetBlock29_checked
    · exact signTargetBlock30_checked
    · exact signTargetBlock31_checked
    · exact signTargetBlock32_checked
    · exact signTargetBlock33_checked
    · exact signTargetBlock34_checked
    · exact signTargetBlock35_checked
    · exact signTargetBlock36_checked
    · exact signTargetBlock37_checked
    · exact signTargetBlock38_checked
    · exact signTargetBlock39_checked
    · exact signTargetBlock40_checked
    · exact signTargetBlock41_checked
    · exact signTargetBlock42_checked
    · exact signTargetBlock43_checked
    · exact signTargetBlock44_checked
    · exact signTargetBlock45_checked
    · exact signTargetBlock46_checked
    · exact signTargetBlock47_checked
    · exact signTargetBlock48_checked
    · exact signTargetBlock49_checked
    · exact signTargetBlock50_checked
    · exact signTargetBlock51_checked
    · exact signTargetBlock52_checked
    · exact signTargetBlock53_checked
    · exact signTargetBlock54_checked
    · exact signTargetBlock55_checked
    · exact signTargetBlock56_checked
    · exact signTargetBlock57_checked
    · exact signTargetBlock58_checked
    · exact signTargetBlock59_checked
    · exact signTargetBlock60_checked
    · exact signTargetBlock61_checked
    · exact signTargetBlock62_checked
    · exact signTargetBlock63_checked
    · exact signTargetBlock64_checked
    · exact signTargetBlock65_checked
    · exact signTargetBlock66_checked
    · exact signTargetBlock67_checked
    · exact signTargetBlock68_checked
    · exact signTargetBlock69_checked
    · exact signTargetBlock70_checked
    · exact signTargetBlock71_checked
    · exact signTargetBlock72_checked
    · exact signTargetBlock73_checked
    · exact signTargetBlock74_checked
    · exact signTargetBlock75_checked
    · exact signTargetBlock76_checked
    · exact signTargetBlock77_checked
    · exact signTargetBlock78_checked
    · exact signTargetBlock79_checked
    · exact signTargetBlock80_checked
    · exact signTargetBlock81_checked
    · exact signTargetBlock82_checked
    · exact signTargetBlock83_checked
    · exact signTargetBlock84_checked
    · exact signTargetBlock85_checked
    · exact signTargetBlock86_checked
    · exact signTargetBlock87_checked
    · exact signTargetBlock88_checked
    · exact signTargetBlock89_checked
    · exact signTargetBlock90_checked
    · exact signTargetBlock91_checked
    · exact signTargetBlock92_checked
    · exact signTargetBlock93_checked
    · exact signTargetBlock94_checked
    · exact signTargetBlock95_checked
    · exact signTargetBlock96_checked

theorem sign_final_eq (s : MachineState) :
    sgGlobal470.toState s signReturn = signTarget.toState s signReturn :=
  state_eq_of_coverage s signReturn sgGlobal470 signTarget sgGlobalWords470 signTargetWords
    rfl rfl rfl sign_final_values sign_global_covered470

/-- Exact 60,271 appended decoder instructions, preserving arbitrary fallback
memory outside the finite footprint and restoring all original data words,
clearing scratch, and resetting registers. The entry jump is integrated separately. -/
theorem sign_steps_restored (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      60271 60271 (signTarget.toState s signReturn) := by
  rw [← sign_final_eq s]
  exact sign_sparse_steps_470 s

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
