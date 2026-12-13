/- R20 qualification overlay for unchanged R19 candidate. Not kernel checked.
   Copy R19 Loader.wip.lean to Match/Machine/R19Loader.lean before building.
   Upstream source 3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2; retain upstream authorship.
   These are local arithmetic and CodeAt goals, NOT a certificate. -/
import ShrincsGolfCandidate.Match.Machine.R19Loader
import ShrincsGolfCandidate.Match.Machine.KeygenTop
import ShrincsGolfCandidate.Match.Machine.SignTop

namespace ShrincsGolfCandidate.S2769.Machine.R19
open ShrincsGolf ShrincsGolf.Riscv
open ShrincsGolfCandidate.S2769.Scheme
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.S2795 ShrincsGolfCandidate.S2795.Wire
set_option maxRecDepth 16000
set_option maxHeartbeats 0

theorem kgFuelWithLoader : KeygenTopP.KG_STEPS + 7489 < CYCLE_LIMIT := by decide +kernel
theorem kgCyclesWithLoader :
    ORACLE_QUERY_RISCV_CYCLES * (trBl 3 + 1) +
    (trCyc 3 + msCyc 3 + 200) + 1000 + 7489 < CYCLE_LIMIT := by decide +kernel
theorem sgCyclesWithLoader :
    2 ^ 26 * 260 + 26 * SG_TRY + SG_ONCE + 60271 < CYCLE_LIMIT := by decide +kernel
theorem sgFuelWithLoader :
    SgTop.MAIN_STEPS (trCyc 3 + msCyc 3 + trBl 3) (SgTop.LOOP_STEPS M_FTS 0) +
    60271 < CYCLE_LIMIT := by decide +kernel
theorem kgStartSuffix : CodeAt keygenImage 0x1004#64 (CODE_kg_start.drop 1) := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : (keygenImage.code.drop 1).take 35 = CODE_kg_start.drop 1 := by decide +kernel
  exact h ▸ List.take_prefix 35 (keygenImage.code.drop 1)
theorem sgStartSuffix : CodeAt signImage 0x1004#64 (CODE_sg_start.drop 1) := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : (signImage.code.drop 1).take 201 = CODE_sg_start.drop 1 := by decide +kernel
  exact h ▸ List.take_prefix 201 (signImage.code.drop 1)
end ShrincsGolfCandidate.S2769.Machine.R19
