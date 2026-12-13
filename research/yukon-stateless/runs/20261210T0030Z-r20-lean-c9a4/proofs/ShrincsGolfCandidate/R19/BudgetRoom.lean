import ShrincsGolfCandidate.R19.Replay.KeygenTop
import ShrincsGolfCandidate.R19.Replay.SignTop

/-!
# Exact termination-budget room for R19

These are arithmetic facts about the actual pinned upstream proof budgets.
They do not prove that the decoder takes these extra cycles: that must be shown
separately by its `Steps` certificate.  Both R19 decoders use only one-cycle
ordinary instructions, so a certified cycle surcharge is also a step surcharge.
-/

namespace ShrincsGolfCandidate.R19

open ShrincsGolf
open ShrincsGolfCandidate.S2769.R19Replay.Machine

set_option maxRecDepth 8000

def keygenSurcharge : Nat := 7489
def signSurcharge : Nat := 60271

/-- The accepted keygen proof's step bound, with the measured R19 surcharge. -/
theorem keygen_steps_room :
    KeygenTopP.KG_STEPS + keygenSurcharge < CYCLE_LIMIT := by
  decide +kernel

/-- The accepted keygen proof's conservative cycle bound, including its 1000
cycles of spare room, still fits after adding the R19 surcharge. -/
theorem keygen_cycles_room :
    ORACLE_QUERY_RISCV_CYCLES * (trBl 3 + 1) +
      (trCyc 3 + msCyc 3 + 200) + 1000 + keygenSurcharge < CYCLE_LIMIT := by
  decide +kernel

/-- The exact signer step bound used by `sign_sim`, including the final halt. -/
theorem sign_steps_room :
    SgTop.MAIN_STEPS (trCyc 3 + msCyc 3 + trBl 3)
      (SgTop.LOOP_STEPS (2 ^ 26) 0) + 1 + signSurcharge ≤ CYCLE_LIMIT := by
  decide +kernel

/-- The accepted signer cycle bound, with the R19 surcharge. -/
theorem sign_cycles_room :
    2 ^ 26 * 260 + 26 * SG_TRY + SG_ONCE + signSurcharge < CYCLE_LIMIT := by
  decide +kernel

/-- The original conversion from the precise continuation bound to the shared
signer budget, including the final halt. -/
theorem sign_continuation_cycles_bound :
    SgTop.MAIN_CYC (130 * trBl 3 + (trCyc 3 + msCyc 3))
      (SgTop.LOOP_CYC (2 ^ 26) 0) + 1 ≤
        2 ^ 26 * 260 + 26 * SG_TRY + SG_ONCE := by
  decide +kernel

/-- Replay deliberately retains the original conservative continuation bound.
These variants reserve the entire certified prefix, including the displaced
original instruction, without using a cancellation of that one old step. -/
theorem keygen_full_prefix_room :
    KeygenTopP.KG_STEPS + (keygenSurcharge + 1) < CYCLE_LIMIT ∧
      ORACLE_QUERY_RISCV_CYCLES * (trBl 3 + 1) +
        (trCyc 3 + msCyc 3 + 200) + 1000 + (keygenSurcharge + 1) < CYCLE_LIMIT := by
  decide +kernel

theorem sign_full_prefix_room :
    SgTop.MAIN_STEPS (trCyc 3 + msCyc 3 + trBl 3)
      (SgTop.LOOP_STEPS (2 ^ 26) 0) + 1 + (signSurcharge + 1) ≤ CYCLE_LIMIT ∧
      2 ^ 26 * 260 + 26 * SG_TRY + SG_ONCE + (signSurcharge + 1) < CYCLE_LIMIT := by
  decide +kernel

/-- Direct room for the actual replay continuation's cycle postcondition,
the entire decoder prefix, and its final halt. -/
theorem sign_full_prefix_execution_room :
    SgTop.MAIN_CYC (130 * trBl 3 + (trCyc 3 + msCyc 3))
      (SgTop.LOOP_CYC (2 ^ 26) 0) + (signSurcharge + 1) + 1 < CYCLE_LIMIT := by
  decide +kernel

end ShrincsGolfCandidate.R19
