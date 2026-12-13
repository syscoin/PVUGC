import RunProof
import ShrincsGolfCandidate.Match.TopP

namespace ShrincsGolfCandidate.R19.Candidate

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64 OracleComp OracleSpec
open ShrincsGolfCandidate.S2769 ShrincsGolfCandidate.S2769.Scheme
open ShrincsGolfCandidate.S2769.Top ShrincsGolfCandidate.S2769.Bud
open ShrincsGolfCandidate.S2769.Machine.R19
open ShrincsGolfCandidate.S2795.Scheme (compBlocks)
open ShrincsGolfCandidate.S2795.Machine.Base
open ShrincsGolfCandidate.S2795.Machine.VfCommonHelpers
open ShrincsGolfCandidate.M167_2832.Machine.Rv

set_option maxRecDepth 200000
set_option maxHeartbeats 0
set_option Elab.async false

theorem keygen_ok : ProgOkP ShrincsGolfCandidate.S2769.Machine.layout69 images .keygen := by
  intro h sk
  have ho := eval_run_output submission .keygen sk h
  have hb := eval_run_compressions submission .keygen sk h
  have hy := eval_run_cycles submission .keygen sk h
  have hc := hashCalls_run submission .keygen sk h
  obtain ⟨h1, h2, h3, h4⟩ := (keygen_sim sk).eval h
  refine ⟨?_, (hb.trans h3).trans
      (ShrincsGolfCandidate.S2795.Machine.Base.compBlocks_map h _ _).symm,
    (hc.trans ((keygen_sim sk).hashCalls_eq h)).trans
      (ShrincsGolfCandidate.S2795.Machine.Base.hashCalls_map h _ _).symm, hy ▸ h4⟩
  refine ho.trans ((if_pos h1).trans ?_)
  change some (readBuffer _ 32 16) = evalWithAnswerFn h (some <$> keygenIdealS searchP sk)
  rw [evalWithAnswerFn_map]
  exact congrArg some h2

theorem sign_ok :
    ProgOkP ShrincsGolfCandidate.S2769.Machine.layout69 images .sign := by
  rintro h ⟨sk, msg⟩
  have S := sign_sim sk msg
  obtain ⟨h1, h2, h3, h4⟩ := S.eval h
  have ho := eval_run_output submission .sign (sk, msg) h
  have hb := eval_run_compressions submission .sign (sk, msg) h
  have hy := eval_run_cycles submission .sign (sk, msg) h
  have hc := hashCalls_run submission .sign (sk, msg) h
  refine ⟨ho.trans ?_, hb.trans h3, hc.trans (S.hashCalls_eq h), lt_of_eq_of_lt hy h4⟩
  change _ = evalWithAnswerFn h (signIdealS searchP (againU fullUP) sk msg)
  cases hx : evalWithAnswerFn h (signIdealS searchP (againU fullUP) sk msg) with
  | none => rw [hx] at h1; exact if_neg fun hx => by cases h1.symm.trans hx
  | some sig => rw [hx] at h1 h2; exact (if_pos h1).trans (congrArg some (h2 sig rfl))

end ShrincsGolfCandidate.R19.Candidate
