import CandidatePrefix
import ShrincsGolfCandidate.R19.ImageDataTransport
import ShrincsGolfCandidate.R19.BudgetRoom
import ShrincsGolfCandidate.R19.Replay.KeygenTopOk
import ShrincsGolfCandidate.R19.Replay.SignAll
import ShrincsGolfCandidate.R19.Replay.TreeAll
import ShrincsGolfCandidate.R19.Replay.TreeAllAt
import ShrincsGolfCandidate.R19.Replay.HtTreeU
import ShrincsGolfCandidate.R19.Replay.HtSignAgain
import ShrincsGolfCandidate.R19.Replay.SrAll
import ShrincsGolfCandidate.R19.Replay.USearch

/-!
The runtime proof for the compressed images.  Compression changes initial
loading and adds an oracle-free prefix.  The replayed continuation has exactly
the actual candidate code, and its raw data is supplied by the decoder proof.
-/
namespace ShrincsGolfCandidate.R19.Candidate

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64 OracleComp OracleSpec
open ShrincsGolfCandidate.S2769 ShrincsGolfCandidate.S2769.Scheme
open ShrincsGolfCandidate.S2769.Top ShrincsGolfCandidate.S2769.Bud
open ShrincsGolfCandidate.S2769.Machine.R19
open ShrincsGolfCandidate.S2795.Scheme (compBlocks)
open ShrincsGolfCandidate.S2795.Machine.Base
open ShrincsGolfCandidate.S2795.Machine.VfCommonHelpers
open ShrincsGolfCandidate.M167_2832.Machine.Rv

theorem keygen_sim (sk : SecretKey) : ExecSim
    (fun e pk blks _ => e.exit = .success ∧ readBuffer e.state 32 16 = pk ∧
      e.compressions = blks ∧ e.cycles < CYCLE_LIMIT)
    (Riscv.execute keygenImage CYCLE_LIMIT (initialState submission .keygen sk))
    (keygenIdealS searchP sk) := by
  have hr := ImageDataTransport.simRun_of_code_eq keygen_code_eq
    (Replay.Machine.keygen_after_first_run sk)
  have hfull := SimRun.steps_then (keygen_prefix sk) hr
  refine hfull.halt (by
    have h := keygen_full_prefix_room.1
    simp only [keygenSurcharge] at h
    omega) ?_
  rintro t pk c ⟨c', ⟨hf, h5, h10, hout, hcost⟩, _, rfl⟩ _
  refine ⟨(ImageDataTransport.fetch_of_code_eq keygen_code_eq t).symm.trans hf,
    h5, ?_, hout, rfl, ?_⟩
  · rw [h10]
    rfl
  · have hb := Nat.mul_le_mul_left ORACLE_QUERY_RISCV_CYCLES hcost.2
    have hc := hcost.1
    have hl := keygen_full_prefix_room.2
    simp only [keygenSurcharge] at hl
    change 7490 + c'.cycles + 1 < CYCLE_LIMIT
    omega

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

theorem sign_sim (sk : SecretKey) (msg : Message)
    (htrace : Steps Decoder.signDecoderImage
      (Decoder.signInitial.toState (Decoder.signInput sk msg) 0x1000#64)
      60271 60271
      (Decoder.signTarget.toState (Decoder.signInput sk msg) Decoder.signReturn)) : ExecSim
    (fun e o blks _ => e.exit = (if o.isSome then .success else .failure) ∧
      (∀ sig, o = some sig → readBuffer e.state 80 S_BYTES = sig) ∧
      e.compressions = blks ∧ e.cycles < CYCLE_LIMIT)
    (Riscv.execute signImage CYCLE_LIMIT (initialState submission .sign (sk, msg)))
    (signIdealS searchP (againU fullUP) sk msg) := by
  have hr0 := Replay.Machine.sign_after_first_run
    (Replay.Machine.htTree_spec Replay.Machine.treeAt_SG Replay.Machine.Sr.TopE.ms_spec_sign)
    Replay.Machine.Sr.TopE.ms_spec_sign
    (Replay.Machine.HtS.TR.tree_round
      (Replay.Machine.htTreeU_spec Replay.Machine.Sr.UO.msU)) sk msg
  have hr := ImageDataTransport.simRun_of_code_eq sign_code_eq hr0
  have hfull := SimRun.steps_then (sign_prefix sk msg htrace) hr
  refine hfull.halt (by
    have h := sign_full_prefix_room.1
    simp only [signSurcharge] at h
    omega) ?_
  rintro t o c ⟨c', ⟨⟨hf, h5, h10, hout⟩, hcyc⟩, _, rfl⟩ _
  refine ⟨(ImageDataTransport.fetch_of_code_eq sign_code_eq t).symm.trans hf,
    h5, ?_, hout, rfl, ?_⟩
  · rw [h10]
    cases o <;> rfl
  · have hl := sign_full_prefix_execution_room
    simp only [signSurcharge] at hl
    change 60272 + c'.cycles + 1 < CYCLE_LIMIT
    omega

theorem sign_ok
    (htrace : ∀ fallback : MachineState,
      Steps Decoder.signDecoderImage (Decoder.signInitial.toState fallback 0x1000#64)
        60271 60271 (Decoder.signTarget.toState fallback Decoder.signReturn)) :
    ProgOkP ShrincsGolfCandidate.S2769.Machine.layout69 images .sign := by
  rintro h ⟨sk, msg⟩
  have S := sign_sim sk msg (htrace (Decoder.signInput sk msg))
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
