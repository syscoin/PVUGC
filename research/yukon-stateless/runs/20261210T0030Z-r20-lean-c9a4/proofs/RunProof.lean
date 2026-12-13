import CandidatePrefix
import SignTrace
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
open ShrincsGolfCandidate.S2769.Bud
open ShrincsGolfCandidate.S2769.Machine.R19
open ShrincsGolfCandidate.S2795.Scheme (compBlocks)
open ShrincsGolfCandidate.S2795.Machine.Base
open ShrincsGolfCandidate.S2795.Machine.VfCommonHelpers
open ShrincsGolfCandidate.M167_2832.Machine.Rv

set_option maxRecDepth 200000
set_option maxHeartbeats 0
set_option Elab.async false

theorem keygen_sim (sk : SecretKey) : ExecSim
    (fun e pk blks _ => e.exit = .success ∧ readBuffer e.state 32 16 = pk ∧
      e.compressions = blks ∧ e.cycles < CYCLE_LIMIT)
    (Riscv.execute keygenImage CYCLE_LIMIT (initialState submission .keygen sk))
    (keygenIdealS searchP sk) := by
  have hr := ImageDataTransport.simRun_of_code_eq keygen_code_eq
    (ShrincsGolfCandidate.S2769.R19Replay.Machine.keygen_after_first_run sk)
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

theorem sign_sim (sk : SecretKey) (msg : Message) : ExecSim
    (fun e o blks _ => e.exit = (if o.isSome then .success else .failure) ∧
      (∀ sig, o = some sig → readBuffer e.state 80 S_BYTES = sig) ∧
      e.compressions = blks ∧ e.cycles < CYCLE_LIMIT)
    (Riscv.execute signImage CYCLE_LIMIT (initialState submission .sign (sk, msg)))
    (signIdealS searchP (againU fullUP) sk msg) := by
  have hr0 := ShrincsGolfCandidate.S2769.R19Replay.Machine.sign_after_first_run
    (ShrincsGolfCandidate.S2769.R19Replay.Machine.htTree_spec ShrincsGolfCandidate.S2769.R19Replay.Machine.treeAt_SG ShrincsGolfCandidate.S2769.R19Replay.Machine.Sr.TopE.ms_spec_sign)
    ShrincsGolfCandidate.S2769.R19Replay.Machine.Sr.TopE.ms_spec_sign
    (ShrincsGolfCandidate.S2769.R19Replay.Machine.HtS.TR.tree_round
      (ShrincsGolfCandidate.S2769.R19Replay.Machine.htTreeU_spec ShrincsGolfCandidate.S2769.R19Replay.Machine.Sr.UO.msU)) sk msg
  have hr := ImageDataTransport.simRun_of_code_eq sign_code_eq hr0
  have hfull := SimRun.steps_then (sign_prefix sk msg (Decoder.sign_steps_restored (Decoder.signInput sk msg))) hr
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

end ShrincsGolfCandidate.R19.Candidate
