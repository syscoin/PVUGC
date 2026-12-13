import ShrincsGolfCandidate.Match.Machine.Rodec
import ShrincsGolfCandidate.Match.Machine.RodecQ
import ShrincsGolfCandidate.Match.Machine.MtExpandQ
import ShrincsGolfCandidate.Match.Machine.TailLZ

namespace ShrincsGolfCandidate.S2769.Machine.Rodec

open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.S2795
open ShrincsGolfCandidate.M167_2832.Machine.Rv ShrincsGolfCandidate.S2795.Machine.Img
open ShrincsGolfCandidate.S2795.Machine.Base ShrincsGolfCandidate.S2795.Machine.MemPreds
open ShrincsGolfCandidate.S2795.Machine.Specs

set_option maxRecDepth 8000
set_option Elab.async false

/-! The Q/TailLZ start-up retained from PR #729 and relocated to PR #732's
unchanged shorter verifier core. The prefix-dictionary tail proof supplies
all178 table words. The start-up consists of: `MtExpandQ`, then `RodecQ` (dwords 0 to 102), then `TailLZ` (the rest), then `sp` and the jump to `unpack_sig`. -/

private theorem vf_mt : CodeAt verifyImage 0x2550#64 MtExpandQ.words := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : (verifyImage.code.drop 1364).take 15 = MtExpandQ.words := by decide +kernel
  exact h ▸ List.take_prefix 15 (verifyImage.code.drop 1364)

private abbrev vf_main : BitVec 64 := 0x258c#64
private theorem codeAt_main : CodeAt verifyImage vf_main RodecQ.rodecCode := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : (verifyImage.code.drop 1379).take 21 = RodecQ.rodecCode := by decide +kernel
  exact h ▸ List.take_prefix 21 (verifyImage.code.drop 1379)

private abbrev vf_lz : BitVec 64 := 0x25e0#64
private theorem codeAt_lz : CodeAt verifyImage vf_lz CODE_tail_lz := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : (verifyImage.code.drop 1400).take 17 = CODE_tail_lz := by decide +kernel
  exact h ▸ List.take_prefix 17 (verifyImage.code.drop 1400)

private def exitCode : List (BitVec 32) := [
  0x97078113#32, 0xadcff06f#32]
private abbrev vf_exit : BitVec 64 := 0x2624#64
private theorem codeAt_exit : CodeAt verifyImage vf_exit exitCode := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : (verifyImage.code.drop 1417).take 2 = exitCode := by decide +kernel
  exact h ▸ List.take_prefix 2 (verifyImage.code.drop 1417)

shrincs_block vfLzExit := symRun {} exitCode vf_exit 5

theorem vf_rodec (s : MachineState) (hpc : s.pc = 0x1000#64) (hsp : s.getReg .x2 = 0xfffe70#64) (hin : BootAtQ s) :
    ∃ t, Steps verifyImage s 7287 7287 t ∧ t.pc = VF_PC_unpack_sig ∧
      t.getReg .x1 = 0x1004#64 ∧ t.getReg .x2 = BitVec.ofNat 64 RO_MT ∧ RodataAt t ∧
      (∀ k < 32, t.getMem (BitVec.ofNat 64 (0xfff970 + 8*k)) = bytesToWordLE ((mtBytes.drop (8*k)).take 8)) ∧
      (∀ a : Word, a.toNat < RO_MT → t.getMem a = s.getMem a) ∧
      RegsPreserved [.x1, .x2, .x5, .x6, .x7, .x15, .x28, .x29, .x30, .x31] s t := by
  have hfC : fetch verifyImage s = some (.base (.JAL .x1 0x1550#21)) := by
    rw [CodeAt.fetch_at codeAt_VF_vf_start 0 0x550010ef#32 rfl s (by rw [hpc]; decide)]; rfl
  have h1 := Steps.of_jal_ra hfC
  set s1 := (s.setReg .x1 (s.pc + 4#64)).setPC (s.pc + signExtend21 0x1550#21) with hs1
  have hs1r : RegsPreserved [.x1] s s1 := fun r hr => by
    rw [hs1, MachineState.getReg_setPC, MachineState.getReg_setReg_ne _ _ _ _ (Ne.symm (by simpa using hr))]
  have hs1m : ∀ a, s1.getMem a = s.getMem a := fun a => by
    rw [hs1, MachineState.getMem_setPC, MachineState.getMem_setReg]
  obtain ⟨z,hz,zpc,zsp,hleb,zmt,zm,zr⟩ := MtExpandQ.run vf_mt s1
    (by change s.pc + _ = _; rw [hpc]; decide) (by rw [hs1r .x2 (by decide), hsp])
    (hin.of_getMem_eq fun a _ => hs1m a)
  obtain ⟨s2, h2, s2pc, s2sp, s2dst, mainWords, mainMem, mainRegs⟩ :=
    RodecQ.rd_run codeAt_main z (zpc.trans (by decide)) zsp hleb
  have htail : TailLZ.TailAt 0xffff88 s2 := by
    intro i hi
    let a := BitVec.ofNat 64 (0xffff88+i)
    have hkeep : s2.getByte a = z.getByte a := by
      unfold MachineState.getByte
      rw [mainMem]
      right
      rw [alignToDword_toNat, bv_ofNat_toNat_of_lt (by omega)]
      omega
    have load := hleb (256+i) (by omega)
    have ha : BitVec.ofNat 64 (0xfffe88 + (256+i)) = a := by unfold a; congr 1; omega
    rw [ha] at load
    exact hkeep.trans (load.trans (TailLZ.tailPl_get i hi).symm)
  obtain ⟨u, hrun, up, u15, out, um, ur⟩ := TailLZ.run codeAt_lz 0xffff88 (by decide) (by decide) s2
    (s2pc.trans (by decide)) s2sp s2dst mainWords htail
  have hx := symRun_sound vfLzExit codeAt_exit u (up.trans (by decide)) trivial
  set t := vfLzExit.res.toState u
  have tr : RegsPreserved [.x2] u t := SymState.regsPreserved (by decide) u _
  have tm : ∀ a, t.getMem a = u.getMem a := fun a => rfl
  have tm0 : ∀ a : Word, a.toNat < 0xfffa70 → t.getMem a = s2.getMem a :=
    fun a ha => (tm a).trans (um a ha)
  let clobbered : List Reg := [.x1, .x2, .x5, .x6, .x7, .x15, .x28, .x29, .x30, .x31]
  have r2 : RegsPreserved clobbered s s2 := by
    have r1 : RegsPreserved clobbered s z := hs1r.trans zr (by decide) (by decide)
    exact r1.trans mainRegs (fun _ h => h) (by decide)
  have ru : RegsPreserved clobbered s u := r2.trans ur (fun _ h => h) (by decide)
  have clob : RegsPreserved clobbered s t := ru.trans tr (fun _ h => h) (by decide)
  refine ⟨t, Steps.of_eq ((((h1.trans hz).trans h2).trans hrun).trans hx) rfl rfl, rfl,
    ?_, ?_, ?_, ?_, ?_, clob⟩
  · have hs : s1.getReg .x1 = 0x1004#64 := by
      rw [hs1, MachineState.getReg_setPC, MachineState.getReg_setReg_eq (by decide), hpc]; decide
    rw [tr .x1 (by decide), ur .x1 (by decide), mainRegs .x1 (by decide), zr .x1 (by decide), hs]
  · change u.getReg .x15 + _ = _
    simp only [u15, E.eval]
    decide
  · intro k hk
    change t.getMem (BitVec.ofNat 64 (0xfffa70 + 8*k)) = _
    exact (tm _).trans (out k hk)
  · intro k hk
    have he : (BitVec.ofNat 64 (0xfff970 + 8*k)).toNat = 0xfff970 + 8*k := bv_ofNat_toNat_of_lt (by omega)
    rw [tm0 _ (by omega), mainMem _ (.inl (by omega))]
    exact zmt k hk
  · intro a ha
    unfold RO_MT at ha
    exact (tm0 a (by omega)).trans ((mainMem a (.inl (by omega))).trans ((zm a (.inl ha)).trans (hs1m a)))

end ShrincsGolfCandidate.S2769.Machine.Rodec
