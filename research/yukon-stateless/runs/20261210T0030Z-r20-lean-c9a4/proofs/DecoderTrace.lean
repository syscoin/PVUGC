import ShrincsGolfCandidate.M167_2832.Machine.RvTactic
import DecoderData

/-! Exact R19 trace, divided into bounded kernel reductions. -/
namespace ShrincsGolfCandidate.S2769.Machine.R19.Decoder
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

shrincs_block kg0 :=
  pathRun {} keygenDecoderImage keygenReturn 256 0x1000#64 keygenInitial
#eval IO.println "materialized keygen chunk 1/30"

shrincs_block kg1 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg0.res.pc.eval initialMachine) kg0.res.st
#eval IO.println "materialized keygen chunk 2/30"

shrincs_block kg2 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg1.res.pc.eval initialMachine) kg1.res.st
#eval IO.println "materialized keygen chunk 3/30"

shrincs_block kg3 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg2.res.pc.eval initialMachine) kg2.res.st
#eval IO.println "materialized keygen chunk 4/30"

shrincs_block kg4 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg3.res.pc.eval initialMachine) kg3.res.st
#eval IO.println "materialized keygen chunk 5/30"

shrincs_block kg5 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg4.res.pc.eval initialMachine) kg4.res.st
#eval IO.println "materialized keygen chunk 6/30"

shrincs_block kg6 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg5.res.pc.eval initialMachine) kg5.res.st
#eval IO.println "materialized keygen chunk 7/30"

shrincs_block kg7 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg6.res.pc.eval initialMachine) kg6.res.st
#eval IO.println "materialized keygen chunk 8/30"

shrincs_block kg8 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg7.res.pc.eval initialMachine) kg7.res.st
#eval IO.println "materialized keygen chunk 9/30"

shrincs_block kg9 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg8.res.pc.eval initialMachine) kg8.res.st
#eval IO.println "materialized keygen chunk 10/30"

shrincs_block kg10 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg9.res.pc.eval initialMachine) kg9.res.st
#eval IO.println "materialized keygen chunk 11/30"

shrincs_block kg11 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg10.res.pc.eval initialMachine) kg10.res.st
#eval IO.println "materialized keygen chunk 12/30"

shrincs_block kg12 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg11.res.pc.eval initialMachine) kg11.res.st
#eval IO.println "materialized keygen chunk 13/30"

shrincs_block kg13 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg12.res.pc.eval initialMachine) kg12.res.st
#eval IO.println "materialized keygen chunk 14/30"

shrincs_block kg14 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg13.res.pc.eval initialMachine) kg13.res.st
#eval IO.println "materialized keygen chunk 15/30"

shrincs_block kg15 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg14.res.pc.eval initialMachine) kg14.res.st
#eval IO.println "materialized keygen chunk 16/30"

shrincs_block kg16 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg15.res.pc.eval initialMachine) kg15.res.st
#eval IO.println "materialized keygen chunk 17/30"

shrincs_block kg17 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg16.res.pc.eval initialMachine) kg16.res.st
#eval IO.println "materialized keygen chunk 18/30"

shrincs_block kg18 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg17.res.pc.eval initialMachine) kg17.res.st
#eval IO.println "materialized keygen chunk 19/30"

shrincs_block kg19 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg18.res.pc.eval initialMachine) kg18.res.st
#eval IO.println "materialized keygen chunk 20/30"

shrincs_block kg20 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg19.res.pc.eval initialMachine) kg19.res.st
#eval IO.println "materialized keygen chunk 21/30"

shrincs_block kg21 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg20.res.pc.eval initialMachine) kg20.res.st
#eval IO.println "materialized keygen chunk 22/30"

shrincs_block kg22 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg21.res.pc.eval initialMachine) kg21.res.st
#eval IO.println "materialized keygen chunk 23/30"

shrincs_block kg23 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg22.res.pc.eval initialMachine) kg22.res.st
#eval IO.println "materialized keygen chunk 24/30"

shrincs_block kg24 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg23.res.pc.eval initialMachine) kg23.res.st
#eval IO.println "materialized keygen chunk 25/30"

shrincs_block kg25 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg24.res.pc.eval initialMachine) kg24.res.st
#eval IO.println "materialized keygen chunk 26/30"

shrincs_block kg26 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg25.res.pc.eval initialMachine) kg25.res.st
#eval IO.println "materialized keygen chunk 27/30"

shrincs_block kg27 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg26.res.pc.eval initialMachine) kg26.res.st
#eval IO.println "materialized keygen chunk 28/30"

shrincs_block kg28 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg27.res.pc.eval initialMachine) kg27.res.st
#eval IO.println "materialized keygen chunk 29/30"

shrincs_block kg29 :=
  pathRun {} keygenDecoderImage keygenReturn 256 (kg28.res.pc.eval initialMachine) kg28.res.st
#eval IO.println "materialized keygen chunk 30/30"

def keygenFinal : Result := kg29.res

theorem keygenFinal_pc : keygenFinal.pc = .c keygenReturn := by rfl
theorem keygenFinal_registers : keygenFinal.st.regs = keygenTarget.regs := by rfl
theorem keygenFinal_literal_memory :
    keygenFinal.st.mem = literalMem (literalWords keygenFinal.st.mem) := by rfl

theorem keygenFinal_memory_check :
    ShrincsGolfCandidate.R19.FiniteMemory.equalOnSupport
      (literalWords keygenFinal.st.mem) keygenTargetWords = true := by decide +kernel

theorem keygen_final_eq (s : MachineState) :
    keygenFinal.toState s = keygenTarget.toState s keygenReturn := by
  unfold Result.toState
  rw [keygenFinal_pc]
  exact state_eq_of_check s keygenReturn keygenFinal.st keygenTarget
    (literalWords keygenFinal.st.mem) keygenTargetWords
    keygenFinal_registers keygenFinal_literal_memory rfl keygenFinal_memory_check

theorem keygen_steps (s : MachineState) :
    Steps keygenDecoderImage (keygenInitial.toState s 0x1000#64)
      7489 7489 (keygenFinal.toState s) := by
  have h0 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    0x1000#64 keygenInitial kg0.res kg0
    (by simp [kg0.res, Oblig.holds])).1
  have h1 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg0.res.pc.eval initialMachine) kg0.res.st kg1.res kg1
    (by simp [kg1.res, Oblig.holds])).1
  have h2 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg1.res.pc.eval initialMachine) kg1.res.st kg2.res kg2
    (by simp [kg2.res, Oblig.holds])).1
  have h3 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg2.res.pc.eval initialMachine) kg2.res.st kg3.res kg3
    (by simp [kg3.res, Oblig.holds])).1
  have h4 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg3.res.pc.eval initialMachine) kg3.res.st kg4.res kg4
    (by simp [kg4.res, Oblig.holds])).1
  have h5 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg4.res.pc.eval initialMachine) kg4.res.st kg5.res kg5
    (by simp [kg5.res, Oblig.holds])).1
  have h6 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg5.res.pc.eval initialMachine) kg5.res.st kg6.res kg6
    (by simp [kg6.res, Oblig.holds])).1
  have h7 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg6.res.pc.eval initialMachine) kg6.res.st kg7.res kg7
    (by simp [kg7.res, Oblig.holds])).1
  have h8 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg7.res.pc.eval initialMachine) kg7.res.st kg8.res kg8
    (by simp [kg8.res, Oblig.holds])).1
  have h9 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg8.res.pc.eval initialMachine) kg8.res.st kg9.res kg9
    (by simp [kg9.res, Oblig.holds])).1
  have h10 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg9.res.pc.eval initialMachine) kg9.res.st kg10.res kg10
    (by simp [kg10.res, Oblig.holds])).1
  have h11 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg10.res.pc.eval initialMachine) kg10.res.st kg11.res kg11
    (by simp [kg11.res, Oblig.holds])).1
  have h12 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg11.res.pc.eval initialMachine) kg11.res.st kg12.res kg12
    (by simp [kg12.res, Oblig.holds])).1
  have h13 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg12.res.pc.eval initialMachine) kg12.res.st kg13.res kg13
    (by simp [kg13.res, Oblig.holds])).1
  have h14 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg13.res.pc.eval initialMachine) kg13.res.st kg14.res kg14
    (by simp [kg14.res, Oblig.holds])).1
  have h15 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg14.res.pc.eval initialMachine) kg14.res.st kg15.res kg15
    (by simp [kg15.res, Oblig.holds])).1
  have h16 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg15.res.pc.eval initialMachine) kg15.res.st kg16.res kg16
    (by simp [kg16.res, Oblig.holds])).1
  have h17 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg16.res.pc.eval initialMachine) kg16.res.st kg17.res kg17
    (by simp [kg17.res, Oblig.holds])).1
  have h18 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg17.res.pc.eval initialMachine) kg17.res.st kg18.res kg18
    (by simp [kg18.res, Oblig.holds])).1
  have h19 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg18.res.pc.eval initialMachine) kg18.res.st kg19.res kg19
    (by simp [kg19.res, Oblig.holds])).1
  have h20 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg19.res.pc.eval initialMachine) kg19.res.st kg20.res kg20
    (by simp [kg20.res, Oblig.holds])).1
  have h21 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg20.res.pc.eval initialMachine) kg20.res.st kg21.res kg21
    (by simp [kg21.res, Oblig.holds])).1
  have h22 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg21.res.pc.eval initialMachine) kg21.res.st kg22.res kg22
    (by simp [kg22.res, Oblig.holds])).1
  have h23 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg22.res.pc.eval initialMachine) kg22.res.st kg23.res kg23
    (by simp [kg23.res, Oblig.holds])).1
  have h24 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg23.res.pc.eval initialMachine) kg23.res.st kg24.res kg24
    (by simp [kg24.res, Oblig.holds])).1
  have h25 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg24.res.pc.eval initialMachine) kg24.res.st kg25.res kg25
    (by simp [kg25.res, Oblig.holds])).1
  have h26 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg25.res.pc.eval initialMachine) kg25.res.st kg26.res kg26
    (by simp [kg26.res, Oblig.holds])).1
  have h27 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg26.res.pc.eval initialMachine) kg26.res.st kg27.res kg27
    (by simp [kg27.res, Oblig.holds])).1
  have h28 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg27.res.pc.eval initialMachine) kg27.res.st kg28.res kg28
    (by simp [kg28.res, Oblig.holds])).1
  have h29 := (pathRun_sound {} keygenDecoderImage keygenReturn s 256
    (kg28.res.pc.eval initialMachine) kg28.res.st kg29.res kg29
    (by simp [kg29.res, Oblig.holds])).1
  exact (h0.trans (h1.trans (h2.trans (h3.trans (h4.trans (h5.trans (h6.trans (h7.trans (h8.trans (h9.trans (h10.trans (h11.trans (h12.trans (h13.trans (h14.trans (h15.trans (h16.trans (h17.trans (h18.trans (h19.trans (h20.trans (h21.trans (h22.trans (h23.trans (h24.trans (h25.trans (h26.trans (h27.trans (h28.trans h29)))))))))))))))))))))))))))))

/-- Actual 7489 ordinary instructions of the appended keygen decoder.
The entry jump is an additional instruction integrated separately. -/
theorem keygen_steps_restored (s : MachineState) :
    Steps keygenDecoderImage (keygenInitial.toState s 0x1000#64)
      7489 7489 (keygenTarget.toState s keygenReturn) := by
  rw [← keygen_final_eq s]
  exact keygen_steps s

end ShrincsGolfCandidate.S2769.Machine.R19.Decoder
