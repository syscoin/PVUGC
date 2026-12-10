"""Generate bounded final-memory checks; every Boolean check is kernel proved."""
from pathlib import Path

root = Path(__file__).resolve().parent
namespace = "ShrincsGolfCandidate.S2769.Machine.R19.Decoder"
opening = f'''namespace {namespace}
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
open ShrincsGolfCandidate.R19
set_option maxRecDepth 200000
set_option maxHeartbeats 0

'''

for group in range(16):
    lo = 0 if group == 0 else (1 if group == 1 else (group-1)*32)
    hi = 0 if group == 0 else min(group*32-1,470)
    source = f"import SparseSign{group:02d}\n"
    source += "import LocalCoverage\n" if group == 0 else f"import SignCoverage{group-1:02d}\n"
    if group >= 5:
        source += "import SignCoverageRange\n"
    source += "\n" + opening
    if group == 0:
        source += '''theorem sign_initial_keys :
    signInitialWords.map Prod.fst = signTargetWords.map Prod.fst := by decide +kernel

theorem sign_initial_covered :
    FiniteMemory.keysCovered signInitialWords signTargetWords = true :=
  FiniteMemory.keysCovered_of_keys_eq sign_initial_keys

'''
    for i in range(lo,hi+1):
        previous = "sign_initial_covered" if i == 0 else f"sign_global_covered{i-1}"
        local_proof = "by decide +kernel" if group < 5 else "\n  sign_keys_covered_of_footprint _ (by decide +kernel)"
        source += f'''theorem sign_local_covered{i} :
    FiniteMemory.keysCovered (literalWords signLocal{i}.res.st.mem) signTargetWords = true := {local_proof}

theorem sign_global_covered{i} :
    FiniteMemory.keysCovered sgGlobalWords{i} signTargetWords = true :=
  FiniteMemory.keysCovered_append_true sign_local_covered{i} {previous}

'''
    source += f"end {namespace}\n"
    (root/f"SignCoverage{group:02d}.lean").write_text(source)

source = "import SignCoverage15\n\n" + opening
source += '''theorem agrees_append {xs ys global : List (Word × Word)}
    (hx : FiniteMemory.agreesWith xs global = true)
    (hy : FiniteMemory.agreesWith ys global = true) :
    FiniteMemory.agreesWith (xs ++ ys) global = true := by
  change (xs ++ ys).all _ = true
  rw [List.all_append]
  change FiniteMemory.agreesWith xs global && FiniteMemory.agreesWith ys global = true
  rw [hx, hy]
  rfl

'''
for i in range(97):
    source += f'''def signTargetBlock{i} : List (Word × Word) := (signTargetWords.drop {16*i}).take 16
theorem signTargetBlock{i}_checked :
    FiniteMemory.agreesWith signTargetBlock{i} sgGlobalWords470 = true := by decide +kernel

'''
source += "def signTargetJoined : List (Word × Word) :=\n  " + " ++ ".join(f"signTargetBlock{i}" for i in range(97)) + "\n\n"
source += '''theorem signTargetJoined_eq : signTargetJoined = signTargetWords := by decide +kernel

theorem sign_final_values :
    FiniteMemory.agreesWith signTargetWords sgGlobalWords470 = true := by
  rw [← signTargetJoined_eq]
  exact '''
source += "".join(f"(agrees_append signTargetBlock{i}_checked " for i in range(96)) + "signTargetBlock96_checked" + ")"*96 + "\n\n"
source += '''theorem sign_final_eq (s : MachineState) :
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
'''
(root/"SignTrace.lean").write_text(source)
print("Generated coverage and final restoration obligations; compilation remains required.")
