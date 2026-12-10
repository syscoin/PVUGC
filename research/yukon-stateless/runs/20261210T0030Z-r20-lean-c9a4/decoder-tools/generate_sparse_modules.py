"""Materialize small actual-machine trace obligations from candidate seeds."""
from pathlib import Path
import json

root = Path(__file__).resolve().parent
chunks = json.loads((root / "sign-local-seeds.json").read_text())["chunks"]
namespace = "ShrincsGolfCandidate.S2769.Machine.R19.Decoder"


def word(value):
    return f"0x{value:x}#64"


def registers(values):
    result = f"literalRegs {word(values[2])}"
    for register, value in enumerate(values):
        if register not in (0, 2) and value:
            result = f"({result}).set .x{register} (.c {word(value)})"
    return result


def header(previous):
    return f'''import {previous}

namespace {namespace}
open ShrincsGolf ShrincsGolf.Riscv RiscvZkvm.Rv64
open ShrincsGolfCandidate.M167_2832.Machine.Rv
set_option maxRecDepth 200000
set_option maxHeartbeats 0

'''


for group in range(1, 16):
    lo = 1 if group == 1 else (group - 1) * 32
    hi = min(group * 32 - 1, 470)
    source = header(f"SparseSign{group-1:02d}")
    for i in range(lo, hi + 1):
        chunk = chunks[i]
        pairs = ", ".join(f"({word(a)}, {word(v)})" for a, v in chunk["initial_words"])
        source += f'''def localInputWords{i} : List (Word × Word) := [{pairs}]
def localInput{i} : SymState :=
  ⟨{registers(chunk['start_regs'])}, literalMem localInputWords{i}, []⟩

shrincs_block signLocal{i} :=
  pathRun {{}} signDecoderImage signReturn 128 {word(chunk['start_pc'])} localInput{i}

def sgGlobalWords{i} : List (Word × Word) :=
  literalWords signLocal{i}.res.st.mem ++ sgGlobalWords{i-1}
def sgGlobal{i} : SymState :=
  {{ signLocal{i}.res.st with mem := literalMem sgGlobalWords{i} }}

theorem local_agrees{i} :
    ShrincsGolfCandidate.R19.FiniteMemory.agreesWith localInputWords{i} sgGlobalWords{i-1} = true := by decide +kernel

theorem sparse_step{i} (s : MachineState) :
    Steps signDecoderImage (sgGlobal{i-1}.toState s {word(chunk['start_pc'])})
      {chunk['steps']} {chunk['steps']} (sgGlobal{i}.toState s {word(chunk['end_pc'])}) := by
  exact sparse_path_steps signDecoderImage signReturn {word(chunk['start_pc'])} {word(chunk['end_pc'])} 128
    localInput{i} sgGlobal{i-1} signLocal{i}.res localInputWords{i} sgGlobalWords{i-1}
    (literalWords signLocal{i}.res.st.mem) signLocal{i} rfl rfl rfl rfl rfl rfl
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    (by intro r; cases r <;> exact ⟨_, rfl⟩)
    local_agrees{i} s

'''
    total = min((hi+1)*128, 60271)
    source += f'''theorem sign_sparse_steps_{hi} (s : MachineState) :
    Steps signDecoderImage (signInitial.toState s 0x1000#64)
      {total} {total} (sgGlobal{hi}.toState s {word(chunks[hi]['end_pc'])}) := by
  have previous := sign_sparse_steps_{lo-1} s
'''
    for i in range(lo, hi + 1):
        source += f"  have h{i} := sparse_step{i} s\n"
    source += "  exact (previous.trans " + "".join(f"(h{i}.trans " for i in range(lo, hi)) + f"h{hi}" + ")"*(hi-lo) + ")\n\n"
    source += f"end {namespace}\n"
    (root / f"SparseSign{group:02d}.lean").write_text(source)

print("Generated 15 bounded sign modules; kernel compilation remains required.")
