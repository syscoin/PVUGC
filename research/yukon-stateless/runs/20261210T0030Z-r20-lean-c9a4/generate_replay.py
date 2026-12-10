#!/usr/bin/env python3
"""Replay the pinned image-dependent proof closure in a separate namespace.

No accepted source file is edited.  Generated files contain no proof holes.
The generation manifest is not a successful Lean verification claim.
"""
from pathlib import Path
import hashlib
import json
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCE = ROOT / "checkout" / "submission"
OUT = HERE / "replay"
COMMIT = "3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2"
OLD_MOD = "ShrincsGolfCandidate.Match.Machine."
NEW_MOD = "ShrincsGolfCandidate.R19.Replay."
OLD_NS = "ShrincsGolfCandidate.S2769.Machine"
NEW_NS = "ShrincsGolfCandidate.S2769.R19Replay.Machine"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"Expected exactly one replacement: {old[:120]!r}")
    return text.replace(old, new, 1)


def entry_tail(text, tag, stem, image, count):
    old = f"""theorem codeAt_{tag}_{stem} : CodeAt {image} {tag}_PC_{stem} CODE_{stem} := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : ({image}.code.drop 0).take {count} = CODE_{stem} := by decide +kernel
  exact h ▸ List.take_prefix {count} ({image}.code.drop 0)"""
    new = f"""set_option maxRecDepth 16000 in
/-- The unchanged entry-block tail; instruction zero is the R19 decoder jump. -/
theorem codeAt_{tag}_{stem} : CodeAt {image} 0x1004#64 (CODE_{stem}.drop 1) := by
  refine ⟨by decide, by decide, by decide +kernel, ?_⟩
  have h : ({image}.code.drop 1).take {count - 1} = CODE_{stem}.drop 1 := by decide +kernel
  exact h ▸ List.take_prefix {count - 1} ({image}.code.drop 1)"""
    return replace_once(text, old, new)


def keygen_top(text):
    # The ProgOkP/certificate wrappers below all_run are removed.  Their TopP
    # security closure is not needed to replay this execution continuation;
    # IfaceSign already imports BudGen and SearchUP for its ideal/search terms.
    text = replace_once(text, "import ShrincsGolfCandidate.Match.TopP\n", "")
    text = replace_once(text, "(h : k + len ≤ 36)", "(h : k + len ≤ 36 ∧ 0 < k)")
    text = replace_once(text,
        "(CodeAt.sub codeAt_KG_kg_start k len h)",
        "(ShrincsGolfCandidate.R19.ContinuationCode.piece codeAt_KG_kg_start k len h.2 h.1)")
    anchor = "shrincs_block k8 :="
    start = text.index(anchor)
    text = text[:start] + "shrincs_block k1 := symRun {} ((CODE_kg_start.drop 1).take 7) (PK 1) 40\n" + text[start:]
    anchor = "theorem rpc "
    start = text.index(anchor)
    extra = """/-- The original first instruction is `addi a5, sp, 0`. -/
def afterFirst (s : MachineState) : MachineState :=
  (s.setReg .x15 (s.getReg .x2)).setPC 0x1004#64

theorem k1_afterFirst (s : MachineState) :
    k1.res.toState (afterFirst s) = k0.res.toState s := by
  apply MachineState.ext' <;> try rfl
  funext r
  cases r <;> rfl

"""
    text = text[:start] + extra + text[start:]
    text = replace_once(text,
        "SimRun keygenImage (initialState submission69 .keygen sk) (keygenIdealS searchP sk) KG_STEPS",
        "SimRun keygenImage (afterFirst (initialState submission69 .keygen sk)) (keygenIdealS searchP sk) KG_STEPS")
    text = replace_once(text,
        "  have hs := blk k0 (by decide) s h1 trivial",
        "  have hs : Steps keygenImage (afterFirst s) 7 7 (k0.res.toState s) := by\n"
        "    simpa only [k1_afterFirst] using blk k1 (by decide) (afterFirst s) rfl trivial")
    # The endpoint now starts after the first original instruction.  Its full
    # entrypoint certificate must be reconstructed by the decoder integrator.
    text = text[:text.index("\ntheorem kg_limit :")]
    return text + f"\nend {NEW_NS}\n"


def sign_top_init(text):
    anchor = "shrincs_block t10 :="
    start = text.index(anchor)
    text = text[:start] + "shrincs_block t1 := symRun {} (mC 1 9) (mP 1) 60\n" + text[start:]
    anchor = "/-- A node without its 19 low bits"
    start = text.index(anchor)
    extra = """/-- The original first instruction is `lui a5, 4096`. -/
def afterFirst (s : MachineState) : MachineState :=
  (s.setReg .x15 0x1000000#64).setPC 0x1004#64

theorem t1_afterFirst (s : MachineState) :
    t1.res.toState (afterFirst s) = t0.res.toState s := by
  apply MachineState.ext' <;> try rfl
  funext r
  cases r <;> rfl

"""
    return text[:start] + extra + text[start:]


def sign_top(text):
    # Only the SimRun continuation remains; full TopP is imported by the final
    # certificate, not by the runtime continuation or its arithmetic bounds.
    text = replace_once(text, "import ShrincsGolfCandidate.Match.TopP\n", "")
    text = replace_once(text,
        "open ShrincsGolfCandidate.S2795 ShrincsGolfCandidate.S2769.Scheme ShrincsGolfCandidate.S2769.Bud ShrincsGolfCandidate.S2769.Top",
        "open ShrincsGolfCandidate.S2795 ShrincsGolfCandidate.S2769.Scheme ShrincsGolfCandidate.S2769.Bud")
    text = replace_once(text,
        "    SimRun signImage s (htTreeS searchP seed 3 0 none [] >>= fun t => match t.top with",
        "    SimRun signImage (afterFirst s) (htTreeS searchP seed 3 0 none [] >>= fun t => match t.top with")
    text = replace_once(text,
        "  have s1 : Steps signImage s 10 10 (t0.res.toState s) := m_steps 0 10 t0 (by decide) s hpc trivial",
        "  have s1 : Steps signImage (afterFirst s) 9 9 (t0.res.toState s) := by\n"
        "    simpa only [t1_afterFirst] using m_steps 1 9 t1 (by decide) (afterFirst s) rfl trivial")
    # Keep the original routine proof and replace only its obsolete start-state
    # endpoint.  Every call to the expensive loop remains the accepted proof.
    cut = text.index("/-- **The sign program**, for every hash. -/")
    text = text[:cut] + """/-- The whole signing continuation after its displaced first instruction. -/
theorem sign_after_first_sim (HT : HtTreeSpec3 signImage SG_PC_ht_tree)
    (P0 : Pre0Spec) (HS : HtSignSpec) (PK : PackSpec)
    (sk : SecretKey) (msg : Message) :
    SimRun signImage (SgTop.afterFirst (initialState submission69 .sign (sk, msg)))
      (signIdealS searchP (againU fullUP) sk msg)
      (SgTop.MAIN_STEPS (trCyc 3 + msCyc 3 + trBl 3) (SgTop.LOOP_STEPS M_FTS 0))
      (fun t o c => SgTop.Done t o ∧
        c.cycles ≤ SgTop.MAIN_CYC (130 * trBl 3 + (trCyc 3 + msCyc 3))
          (SgTop.LOOP_CYC M_FTS 0)) := by
  obtain ⟨hpc, h2, hsd, hpr, hms, hro, htb, hmt, hz⟩ := SgTop.sign_init sk msg
  exact SgTop.body_run HT PK (skSeedOf sk) (skPrfOf sk) msg _ _ _
    (fun t3 r0 => signLoopS searchP (againU fullUP) (skSeedOf sk) msg t3 r0 M_FTS 0 0 [] [])
    (fun t3 r0 x h => SgTop.loop_run P0 HS M_FTS 0 0 [] [] x
      (Nat.zero_add _) (by decide) h) hpc h2 hsd hpr hms hro htb hmt hz

""" + f"end {NEW_NS}\n"
    return text


def main():
    modules = {".".join(p.relative_to(SOURCE).with_suffix("").parts): p
               for p in SOURCE.rglob("*.lean")}
    imports = {n: re.findall(r"^import\s+([\w.]+)", p.read_text(), re.M)
               for n, p in modules.items()}
    seeds = {OLD_MOD + "ImgKeygen", OLD_MOD + "ImgSign"}
    closure = set(seeds)
    while True:
        expanded = closure | {n for n, deps in imports.items()
                              if any(d in closure for d in deps)}
        if expanded == closure:
            break
        closure = expanded
    closure = {n for n in closure if n.startswith(OLD_MOD)}
    mapping = {n: NEW_MOD + n.removeprefix(OLD_MOD) for n in closure}
    loader = (ROOT / "decoder" / "Loader.lean").read_text()
    arrays = [re.search(rf"^def {name} : List \(BitVec 32\) := .*", loader, re.M).group(0)
              for name in ("keygenLoader", "signLoader")]
    loader_out = OUT / "ShrincsGolfCandidate/R19/Replay/LoaderCode.lean"
    loader_out.parent.mkdir(parents=True, exist_ok=True)
    loader_out.write_text("import ShrincsGolf.Riscv\n\n" +
        f"namespace {NEW_NS}\n\n" + "\n\n".join(arrays) + f"\n\nend {NEW_NS}\n")
    manifest = []
    for name in sorted(closure):
        path = modules[name]
        original = path.read_text()
        text = original.replace(OLD_NS, NEW_NS)
        # Qualified references to unchanged shared predicates/helpers must keep
        # their original declaration namespace.  PathBits/PathSlots are not
        # image-dependent and are not part of this replay closure.
        text = text.replace(NEW_NS + ".CoefAt", OLD_NS + ".CoefAt")
        text = text.replace(NEW_NS + ".PathP", OLD_NS + ".PathP")
        for old, new in mapping.items():
            text = re.sub(rf"(?m)^import {re.escape(old)}$", f"import {new}", text)
        # Generic helper definitions remain in their accepted namespace.
        first_namespace = text.index("\nnamespace ")
        shared_open = f"\nopen {OLD_NS}\n"
        if re.search(rf"namespace {re.escape(NEW_NS)}\.Sr(?:\.|\s)", text):
            shared_open += f"open {OLD_NS}.Sr\n"
        text = text[:first_namespace] + shared_open + text[first_namespace:]
        short = name.removeprefix(OLD_MOD)
        if short == "ImgKeygen":
            text = "import ShrincsGolfCandidate.R19.ContinuationCode\nimport " + NEW_MOD + "LoaderCode\n" + text
            text = replace_once(text, "def keygenImage : Image := ⟨keygenCode, kroBytes⟩",
                "def keygenImage : Image := ⟨[0x35c0106f#32] ++ keygenCode.drop 1 ++ keygenLoader, kroBytes⟩")
            text = replace_once(text, "keygenImage.byteSize = 5724", "keygenImage.byteSize = 5872")
            text = entry_tail(text, "KG", "kg_start", "keygenImage", 36)
        elif short == "ImgSign":
            text = replace_once(text, "def signImage : Image := ⟨signCode, sroBytes⟩",
                "def signImage : Image := ⟨[0xb00306f#32] ++ signCode.drop 1 ++ signLoader, sroBytes⟩")
            text = replace_once(text, "signImage.byteSize = 18624", "signImage.byteSize = 18772")
            text = entry_tail(text, "SG", "sg_start", "signImage", 202)
        elif short == "KeygenTop":
            text = keygen_top(text)
        elif short == "SignTopEnv":
            text = replace_once(text, "(hin : i + n ≤ CODE_sg_start.length)",
                "(hin : i + n ≤ CODE_sg_start.length ∧ 0 < i)")
            text = replace_once(text, "(CodeAt.sub codeAt_SG_sg_start i n hin)",
                "(ShrincsGolfCandidate.R19.ContinuationCode.piece codeAt_SG_sg_start i n hin.2 hin.1)")
        elif short == "SignTopInit":
            text = sign_top_init(text)
        elif short == "SignTop":
            text = sign_top(text)
        elif short == "SignTopLoop":
            # DigestInMem is an unchanged shared predicate.  A method in the
            # replay namespace is not found by field notation on that old type.
            text = replace_once(text, "(dim_of (digMem_of dg2)).frame",
                NEW_NS + ".DigestInMem.frame (dim_of (digMem_of dg2))")
            text = replace_once(text, "d3.frame", NEW_NS + ".DigestInMem.frame d3")
            text = replace_once(text, "d5.frame", NEW_NS + ".DigestInMem.frame d5")
        elif short == "KeygenTopOk":
            text = replace_once(text,
                "open ShrincsGolfCandidate.S2769.Top ShrincsGolfCandidate.S2769.Bud",
                "open ShrincsGolfCandidate.S2769.Bud")
            text = replace_once(text, "/-! # `ProgOkP` for keygen -/",
                "/-! # The keygen continuation after its displaced first instruction -/")
            begin = text.index("/-- **The key generator is correct.")
            text = text[:begin] + """/-- All routine hypotheses discharged for the post-entry keygen run. -/
def keygen_after_first_run :=
  KeygenTopP.all_run (htTree_spec treeAt_KG Sr.TopE.ms_spec_keygen)

""" + f"end {NEW_NS}\n"
        elif short == "SignAll":
            text = replace_once(text, "open ShrincsGolfCandidate.S2769.Top\n", "")
            begin = text.index("theorem sign_all ")
            text = text[:begin] + """/-- All lower signing routines discharged; tree hypotheses remain explicit. -/
def sign_after_first_run (hT3 : HtTreeSpec3 signImage SG_PC_ht_tree)
    (_hMs : MsSpec3 signImage SG_PC_ms_search) (hT : HtS.TreeRSpec) :=
  sign_after_first_sim hT3
    (Pre0P.pre0_spec (FtsSignP.bgsSign_spec Sr.UO.msUF FtsOwn.buildOwner_spec))
    (htSign_spec hT) PackP.packSig

""" + f"end {NEW_NS}\n"
        # Stp is a shared old-Sr structure.  Lean resolves field notation in
        # the receiver type's namespace, so its replay-specific conversions
        # to the new Run predicate must be applied explicitly.
        if short == "SrUse":
            text, count = re.subn(r"\b([a-z][\w']*)\.toRun\b",
                lambda m: f"({NEW_NS}.Sr.Stp.toRun {m.group(1)})", text)
            if count != 15:
                raise ValueError(f"Expected 15 Stp.toRun uses in SrUse, found {count}")
        stp_r_counts = {"SrBatchY": 1, "SrBatchYl": 9, "SrBatchX": 14}
        if short in stp_r_counts:
            text, count = re.subn(r"\b(r(?:\d+|[A-Z])?)\.r\b",
                lambda m: f"({NEW_NS}.Sr.Stp.r {m.group(1)})", text)
            if count != stp_r_counts[short]:
                raise ValueError(f"Unexpected Stp.r use count in {short}: {count}")
        for tag, stem in (("KG", "kg_start"), ("SG", "sg_start")):
            text = re.sub(rf"CodeAt\.fetch_at codeAt_{tag}_{stem} (\d+)",
                rf"ShrincsGolfCandidate.R19.ContinuationCode.fetch_at codeAt_{tag}_{stem} \1 (by decide)", text)
        # These three methods extend unchanged S2795 frame predicates.  Give
        # replay's methods unique names so importing accepted PackBase as well
        # can never introduce duplicate declarations.
        text = text.replace(".pcComp", ".pcCompR19").replace(".pcWeaken", ".pcWeakenR19")
        header = (f"/- Replayed from {COMMIT}, {path.relative_to(SOURCE)}.\n"
                  "Generated by generate_replay.py; accepted sources are unchanged.\n"
                  "Only a successful Lean build establishes any generated theorem. -/\n")
        target = OUT / Path(*mapping[name].split("."))
        target = target.with_suffix(".lean")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(header + text)
        manifest.append({"source": str(path.relative_to(SOURCE)), "source_sha256": hashlib.sha256(original.encode()).hexdigest(),
                         "output": str(target.relative_to(OUT)), "output_sha256": hashlib.sha256((header+text).encode()).hexdigest()})
    (OUT / "manifest.json").write_text(json.dumps({"source_commit": COMMIT,
        "module_count": len(manifest), "modules": manifest}, indent=2) + "\n")
    print(f"Generated {len(manifest)} replay modules in {OUT}")


if __name__ == "__main__":
    main()
