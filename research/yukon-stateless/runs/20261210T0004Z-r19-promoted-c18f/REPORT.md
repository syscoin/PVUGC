# R19 — promoted 2,760-byte baseline, sparse image loader

## Live record and provenance

Promoted master `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`, [PR #721 official receipt](https://github.com/Layr-Labs/shrincs.golf/pull/721#issuecomment-7569867635), 2760 signature bytes, 31804 program bytes, C=552000, score 185220496444, verified=true. Contract `1785b8a1da698f29da26d57e739bf09e8d9227c8`. At final check master remained the same. Open #727, #729, #732, #734, #736 and #737 had no official score receipts; #736 claims a smaller A=23657 at S=2760 but is not verified. The old 2761-byte candidates are now obsolete.

Read RULES.md, README.md and Parameters.lean on the promoted source. The competition contract constants are unchanged. The pinned contract and promoted revision have matching Git blob IDs for lean-toolchain (a8afa7d1b02d96f0671eba854a8dc4b416beb473, leanprover/lean4:v4.33.1), lake-manifest.json (d2e9a684769236af556b0e9d5a531da5c7f26786), Parameters.lean (ec57e1684d81fe2cff2bffc4921e2c4063132110), and verifier/Challenge.lean.in (5713f4a206a57a48af216bd641abfab87f152c02). Do not infer full verification from these selected equal blobs.

## Experiment

The promoted source contains raw data arrays in Match/Machine/ImgKeygen.lean, ImgSign.lean and Img.lean. Unlike the former leader's compressed startup, these offer a straightforward sparse encoding. Preserve the upstream scheme, authorship and license. One mask per eight original bytes indicates which nonzero bytes are serialized in order. Decode at startup into a separate scratch interval starting at 0x100000; copy back to the original aligned top-of-memory interval, clearing scratch word by word. Restore the old stack pointer, all temporary registers and the displaced first instruction, then jump to PC 0x1004. The branch at PC 0x1000 points to the appended 37-instruction decoder. No hash calls are added. The verify image remains unchanged. A direct in-place forward decode would overrun unread bytes (keygen one byte, sign up to nine under this format), so it was rejected.

| image | original image B | raw data B | encoded B | appended code B | candidate image B | savings B | extra startup cycles |
|---|---:|---:|---:|---:|---:|---:|---:|
| keygen | 5724 | 768 | 280 | 148 | 5384 | 340 | 7489 |
| sign | 18624 | 6160 | 2407 | 148 | 15019 | 3605 | 60271 |
| verify | 7456 | unchanged | unchanged | 0 | 7456 | 0 | 0 |

S=2760, A=27859, projected score 185220492499, improvement 3945 program bytes (~12.4% of original A). This is a **tiebreak-only unverified candidate**, not a signature-size improvement. Image sizes use the accepted source's original byteSize theorems and exact new array lengths; no Lean evaluation of modified images has been performed.

## Executed evidence

The deterministic JS experiment was executed with the exact pinned source arrays fetched through GitHub. It independently decodes the emitted RV64 instruction words and checks each aligned access, exit PC, all 32 registers, and every one of the 16,777,216 memory bytes against the original state immediately after instruction zero. The fixed 80-byte test pattern is (73*i+19) mod 256. Both loaders pass. They consume every encoded byte and leave scratch zero. No input memory was read or changed by these loader traces. This is an isolated startup equivalence test, not a complete run, oracle simulation, Lean certificate, or security proof.

Reproduce with `node experiment.mjs /path/to/pinned-shrincs.golf-checkout` (Node 22 supported). `Loader.wip.lean` preserves the emitted image definitions as a research overlay; `claim.wip.json` is its projected claim, not a ready submission. No changes to trusted checker.

## Formal obligations and environment

1. Prove mask decoder and scratch-copy trace with actual `Riscv.execute` / upstream `Steps`, for every initial input. Prove restored memory and registers at PC 0x1004 (including untouched input and zero scratch) and exact added cycles, no hash calls.
2. Transfer every old remaining execution to the extended image using a reachable-PC trace restriction: old post-entry executions must fetch only unchanged original code, not 0x1000 and not appended code. A mere equality of one post-entry state is insufficient because the images differ. Establish this via the existing symbolic blocks and control-flow specs; preserve terminal behavior.
3. Extend `KeygenTopP.all_run`, `keygen_sim`, `SgTop.body_run`, `sign_sim` or prove a general execution transport lemma. Check strengthened `kg_limit` and `sg_sum` with extra 7489/60271 cycles and instruction fuel respectively. Actual numerical remaining termination margin is not established. No change to hash compressions or oracle sequence on the tested prefix; full trace transport is still necessary to inherit SUF and budgets. Re-establish `ProgOkP` for keygen/sign, verify image equality, admission and `algorithm_bytes`, then use `certificateP` to build the actual certificate. No added axioms or modified checker.
4. Run pinned supported host setup and official checker (`bash scripts/setup.sh; python3 scripts/run.py`), save actual output and score.json. Recheck latest record before submitting via documented Yukon full track.

Local command -v found Go, Node and Python, but no lean, lake, elan, yukon. `systemctl --user show-environment` fails: Failed to connect to user scope bus via local transport: No such file or directory. `git ls-remote https://github.com/Layr-Labs/shrincs.golf.git HEAD` fails: Could not resolve host: github.com. Installed-repository search for shrincs.golf returned no repositories, and connector exposes no workflow dispatch or fork creation. No official verification attempted in an unsupported environment; no upstream submission made. This is still a useful candidate to develop, but pending lower-A competitors could supersede it.

Next: evaluate the exact old sign termination bound with loader surcharge, prove trace transport, and use the supported checker. If new 2760 leader is promoted, compare its compression grammar with this mask loader before porting. Do not claim this run broke the verified record.
