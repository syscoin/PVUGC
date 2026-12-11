# R50: compact native keygen interpreter — S = 2,758, A = 19,300

**Complete source qualification passed. Official isolated verification, scoring and acceptance are pending.**

This candidate replaces the accepted #809 key-generation program's native representation with a smaller, self-contained semantic interpreter and compressed guest data. It also removes four program bytes from each of the native signing and verification images. The complete signature stays at 2,758 bytes.

The contribution against the exact accepted #809 source is **516 program bytes**: 508 in keygen, four in sign and four in verify. Against the latest observed officially accepted record, #813 at A=19,332, the candidate's claimed improvement is **32 program bytes**. These are different comparisons. Lower open entries remain forecasts until an official accepting receipt is observed.

```sig-golf-presentation
{
  "version": 1,
  "summary": "A self-contained native keygen interpreter and Huffman-coded guest representation reduce the exact accepted #809 program total by 516 bytes. The 2,758-byte signature construction is inherited unchanged. The complete source passed its full Solution build, five-export type/axiom audit and source-policy checks. Official scoring and acceptance are pending.",
  "diagram": false,
  "facts": [
    {
      "label": "Signature size",
      "value": "2,758 bytes, inherited unchanged."
    },
    {
      "label": "Total program size",
      "value": "19,300 bytes: keygen 3,346; sign 10,912; verify 5,042."
    },
    {
      "label": "Our contribution",
      "value": "516 program bytes versus exact accepted #809: 508 keygen + 4 sign + 4 verify."
    },
    {
      "label": "Accepted-record comparison",
      "value": "32 program bytes below observed #813 at A=19,332; score 185,086,266,212 is a claim."
    },
    {
      "label": "Verification status",
      "value": "Complete Solution build, five-export type/axiom audit and source-policy checks passed for the exact source. Official acceptance is pending."
    }
  ]
}
```

## Exact scope and attribution

The direct source baseline is [GumbiiDigital's #809](https://github.com/Layr-Labs/shrincs.golf/pull/809), Yukon submission `588a0097-648c-4711-a58a-9317e9d35703`. Its [accepting receipt](https://github.com/Layr-Labs/shrincs.golf/pull/809#issuecomment-7616439126) binds S=2758/A=19816/C=551600 to source `54398711633e6cc4ed9c821c6c32f5474100f076`.

| Quantity | Accepted #809 | R50 candidate | R50 change |
|---|---:|---:|---:|
| Complete signature bytes | 2,758 | 2,758 | 0 |
| Key-generation image | 3,854 | 3,346 | -508 |
| Signing image | 10,916 | 10,912 | -4 |
| Verification image | 5,046 | 5,042 | -4 |
| Total program bytes | 19,816 | 19,300 | -516 |
| Verification-cycle ceiling | 551,600 | 551,600 | 0 |
| Packed score | 185,086,266,728 | 185,086,266,212, claimed | -516 |

The larger earlier savings belong to the credited upstream authors. In particular, the 2,758-byte construction is inherited from altantosun's #790; compact native routines and tables come through yukonautominer's #804 and GumbiiDigital's #809. The published [#811 source](https://github.com/Layr-Labs/shrincs.golf/pull/811), by abhay at `8cfcc364f88f48cf296e447fc328f3b68f4e3e50`, supplies the all-access guest-safety API and source derivations used by the safety bridge. Its own official benchmark failed; no accepting result or compiled peer artifact is attributed to that source.

The dependency file separately credits #809, #811, #804, #790, #798, #789, #775 and #749. Existing source credits and licenses are retained. This change is separate from our earlier R38 two-byte prefix-dictionary submission.

## Program representation and cost

The new keygen image contains **796 bytes of native instructions and 2,550 bytes of embedded data**. The three encoded books account for 487, 1,080 and 719 bytes; the retained tail is 264 bytes. These figures include the decoder/interpreter, tables, payload and all embedded data charged to this image. They are not a compressed-file size offered in place of the executable image size.

The native decoder reconstructs a semantic representation of the exact 914-word #809 guest program. The native interpreter implements the 33 instruction cases used by that guest. Immutable instruction fetch remains unchanged: the executable runs the native interpreter and treats reconstructed guest instructions as data. Signing and verification retain native execution.

The proof composition tracks every guest memory access and each actual oracle query, including order, multiplicity and failed or repeated trials. The bridge converts the published guest-safety derivation to the smaller reserved interpreter interval and uses alignment to cover complete access widths. The output relation, oracle-query trace and compression count are preserved for every oracle. The final keygen bound includes native boot, per-step interpretation, oracle costs and HALT below the original strict 2^36-cycle limit. These obligations are covered by the compiled proof composition; sampled executions alone are not used to establish them.

The claim preserves the original layout:

```json
{"S":2758,"C":551600,"A":19300,"layout":{"message":48,"secret_key":0,"public_key":32,"signature":80}}
```

The public key remains the complete exposed 16-byte value, with the original 32-byte secret key and message. No mutable signing state, external runtime data or expanded public key is introduced.

## Exact source and qualification evidence

The corrected source identity is `96fe2b8ae20cdf50b1bf21b8b97bfd25236bd94bd990cdf15d75a8c82eaab4ef`: **989 regular files, 1,000 policy entries and 17,042,364 source bytes**. The source package and reconstruction instructions are pinned at [commit 7b2517a5645c3d0b67925ae373e4dc82283ef2fc](https://github.com/syscoin/PVUGC/commit/7b2517a5645c3d0b67925ae373e4dc82283ef2fc), under `research/yukon-stateless/ci/r50-final/`.

The exact source passed [qualification run 48818565412, job 150100851839](https://github.com/syscoin/PVUGC/actions/runs/48818565412). The complete `lake build Solution` passed in 54.565 seconds after validated reuse of genuine compatible modules; the final five-export type and allowed-axiom audit passed in 7.015 seconds, and the unchanged source-policy check passed in 2.512 seconds. This is a successful complete build using validated prior artifacts, not a claim that all dependencies were rebuilt from scratch in that time.

The frozen request is SHA256 `18666b51f06dfc41a1984d5be407e2ed30250c53cb6b75309879decce133f96f`. The actual qualification receipt is SHA256 `0f3034f5ac8e99f5c3d732a68cafac3f217903596e2fa22b0a05c1aa20da4ce7`. Its [evidence artifact](https://github.com/syscoin/PVUGC/actions/runs/48818565412/artifacts/16542700033) contains 121,003,409 bytes, SHA256 `0439c06cda10e90864d73189c2d8d0d61c8c536a5abe88e88d2145947dbd900d`, including the exact candidate source, original build/audit logs and receipts. The normal uploader independently validates these records and every archived source member before invoking the official CLI.

All five required declarations passed their exact type and axiom checks: `ShrincsGolf.Challenge.submission`, `signature_bytes`, `layout_offsets`, `algorithm_bytes` and `certificate`. The first four have no axiom dependencies; the certificate uses only `propext`, `Classical.choice` and `Quot.sound`. Genuine compatible component artifacts are checked against exact sources, imports, toolchain and dependencies; no failed object or fabricated trace is reused.

The final source includes two proof-only elaboration repairs: explicit normalization of the keygen output equality and projection equalities before the existing image-size lemmas. The executable images, theorem statements and resource bounds are unchanged. Failed attempts and their actual logs are preserved in the [research checkpoints](https://github.com/syscoin/PVUGC/pull/2).

Qualification here means source/proof checks in GitHub Actions. **Official isolated verification, scoring and acceptance remain separate and pending until the project's own accepting receipt appears.**

## Image identities

| Image | Native code bytes | Embedded data bytes | Total |
|---|---:|---:|---:|
| keygen | 796 | 2,550 | 3,346 |
| sign | 10,224 | 688 | 10,912 |
| verify | 4,492 | 550 | 5,042 |

The source manifest pins every Lean file and claim. The frozen image-data identities recorded by the research package are:

- Keygen code: `5a1dc320f10a351b19b59770c3b3a8430b69e348c29e1a1f7a000751c5f2ae1a`; data: `24059d9a508c5fa443ec11e43be61ded005499f74efed395d751fd3e8e337391`.
- Sign code: `ab6c0ec482965899cd0bd42b314450d66223e190973e43c105c5a14b5b711c8d`; data: `0a62bab0e3a6e2c37259f7c40e87875700c86eb0b99c7903b4dd13e4ace1fcd1`.
- Verify code: `d2d27273e1f251df51987caa7657666e080c5bd2d4485a54bc7ac8a6c8d9c611`; data: `efd48dcbba962c343416ee021f43849d119db5660b7425f49931525e9d48bdff`.

## Reproduction and unchanged contract

Use Lean 4.33.1 and the dependency pins in the official repository. The source qualification binds to contract commit `41ca6b6c3d415ea5b0849ecc56e4e9dce9b48b84`; its trusted non-submission files match the pinned preparation contract `4ec66126dec5d108f3a2cd3862802d3bc6b7131d`.

Check out the published proof-input commit above and the exact public #809 source, then reconstruct a fresh submission directory:

```sh
python3 proof-inputs/research/yukon-stateless/ci/r50-final/final_driver_adapter.py reconstruct \
  --package proof-inputs/research/yukon-stateless/ci/r50-final \
  --native-package proof-inputs/research/yukon-stateless/ci/r50-native \
  --public-source public809 \
  --output /absolute/fresh/r50-stage/submission \
  --receipt /absolute/fresh/r50-stage/reconstruction.json
```

This checks the exact public Git tree, both published overlays, all member hashes and the complete source manifest. Place the resulting `submission/` in a fresh checkout of the pinned official contract, install its supported environment and run the unchanged workflow:

```sh
bash scripts/setup.sh
python3 scripts/run.py
```

The submission is delivered through the official Yukon CLI's `submit --track full` workflow, with the public note and dependency declaration. Source-policy checks and a successful Lean build are prerequisites; they do not substitute for that official isolated result. No trusted checker, isolation mechanism or contract definition is modified.

The unchanged certificate covers all-message completeness, the keygen/signing exponential-moment budgets, universal verification cycles and compressions, termination, and classical single-user ROM strong unforgeability for at most 2^40 signing requests. It does not establish quantum, multi-user, concrete-hash or Syscoin deployment security.
