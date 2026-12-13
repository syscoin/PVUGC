# Reproduce the R50 pure compression screen

Run from the repository root:

```sh
python3 research/yukon-stateless/runs/20261211T0426Z-r50-continuous-6f3d/followon-screen-20261211T1105Z/register_predictors.py
```

Only Python's standard library is required. `semantic_vm.py` in the parent run directory supplies the pure semantic-field and canonical-Huffman functions used by the unchanged screen script. `public809-keygen-words.json` contains the914 original instruction words independently extracted from accepted #809 at `54398711633e6cc4ed9c821c6c32f5474100f076`. Its four exact public source-file paths, SHA256 hashes, Git blob IDs and URLs are recorded in that input file. The extraction reproduced the original3656-byte code plus198-byte data keygen image; only the public code words are distributed here.

The screen's script, result and report are preserved byte-for-byte from the completed R50 experiment. The original report's workspace-relative command describes its original execution location; the command above is the corresponding public-repository layout. The companion reproduction actually exited0 and reproduced the exact RESULTS SHA256 `874edd6e1a7ffc58fb72758af894755e082746980023fb02b46906ad34b337f3` for all25 variants. This validation does not start a new optimization search.

The folder suffix1105 is a unique run tag, not an observation timestamp. The numerical experiment was completed before the actual10:58:51UTC root observation on2026-12-11. The reproduction receipt records its own actual execution timestamp.

The codec functions are R50 research code. The guest instruction words are unchanged public source-derived data from GumbiiDigital's accepted #809 and its credited upstream contributors. Exact upstream LICENSE and THIRD_PARTY_NOTICES.md copies from the pinned source are included in this run directory. Existing source headers and attribution are retained.

No native interpreter implementation, private VM2 runtime, candidate binary, source proof cache, credential or private recovery pointer is included. The91-byte optimistic gross result excludes every new runtime, state, table and padding cost; it does not establish a new A claim, formal certificate or official acceptance.
