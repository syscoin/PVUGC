#!/usr/bin/env python3
"""Render the reviewed, disjoint native107 workflow. No dispatch or network."""
from pathlib import Path

P=Path(__file__).resolve().parent
top='''name: Prebuild Yukon derivative native proof components

on:
  push:
    branches:
      - ci/yukon-r42-verify-20261210
    paths:
      - .github/workflows/yukon-native-components.yml
      - research/yukon-stateless/ci/r50-native/**
  workflow_dispatch:

permissions:
  contents: read
  actions: read

concurrency:
  group: yukon-native809-guestv4-${{ github.ref }}
  cancel-in-progress: false

jobs:
  native:
    runs-on: ubuntu-26.04
    timeout-minutes: 360
    env:
      PACKAGE: ${{ github.workspace }}/research-checkout/research/yukon-stateless/ci/r50-native
      COMMON_PACKAGE: ${{ github.workspace }}/research-checkout/research/yukon-stateless/ci/r50-common
      EVIDENCE: ${{ github.workspace }}/native-evidence
      PROJECT: /srv/sig-benchmark
    steps:
      - name: Check out the reviewed native component instructions
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          ref: ${{ github.sha }}
          path: research-checkout
          persist-credentials: false
      - name: Check out the unchanged trusted contract
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          repository: Layr-Labs/shrincs.golf
          ref: 4ec66126dec5d108f3a2cd3862802d3bc6b7131d
          path: contract
          persist-credentials: false
      - name: Check out the exact public809 source
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          repository: Layr-Labs/shrincs.golf
          ref: 54398711633e6cc4ed9c821c6c32f5474100f076
          path: public-source
          persist-credentials: false
      - name: Restore previously saved trusted dependencies
        uses: actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830
        with:
          path: .cache/trusted.tar.zst
          key: yukon-trusted-ubuntu26-x64-3b7c5ade-lean4331-v1
          fail-on-cache-miss: true
      - name: Prepare the existing trusted cache
        shell: bash
        run: |
          set -euo pipefail
          mkdir -p "$EVIDENCE"
          uname -a > "$EVIDENCE/host.txt"
          free -m >> "$EVIDENCE/host.txt"
          df -h / >> "$EVIDENCE/host.txt"
          test -f .cache/trusted.tar.zst
          sudo apt-get update -qq
          sudo apt-get install -y --no-install-recommends zstd python3-zstandard
          sudo cp -a contract "$PROJECT"
          sudo tar --zstd -xf .cache/trusted.tar.zst -C /srv
          sudo chown -R "$(id -u):$(id -g)" /srv/sig "$PROJECT"
          cp "$GITHUB_WORKSPACE/research-checkout/.github/workflows/yukon-public-common.yml" "$COMMON_PACKAGE/yukon-public-common.yml"
          printf '%s  %s\\n' '8d9dd3717b85faf0f13bdf83eab92cc45160a7c6aab78dae8435f20ea899da75' "$COMMON_PACKAGE/yukon-public-common.yml" | sha256sum --check --status
          python3 -m py_compile "$PACKAGE/run_native_proofs.py" "$PACKAGE/fetch_common_inputs.py"
          test "$(git -C "$PROJECT" rev-parse HEAD)" = 4ec66126dec5d108f3a2cd3862802d3bc6b7131d
          git -C "$PROJECT" diff --exit-code HEAD
      - name: Fetch exact public checkpoint01 in a separate trusted metadata step
        shell: bash
        env:
          GH_READ_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          python3 "$PACKAGE/fetch_common_inputs.py" --phase initial \
            --package "$PACKAGE" --evidence "$EVIDENCE" --timeout-seconds 900
      - name: Validate derivative source and all312 authentic seed modules
        id: prepare
        shell: bash
        run: |
          set -euo pipefail
          python3 "$PACKAGE/run_native_proofs.py" prepare \
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \
            --project "$PROJECT" --evidence "$EVIDENCE" \
            --public-source "$GITHUB_WORKSPACE/public-source"
'''

def checkpoint(phase,i,gate):
    label=f'{phase}-{i:02d}';tag=label.replace('-','_')
    return f'''      - name: Build native {label}
        if: ${{{{ always() && steps.{gate}.outcome == 'success' }}}}
        continue-on-error: true
        shell: bash
        run: |
          python3 "$PACKAGE/run_native_proofs.py" batch --phase {phase} \\
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \\
            --project "$PROJECT" --evidence "$EVIDENCE"
      - name: Freeze genuine native {label} outputs
        id: freeze_{tag}
        if: ${{{{ always() && steps.{gate}.outcome == 'success' }}}}
        shell: bash
        run: |
          python3 "$PACKAGE/run_native_proofs.py" export --batch-id {label} \\
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \\
            --project "$PROJECT" --evidence "$EVIDENCE"
      - name: Preserve native {label}
        id: upload_{tag}
        if: ${{{{ always() && steps.freeze_{tag}.outputs.has_modules == 'true' }}}}
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: native-proof-{label}-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}
          path: native-evidence/checkpoint-{label}
          compression-level: 0
          retention-days: 14
          include-hidden-files: true
          if-no-files-found: error
      - name: Acknowledge preserved native {label}
        if: ${{{{ always() && steps.upload_{tag}.outcome == 'success' }}}}
        shell: bash
        run: |
          python3 "$PACKAGE/run_native_proofs.py" acknowledge --batch-id {label} \\
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \\
            --project "$PROJECT" --evidence "$EVIDENCE"
'''

middle='''      - name: Require all62 phase1 targets to have passed
        id: phase1_done
        if: ${{ always() && steps.prepare.outcome == 'success' }}
        shell: bash
        run: |
          python3 "$PACKAGE/run_native_proofs.py" phase1-done \
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \
            --project "$PROJECT" --evidence "$EVIDENCE"
      - name: Fetch six completed common unlockers in a separate trusted metadata step
        id: fetch_unlockers
        if: ${{ always() && steps.phase1_done.outcome == 'success' }}
        shell: bash
        env:
          GH_READ_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          python3 "$PACKAGE/fetch_common_inputs.py" --phase unlockers \
            --package "$PACKAGE" --evidence "$EVIDENCE" --timeout-seconds 7200
      - name: Validate and import six genuine common unlockers without rebuilding them
        id: unlockers
        if: ${{ always() && steps.fetch_unlockers.outcome == 'success' }}
        shell: bash
        run: |
          python3 "$PACKAGE/run_native_proofs.py" unlockers \
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \
            --project "$PROJECT" --evidence "$EVIDENCE"
'''

bottom='''      - name: Require all107 native targets and the final normal-Lake gate
        if: ${{ always() && steps.unlockers.outcome == 'success' }}
        shell: bash
        run: |
          python3 "$PACKAGE/run_native_proofs.py" finalize \
            --package "$PACKAGE" --common-package "$COMMON_PACKAGE" \
            --project "$PROJECT" --evidence "$EVIDENCE"
      - name: Preserve bounded native preparation and build evidence
        if: ${{ always() }}
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: native-proof-run-evidence-${{ github.run_id }}-${{ github.run_attempt }}
          path: |
            native-evidence/host.txt
            native-evidence/*.json
            native-evidence/*.log
          compression-level: 0
          retention-days: 14
          if-no-files-found: warn
'''

if __name__=='__main__':
    text=top+''.join(checkpoint('phase1',i,'prepare') for i in range(1,13))+middle
    text+=''.join(checkpoint('phase2',i,'unlockers') for i in range(1,13))+bottom
    (P/'yukon-native-components.yml').write_text(text)
    print('Rendered native workflow; no dispatch or publication performed.')
