#!/usr/bin/env python3
"""Reject incomplete final-input templates before any cache restore or download."""
from pathlib import Path
import argparse, json
from fetch_final_inputs import load_ready, sha

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument('--package', type=Path, required=True)
ap.add_argument('--native-package', type=Path, required=True)
a = ap.parse_args()
request, inputs = load_ready(a.package.resolve(), a.native_package.resolve())
print(json.dumps(dict(status='EXACT_FINAL_REQUEST_READY_FOR_INPUT_VALIDATION',
    request_sha256=sha(a.package / 'FINAL-REQUEST.json'),
    candidate_source_tree_sha256=request['candidate_source_tree_sha256'],
    required_common_modules=774, required_native_modules=107,
    compiler_started=False, full_certificate=False)))
