# R36 — exact R35 isolation failure diagnosis

Official master is `d1b79d04f7030e280e96cb451761beb80041c663`, claim S2759/A23538/C551800, matching the accepting #760 receipt at `ad21d767d952f3516cf1c06f61d4930d0ef12820`. The 18 non-submission root entries are identical to pinned checker `3b7c5ade2989b2a9f1b0bac535b737f0c5760dc2`. Read live RULES.md and open PR comments; no lower verified open claim found. #787 claims A22109 but only has dispatch evidence. Do not treat pending claims as accepted.

R35 remains the selected candidate, S2759/A23532/C551800, score185153379308, six program bytes below verified #760. No signature change. Actual hosted reconstruction records 976 files and source SHA256 `6841ca4dfb0a3de4afaaee07ce4682f29f1edc56e2f7346629de7db2602b9d83`. No source changes in this run.

## Actual prior job

[Run 48564223962](https://github.com/syscoin/PVUGC/actions/runs/48564223962), job149214457928. Source reconstruction/policy, Go install, trusted setup and trusted cache all passed. Ubuntu kernel7.0.0-1020-azure, systemd259.9, Landlock present, about15.6GiB RAM. Trusted build completed 2712 jobs. Official verifier exited 1 with transient service start failure, not a demonstrated Lean error. [Artifact](https://github.com/syscoin/PVUGC/actions/runs/48564223962/artifacts/16415441226). No verified score.

## Implemented diagnostic retry

[CI commit 8a9cbc6a](https://github.com/syscoin/PVUGC/commit/8a9cbc6a7e373a510a2f1f39da0071abd09df8b3) is remote-head verified. The entire earlier workflow is byte-identical after removing exactly two inserted steps: restart the dedicated disposable judge user manager and exercise the stock isolation launcher against /usr/bin/true in a fresh empty project, then always capture judge service/user/kernel logs. The probe imports unchanged trusted linux_command, linux_preflight and tools_env, using the same one-CPU affinity and clean bus environment as actual verification. It must pass the actual stock linux_exec checks (namespace, private devices and IPC, read-only mounts, no network/signals). Candidate execution is not reached if the probe fails. No checker modification, no relaxed restrictions. The restart is a diagnostic attempt, not a proven root-cause fix. The original stock run.py command is retained exactly. Request blob `188ca83dc6afa1ccf1ee84358be0b506662ffc8d` unchanged; workflow blob `eae1602fb780a73e35ca2ed61b24097acf2a507d`.

[Retry run 48575103118](https://github.com/syscoin/PVUGC/actions/runs/48575103118) has started; see progress.json for actual steps at observation. The local shared compiler workspace is absent in this execution and no Lean/Lake/Yukon executable was located. No full certificate or final axiom audit. No upstream submission; normal authentication is still unresolved. No duplicate live expensive job. If the probe fails, inspect the new logs rather than repeatedly restarting without evidence; use a supported isolated host or normal hosted Yukon path when qualification permits.
