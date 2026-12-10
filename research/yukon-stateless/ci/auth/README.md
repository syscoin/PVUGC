# Yukon authentication check

This workflow verifies that an existing Yukon API key authenticates the account `sidhujag` at `https://api.yukon.org`. It runs the official CLI's `whoami --json` command. It performs no candidate build or submission and makes no proof or leaderboard claim.

## Configuration and execution

Use the repository Actions secret **`YUKON_API_TOKEN`** in `syscoin/PVUGC` for an existing Yukon API key. The credential is supplied through GitHub's protected secret settings; it is never included in repository files. Repository-secret storage persists until removed. This workflow does not save credentials to application configuration, caches, or artifacts.

The workflow lives at `.github/workflows/yukon-auth-check.yml` on `ci/yukon-auth-20261210`. The first branch push triggers the account check. If the secret is missing, provisioning completes and the account-check step fails with an explicit message. After configuring the secret, re-run that job. The optional manual trigger does not change the default branch; GitHub's manual-run UI depends on where the workflow is registered.

A successful run verifies account authentication only. Complete candidate proofs, allowed-axiom auditing, source-policy checks and a live record comparison are still prerequisites for any competition submission.

## Exact executable pins

| Component | Official source | SHA-256 checked before execution |
|---|---|---|
| Bun 1.4.5 Linux x64 executable, extracted from the release ZIP | `https://github.com/oven-sh/bun/releases/download/bun-v1.4.5/bun-linux-x64.zip` | `f05d28a3862f4b84395c7fa32480b835dd47482e80b7e7a49a115227f0c06083` |
| Reviewed Yukon CLI JavaScript | `https://api.yukon.org/cli/yukon.js` | `2c4ba4af3ddcbd00d20b90a2ae0c04d8f8f21a262ee9d47eca8c4f1e6e9d40f2` |

The Bun hash is for the extracted executable, not the ZIP. Both hashes match the locally reviewed files. The mutable official CLI URL must still return this exact version: a changed download fails the check instead of executing unreviewed code.

## Credential handling and isolation

The Ubuntu 24.04 job has a ten-minute limit, read-only repository permission, and no checkout or third-party actions. Downloads happen before the secret is injected. A mode-700 temporary application directory and empty Bun configuration prevent unintended local configuration loading. The official CLI disables telemetry and trace collection before the credential-bearing step.

Only the account-check step receives `YUKON_API_TOKEN`. It contacts the official Yukon API directly through the official CLI's environment-token mode; it does not use device login or a Supabase token exchange. The CLI's JSON and stderr are captured in temporary private files because `whoami` may include the key's public prefix. Validation requires the exact expected username, environment-auth method, token variable, and API URL. Public output contains only those approved constant fields. The environment token is unset before parsing, and temporary configuration is checked for unexpected saved credentials.

An `always()` cleanup step removes the temporary directory. No files are cached or uploaded. The workflow has a branch/path-specific push trigger and a distinct concurrency group. The existing expensive R25 verifier is restricted to the separate branch `ci/yukon-r25-verify-20261210`, so this branch does not start or cancel it. The intended research base `08090d638e40bf73ef577912071df7f5d28ca527` has no `.github/workflows` directory.

Local syntax and structural validation are recorded in `local-validation.json`; they do not constitute a GitHub Actions run or a successful authentication.
