# Semantic validation record — 2026-12-21

## Initial attempt: preflight blocked; no validation run

This record captures only the read-only evidence gathered before any authorized validation. It is not a test report and does not claim a pass or test failure.

- Local repository HEAD observed: `91c0250` (short hash). The working tree was dirty, including ongoing backend security-audit edits and the untracked `backend/internal/securityaudit/jailbreak_semantic_test.go`; therefore this HEAD is **not** the tested content hash or a verified snapshot.
- Remote target: SSH alias `dsh-win` (`100.78.167.75`), repository path `C:\Users\fengchenchen\sub2api`.
- Read-only SSH probe attempted at approximately `2026-12-21 01:55:37 +08:00`, with `ConnectTimeout=8`, one connection attempt, and batch mode. Command form:

  ```text
  ssh -o BatchMode=yes -o ConnectTimeout=8 -o ConnectionAttempts=1 -o ServerAliveInterval=3 -o ServerAliveCountMax=1 dsh-win 'powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command <read-only tool/version probe>'
  ```

- Observed result: `Connection to 100.78.167.75 port 22 timed out`; SSH exit code `255`. No remote PowerShell command ran. The command output was returned inline; no separate raw-log file was saved, so no raw-log path is claimed.
- Remote facts **not obtained**: remote HEAD/content hash, branch/status, Go/Node/pnpm availability, prior task reports, gateway process/version, Ollama status, available memory/CPU count, and whether a Windows Job Object hard limit can be applied.
- Local script inspection established only expected historical paths and commands, not historical execution or completion. In particular, `fullcheck.ps1` / `full_check.ps1` and `eval_laptop.ps1` logs, `.done` markers, timestamps, and exit fields were not read from the remote host. Historical fullcheck/eval results remain **unverified**.
- Current semantic tests and frontend builds: **not run** (neither pass nor failure). No synchronization, build, test, service start, install, or remote file/config change was performed in this read-only verification.
- Requested resource budget for any later authorized run: maximum 2 logical CPUs and 3 GiB for the Windows Job Object process tree; run Go serially with `GOMAXPROCS=2` and `-p=1`. These limits have **not** been verified or applied. `GOMEMLIMIT` / `NODE_OPTIONS` alone are not evidence of a hard process-tree limit. A later preflight must verify sufficient available memory and a working Job Object enforcement mechanism before any run; otherwise mark it not run.

## Evidence boundary

No remote test result, remote file hash, actual tested snapshot, resource enforcement, or test exit code is available from this attempt. Append later authorized evidence as a new dated section; do not rewrite this historical record.

## Recovery and submission checkpoint — 2026-12-21 03:23 +08:00

- A new bounded connectivity probe returned `SSH_READY`, SSH exit `0`, at approximately 03:12. Command: `timeout 20s ssh -o BatchMode=yes -o ConnectTimeout=8 -o ConnectionAttempts=1 -o ServerAliveInterval=3 -o ServerAliveCountMax=1 dsh-win 'echo SSH_READY'`.
- Read-only notebook preflight sampled at `2026-12-21T03:15:15+08:00`: Windows host with 8 logical CPUs; available physical memory 9,642,659,840 bytes, total 16,844,541,952 bytes; C: free 96,122,941,440 bytes. These are a momentary preflight, not measured test resource use.
- Existing notebook checkout HEAD: `be301233bfbb62a17c5f663427fcfccbe0eec59f`, branch `feat/jailbreak-guard`, with pre-existing dirty source and untracked data. It must not be overwritten. Validation uses a new isolated source directory.
- Ollama was present and no sub2api/gateway process was found during this sample; no service was started, stopped or deployed. Historical fullcheck/eval results are still unverified.
- Follow-up tool discovery: Node `v26.4.0`, pnpm `12.26.0`; Go module cache exists. GCC was not found, so Windows `-race` prerequisites are not established. Frontend dependency reuse is still being checked.
- The 2-logical-CPU/3-GiB process-tree Job Object launcher is being prepared and has **not yet been accepted as verified**. No real tests/builds have run in this recovery attempt. A child must be created suspended, assigned to the limited job successfully, limits verified, and only then resumed; failure must prevent launch.
- Local lightweight checks: `git diff --check` exit `0`; Python `ast.parse` of `tools/jailbreak-semantic/export_model.py` succeeded. These are static checks, not Go/Vue compilation or functional tests. Independent read-only review was performed; findings about unreachable consensus thresholds and observation metadata were addressed in source but await execution.
- The user explicitly chose to reject unreachable input consensus thresholds on save (no silent lowering or rewriting old configurations), and then authorized **commit and push before notebook testing**. This checkpoint records that tests are pending at submission; the resulting commit ID and actual tested source hashes will be appended with later evidence.
