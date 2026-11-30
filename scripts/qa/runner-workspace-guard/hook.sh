#!/usr/bin/env bash
set -euo pipefail
# GitHub ACTIONS_RUNNER_HOOK_JOB_STARTED, installed outside actions-runner.
exec /usr/bin/timeout --signal=TERM --kill-after=5s 45s \
  /usr/bin/sudo -n /usr/local/libexec/aegis-runner-workspace-guard.py
