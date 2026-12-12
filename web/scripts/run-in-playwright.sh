#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PLAYWRIGHT_IMAGE="mcr.microsoft.com/playwright:v1.65.2-noble@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5"
NPM_CACHE="${PHISHING_RADAR_NPM_CACHE:-$REPO_ROOT/.cache/npm}"
mkdir -p "$NPM_CACHE"

exec docker run --rm \
  -m 2560m --memory-swap 2560m --cpus 4 --pids-limit 1024 --ipc=private \
  -u "$(id -u):$(id -g)" \
  -e HOME=/tmp -e CI=1 -e NG_CLI_ANALYTICS=false -e PR_CHANGED_FILES \
  -e npm_config_cache=/npm-cache -e npm_config_update_notifier=false \
  -e npm_config_fund=false -e npm_config_audit=false \
  -v "$NPM_CACHE":/npm-cache \
  -v "$REPO_ROOT":/repo:ro \
  -v "$REPO_ROOT/web":/repo/web \
  -w /repo/web \
  "$PLAYWRIGHT_IMAGE" "$@"
