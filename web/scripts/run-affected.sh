#!/usr/bin/env bash
set -euo pipefail

usage="usage: run-affected.sh <plan|unit|e2e> [--base <ref>] [--all]"
web_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$web_root/.." && pwd)"
mode="${1:-}"
shift || true
base="main"
extra=()
while (($# > 0)); do
  case "$1" in
    --base)
      base="${2:?$usage}"
      shift 2
      ;;
    --all)
      extra+=(--all)
      shift
      ;;
    *)
      echo "$usage" >&2
      exit 2
      ;;
  esac
done

fork="$(git -C "$repo_root" merge-base "$base" HEAD)"
PR_CHANGED_FILES="$(
  {
    git -C "$repo_root" diff --name-only --no-renames "$fork"
    git -C "$repo_root" ls-files --others --exclude-standard
  } | sort -u
)"
export PR_CHANGED_FILES

case "$mode" in
  plan | unit) exec "$web_root/scripts/run-in-node.sh" node scripts/affected.mjs "$mode" "${extra[@]}" ;;
  e2e) exec "$web_root/scripts/run-in-playwright.sh" node scripts/affected.mjs e2e "${extra[@]}" ;;
  *)
    echo "$usage" >&2
    exit 2
    ;;
esac
