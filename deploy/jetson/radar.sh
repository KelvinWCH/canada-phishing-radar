#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/deploy_lock.sh
source "$(dirname "${BASH_SOURCE[0]}")/scripts/deploy_lock.sh"

APP_FOLDER="${PHISHING_RADAR_APP_FOLDER:-$HOME/production/phishing-radar}"
DEPLOY_FOLDER="$APP_FOLDER/deploy/jetson"
SANDBOX_SERVICE_UNIT=phishing-radar-sandbox.service
SANDBOX_TIMER_UNIT=phishing-radar-sandbox.timer
export COMPOSE_FILE="$DEPLOY_FOLDER/compose.yaml" COMPOSE_PROJECT_NAME=phishing-radar
ALL_PROFILES=(--profile sandbox --profile public)
export PHISHING_RADAR_UID PHISHING_RADAR_GID PHISHING_RADAR_FORBIDDEN_ADDRESSES
PHISHING_RADAR_UID="$(id -u)"
PHISHING_RADAR_GID="$(id -g)"
PHISHING_RADAR_FORBIDDEN_ADDRESSES="$(python3 -I "$DEPLOY_FOLDER/scripts/check_deployment.py" forbidden-addresses)"

disable_sandbox_timer() {
  systemctl --user disable --now "$SANDBOX_TIMER_UNIT" >/dev/null 2>&1 || true
  systemctl --user stop "$SANDBOX_SERVICE_UNIT" >/dev/null 2>&1 || true
}

sandbox_stays_off() {
  echo "sandbox: OFF ($1). Its timer is disabled and sandbox-vpn is stopped." >&2
  disable_sandbox_timer
  docker compose --profile sandbox stop sandbox-vpn >/dev/null 2>&1 || true
  exit 1
}

stop_everything() {
  echo "radar: STOPPED ($1). Every Phishing Radar container and the sandbox timer are off; deploy again once fixed." >&2
  disable_sandbox_timer
  docker compose "${ALL_PROFILES[@]}" stop || echo "radar: docker compose stop failed; run radar.sh stop" >&2
  exit 1
}

sandbox_on() {
  docker compose --profile sandbox up -d --wait --wait-timeout 180 sandbox-vpn \
    || sandbox_stays_off "sandbox-vpn did not become healthy"
  python3 -I "$DEPLOY_FOLDER/scripts/check_deployment.py" other-app \
    || sandbox_stays_off "other-app degraded while sandbox-vpn started"
  "$DEPLOY_FOLDER/scripts/sandbox-batch.sh" --preflight-only || sandbox_stays_off "the sandbox preflight failed"
  local main_vpn_health
  main_vpn_health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' \
    phishing-radar-vpn-1 2>/dev/null || true)"
  [[ "$main_vpn_health" == healthy ]] \
    || sandbox_stays_off "the main VPN is ${main_vpn_health:-missing}, not healthy, with sandbox-vpn up"
  systemctl --user enable --now "$SANDBOX_TIMER_UNIT" || sandbox_stays_off "the timer could not be enabled"
  echo "sandbox: ON. Every 15 minutes the batch runs its preflight, then up to 30 queued captures."
  systemctl --user list-timers "$SANDBOX_TIMER_UNIT" --no-pager || true
}

sandbox_off() {
  disable_sandbox_timer
  docker compose --profile sandbox stop sandbox-vpn
  rm -f "$APP_FOLDER/data/preflight/sandbox.json"
  echo "sandbox: OFF. Turn it back on with: deploy/jetson/radar.sh sandbox-on"
}

case "${1:-status}" in
  status)
    docker compose "${ALL_PROFILES[@]}" ps --all --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
    systemctl --user list-timers "$SANDBOX_TIMER_UNIT" --all --no-pager 2>/dev/null || true
    python3 -I "$DEPLOY_FOLDER/scripts/check_deployment.py" smoke
    ;;
  logs)
    docker compose "${ALL_PROFILES[@]}" logs --tail 100 --follow "${2:-pipeline}"
    ;;
  preflight)
    docker compose up --no-deps --force-recreate --exit-code-from preflight preflight \
      || stop_everything "the VPN preflight failed"
    python3 -I "$DEPLOY_FOLDER/scripts/check_deployment.py" all || stop_everything "the host checks failed"
    ;;
  stop)
    disable_sandbox_timer
    docker compose "${ALL_PROFILES[@]}" stop
    ;;
  public-off)
    docker compose --profile public stop public-upload
    echo "public upload: OFF. The public site keeps its last copy, and says paused after an hour."
    ;;
  rollback)
    commit="${2:?usage: radar.sh rollback <commit>}"
    acquire_deploy_lock "$(deploy_lock_file "$APP_FOLDER")" "${PHISHING_RADAR_DEPLOY_LOCK_WAIT_SECONDS:-600}" || exit 1
    git -C "$APP_FOLDER" checkout --force "$commit"
    "$DEPLOY_FOLDER/deploy.sh" --no-fetch
    ;;
  sandbox-on)
    sandbox_on
    ;;
  sandbox-off)
    sandbox_off
    ;;
  tidy)
    acquire_deploy_lock "$(deploy_lock_file "$APP_FOLDER")" "${PHISHING_RADAR_DEPLOY_LOCK_WAIT_SECONDS:-600}" || exit 1
    docker image prune --force --filter "label=io.phishing-radar.image"
    ;;
  *)
    sed -n '2,12p' "$0"
    exit 2
    ;;
esac
