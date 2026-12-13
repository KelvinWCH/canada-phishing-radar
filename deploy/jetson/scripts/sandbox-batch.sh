#!/usr/bin/env bash
set -euo pipefail

DEPLOY_FOLDER="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_FOLDER="$(cd "$DEPLOY_FOLDER/../.." && pwd)"
DATA_FOLDER="$APP_FOLDER/data"
BATCH_FOLDER="$DATA_FOLDER/sandbox-batch"
STAGED_JOBS_FOLDER="$BATCH_FOLDER/jobs"
RESULTS_FOLDER="$DATA_FOLDER/sandbox-results"
LOG_FOLDER="$BATCH_FOLDER/logs"
NETWORK_REPORT="$DATA_FOLDER/sandbox-preflight/vpn.json"
MAX_CAPTURES=30
CAPTURE_TIME_LIMIT_SECONDS=120
OUT_FOLDER_CHECK_SECONDS=1
CANARY_INNER_TIME_LIMIT_SECONDS=300
CANARY_TIME_LIMIT_SECONDS=360
NETWORK_PREFLIGHT_TIME_LIMIT_SECONDS=300
SANDBOX_VPN_WAIT_SECONDS=120
CONTAINER_START_WAIT_SECONDS=90
LOCK_WAIT_SECONDS=900
LOG_KEEP_DAYS=7
RUN_FOLDER_KEEP_MINUTES=2880
SANDBOX_VPN_CONTAINER=phishing-radar-sandbox-vpn-1
NETWORK_PREFLIGHT_CONTAINER=phishing-radar-sandbox-preflight
CANARY_CONTAINER=phishing-radar-capture-preflight
CAPTURE_CONTAINER_PREFIX=phishing-radar-capture-
CAPTURE_IMAGE=phishing-radar-capture:local
EXIT_ALREADY_CAPTURED=3
EXIT_INVALID_JOB=4

export COMPOSE_FILE="$DEPLOY_FOLDER/compose.yaml" COMPOSE_PROJECT_NAME=phishing-radar COMPOSE_PROFILES=sandbox
export PHISHING_RADAR_UID PHISHING_RADAR_GID PHISHING_RADAR_SANDBOX_FORBIDDEN_ADDRESSES
PHISHING_RADAR_UID="$(id -u)"
PHISHING_RADAR_GID="$(id -g)"
PHISHING_RADAR_SANDBOX_FORBIDDEN_ADDRESSES=""

run_folder=""          # this run's checks and outputs, a fresh folder each run
run_started_at=0       # seconds since the epoch; a network report from before it is stale
current_container=""   # removed if the batch stops while it runs
current_capture_id=""  # retired if the batch stops while it runs
out_folder_overflowed=0
sandbox_vpn_started_at=""  # when the sandbox-vpn container the preflight checked started

log() { printf 'sandbox: %s\n' "$*"; }

helper() {
  local run_arguments=()
  if [[ -n "$run_folder" ]]; then run_arguments=(--run-folder "$run_folder"); fi
  python3 -I "$DEPLOY_FOLDER/scripts/sandbox_batch.py" --data-folder "$DATA_FOLDER" "${run_arguments[@]}" "$@"
}

checker() {
  python3 -I "$DEPLOY_FOLDER/scripts/check_deployment.py" "$@"
}

record() {
  helper record-check --name "$1" "--$2" --detail "$3"
  if [[ "$2" == passed ]]; then log "PASS  $1  ($3)"; else log "FAIL  $1  ($3)"; fi
}

remove_container() {
  local name="$1" names
  docker rm --force "$name" >/dev/null 2>&1 || true
  names="$(docker ps --all --format '{{.Names}}')" || return 1
  ! grep -qxF "$name" <<<"$names"
}

project_container_names() {
  docker ps --all --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" \
    --filter "label=com.docker.compose.service=$1" --format '{{.Names}}'
}

wait_until_running() {
  local name="$1" deadline=$((SECONDS + CONTAINER_START_WAIT_SECONDS))
  while ((SECONDS < deadline)); do
    [[ "$(docker inspect --format '{{.State.Running}}' "$name" 2>/dev/null)" == true ]] && return 0
    sleep 1
  done
  return 1
}

clean_up() {
  if [[ -n "$current_container" ]] && ! remove_container "$current_container"; then
    log "could not remove $current_container"
  fi
  if [[ -n "$current_capture_id" ]]; then
    helper finish "$current_capture_id" --exit-code 143 --seconds 0 --timed-out >/dev/null || true
  fi
}

start_run() {
  mkdir -p "$LOG_FOLDER" "$DATA_FOLDER/sandbox-preflight"
  find "$BATCH_FOLDER" -mindepth 1 -maxdepth 1 -type d -name 'run.*' -mmin +"$RUN_FOLDER_KEEP_MINUTES" \
    -exec rm -rf {} + 2>/dev/null || true
  find "$LOG_FOLDER" -type f -name '*.log' -mtime +"$LOG_KEEP_DAYS" -delete 2>/dev/null || true
  run_folder="$(mktemp -d "$BATCH_FOLDER/run.XXXXXX")"
  run_started_at="$(date +%s)"
  log "checks and outputs of this run: $run_folder"
}

prune_results() {
  local summary
  if summary="$(helper prune-results 2>&1)"; then
    log "$summary"
  else
    log "old capture folders not all pruned: $summary"
  fi
}

check_leftovers() {
  local names name
  if ! names="$(project_container_names capture && project_container_names sandbox-preflight)"; then
    record "Earlier capture containers removed" failed "Docker could not list containers"
    return 1
  fi
  for name in $names; do
    if ! remove_container "$name"; then
      record "Earlier capture containers removed" failed "$name is still there after docker rm"
      return 1
    fi
  done
  record "Earlier capture containers removed" passed "$(wc -w <<<"$names") removed"
}

sandbox_vpn_state() {
  docker inspect \
    --format '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{end}} {{.State.StartedAt}}' \
    "$SANDBOX_VPN_CONTAINER" 2>/dev/null
}

check_sandbox_vpn() {
  local deadline=$((SECONDS + SANDBOX_VPN_WAIT_SECONDS)) state started_at
  while :; do
    state="$(sandbox_vpn_state)" || state="missing"
    started_at="${state##* }"
    state="${state% *}"
    if [[ "$state" == "true healthy" && -n "$started_at" ]]; then
      sandbox_vpn_started_at="$started_at"
      record "sandbox-vpn healthy" passed "running and healthy"
      return 0
    fi
    if [[ "$state" != "true starting" ]] || ((SECONDS >= deadline)); then
      record "sandbox-vpn healthy" failed "state: ${state:-unknown}"
      return 1
    fi
    sleep 5
  done
}

check_capture_image() {
  if docker image inspect "$CAPTURE_IMAGE" >/dev/null 2>&1; then
    record "Capture image present" passed "$CAPTURE_IMAGE"
  else
    record "Capture image present" failed "$CAPTURE_IMAGE is not built"
    return 1
  fi
}

run_network_preflight() {
  local status=0
  if ! PHISHING_RADAR_SANDBOX_FORBIDDEN_ADDRESSES="$(checker sandbox-forbidden-addresses)"; then
    record "Sandbox network preflight" failed "the forbidden addresses could not be listed"
    return 1
  fi
  rm -f "$NETWORK_REPORT"
  current_container="$NETWORK_PREFLIGHT_CONTAINER"
  timeout --kill-after=10 "$NETWORK_PREFLIGHT_TIME_LIMIT_SECONDS" \
    docker compose run --rm --no-deps -T --name "$NETWORK_PREFLIGHT_CONTAINER" sandbox-preflight \
    </dev/null >"$run_folder/network-preflight.log" 2>&1 || status=$?
  if ! remove_container "$NETWORK_PREFLIGHT_CONTAINER"; then
    record "Sandbox network preflight" failed "its container is still there after docker rm"
    return 1
  fi
  current_container=""
  grep -E '^(PASS|FAIL)  ' "$run_folder/network-preflight.log" | sed 's/^/sandbox-preflight: /' || true
  log "sandbox-preflight exited with $status"
  helper record-network-report "$NETWORK_REPORT" --not-before "$run_started_at"
  checker sandbox-exit --checks-file "$run_folder/checks.jsonl" | sed 's/^/host: /' || true
}

run_canary() {
  local canary_folder="$run_folder/canary" status=0 canary_pid
  mkdir -p "$canary_folder/job" "$canary_folder/out"
  chmod 755 "$canary_folder/job"
  chmod 777 "$canary_folder/out"
  current_container="$CANARY_CONTAINER"
  timeout --kill-after=10 "$CANARY_TIME_LIMIT_SECONDS" \
    docker compose run --rm --no-deps -T --name "$CANARY_CONTAINER" \
    --volume "$canary_folder/job:/job:ro" --volume "$canary_folder/out:/out:rw" \
    --entrypoint timeout capture --kill-after=5 "$CANARY_INNER_TIME_LIMIT_SECONDS" python -m preflight \
    </dev/null >"$run_folder/canary.out" 2>"$run_folder/canary.log" &
  canary_pid=$!
  if wait_until_running "$CANARY_CONTAINER"; then
    checker capture-hardening "$CANARY_CONTAINER" --job-folder "$canary_folder/job" \
      --out-folder "$canary_folder/out" --checks-file "$run_folder/checks.jsonl" | sed 's/^/host: /' || true
  else
    record "Capture container hardening" failed "the canary container never ran"
  fi
  wait "$canary_pid" || status=$?
  log "browser canary exited with $status"
  if remove_container "$CANARY_CONTAINER"; then
    record "Canary container removed" passed "no container left"
  else
    record "Canary container removed" failed "still there after docker rm"
  fi
  current_container=""
  helper record-canary "$run_folder/canary.out" --exit-code "$status"
}

run_preflight() {
  check_leftovers || return 1
  check_sandbox_vpn || return 1
  check_capture_image || return 1
  run_network_preflight || return 1
  run_canary
}

stop_batch() {
  record "Captures ran normally" failed "$1"
  helper write-report >/dev/null || true
  log "batch stopped: $1"
}

run_capture_container() {
  local capture_id="$1" capture_pid
  out_folder_overflowed=0
  timeout --kill-after=10 "$CAPTURE_TIME_LIMIT_SECONDS" \
    docker compose run --rm --no-deps -T --name "$current_container" \
    --volume "$STAGED_JOBS_FOLDER/$capture_id:/job:ro" --volume "$RESULTS_FOLDER/$capture_id:/out:rw" \
    capture </dev/null >"$LOG_FOLDER/$capture_id.log" 2>&1 &
  capture_pid=$!
  while kill -0 "$capture_pid" 2>/dev/null; do
    if ! helper check-out-folder "$capture_id" >/dev/null 2>&1; then
      out_folder_overflowed=1
      log "capture $capture_id: its results folder holds more than a capture writes; removing its container"
      remove_container "$current_container" || true
      break
    fi
    sleep "$OUT_FOLDER_CHECK_SECONDS"
  done
  wait "$capture_pid"
}

sandbox_vpn_unchanged() {
  local state
  state="$(sandbox_vpn_state)" || state="missing"
  [[ -n "$sandbox_vpn_started_at" && "$state" == "true healthy $sandbox_vpn_started_at" ]]
}

run_capture() {
  local capture_id="$1" host prepare_status=0 status=0 started elapsed timed_out=() over_limit=()
  if ! sandbox_vpn_unchanged; then
    stop_batch "sandbox-vpn is no longer the running, healthy container the preflight checked"
    return 1
  fi
  host="$(helper prepare "$capture_id")" || prepare_status=$?
  case "$prepare_status" in
    0) ;;
    "$EXIT_ALREADY_CAPTURED" | "$EXIT_INVALID_JOB")
      helper retire "$capture_id"
      log "capture $capture_id: job retired without a capture (exit $prepare_status from prepare)"
      return 0
      ;;
    *)
      stop_batch "capture $capture_id could not be prepared"
      return 1
      ;;
  esac
  log "capture $capture_id ($host): started"
  current_capture_id="$capture_id"
  current_container="$CAPTURE_CONTAINER_PREFIX$capture_id"
  started=$SECONDS
  run_capture_container "$capture_id" || status=$?
  elapsed=$((SECONDS - started))
  if ! remove_container "$current_container"; then
    stop_batch "capture container $current_container is still there after docker rm"
    return 1
  fi
  current_container=""
  if ((status == 124 || elapsed >= CAPTURE_TIME_LIMIT_SECONDS)); then timed_out=(--timed-out); fi
  if ((out_folder_overflowed)); then over_limit=(--over-size-limit); fi
  current_capture_id=""
  if ! helper finish "$capture_id" --exit-code "$status" --seconds "$elapsed" \
    "${timed_out[@]}" "${over_limit[@]}"; then
    stop_batch "capture $capture_id did not end normally (exit code $status)"
    return 1
  fi
}

run_captures() {
  local capture_ids capture_id
  capture_ids="$(helper next-jobs --limit "$MAX_CAPTURES")" || {
    stop_batch "the queue could not be read"
    return 1
  }
  for capture_id in $capture_ids; do
    run_capture "$capture_id" || return 1
  done
}

main() {
  local mode=batch
  case "${1:-}" in
    "") ;;
    --preflight-only) mode=preflight-only ;;
    *)
      sed -n "2,$(grep -n -m 1 '^# Usage:' "$0" | cut -d: -f1)p" "$0"
      exit 2
      ;;
  esac
  mkdir -p "$BATCH_FOLDER"
  chmod 700 "$BATCH_FOLDER"
  exec 9>"$BATCH_FOLDER/lock"
  if ! flock --wait "$LOCK_WAIT_SECONDS" 9; then
    log "another sandbox batch is still running; nothing done"
    exit 1
  fi
  if [[ "$mode" == batch ]]; then
    local queued
    if ! queued="$(helper next-jobs --limit 1)"; then
      log "the capture queue could not be read; nothing done"
      exit 1
    fi
    if [[ -z "$queued" ]]; then
      log "no capture job queued; nothing to do"
      exit 0
    fi
  fi
  trap clean_up EXIT
  trap 'log "stopped by a signal"; exit 143' TERM INT
  start_run
  prune_results
  run_preflight || true
  if ! helper write-report; then
    log "no captures: the sandbox preflight failed (see data/preflight/sandbox.json and $run_folder)"
    exit 1
  fi
  if [[ "$mode" == preflight-only ]]; then
    exit 0
  fi
  run_captures
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
