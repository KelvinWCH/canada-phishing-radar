#!/usr/bin/env bash
set -euo pipefail

SANDBOX_SERVICE_UNIT=phishing-radar-sandbox.service
SANDBOX_TIMER_UNIT=phishing-radar-sandbox.timer
IMAGE_LABEL=io.phishing-radar.image

# shellcheck source=scripts/deploy_lock.sh
source "$(dirname "${BASH_SOURCE[0]}")/scripts/deploy_lock.sh"

build_image() {
  local app_folder="$1" tag="$2" tree="$3" dockerfile="$4" memory="$5" build_stage_tag="${6:-}"
  if [[ -n "$build_stage_tag" ]]; then
    git -C "$app_folder" archive --format=tar "$tree" \
      | DOCKER_BUILDKIT=0 docker build -q --memory "$memory" --memory-swap "$memory" -f "$dockerfile" \
        --target build -t "$build_stage_tag" - >/dev/null || return 1
  fi
  git -C "$app_folder" archive --format=tar "$tree" \
    | DOCKER_BUILDKIT=0 docker build -q --memory "$memory" --memory-swap "$memory" -f "$dockerfile" -t "$tag" - \
      >/dev/null || return 1
  echo "built $tag"
}

main() {
  local app_folder="${PHISHING_RADAR_APP_FOLDER:-$HOME/production/phishing-radar}"
  local repository="${PHISHING_RADAR_REPOSITORY:-https://github.com/KelvinWCH/canada-phishing-radar.git}"
  local branch="${PHISHING_RADAR_BRANCH:-main}"
  local should_fetch=true
  if [[ "${1:-}" == "--no-fetch" ]]; then should_fetch=false; fi
  local running_script_sha256
  running_script_sha256="$(sha256sum <"${BASH_SOURCE[0]}")"
  acquire_deploy_lock "$(deploy_lock_file "$app_folder")" "${PHISHING_RADAR_DEPLOY_LOCK_WAIT_SECONDS:-600}" || exit 1

  step "Fetch $branch into $app_folder"
  if [[ ! -d "$app_folder/.git" ]]; then
    git clone --branch "$branch" "$repository" "$app_folder"
  elif [[ "$should_fetch" == true ]]; then
    git -C "$app_folder" -c gc.autoDetach=false -c maintenance.autoDetach=false fetch origin "$branch"
    git -C "$app_folder" checkout -f -B "$branch" "origin/$branch"
  fi
  git -C "$app_folder" log --oneline -1

  local fetched_script="$app_folder/deploy/jetson/deploy.sh"
  if [[ "$should_fetch" == true && "$(sha256sum <"$fetched_script")" != "$running_script_sha256" ]]; then
    echo "deploy.sh changed with this fetch: running the new version"
    exec "$fetched_script" --no-fetch
  fi

  local deploy_folder="$app_folder/deploy/jetson"
  export COMPOSE_FILE="$deploy_folder/compose.yaml"
  export COMPOSE_PROJECT_NAME=phishing-radar

  step "Pause the sandbox (its timer comes back at the end, only if its preflight passes)"
  pause_sandbox

  step "Secrets (values are never shown; secrets/mullvad-wg0.conf is used when it exists)"
  python3 -I "$deploy_folder/scripts/create_secrets.py"

  step "Mullvad relay lists (public; fetched before any tunnel exists). Vancouver is the sandbox's"
  python3 -I "$deploy_folder/scripts/fetch_relays.py" Montreal --optional Vancouver

  step "Data folders"
  mkdir -p -m 755 "$app_folder/data"
  for folder in site-data preflight parquet parquet/job_runs models cache reference vpn sandbox-preflight; do
    mkdir -p -m 755 "$app_folder/data/$folder"
  done
  for folder in sandbox-queue sandbox-results sandbox-batch; do
    mkdir -p -m 700 "$app_folder/data/$folder"
    chmod 700 "$app_folder/data/$folder"
  done

  step "Public upload (on once secrets/r2.env holds the R2 bucket's token; see docs/RELEASE.md)"
  if [[ -f "$app_folder/secrets/r2.env" ]]; then
    export COMPOSE_PROFILES=public
    echo "public upload: ON"
  else
    unset COMPOSE_PROFILES
    docker compose --profile public stop public-upload >/dev/null 2>&1 || true
    echo "public upload: off (no secrets/r2.env)"
  fi

  export PHISHING_RADAR_UID PHISHING_RADAR_GID PHISHING_RADAR_FORBIDDEN_ADDRESSES
  PHISHING_RADAR_UID="$(id -u)"
  PHISHING_RADAR_GID="$(id -g)"
  PHISHING_RADAR_FORBIDDEN_ADDRESSES="$(python3 -I "$deploy_folder/scripts/check_deployment.py" forbidden-addresses)"

  step "Build images (classic builder, each build memory-capped so other-app keeps its memory)"
  build_image "$app_folder" phishing-radar-vpn:local "HEAD:deploy/jetson/docker/vpn" Dockerfile 512m
  build_image "$app_folder" phishing-radar-pipeline:local HEAD deploy/jetson/docker/pipeline.Dockerfile 2048m \
    phishing-radar-pipeline-build:local
  build_image "$app_folder" phishing-radar-site:local HEAD deploy/jetson/docker/site.Dockerfile 2560m \
    phishing-radar-site-build:local

  step "Create containers and check their hardening before anything starts"
  docker compose create
  python3 -I "$deploy_folder/scripts/check_deployment.py" hardening

  step "other-app before"
  python3 -I "$deploy_folder/scripts/check_deployment.py" other-app

  step "VPN sidecar"
  docker compose up -d --wait --wait-timeout 180 vpn
  python3 -I "$deploy_folder/scripts/check_deployment.py" other-app || fail_closed "other-app degraded while the VPN started"

  step "Preflight in the VPN namespace, then the services (they start only if it passes)"
  docker compose up -d || fail_closed "preflight or service start failed"

  step "Host checks: exit IP, hardening of running containers, other-app"
  python3 -I "$deploy_folder/scripts/check_deployment.py" all || fail_closed "host checks failed"

  step "Smoke test"
  python3 -I "$deploy_folder/scripts/check_deployment.py" smoke || fail_closed "smoke test failed"

  step "Sandbox (optional: if any step fails it stays off, and the rest of the deploy stands)"
  if deploy_sandbox "$app_folder"; then
    echo "sandbox: ON"
  else
    echo "sandbox: OFF. Its timer is stopped and disabled. Fix what failed above, then run:" >&2
    echo "  deploy/jetson/radar.sh sandbox-on" >&2
  fi

  step "Deployed"
  docker compose --profile sandbox --profile public ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'

  step "Tidy: superseded Phishing Radar images (only dangling ones with our label; nothing else is touched)"
  tidy_images
}

tidy_images() {
  docker image prune --force --filter "label=$IMAGE_LABEL" | tail -n 1 || true
}

step() { printf '\n== %s\n' "$*"; }

pause_sandbox() {
  systemctl --user disable --now "$SANDBOX_TIMER_UNIT" >/dev/null 2>&1 || true
  systemctl --user stop "$SANDBOX_SERVICE_UNIT" >/dev/null 2>&1 || true
}

deploy_sandbox() {
  local app_folder="$1" deploy_folder="$1/deploy/jetson" problem
  if ! install_sandbox_units "$app_folder"; then
    problem="its systemd user units could not be installed"
  elif [[ ! -s "$app_folder/data/vpn/relays/vancouver.txt" ]]; then
    problem="no Vancouver relay list (data/vpn/relays/vancouver.txt), so no tunnel for it"
  elif ! build_image "$app_folder" phishing-radar-capture:local "HEAD:sandbox" capture.Dockerfile 1024m; then
    problem="the capture image did not build"
  elif ! docker compose --profile sandbox create sandbox-vpn \
    || ! python3 -I "$deploy_folder/scripts/check_deployment.py" hardening; then
    problem="sandbox-vpn could not be created, or a container failed the hardening check"
  else
    PHISHING_RADAR_APP_FOLDER="$app_folder" "$deploy_folder/radar.sh" sandbox-on
    return
  fi
  echo "sandbox: $problem" >&2
  stop_sandbox
  return 1
}

install_sandbox_units() {
  local app_folder="$1" unit_folder="$HOME/.config/systemd/user" unit
  if [[ ! "$app_folder" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
    echo "the app folder's path has characters a unit file can't take: $app_folder" >&2
    return 1
  fi
  mkdir -p "$unit_folder" || return 1
  for unit in "$SANDBOX_SERVICE_UNIT" "$SANDBOX_TIMER_UNIT"; do
    sed "s|@APP_FOLDER@|$app_folder|g" "$app_folder/deploy/jetson/systemd/$unit" >"$unit_folder/$unit" || return 1
  done
  systemctl --user daemon-reload || return 1
  echo "installed $SANDBOX_SERVICE_UNIT and $SANDBOX_TIMER_UNIT into $unit_folder"
  if [[ "$(loginctl show-user "$(id -un)" --property=Linger --value 2>/dev/null)" != yes ]]; then
    echo "warning: linger is off for $(id -un), so the timer stops at logout (loginctl enable-linger)" >&2
  fi
}

stop_sandbox() {
  pause_sandbox
  docker compose --profile sandbox stop sandbox-vpn >/dev/null 2>&1 || true
}

fail_closed() {
  echo "FAILED: $*. Stopping every Phishing Radar service, and the sandbox." >&2
  pause_sandbox
  docker compose --profile sandbox --profile public stop >/dev/null 2>&1 || true
  exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"; exit $?
fi
