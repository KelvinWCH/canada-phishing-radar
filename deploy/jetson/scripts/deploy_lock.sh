deploy_lock_file() {
  printf '%s\n' "${PHISHING_RADAR_DEPLOY_LOCK:-$(dirname "$1")/.phishing-radar-deploy.lock}"
}

acquire_deploy_lock() {
  local lock_file="$1" wait_seconds="$2" lock_fd
  local inherited_fd="${PHISHING_RADAR_DEPLOY_LOCK_FD:-}"
  if [[ "$inherited_fd" =~ ^[0-9]+$ ]] \
    && [[ "$(readlink "/proc/$BASHPID/fd/$inherited_fd" 2>/dev/null)" == "$(realpath -m "$lock_file")" ]]; then
    return 0
  fi
  mkdir -p "$(dirname "$lock_file")"
  exec {lock_fd}>>"$lock_file"
  if ! flock -w "$wait_seconds" "$lock_fd"; then
    exec {lock_fd}>&-
    echo "FAILED: another deploy still holds $lock_file after ${wait_seconds} s. Try again once it ends." >&2
    return 1
  fi
  export PHISHING_RADAR_DEPLOY_LOCK_FD="$lock_fd"
}
