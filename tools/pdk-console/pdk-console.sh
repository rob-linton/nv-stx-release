#!/usr/bin/env bash
# pdk-console.sh: run the PDK console (nv-stx-console, role pdk) as an ordinary user-level program on the fsp01 host
# (WP-D1-01 T2 + T8; runbook .claude/skills/nv-stx-dev-session/references/pdk-console-host.md).
#
#   pdk-console.sh check <addr>        address local, port free, binary runs, state dir 0700 and keys 0600
#   pdk-console.sh init <admin-login>  first administrator; the password is read from stdin (never argv)
#   pdk-console.sh start <addr>        serve on <addr>:PORT with --name <addr>, in the background (log + pid file)
#   pdk-console.sh status              running or not (the PID this script started)
#   pdk-console.sh pin                 prints `ca_sha256 <hex>`, the pin a card registers
#   pdk-console.sh stop                ends the console this script started (its PID only, never by pattern)
#
# Environment: NVSTX_CONSOLE_BIN (default ~/.local/bin/nv-stx-console), NVSTX_CONSOLE_STATE (default
# ~/.local/state/nv-stx-console), NVSTX_CONSOLE_PORT (default 8443: the R-06 deviation, a user-level program cannot
# bind below 1024). No sudo, no system-wide install, nothing outside the user's home.
set -euo pipefail
umask 077

BIN="${NVSTX_CONSOLE_BIN:-$HOME/.local/bin/nv-stx-console}"
STATE="${NVSTX_CONSOLE_STATE:-$HOME/.local/state/nv-stx-console}"
PORT="${NVSTX_CONSOLE_PORT:-8443}"
LOG="$STATE.log"
PIDFILE="$STATE.pid"

die() {
  echo "pdk-console: $*" >&2
  exit 1
}

usage() {
  sed -n '5,10p' "$0" | sed 's/^# //' >&2
  exit 64
}

# An IPv4 or IPv6 literal, never a wildcard: the console binds one internal address.
valid_addr() {
  local a="$1"
  [[ "$a" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || "$a" =~ ^[0-9a-fA-F:]+$ ]] || return 1
  [[ "$a" != "0.0.0.0" && "$a" != "::" ]]
}

listen_of() {
  local a="$1"
  if [[ "$a" == *:* ]]; then echo "[$a]:$PORT"; else echo "$a:$PORT"; fi
}

mode_of() {
  stat -c '%a' "$1"
}

# The PID this script started, if that process is still nv-stx-console; else nothing.
running_pid() {
  [[ -f "$PIDFILE" ]] || return 0
  local pid
  pid="$(cat "$PIDFILE")"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  [[ -r "/proc/$pid/comm" && "$(cat "/proc/$pid/comm")" == "nv-stx-console" ]] && echo "$pid"
  return 0
}

check() {
  local addr="$1" bad=0
  valid_addr "$addr" || die "address '$addr' is not one IP address (no wildcard)"
  if ip -br addr | awk '{for (i = 3; i <= NF; i++) print $i}' | sed 's#/.*##' | grep -qxF "$addr"; then
    echo "ok   address $addr is on a local interface"
  else
    echo "FAIL address $addr is not on any local interface (ip -br addr)"
    bad=1
  fi
  if [[ -n "$(running_pid)" ]]; then
    echo "ok   port $PORT: held by this console (pid $(running_pid))"
  elif [[ -n "$(ss -ltnH "sport = :$PORT")" ]]; then
    echo "FAIL port $PORT is in use (ss -ltn); R-06: the operator chooses another, recorded as a deviation"
    bad=1
  else
    echo "ok   port $PORT is free"
  fi
  if [[ -x "$BIN" ]] && "$BIN" --version >/dev/null; then
    echo "ok   binary $("$BIN" --version)"
  else
    echo "FAIL binary $BIN is missing or does not run"
    bad=1
  fi
  if [[ -d "$STATE" ]]; then
    if [[ "$(mode_of "$STATE")" == 700 ]]; then echo "ok   state $STATE is 0700"; else
      echo "FAIL state $STATE is $(mode_of "$STATE"), not 0700"
      bad=1
    fi
    local k
    for k in "$STATE"/keys/*.p8; do
      [[ -e "$k" ]] || continue
      if [[ "$(mode_of "$k")" == 600 ]]; then echo "ok   key $(basename "$k") is 0600"; else
        echo "FAIL key $(basename "$k") is $(mode_of "$k"), not 0600"
        bad=1
      fi
    done
  else
    echo "ok   state $STATE does not exist yet (init creates it 0700)"
  fi
  return "$bad"
}

cmd="${1:-}"
case "$cmd" in
  check)
    [[ $# -eq 2 ]] || usage
    check "$2"
    ;;
  init)
    [[ $# -eq 2 ]] || usage
    [[ -t 0 ]] && echo "pdk-console: reading the password from stdin" >&2
    mkdir -p "$(dirname "$STATE")"
    exec "$BIN" init --state-dir "$STATE" --admin "$2"
    ;;
  start)
    [[ $# -eq 2 ]] || usage
    valid_addr "$2" || die "address '$2' is not one IP address (no wildcard)"
    [[ -z "$(running_pid)" ]] || die "already running (pid $(running_pid))"
    [[ -d "$STATE" ]] || die "no state at $STATE: run init first"
    nohup "$BIN" serve --state-dir "$STATE" --listen "$(listen_of "$2")" --name "$2" >>"$LOG" 2>&1 &
    echo $! >"$PIDFILE"
    sleep 1
    [[ -n "$(running_pid)" ]] || die "serve exited; see $LOG"
    echo "pdk-console: serving on $(listen_of "$2") (pid $(running_pid)); log $LOG"
    ;;
  status)
    [[ $# -eq 1 ]] || usage
    if [[ -n "$(running_pid)" ]]; then echo "running (pid $(running_pid))"; else echo "not running"; fi
    ;;
  pin)
    [[ $# -eq 1 ]] || usage
    exec "$BIN" pin --state-dir "$STATE"
    ;;
  stop)
    [[ $# -eq 1 ]] || usage
    pid="$(running_pid)"
    [[ -n "$pid" ]] || die "not running (no live nv-stx-console behind $PIDFILE)"
    kill "$pid"
    rm -f "$PIDFILE"
    echo "pdk-console: stopped pid $pid"
    ;;
  *) usage ;;
esac
