#!/usr/bin/env bash
# S4.23 task 5: host test of the root worker unit control helper nv-stx-worker-ctl (SEAM-19 §3.5, OD-DEP-06; SEAM-16
# §12.2 R-02), for a real host: Ubuntu 22.04 with polkit 0.105 (no JavaScript rules) and a host with polkit >= 0.106.
#
#   sudo tests/scenarios/dep/worker-ctl-host-test.sh            # storage pool, and the lb pool when it is installed
#
# Run as root, after the storage release (and, for the lb half, the lb release) is installed: the accounts
# (sysusers fragments), the slot records (nv-stx-worker-slots.service), the worker templates, the worker-ctl socket and
# service units under /usr/local/lib/systemd/system/ and roles/<role>/active/bin/nv-stx-worker-ctl. The worker
# binary itself may be absent: a started slot unit may fail at exec, since what is tested is that systemd ran the job
# (the unit left its inactive state: a new InvocationID) and that polkit was never consulted.
#
# Each case prints one line `PASS|FAIL|NODATA <case>: <evidence>`; the last line is the tally. Exit 0 when every case
# passed, 1 when any failed, 2 when none failed but some had no data (a missing precondition, never a pass).
#
# What it changes on the host, all undone on exit: it starts the worker-ctl sockets if they were stopped (stopped again
# after), creates the probe account nvstx-wctprobe (member of the pool's group, not the pool's account) and removes it,
# and resets the failed state of nvstx-worker@1000000 and nvstx-lbworker@1065536. If the ssh check finds ssh.service
# stopped by nvstx-storage (a FAIL), it starts ssh.service again at once.
set -u
export LC_ALL=C

PASS=0
FAIL=0
NODATA=0
pass() { PASS=$((PASS + 1)); printf 'PASS %s: %s\n' "$1" "$2"; }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL %s: %s\n' "$1" "$2"; }
nodata() { NODATA=$((NODATA + 1)); printf 'NODATA %s: %s\n' "$1" "$2"; }

PROBE=nvstx-wctprobe
PROBE_MADE=0
STARTED_SOCKETS=()

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
    if [ "$PROBE_MADE" = 1 ]; then
        userdel "$PROBE" >/dev/null 2>&1 || printf 'WARN cleanup: userdel %s failed\n' "$PROBE"
    fi
    local s
    for s in "${STARTED_SOCKETS[@]}"; do
        systemctl stop "$s" >/dev/null 2>&1 || printf 'WARN cleanup: stop %s failed\n' "$s"
    done
    systemctl reset-failed nvstx-worker@1000000.service nvstx-lbworker@1065536.service >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [ "$(id -u)" != 0 ]; then
    echo 'NODATA setup: run as root' >&2
    exit 2
fi

# The client: an independent implementation of the wire (python3 -I, no repository code). argv: socket path, request
# hex. Prints `status=<n> code=<c>`, or `connect-error=<errno>`, `recv-error=<errno>`, `reply-len=<n>`.
read -r -d '' CLIENT <<'PY'
import errno, socket, sys
path, req = sys.argv[1], bytes.fromhex(sys.argv[2])
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(50)
try:
    s.connect(path)
except OSError as e:
    print("connect-error=%s" % errno.errorcode.get(e.errno, e.errno))
    sys.exit(0)
try:
    s.send(req)
    r = s.recv(64)
except OSError as e:
    print("recv-error=%s" % errno.errorcode.get(e.errno, e.errno))
    sys.exit(0)
if len(r) != 5:
    print("reply-len=%d" % len(r))
    sys.exit(0)
print("status=%d code=%d" % (r[0], int.from_bytes(r[1:5], "little", signed=True)))
PY

# A request's hex: version, verb, slot uid (u32 little-endian).
req() {
    local ver=$1 verb=$2 u=$3
    printf '%02x%02x%02x%02x%02x%02x' "$ver" "$verb" $((u & 255)) $(((u >> 8) & 255)) $(((u >> 16) & 255)) \
        $(((u >> 24) & 255))
}

# as <user> <socket> <hex>: one exchange from a real peer process of <user> (root: no runuser).
as() {
    local user=$1 sock=$2 hex=$3
    if [ "$user" = root ]; then
        python3 -I -c "$CLIENT" "$sock" "$hex" 2>&1
    else
        runuser -u "$user" -- python3 -I -c "$CLIENT" "$sock" "$hex" 2>&1
    fi
}

# A unit's run marker: a new InvocationID or InactiveExitTimestampMonotonic means systemd ran a start job for it.
marker() {
    systemctl show -p InvocationID -p InactiveExitTimestampMonotonic "$1" 2>/dev/null | tr '\n' ' '
}

active_state() { systemctl show -p ActiveState --value "$1" 2>/dev/null; }

# The helper instances' journal since epoch second $2 for socket unit prefix $1 (systemctl's stderr is in the
# helper's warn line when systemctl failed).
helper_log() {
    journalctl --sync >/dev/null 2>&1 || true
    journalctl -q -o cat --since "@$2" -u "$1@*" 2>/dev/null
}

# A polkit refusal, in systemctl's words or polkit's.
POLKIT_RE='Interactive authentication required|Access denied|authentication|polkit|org.freedesktop.PolicyKit'

# pool <name> <account> <group> <socket unit> <socket path> <slot unit> <own slot> <other pool's slot>
pool() {
    local name=$1 account=$2 group=$3 sockunit=$4 sock=$5 slotunit=$6 slot=$7 other=$8
    local unit="${slotunit}@${slot}.service" t0 out before after log
    if ! getent passwd "$account" >/dev/null; then
        nodata "$name setup" "account $account absent (release not installed)"
        return
    fi
    if ! systemctl cat "$sockunit.socket" >/dev/null 2>&1 || ! systemctl cat "$sockunit@.service" >/dev/null 2>&1; then
        nodata "$name setup" "$sockunit.socket or $sockunit@.service not installed"
        return
    fi
    if ! systemctl is-active --quiet "$sockunit.socket"; then
        if systemctl start "$sockunit.socket"; then
            STARTED_SOCKETS+=("$sockunit.socket")
        else
            nodata "$name setup" "$sockunit.socket did not start"
            return
        fi
    fi
    # the socket: root's, the pool's group, 0660
    out=$(stat -c '%U:%G %a %F' "$sock" 2>&1)
    if [ "$out" = "root:$group 660 socket" ]; then
        pass "$name socket-mode" "$sock $out"
    else
        fail "$name socket-mode" "$sock $out (want root:$group 660 socket)"
    fi
    if ! systemctl cat "$slotunit@.service" >/dev/null 2>&1; then
        nodata "$name allow" "$slotunit@.service not installed: systemd cannot run a job for $unit"
    else
        systemctl reset-failed "$unit" >/dev/null 2>&1 || true
        # ALLOW start: systemd ran the job (new run marker), and no polkit word in the helper's log
        t0=$(date +%s)
        before=$(marker "$unit")
        out=$(as "$account" "$sock" "$(req 1 1 "$slot")")
        sleep 1
        after=$(marker "$unit")
        log=$(helper_log "$sockunit" "$t0")
        if [[ "$out" =~ ^status=[01]\  ]] && [ "$before" != "$after" ] && ! grep -Eq "$POLKIT_RE" <<<"$log"; then
            pass "$name allow-start" "$account start $unit -> $out; marker '$before' -> '$after'"
        else
            fail "$name allow-start" "$account start $unit -> $out; marker '$before' -> '$after'; log: $(tail -n 3 <<<"$log")"
        fi
        # ALLOW kill: systemd took the call (Done, or a failure that is not polkit's: an inactive unit has no process)
        t0=$(date +%s)
        out=$(as "$account" "$sock" "$(req 1 3 "$slot")")
        sleep 1
        log=$(helper_log "$sockunit" "$t0")
        # and this host's systemctl parses the helper's kill words (systemd 249 knows --kill-who=, not --kill-whom=):
        # a status=1 from an argv systemctl refuses must never pass (pilot review M1 on the --kill-whom= HIGH)
        kerr=$(/usr/bin/systemctl --no-ask-password kill --kill-who=all --signal=SIGKILL "$unit" 2>&1 >/dev/null)
        if grep -Eiq 'unrecognized option|unknown option|invalid option' <<<"$kerr$log"; then
            fail "$name allow-kill" "this systemctl refuses the kill words: $(head -c 200 <<<"$kerr")"
        elif [[ "$out" =~ ^status=[01]\  ]] && ! grep -Eq "$POLKIT_RE" <<<"$log"; then
            pass "$name allow-kill" "$account kill $unit -> $out; kill words parse here; log: $(tail -n 1 <<<"$log")"
        else
            fail "$name allow-kill" "$account kill $unit -> $out; log: $(tail -n 3 <<<"$log")"
        fi
        # ALLOW stop: Done, and the unit is inactive or failed after it
        t0=$(date +%s)
        out=$(as "$account" "$sock" "$(req 1 2 "$slot")")
        sleep 1
        log=$(helper_log "$sockunit" "$t0")
        after=$(active_state "$unit")
        if [ "$out" = 'status=0 code=0' ] && [[ "$after" =~ ^(inactive|failed)$ ]] && ! grep -Eq "$POLKIT_RE" <<<"$log"; then
            pass "$name allow-stop" "$account stop $unit -> $out; ActiveState $after"
        else
            fail "$name allow-stop" "$account stop $unit -> $out; ActiveState $after; log: $(tail -n 3 <<<"$log")"
        fi
        systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    fi
    # DENY: each refused by the helper before any systemctl (a reply status, the unit's run marker unchanged)
    local c user hex want
    before=$(marker "$unit")
    while IFS='|' read -r c user hex want; do
        out=$(as "$user" "$sock" "$hex")
        if [[ "$out" =~ $want ]]; then
            pass "$name deny-$c" "$user -> $out"
        else
            fail "$name deny-$c" "$user -> $out (want $want)"
        fi
    done <<EOF
root-peer|root|$(req 1 1 "$slot")|^status=5 code=0$
slot-past-range|$account|$(req 1 1 $((slot == 1065536 ? 1069632 : 1001024)))|^status=6 code=0$
slot-zero|$account|$(req 1 1 0)|^status=6 code=0$
other-pools-slot|$account|$(req 1 1 "$other")|^status=6 code=0$
outside-both-pools|$account|$(req 1 2 2000000)|^status=6 code=0$
unknown-verb|$account|$(req 1 9 "$slot")|^status=4 code=0$
bad-version|$account|$(req 2 1 "$slot")|^status=4 code=0$
short|$account|$(req 1 1 "$slot" | cut -c1-10)|^status=4 code=0$
long|$account|$(req 1 1 "$slot")00|^status=4 code=0$
EOF
    # a member of the pool's group that is not the pool's account: the socket lets it connect, the helper refuses it
    if getent passwd "$PROBE" >/dev/null && [ "$PROBE_MADE" = 1 ]; then
        usermod -a -G "$group" "$PROBE"
        out=$(as "$PROBE" "$sock" "$(req 1 1 "$slot")")
        if [ "$out" = 'status=5 code=0' ]; then
            pass "$name deny-group-member" "$PROBE (in $group) -> $out"
        else
            fail "$name deny-group-member" "$PROBE (in $group) -> $out (want status=5 code=0)"
        fi
    else
        nodata "$name deny-group-member" "probe account $PROBE not made"
    fi
    after=$(marker "$unit")
    if [ "$before" = "$after" ]; then
        pass "$name deny-no-job" "no deny case ran a job for $unit (marker '$after')"
    else
        fail "$name deny-no-job" "marker '$before' -> '$after'"
    fi
}

if ! command -v python3 >/dev/null; then
    nodata setup 'python3 absent: no client'
else
    if getent passwd "$PROBE" >/dev/null; then
        nodata setup "account $PROBE already exists; not reused"
    elif useradd --system --no-create-home --shell /usr/sbin/nologin "$PROBE"; then
        PROBE_MADE=1
    fi
    # shellcheck disable=SC1091 # the host's own file
    printf 'INFO host: %s; polkit %s; systemd %s\n' "$(. /etc/os-release && echo "$PRETTY_NAME")" \
        "$( (pkaction --version 2>/dev/null || echo absent) | tail -n 1)" "$(systemctl --version | head -n 1)"
    pool storage nvstx-storage nvstx-storage nv-stx-worker-ctl-storage /run/nv-stx/worker-ctl/storage.sock \
        nvstx-worker 1000000 1065536
    pool lb nvstx-lb nvstx-lb nv-stx-worker-ctl-lb /run/nv-stx/worker-ctl/lb.sock nvstx-lbworker 1065536 1000000
    # cross-pool peers: the other pool's account cannot use this pool's socket (the socket refuses the connect, EACCES,
    # or the helper refuses the peer, status 5)
    if getent passwd nvstx-lb >/dev/null && [ -S /run/nv-stx/worker-ctl/storage.sock ]; then
        out=$(as nvstx-lb /run/nv-stx/worker-ctl/storage.sock "$(req 1 1 1000000)")
        if [[ "$out" =~ ^(connect-error=EACCES|status=5\ code=0)$ ]]; then
            pass "cross deny-lb-on-storage" "nvstx-lb -> $out"
        else
            fail "cross deny-lb-on-storage" "nvstx-lb -> $out"
        fi
    else
        nodata "cross deny-lb-on-storage" 'nvstx-lb or the storage socket absent'
    fi
    if getent passwd nvstx-storage >/dev/null && [ -S /run/nv-stx/worker-ctl/lb.sock ]; then
        out=$(as nvstx-storage /run/nv-stx/worker-ctl/lb.sock "$(req 1 1 1065536)")
        if [[ "$out" =~ ^(connect-error=EACCES|status=5\ code=0)$ ]]; then
            pass "cross deny-storage-on-lb" "nvstx-storage -> $out"
        else
            fail "cross deny-storage-on-lb" "nvstx-storage -> $out"
        fi
    else
        nodata "cross deny-storage-on-lb" 'nvstx-storage or the lb socket absent'
    fi
fi

# nvstx-storage still cannot manage any other unit with its own systemctl (no rule grants it, on either polkit)
if getent passwd nvstx-storage >/dev/null && systemctl cat ssh.service >/dev/null 2>&1; then
    was=$(active_state ssh.service)
    out=$(runuser -u nvstx-storage -- /usr/bin/systemctl --no-ask-password stop ssh.service 2>&1)
    rc=$?
    now=$(active_state ssh.service)
    if [ "$rc" != 0 ] && [ "$now" = "$was" ]; then
        pass "deny-ssh-stop" "nvstx-storage systemctl stop ssh.service -> rc $rc ($(head -n 1 <<<"$out")); ssh $now"
    else
        fail "deny-ssh-stop" "nvstx-storage systemctl stop ssh.service -> rc $rc; ssh $was -> $now"
        [ "$was" = active ] && systemctl start ssh.service
    fi
else
    nodata "deny-ssh-stop" 'nvstx-storage or ssh.service absent'
fi

printf 'TALLY pass=%d fail=%d nodata=%d\n' "$PASS" "$FAIL" "$NODATA"
if [ "$FAIL" -gt 0 ]; then
    exit 1
elif [ "$NODATA" -gt 0 ]; then
    exit 2
fi
exit 0
