#!/usr/bin/env bash
# Interop scenarios of feature 1 §10.4 (M5): Styx (tests/netns/peer.cpp)
# against Linux kernel WireGuard or wireguard-go, each in its own network
# namespace, joined by a veth pair. Test-only. Needs root (CAP_NET_ADMIN,
# CAP_SYS_ADMIN for `ip netns`); ctest label "netns". Decision 0016.
#
# Usage: run.sh SCENARIO IMPL ROLE
#   SCENARIO  basic | simultaneous | cookie | clock-back | rekey | transcript
#   IMPL      kernel | wggo
#   ROLE      styx (Styx initiates) | stock (the stock peer initiates);
#             ignored by simultaneous
# Environment: STYX_NETNS_PEER, STYX_NETNS_STREAM, STYX_NETNS_FLOOD,
#   STYX_NETNS_CAPTURE (paths), STYX_PYTHON (for transcript),
#   WIREGUARD_GO (path, for IMPL=wggo), STYX_NETNS_LOGS (optional directory
#   to keep logs in), STYX_REKEY_STRICT (rekey only: 1, the default, fails on
#   any loss anywhere in the stream, §10.4 as written, for quiet machines;
#   0 judges loss only around the rekey against the stream's background, for
#   shared CI runners. Decision 0017).
#
# Layout:  ns A: veth 192.0.2.1 (+ .3 for the flood), TUN 10.77.0.1/24, Styx
#          ns B: veth 192.0.2.2, wg 10.77.0.2/24, stock WireGuard
set -euo pipefail

scenario=${1:?scenario} impl=${2:?impl} role=${3:-styx}
strict=${STYX_REKEY_STRICT:-1}
case $strict in 0 | 1) ;; *) echo "STYX_REKEY_STRICT must be 0 or 1, not '$strict'" >&2; exit 2 ;; esac
: "${STYX_NETNS_PEER:?}" "${STYX_NETNS_STREAM:?}" "${STYX_NETNS_FLOOD:?}"

id=$(printf '%04x' $(($$ % 65536)))
nsA=styxA$id nsB=styxB$id
vA=vA$id vB=vB$id
tun=styx$id wgif=wg$id
work=$(mktemp -d "/tmp/styx-netns-$scenario-$impl-$role.XXXXXX")
mtu=1420
pids=()

log() { # to stderr (ctest shows it on failure) and to the kept logs
    printf '[%s %s/%s/%s] %s\n' "$(date +%T)" "$scenario" "$impl" "$role" "$*" |
        tee -a "$work/run.log" >&2
}
fail() {
    log "FAIL: $*"
    # Stop Styx first, so its summary (drop counters) is in the log below.
    if [[ -n ${styx_pid:-} ]]; then
        kill -TERM "$styx_pid" 2>/dev/null || true
        wait "$styx_pid" 2>/dev/null || true
    fi
    log "--- styx.log"; cat "$work/styx.log" >&2 || true
    if [[ $impl == wggo ]]; then log "--- wireguard-go.log"; tail -50 "$work/wggo.log" >&2 || true; fi
    log "--- wg show"; ip netns exec "$nsB" wg show "$wgif" >&2 || true
    exit 1
}

cleanup() {
    local rc=$?
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    ip netns del "$nsA" 2>/dev/null || true
    ip netns del "$nsB" 2>/dev/null || true
    if [[ -n ${STYX_NETNS_LOGS:-} ]]; then
        mkdir -p "$STYX_NETNS_LOGS"
        cp -r "$work" "$STYX_NETNS_LOGS/" 2>/dev/null || true
        chmod -R a+rX "$STYX_NETNS_LOGS" 2>/dev/null || true
    fi
    rm -rf "$work"
    exit "$rc"
}
trap cleanup EXIT

inA() { ip netns exec "$nsA" "$@"; }
inB() { ip netns exec "$nsB" "$@"; }

# wait_for PATTERN [TIMEOUT_S] [COUNT]: COUNT lines of styx.log match PATTERN.
wait_for() {
    local pattern=$1 timeout=${2:-15} count=${3:-1} i
    for ((i = 0; i < timeout * 10; i++)); do
        if (($(grep -c -E -- "$pattern" "$work/styx.log" || true) >= count)); then return 0; fi
        sleep 0.1
    done
    fail "timed out after ${timeout}s waiting for $count x '$pattern'"
}
count_of() { grep -c -E -- "$1" "$work/styx.log" || true; }
time_of() { grep -E -- "$1" "$work/styx.log" | sed -n "${2:-1}p" | sed 's/^t=\([0-9.]*\).*/\1/'; }

# --- topology -------------------------------------------------------------
setup() {
    ip netns add "$nsA"
    ip netns add "$nsB"
    ip link add "$vA" netns "$nsA" type veth peer name "$vB" netns "$nsB"
    inA ip link set lo up
    inB ip link set lo up
    inA ip addr add 192.0.2.1/24 dev "$vA"
    inA ip addr add 192.0.2.3/24 dev "$vA"
    inB ip addr add 192.0.2.2/24 dev "$vB"
    inA ip link set "$vA" up
    inB ip link set "$vB" up

    styx_key=$(wg genkey); styx_pub=$(wg pubkey <<<"$styx_key")
    stock_key=$(wg genkey); stock_pub=$(wg pubkey <<<"$stock_key")
    psk=$(wg genpsk)
    printf '%s\n' "$stock_key" >"$work/stock.key"
    printf '%s\n' "$psk" >"$work/psk"

    # IPv4 only inside the tunnel: no IPv6 link-local or MLD packets, so the
    # first packet after a handshake is one the test sent.
    inA sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
    inB sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
    inA ip tuntap add dev "$tun" mode tun
    inA ip addr add 10.77.0.1/24 dev "$tun"
    inA ip link set "$tun" mtu "$mtu" txqueuelen 10000 up

    case $impl in
    kernel)
        inB ip link add "$wgif" type wireguard
        ;;
    wggo)
        : "${WIREGUARD_GO:?}"
        ip netns exec "$nsB" env LOG_LEVEL=verbose "$WIREGUARD_GO" -f "$wgif" \
            >"$work/wggo.log" 2>&1 &
        pids+=($!)
        local i
        for ((i = 0; i < 50; i++)); do
            [[ -S /var/run/wireguard/$wgif.sock ]] && break
            sleep 0.1
        done
        [[ -S /var/run/wireguard/$wgif.sock ]] || fail "wireguard-go did not create its UAPI socket"
        ;;
    esac
    inB wg set "$wgif" private-key "$work/stock.key" listen-port 51820 \
        peer "$styx_pub" preshared-key "$work/psk" allowed-ips 10.77.0.1/32 \
        endpoint 192.0.2.1:51820
    inB ip addr add 10.77.0.2/24 dev "$wgif"
    inB ip link set "$wgif" mtu "$mtu" txqueuelen 10000 up
}

start_styx() { # extra peer options
    # `ip netns exec` execs the program, so $! is the peer itself and
    # signals reach it (a backgrounded shell function would be a subshell).
    ip netns exec "$nsA" "$STYX_NETNS_PEER" --tun "$tun" --private-key "$styx_key" \
        --peer "$stock_pub" --psk "$psk" --allowed-ip 10.77.0.2/32 --mtu "$mtu" "$@" \
        >"$work/styx.log" 2>&1 &
    styx_pid=$!
    pids+=("$styx_pid")
    wait_for ' ready' 5
}

ping_ok() { # NS DST [SIZE]: three pings, DF set, all answered
    local ns=$1 dst=$2 size=${3:-56}
    ip netns exec "$ns" ping -q -n -c 3 -i 0.2 -W 2 -M do -s "$size" "$dst" >"$work/ping.out" 2>&1 ||
        fail "ping $dst size $size from $ns: $(cat "$work/ping.out")"
}

# Full-MTU packets both ways: a 1420-byte inner IPv4 packet (ICMP payload
# 1420 - 20 - 8), and one byte more must not fit (DF set).
full_mtu_both_ways() {
    ping_ok "$nsA" 10.77.0.2 $((mtu - 28))
    ping_ok "$nsB" 10.77.0.1 $((mtu - 28))
    if inA ping -q -n -c 1 -W 1 -M do -s $((mtu - 27)) 10.77.0.2 >/dev/null 2>&1; then
        fail "a packet one byte over the MTU went through with DF set"
    fi
}

data_both_ways() {
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    full_mtu_both_ways
}

# --- scenarios ------------------------------------------------------------
basic() {
    if [[ $role == styx ]]; then
        start_styx --endpoint 192.0.2.2:51820 --initiate
        wait_for ' established'
        # §4.2: with no data queued, the initiator confirms with a keepalive.
        wait_for ' keepalive-tx why=confirmation'
    else
        start_styx
        inB ping -q -n -c 1 -W 5 10.77.0.1 >/dev/null || fail "first ping from the stock initiator"
        wait_for ' responded'
        wait_for ' promoted'
    fi
    data_both_ways
    # Keepalives from the stock side. Enabled only now: set at configuration
    # time, it starts a handshake before Styx listens.
    inB wg set "$wgif" peer "$styx_pub" persistent-keepalive 1
    wait_for ' keepalive-rx' 5
    # Passive keepalive from Styx: data arrives, nothing goes back for 10 s.
    # The receiver is silent (no ICMP port unreachable comes back).
    inA "$STYX_NETNS_STREAM" recv --port 7009 --seconds 14 --idle 14 >/dev/null &
    pids+=($!)
    sleep 0.3
    inB "$STYX_NETNS_STREAM" send --dst 10.77.0.1:7009 --rate 1000 --seconds 0.001 --size 64 >/dev/null
    wait_for ' keepalive-tx why=passive' 15
    (($(count_of ' established| responded') >= 1)) || fail "no handshake"
}

simultaneous() {
    # 300 ms each way on the underlay, so both initiations are in flight at
    # once (§4.2: no tie-break; each side completes one handshake as
    # responder and one as initiator).
    inA tc qdisc add dev "$vA" root netem delay 300ms
    inB tc qdisc add dev "$vB" root netem delay 300ms
    start_styx --endpoint 192.0.2.2:51820
    inB ping -q -n -c 1 -W 1 10.77.0.1 >/dev/null 2>&1 &
    kill -USR2 "$styx_pid"
    wait_for ' initiation-sent' 5
    wait_for ' initiation-received-while-pending' 5
    wait_for ' responded' 10
    wait_for ' established' 10
    inA tc qdisc del dev "$vA" root
    inB tc qdisc del dev "$vB" root
    data_both_ways
}

cookie() {
    if [[ $role == styx ]]; then
        # The stock responder under load: Styx must take its cookie reply and
        # retry with mac2.
        ip netns exec "$nsA" "$STYX_NETNS_FLOOD" --target 192.0.2.2:51820 \
            --public "$stock_pub" --source 192.0.2.3 --seconds 60 >"$work/flood.log" 2>&1 &
        local flood=$!
        pids+=("$flood")
        # Wait until the flood draws cookie replies: the target is under load.
        local i
        for ((i = 0; i < 100; i++)); do
            grep -q 'replies=[1-9]' "$work/flood.log" && break
            sleep 0.1
        done
        grep -q 'replies=[1-9]' "$work/flood.log" || fail "the flood never put the responder under load"
        start_styx --endpoint 192.0.2.2:51820 --initiate
        wait_for ' cookie-stored' 20
        wait_for ' established' 30
        kill "$flood" 2>/dev/null || true
        log "flood: $(tail -1 "$work/flood.log")"
        # Let the responder's handshake backlog drain before the data checks.
        sleep 2
    else
        # Styx as responder, forced under load: the stock initiator must take
        # Styx's cookie reply and retry with mac2 (after its REKEY_TIMEOUT).
        start_styx --under-load
        inB ping -q -n -c 1 -W 1 10.77.0.1 >/dev/null 2>&1 || true
        wait_for ' cookie-reply-sent' 5
        wait_for ' responded' 20
        wait_for ' promoted' 10
    fi
    data_both_ways
}

clock_back() {
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    data_both_ways
    # §2.3: the wall clock steps back an hour; the next initiation must still
    # carry a timestamp newer than the last, or the stock responder drops it.
    kill -USR1 "$styx_pid"
    wait_for ' wall-clock-stepped-back' 5
    wait_for 'initiation-sent wall_clock_behind=[1-9]' 5
    wait_for ' established' 10 2
    data_both_ways
}

# Paced, sequence-numbered streams both ways through the tunnel; prints the
# two receivers' reports. Fails on any loss or duplicate. Leaves each
# receiver's gap runs in $work/TAG.gapsA and .gapsB.
stream_both_ways() { # RATE SECONDS TAG
    local rate=$1 secs=$2 tag=$3 size=$((mtu - 28))
    inA "$STYX_NETNS_STREAM" recv --port 7001 --seconds $((secs + 15)) --idle 3 \
        --gaps "$work/$tag.gapsA" >"$work/$tag.rxA" &
    local ra=$!
    inB "$STYX_NETNS_STREAM" recv --port 7002 --seconds $((secs + 15)) --idle 3 \
        --gaps "$work/$tag.gapsB" >"$work/$tag.rxB" &
    local rb=$!
    sleep 0.3
    inA "$STYX_NETNS_STREAM" send --dst 10.77.0.2:7002 --rate "$rate" --seconds "$secs" --size "$size" >"$work/$tag.txA" &
    local sa=$!
    inB "$STYX_NETNS_STREAM" send --dst 10.77.0.1:7001 --rate "$rate" --seconds "$secs" --size "$size" >"$work/$tag.txB" &
    local sb=$!
    wait "$sa" "$sb" "$ra" "$rb" || true
    local ok=0
    for d in A:B B:A; do
        local from=${d%:*} to=${d#*:}
        local sent got missing dup
        sent=$(sed -n 's/^sent=\([0-9]*\).*/\1/p' "$work/$tag.tx$from")
        got=$(sed -n 's/^received=\([0-9]*\).*/\1/p' "$work/$tag.rx$to")
        missing=$(sed -n 's/.*missing=\([0-9]*\).*/\1/p' "$work/$tag.rx$to")
        dup=$(sed -n 's/.*duplicates=\([0-9]*\).*/\1/p' "$work/$tag.rx$to")
        log "$tag $from->$to rate=$rate sent=$sent received=$got missing=$missing duplicates=$dup $(grep gap_runs "$work/$tag.rx$to") $(grep -o 'max_late_ms=[0-9.]*' "$work/$tag.tx$from")"
        if [[ -z $sent || -z $got || $got != "$sent" || $dup != 0 ]]; then ok=1; fi
    done
    return $ok
}

# The rekey during a paced stream (§10.4). Decision 0017: the stream runs at
# half the calibrated loss-free rate, and the test fails on loss around the
# rekey only if it is worse than the stream's loss elsewhere
# (rekey_window.py); duplicates, or any data packet Styx drops for a keypair
# reason, fail outright.
rekey() {
    if [[ $role == styx ]]; then
        start_styx --endpoint 192.0.2.2:51820 --initiate
        wait_for ' established'
    else
        start_styx
        inB ping -q -n -c 1 -W 5 10.77.0.1 >/dev/null || fail "first ping from the stock initiator"
        wait_for ' promoted'
    fi
    local t0
    t0=$(awk '{print $1}' /proc/uptime)
    # Calibration (decision 0016): the highest rate that streams 3 s both
    # ways with no loss. The test runs at half of it (decision 0017): at 80%
    # a loaded 2-vCPU runner lost ~0.6% all through the stream.
    local best=0 r
    for r in 1000 2000 5000 10000 20000 40000 80000; do
        if stream_both_ways "$r" 3 "cal$r"; then best=$r; else break; fi
    done
    ((best > 0)) || fail "no loss-free rate, even 1000 pps"
    log "loss rule: $( ((strict == 1)) && echo "strict (no loss anywhere)" || echo "windowed (around the rekey, against the background)")"
    local rate=$((best / 2))
    # Run until the first keypair is 150 s old: past REKEY_AFTER_TIME (120 s),
    # through the new handshake and the switch to the new keypair.
    local now elapsed secs
    now=$(awk '{print $1}' /proc/uptime)
    elapsed=$(awk -v a="$now" -v b="$t0" 'BEGIN{printf "%d", a-b}')
    secs=$((150 - elapsed))
    log "calibrated: best=$best pps, streaming $rate pps both ways for ${secs}s"
    local before
    before=$(count_of ' established| responded')
    local main_lost=0
    stream_both_ways "$rate" "$secs" main || { main_lost=1; log "main stream lost packets; checking where"; }
    local after
    after=$(count_of ' established| responded')
    ((after > before)) || fail "no rekey happened during the stream ($before -> $after handshakes)"
    if [[ $role == stock ]]; then
        (($(count_of ' promoted') >= 2)) || fail "the new keypair was never promoted"
    fi
    rekey_window "$rate"
    # Strict mode (the default): §10.4 as written, no loss anywhere. The
    # window analysis above still ran, for the log.
    if ((strict == 1 && main_lost == 1)); then
        fail "loss in the stream (STYX_REKEY_STRICT=1: no loss allowed anywhere)"
    fi
}

# rekey_window RATE: where the main stream's loss fell relative to the rekey.
# The window runs from 3 s before the rekey's first event to 2 s after its
# last: before, because packets sent before the handshake may still sit in a
# socket or TUN queue when the keypairs change (the failing CI run's
# handshake response waited 1.4 s behind data); after, for the stock peer's
# own switch, which follows Styx's confirmation or promotion. Decision 0017.
rekey_window() {
    local rate=$1 first last events=() name t
    if [[ $role == styx ]]; then
        # The second keypair: Styx's rekey-wanted, its initiation, and the
        # establishment (the initiator's switch) with its confirmation.
        first=$(time_of ' rekey-wanted')
        last=$(time_of ' established' "$(count_of ' established')")
        for name in rekey-wanted initiation-sent established keepalive-tx; do
            t=$(time_of " $name" "$(count_of " $name")")
            if [[ -n $t ]]; then events+=(--event "$name" "$t"); fi
        done
    else
        # The second keypair: the stock initiator's handshake reaches Styx
        # (responded), and Styx promotes it on the first data under it.
        first=$(time_of ' responded' 2)
        last=$(time_of ' promoted' 2)
        for name in responded promoted; do
            t=$(time_of " $name" 2)
            if [[ -n $t ]]; then events+=(--event "$name" "$t"); fi
        done
    fi
    [[ -n $first && -n $last ]] || fail "rekey events missing from styx.log (first='$first' last='$last')"
    local dir args=() start sent max late=0 l
    for dir in A:B B:A; do
        local from=${dir%:*} to=${dir#*:}
        start=$(sed -n 's/^start=\([0-9.]*\).*/\1/p' "$work/main.tx$from")
        sent=$(sed -n 's/^sent=\([0-9]*\).*/\1/p' "$work/main.tx$from")
        max=$(sed -n 's/.* max=\([0-9]*\).*/\1/p' "$work/main.rx$to")
        l=$(sed -n 's/.*max_late_ms=\([0-9.]*\).*/\1/p' "$work/main.tx$from")
        [[ -n $start && -n $sent && -n $max && -n $l ]] || fail "main stream $from->$to left no report"
        late=$(awk -v a="$late" -v b="$l" 'BEGIN{print (b > a) ? b : a}')
        args+=(--dir "$from->$to" "$start" "$sent" "$max" "$work/main.gaps$to")
        local dup
        dup=$(sed -n 's/.*duplicates=\([0-9]*\).*/\1/p' "$work/main.rx$to")
        [[ $dup == 0 ]] || fail "main stream $from->$to delivered $dup duplicates"
    done
    local w0 w1
    w0=$(awk -v t="$first" 'BEGIN{printf "%.6f", t - 3}')
    w1=$(awk -v t="$last" 'BEGIN{printf "%.6f", t + 2}')
    local rc=0
    "${STYX_PYTHON:-python3}" -B "$(dirname "$0")/rekey_window.py" --rate "$rate" \
        --late-ms "$late" --window "$w0" "$w1" "${events[@]}" "${args[@]}" \
        >"$work/window.txt" 2>&1 || rc=$?
    while read -r line; do log "$line"; done <"$work/window.txt"
    # Styx's own drops during the stream: a keypair reason (unknown index,
    # expired, failed authentication) or a full send queue is a key-switch
    # fault whatever the background loss. Replays are not: a duplicate on
    # the wire is dropped by design.
    if grep -E ' drop what=(rx_drop_(unknown_index|expired|auth_failed)|queue_full_drop)' "$work/styx.log" >&2; then
        fail "Styx dropped data for a keypair reason during the rekey stream"
    fi
    ((rc == 0)) || fail "loss around the rekey beyond the stream's background loss"
}

# §10.1: capture a real handshake with the kernel and cross-check it against
# the Python reference implementation (tests/netns/check_transcript.py).
transcript() {
    [[ $impl == kernel ]] || fail "the transcript check runs against the kernel"
    wg genkey >"$work/ephemeral"
    printf '%s\n' "$styx_key" >"$work/styx.key"
    ip netns exec "$nsA" "$STYX_NETNS_CAPTURE" --dev "$vA" --port 51820 --seconds 30 \
        >"$work/capture.txt" 2>"$work/capture.err" &
    local cap=$!
    pids+=("$cap")
    local i
    for ((i = 0; i < 50; i++)); do grep -q capturing "$work/capture.txt" && break; sleep 0.1; done
    start_styx --endpoint 192.0.2.2:51820 --initiate --test-ephemeral "$work/ephemeral"
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    ping_ok "$nsA" 10.77.0.2 $((mtu - 28))
    sleep 0.3
    kill -TERM "$cap"
    wait "$cap" 2>/dev/null || true
    log "captured $(grep -c '^out ' "$work/capture.txt") out, $(grep -c '^in ' "$work/capture.txt") in"
    "${STYX_PYTHON:-python3}" -B "$(dirname "$0")/check_transcript.py" \
        --styx-private "$work/styx.key" --kernel-private "$work/stock.key" \
        --psk "$work/psk" --ephemeral "$work/ephemeral" \
        --capture "$work/capture.txt" --mtu "$mtu" >"$work/check.txt" 2>&1 ||
        { cat "$work/check.txt" >&2; fail "the reference implementation disagrees with the transcript"; }
    while read -r line; do log "$line"; done <"$work/check.txt"
}

# --- main -----------------------------------------------------------------
log "kernel $(uname -r); $(wg --version 2>&1 | head -1)"
if [[ $impl == wggo ]]; then log "wireguard-go $("$WIREGUARD_GO" --version 2>&1 | head -1)"; fi
setup
case $scenario in
basic) basic ;;
simultaneous) simultaneous ;;
cookie) cookie ;;
clock-back) clock_back ;;
rekey) rekey ;;
transcript) transcript ;;
*) fail "unknown scenario $scenario" ;;
esac
kill -TERM "$styx_pid" 2>/dev/null || true
wait "$styx_pid" 2>/dev/null || true
grep ' summary' "$work/styx.log" >&2 || true
if grep -q 'rx_drop_auth_failed\|rx_drop_replay' "$work/styx.log"; then
    # Replays of in-flight duplicates are harmless; auth failures are not.
    grep -q 'rx_drop_auth_failed' "$work/styx.log" && fail "data packets failed authentication"
fi
log PASS
