#!/usr/bin/env bash
# Interop scenarios of feature 1 §10.4 (M5): Styx (tests/netns/peer.cpp)
# against Linux kernel WireGuard or wireguard-go, each in its own network
# namespace, joined by a veth pair. Test-only. Needs root (CAP_NET_ADMIN,
# CAP_SYS_ADMIN for `ip netns`); ctest label "netns". Decision 0016.
#
# Usage: run.sh SCENARIO IMPL ROLE
#   SCENARIO  basic | simultaneous | cookie | clock-back | rekey | transcript;
#             engine mode only: roam | crashloop | sigterm | wedge |
#             backpressure | socket-drops | lost-handshake | gro | tcp-drops |
#             stall | nonce | rekey-load | ofo | churn | combo | hello |
#             mtu-local | mtu-fixed | forged-icmp | ptb-flood |
#             pmtu-path-PATH-FAMILY | pmtu-loss | pmtu-small | pmtu-stock |
#             pmtu-shrink-FAMILY | pmtu-roam;
#             by hand only:
#             baseline, m5-gro, ceiling (IMPL engine)
#   IMPL      kernel | wggo; engine (side B runs a second engine; gro only)
#   ROLE      styx (Styx initiates) | stock (the stock peer initiates);
#             ignored by simultaneous
# Environment: STYX_NETNS_PEER, STYX_NETNS_STREAM, STYX_NETNS_FLOOD,
#   STYX_NETNS_CAPTURE (paths), STYX_PYTHON (for transcript),
#   WIREGUARD_GO (path, for IMPL=wggo), STYX_NETNS_LOGS (optional directory
#   to keep logs in), STYX_REKEY_STRICT (rekey only: 1, the default, fails on
#   any loss anywhere in the stream, §10.4 as written, for quiet machines;
#   0 judges loss only around the rekey against the stream's background, for
#   shared CI runners. Decision 0017), STYX_LOST_K (lost-handshake only: the
#   number of rekey initiations to drop), STYX_ENGINE_OFFLOAD (engine mode:
#   auto or off, written as [Styx] Offload; unset leaves the default, auto),
#   STYX_ENGINE_STEAL_ALWAYS (engine mode: 1 passes --test-steal-always, so
#   STYX_NETNS_ENGINE must be styx-engine-testhooks; Feature 5 §4).
#
# Engine mode (feature 2 M3; decision 0024): with STYX_NETNS_ENGINE set to
# a styx-engine binary, Styx is the engine instead of the test peer, run
# from a config file with STYX_ENGINE_WORKERS workers (default 1) and a
# dummy peer before the stock one, so the stock peer is PeerId 1 and its
# owner worker is 1 % W. STYX_ALLOC_GUARD (the alloc-guard library) is
# preloaded; after the engine stops, any allocation on a styx-w* or styx-hs
# thread after READY fails the test. Engine-only scenarios: roam, and the
# M4 ones (decision 0025): crashloop, sigterm and wedge. wedge runs
# STYX_NETNS_TESTHOOKS (styx-engine-testhooks) in place of the engine.
# Engine mode runs basic, cookie (stock initiates), rekey, roam and the M4
# scenarios.
#
# Layout:  ns A: veth 192.0.2.1 (+ .3 for the flood), TUN 10.77.0.1/24, Styx
#          ns B: veth 192.0.2.2, wg 10.77.0.2/24, stock WireGuard
set -euo pipefail

scenario=${1:?scenario} impl=${2:?impl} role=${3:-styx}
engine=${STYX_NETNS_ENGINE:-}
workers=${STYX_ENGINE_WORKERS:-1}
steal_args=()
if [[ ${STYX_ENGINE_STEAL_ALWAYS:-0} == 1 ]]; then steal_args=(--test-steal-always); fi
strict=${STYX_REKEY_STRICT:-1}
case $strict in 0 | 1) ;; *) echo "STYX_REKEY_STRICT must be 0 or 1, not '$strict'" >&2; exit 2 ;; esac
: "${STYX_NETNS_PEER:?}" "${STYX_NETNS_STREAM:?}" "${STYX_NETNS_FLOOD:?}"

id=$(printf '%04x' $(($$ % 65536)))
nsA=styxA$id nsB=styxB$id nsR1=styxR$id nsR2=styxS$id
vA=vA$id vB=vB$id
tun=styx$id wgif=wg$id
work=$(mktemp -d "/tmp/styx-netns-$scenario-$impl-$role${engine:+-w$workers}.XXXXXX")
mtu=1420
pids=()

log() { # to stderr (ctest shows it on failure) and to the kept logs
    printf '[%s %s/%s/%s%s] %s\n' "$(date +%T)" "$scenario" "$impl" "$role" "${engine:+/engine-w$workers}" "$*" |
        tee -a "$work/run.log" >&2
}
fail() {
    log "FAIL: $*"
    # Stop Styx first, so its summary (drop counters) is in the log below.
    if [[ -n ${styx_pid:-} ]]; then
        kill -TERM "$styx_pid" 2>/dev/null || true
        wait "$styx_pid" 2>/dev/null || true
    fi
    # A stream test that failed: was it a receive buffer overflowing (CF-6)?
    # Decision 0033 item 3.
    case $scenario in rekey | lost-handshake) drops_report ;; esac
    log "--- styx.log"; cat "$work/styx.log" >&2 || true
    if [[ $impl == wggo ]]; then log "--- wireguard-go.log"; tail -50 "$work/wggo.log" >&2 || true; fi
    log "--- wg show"; ip netns exec "$nsB" wg show "$wgif" >&2 || true
    exit 1
}

cleanup() {
    local rc=$? j
    # A silent set -e exit: name the command, as fail() would.
    if ((rc)) && [[ -n ${err_at:-} ]] && ! grep -q 'FAIL:' "$work/run.log"; then log "FAIL: exited at line $err_at"; fi
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    # Background jobs outside pids (bulk_tcp's receiver, a flow subshell)
    # would block the wait below forever.
    for j in $(jobs -p); do
        pkill -P "$j" 2>/dev/null || true
        kill "$j" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    ip netns del "$nsA" 2>/dev/null || true
    ip netns del "$nsB" 2>/dev/null || true
    ip netns del "$nsR1" 2>/dev/null || true
    ip netns del "$nsR2" 2>/dev/null || true
    if [[ -n ${STYX_NETNS_LOGS:-} ]]; then
        mkdir -p "$STYX_NETNS_LOGS"
        cp -r "$work" "$STYX_NETNS_LOGS/" 2>/dev/null || true
        chmod -R a+rX "$STYX_NETNS_LOGS" 2>/dev/null || true
    fi
    rm -rf "$work"
    exit "$rc"
}
trap cleanup EXIT

# Before the ctest timeout kills this script with no logs: dump where each
# process waits, the inner TCP state and the engine logs, then keep them.
watchdog() { # runs in a subshell forked at start, so it finds the engines itself
    set +e
    sleep "$1"
    {
        echo "=== watchdog: ctest timeout in 10 s"
        ps -eo pgid,pid,ppid,stat,wchan:24,etimes,args --forest | awk -v g="$(ps -o pgid= $$ | tr -d ' ')" 'NR == 1 || $1 == g'
        for p in $(pgrep -f -- "--config $work/engine"); do
            for t in /proc/"$p"/task/*; do echo "engine $p task ${t##*/}: $(cat "$t"/comm 2>/dev/null) $(cat "$t"/wchan 2>/dev/null)"; done
        done
        for ns in "$nsA" "$nsB"; do echo "--- ss $ns"; ip netns exec "$ns" ss -tin 2>&1 | head -20; done
        for f in "$work"/styx.log "$work"/styxB.log; do [[ -f $f ]] && { echo "--- tail $(basename "$f")"; tail -25 "$f"; }; done
    } >"$work/watchdog.txt" 2>&1
    cat "$work/watchdog.txt" >&2
    if [[ -n ${STYX_NETNS_LOGS:-} ]]; then
        mkdir -p "$STYX_NETNS_LOGS"; cp -r "$work" "$STYX_NETNS_LOGS/" 2>/dev/null; chmod -R a+rX "$STYX_NETNS_LOGS" 2>/dev/null
    fi
}
if [[ ${STYX_NETNS_TIMEOUT:-0} -gt 20 ]]; then
    watchdog $((STYX_NETNS_TIMEOUT - 10)) &
fi
set -E
trap 'err_at="$LINENO: $BASH_COMMAND (exit $?)"' ERR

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
# The engine prefixes its lines with "styx-engine: ".
time_of() { grep -E -- "$1" "$work/styx.log" | sed -n "${2:-1}p" | sed 's/^\(styx-engine: \)\{0,1\}t=\([0-9.]*\).*/\2/'; }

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
    if [[ -n $engine ]]; then
        # The engine attaches one queue per worker (§3.4).
        inA ip tuntap add dev "$tun" mode tun multi_queue
    else
        inA ip tuntap add dev "$tun" mode tun
    fi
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
    engine)
        inB ip tuntap add dev "$wgif" mode tun multi_queue
        ;;
    esac
    if [[ $impl != engine ]]; then
        inB wg set "$wgif" private-key "$work/stock.key" listen-port 51820 \
            peer "$styx_pub" preshared-key "$work/psk" allowed-ips 10.77.0.1/32 \
            endpoint 192.0.2.1:51820
    fi
    inB ip addr add 10.77.0.2/24 dev "$wgif"
    inB ip link set "$wgif" mtu "$mtu" txqueuelen 10000 up
}

# Engine mode: the test peer's options mapped onto an engine config.
# --endpoint E goes into the config; --initiate sends a packet into the
# tunnel once the engine is ready, which starts its handshake (§9.3: a
# staged packet); --under-load floods the engine's handshake thread for real
# (§12 M3: "responder forced under load").
start_engine() {
    local endpoint="" initiate=0 under_load=0 extra=()
    while (($#)); do
        case $1 in
        --endpoint) endpoint=$2; shift 2 ;;
        --initiate) initiate=1; shift ;;
        --under-load) under_load=1; shift ;;
        --extra) extra+=("$2"); shift 2 ;; # passed to the program as is
        *) fail "start_engine: unsupported option $1" ;;
        esac
    done
    local dummy_pub
    dummy_pub=$(wg genkey | wg pubkey)
    {
        printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n' "$styx_key"
        printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.99.0.1/32\n\n' "$dummy_pub"
        printf '[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.77.0.2/32%s\n' "$stock_pub" "$psk" "${allowed_a:-}"
        if [[ -n $endpoint ]]; then printf 'Endpoint = %s\n' "$endpoint"; fi
        printf '\n[Styx]\nInterfaceName = %s\nMTU = %s\nWorkers = %s\nMaxPeers = 4\n' "$tun" "$mtu" "$workers"
        # Feature 4 §11.2: the matrix runs with offloads on (the default)
        # and again with STYX_ENGINE_OFFLOAD=off.
        if [[ -n ${STYX_ENGINE_OFFLOAD:-} ]]; then printf 'Offload = %s\n' "$STYX_ENGINE_OFFLOAD"; fi
        if [[ -n ${styx_peer_a:-} ]]; then printf '\n[StyxPeer]\nPublicKey = %s\n%s\n' "$stock_pub" "$styx_peer_a"; fi
    } >"$work/engine.conf"
    chmod 600 "$work/engine.conf"
    if ((under_load)); then
        inB ip addr add 192.0.2.4/24 dev "$vB"
        ip netns exec "$nsB" "$STYX_NETNS_FLOOD" --target 192.0.2.1:51820 \
            --public "$styx_pub" --source 192.0.2.4 --seconds 60 >"$work/flood.log" 2>&1 &
        flood_pid=$!
        pids+=("$flood_pid")
    fi
    launch_engine "${extra[@]}"
    wait_for ' ready$' 10
    if ((under_load)); then
        local i
        for ((i = 0; i < 100; i++)); do
            grep -q 'replies=[1-9]' "$work/flood.log" && break
            sleep 0.1
        done
        grep -q 'replies=[1-9]' "$work/flood.log" || fail "the flood never put the engine under load"
    fi
    if ((initiate)); then
        inA ping -q -n -c 1 -W 1 10.77.0.2 >/dev/null 2>&1 &
    fi
}

# Starts the engine on the config start_engine wrote, appending to the log
# (a restart keeps the earlier runs' lines).
launch_engine() {
    ip netns exec "$nsA" env RUNTIME_DIRECTORY="$work/run" \
        STYX_ALLOC_GUARD_OUT="$work/alloc.txt" ${STYX_ALLOC_GUARD:+LD_PRELOAD="$STYX_ALLOC_GUARD"} \
        "$engine" --config "$work/engine.conf" "${steal_args[@]}" "$@" >>"$work/styx.log" 2>&1 &
    styx_pid=$!
    pids+=("$styx_pid")
}

# Engine mode, after the engine stopped: the alloc guard's report, and the
# per-worker counters.
check_engine() {
    [[ -n $engine ]] || return 0
    grep -E ' (worker-)?summary' "$work/styx.log" >&2 || fail "the engine left no summary"
    if grep -E ' worker-summary .* misrouted=[1-9]' "$work/styx.log" >&2; then
        fail "data packets arrived on a worker that does not own their peer"
    fi
    # Feature 3 §6.3, §11.2: the lifecycle safety net never had to act.
    grep -E ' lifecycle-summary ' "$work/styx.log" >&2 || fail "the engine left no lifecycle summary"
    if grep -E ' lifecycle-summary lifecycle_sweep_corrections=[1-9]' "$work/styx.log" >&2; then
        fail "the lifecycle sweep corrected a lost edge or a wrong deadline"
    fi
    if [[ -n ${STYX_ALLOC_GUARD:-} ]]; then
        [[ -f $work/alloc.txt ]] || fail "the alloc guard wrote no report"
        log "alloc guard: $(tr '\n' ' ' <"$work/alloc.txt")"
        grep -q '^armed=1' "$work/alloc.txt" || fail "the alloc guard never saw READY"
        if grep -E '^thread=styx-(w[0-9]+|hs) allocations=[1-9]' "$work/alloc.txt" >&2; then
            fail "a worker or the handshake thread allocated after READY"
        fi
    fi
}

start_styx() { # extra peer options
    if [[ -n $engine ]]; then
        start_engine "$@"
        return
    fi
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
        if [[ -n ${flood_pid:-} ]]; then
            kill "$flood_pid" 2>/dev/null || true
            log "flood: $(tail -1 "$work/flood.log")"
            sleep 1
        fi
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
#
# rekey K: with K > 0, the lost-handshake scenario of feature 3 §11.3. Once
# the first handshake is done, an nftables rule drops the next K
# initiations from the side that will rekey (Styx if it initiated, else the
# stock peer); the stream runs until those K retries and the rekey after
# them are done, and loss is judged by the windowed rule.
rekey() {
    local k=${1:-0}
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
    if ((k > 0)); then
        drop_initiations "$k"
        strict=0 # §11.3: Feature 2's windowed rule
    fi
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
    # through the new handshake and the switch to the new keypair. With K
    # initiations lost, until K retries (at most 5.333 s apart, §5) and 15 s
    # more have passed: for K = 11, about 194 s, the last retry falling
    # before the old keypair's REJECT_AFTER_TIME (180 s).
    local age=150
    ((k > 0)) && age=$((120 + (k * 5333 + 999) / 1000 + 15))
    local now elapsed secs
    now=$(awk '{print $1}' /proc/uptime)
    elapsed=$(awk -v a="$now" -v b="$t0" 'BEGIN{printf "%d", a-b}')
    secs=$((age - elapsed))
    log "calibrated: best=$best pps, streaming $rate pps both ways for ${secs}s"
    local before
    before=$(count_of ' established| responded')
    local main_lost=0
    stream_both_ways "$rate" "$secs" main || {
        main_lost=1
        log "main stream lost packets; checking where"
        drops_report
    }
    local after
    after=$(count_of ' established| responded')
    ((after > before)) || fail "no rekey happened during the stream ($before -> $after handshakes)"
    if [[ $role == stock ]]; then
        (($(count_of ' promoted') >= 2)) || fail "the new keypair was never promoted"
    fi
    if ((k > 0)); then
        check_dropped "$k"
    fi
    rekey_window "$rate"
    # Strict mode (the default): §10.4 as written, no loss anywhere. The
    # window analysis above still ran, for the log.
    if ((strict == 1 && main_lost == 1)); then
        fail "loss in the stream (STYX_REKEY_STRICT=1: no loss allowed anywhere)"
    fi
}

# drop_initiations K: in the namespace of the side that will not rekey, an
# nftables rule drops the next K handshake initiations arriving from the
# side that will. An initiation is 148 bytes of UDP payload starting 01 00
# 00 00 (type 1): an IPv4 packet of 176 bytes. `quota until Q bytes` matches
# while the bytes it has counted, this packet's included, stay below Q, so
# Q = 176 K + 1 matches exactly the first K; check_dropped confirms it from
# the rule's counter.
drop_initiations() {
    local k=$1 ns=$nsB
    [[ $role == stock ]] && ns=$nsA
    ip netns exec "$ns" nft -f - <<NFT || fail "could not install the nftables rule"
table inet styx_lost {
    chain input {
        type filter hook input priority 0; policy accept;
        udp dport 51820 ip length 176 @th,64,32 0x01000000 quota until $((176 * k + 1)) bytes counter drop
    }
}
NFT
    log "dropping the next $k initiations into $([[ $role == stock ]] && echo Styx || echo the stock peer)"
}

# check_dropped K: the rule dropped exactly K initiations, and the rekey
# completed with the one after them. Styx as initiator: its initiations are
# the first handshake's, the K lost ones and the one answered (no other
# rekey fits in the stream). The stock peer as initiator: Styx answered its
# first initiation and the one after the K lost ones.
check_dropped() {
    local k=$1 ns=$nsB dropped
    [[ $role == stock ]] && ns=$nsA
    dropped=$(ip netns exec "$ns" nft list table inet styx_lost | sed -n 's/.*counter packets \([0-9]*\).*/\1/p')
    log "the rule dropped ${dropped:-?} initiations (wanted $k)"
    [[ $dropped == "$k" ]] || fail "the rule dropped ${dropped:-no} initiations, not $k"
    if [[ $role == styx ]]; then
        local sent
        sent=$(count_of ' initiation-sent')
        log "Styx sent $sent initiations: 1 + $k lost + 1"
        ((sent == k + 2)) || fail "Styx sent $sent initiations, not $((k + 2)) (1, then $k lost, then 1)"
        (($(count_of ' established') == 2)) || fail "the rekey did not complete exactly once"
    else
        (($(count_of ' responded') == 2)) || fail "Styx did not answer exactly the first initiation and the one after the $k lost"
    fi
}

# drops_report: datagrams the kernel dropped at a full socket buffer, before
# any program saw them (RcvbufErrors; in A the stream receiver's socket
# counts too), next to the engine's own count for its sockets (decision
# 0028). The namespaces are this test's alone, so the totals are this run's
# (decision 0027). The engine's figure is from its summary once it has
# stopped, else the sum of its last udp_socket_drops warning per worker.
drops_report() {
    local engine_drops=""
    if [[ -n $engine ]]; then
        # No match is normal (the engine still running, or no drops): under
        # set -e and pipefail a failing grep would end the script here.
        engine_drops=$( (grep ' summary rx_data=' "$work/styx.log" || true) |
            sed -n 's/.* socket_drops=\([0-9]*\).*/\1/p' | tail -1)
        if [[ -z $engine_drops ]]; then
            engine_drops=$( (grep ' warning what=udp_socket_drops' "$work/styx.log" || true) |
                sed -n 's/.* worker=\([0-9]*\) .* n=\([0-9]*\).*/\1 \2/p' |
                awk '{n[$1] = $2} END {t = 0; for (w in n) t += n[w]; print t}')
        fi
    fi
    log "udp drops in A: $(udp_drops "$nsA"); in B: $(udp_drops "$nsB")${engine:+; engine socket_drops=${engine_drops:-0}}"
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

# Engine mode (§12 M3): the stock peer changes its source address in the
# middle of a transfer. The engine's owner worker for the peer takes the new
# endpoint (the roaming rule runs in commit(), on the owner only), the
# tunnel keeps working both ways, and every data packet from the peer is
# received on its owner worker (check_engine: misrouted=0, and the
# per-worker counters below).
roam() {
    [[ -n $engine ]] || fail "roam runs in engine mode"
    local owner=$((1 % workers))
    start_styx
    inB ping -q -n -c 1 -W 5 10.77.0.1 >/dev/null || fail "first ping from the stock initiator"
    wait_for ' promoted'
    wait_for " endpoint-changed peer=1 worker=$owner" 5
    local size=$((mtu - 28))
    inA "$STYX_NETNS_STREAM" recv --port 7001 --seconds 20 --idle 3 >"$work/roam.rxA" &
    local ra=$!
    inB "$STYX_NETNS_STREAM" recv --port 7002 --seconds 20 --idle 3 >"$work/roam.rxB" &
    local rb=$!
    sleep 0.3
    inA "$STYX_NETNS_STREAM" send --dst 10.77.0.2:7002 --rate 2000 --seconds 8 --size "$size" >"$work/roam.txA" &
    local sa=$!
    inB "$STYX_NETNS_STREAM" send --dst 10.77.0.1:7001 --rate 2000 --seconds 8 --size "$size" >"$work/roam.txB" &
    local sb=$!
    sleep 3
    # New source address: add .4, drop .2 (the route keeps .4 as source).
    inB sysctl -q -w "net.ipv4.conf.$vB.promote_secondaries=1"
    inB ip addr add 192.0.2.4/24 dev "$vB"
    inB ip addr del 192.0.2.2/24 dev "$vB"
    log "stock peer moved from 192.0.2.2 to 192.0.2.4"
    wait_for " endpoint-changed peer=1 worker=$owner" 10 2
    wait "$sa" "$sb" "$ra" "$rb" || true
    log "roam A->B: $(cat "$work/roam.rxB" | tr '\n' ' ')"
    log "roam B->A: $(cat "$work/roam.rxA" | tr '\n' ' ')"
    if grep -E ' endpoint-changed peer=1 worker=' "$work/styx.log" | grep -v "worker=$owner" >&2; then
        fail "a worker other than the owner ($owner) changed the peer's endpoint"
    fi
    data_both_ways
    kill -TERM "$styx_pid" 2>/dev/null || true
    wait "$styx_pid" 2>/dev/null || true
    local w
    for ((w = 0; w < workers; w++)); do
        ((w == owner)) && continue
        if grep -E " worker-summary worker=$w rx_data=[1-9]" "$work/styx.log" >&2; then
            fail "worker $w received the peer's data; its owner is worker $owner"
        fi
    done
    grep -E " worker-summary worker=$owner rx_data=[1-9]" "$work/styx.log" >/dev/null ||
        fail "the owner worker $owner received no data"
}

# VM check bug 1: a responder that only learned its peer's endpoint. The
# peer forgets the session; the engine's unanswered data must rehandshake
# to the learned endpoint after about 15 s (Feature 3 stale rule).
stale_learned() {
    [[ -n $engine && $impl == kernel ]] || fail "stale-learned runs in engine mode against kernel WireGuard"
    start_styx
    inB ping -q -n -c 1 -W 5 10.77.0.1 >/dev/null || fail "first ping from the stock initiator"
    wait_for ' promoted'
    # The stock side forgets the session and has no endpoint to initiate to.
    inB ip link del "$wgif"
    inB ip link add "$wgif" type wireguard
    inB wg set "$wgif" private-key "$work/stock.key" listen-port 51820 \
        peer "$styx_pub" preshared-key "$work/psk" allowed-ips 10.77.0.1/32
    inB ip addr add 10.77.0.2/24 dev "$wgif"
    inB ip link set "$wgif" mtu "$mtu" up
    local t0=$SECONDS i
    for ((i = 0; i < 40; i++)); do
        inA ping -q -n -c 1 -W 1 10.77.0.2 >/dev/null 2>&1 && break
    done
    ((i < 40)) || fail "the engine never rehandshook to its learned endpoint in 40 s"
    log "engine got through again after $((SECONDS - t0)) s"
}

# VM check bug 2: an underlay MTU below the outer packet size. GSO sends
# must fall back to datagrams the kernel can fragment.
small_underlay() {
    [[ -n $engine ]] || fail "small-underlay runs in engine mode"
    inA ip link set "$vA" mtu 1280
    inB ip link set "$vB" mtu 1280
    start_styx --endpoint 192.0.2.2:51820
    ping_ok "$nsA" 10.77.0.2 $((mtu - 28))
    ping_ok "$nsB" 10.77.0.1 $((mtu - 28))
    bulk_tcp "$nsB" 10.77.0.2 7105 3 # A sends
    bulk_tcp "$nsA" 10.77.0.1 7106 3 # B sends
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $?"
    log "small-underlay: tx_gso_mtu_splits=$(sum_field "$work/styx.log" tx_gso_mtu_splits) bytes: $(cut -d' ' -f1 "$work"/bulk-710[56].out | tr '\n' ' ')"
    if grep -E ' drop what=udp_send_error' "$work/styx.log" >&2; then fail "sends failed under a 1280-byte underlay"; fi
}

# VM check bug 3: the TUN interface deleted under a running engine. The
# workers must not spin; the engine stops with a failure for systemd.
tun_deleted() {
    [[ -n $engine ]] || fail "tun-deleted runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820
    ping_ok "$nsA" 10.77.0.2
    inA ip link del "$tun"
    local i rc=0
    for ((i = 0; i < 50; i++)); do
        [[ -d /proc/$styx_pid ]] || break
        sleep 0.1
    done
    [[ ! -d /proc/$styx_pid ]] || fail "the engine still runs 5 s after its TUN was deleted"
    wait "$styx_pid" || rc=$?
    ((rc == 1)) || fail "the engine exited $rc after losing its TUN, not 1"
    grep -E 'stopping: styx-w[0-9]+ lost its TUN queue' "$work/styx.log" >&2 || fail "no log line for the lost TUN"
}

# Background pings both ways, 50 per second each, for the M4 scenarios'
# "during traffic"; replies are not checked.
background_pings() {
    inA ping -q -n -i 0.02 -W 1 10.77.0.2 >/dev/null 2>&1 &
    pids+=($!)
    inB ping -q -n -i 0.02 -W 1 10.77.0.1 >/dev/null 2>&1 &
    pids+=($!)
}

# Until DEADLINE (epoch ns): one ping each way, A first (A's packet makes a
# restarted engine initiate; the stock side then has the new session).
# 0.2 s timeouts: a ping sent before the new engine holds the TUN device is
# dropped, and a 1 s timeout would add a second to every measurement.
tunnel_up_by() {
    local deadline=$1
    while (($(date +%s%N) < deadline)); do
        if inA ping -q -n -c 1 -W 0.2 10.77.0.2 >/dev/null 2>&1 &&
            inB ping -q -n -c 1 -W 0.2 10.77.0.1 >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

# The engine log's count of READY lines reaching N, or fail after 10 s.
wait_ready_count() {
    local n=$1 i
    for ((i = 0; i < 1000; i++)); do
        (($(count_of ' ready$') >= n)) && return 0
        sleep 0.01
    done
    fail "start $n: no READY within 10 s"
}

# §12 M4: 100 times, SIGKILL at a random time during traffic, then restart;
# the tunnel carries traffic both ways again within 10 s each time.
crashloop() {
    [[ -n $engine ]] || fail "crashloop runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820
    data_both_ways
    background_pings
    local i t0 t_ready ready_ms=() up_ms=()
    for ((i = 1; i <= ${STYX_CRASHLOOP_ITERATIONS:-100}; i++)); do
        sleep "$(printf '0.%03d' $((RANDOM % 1000)))" # 0 to 1 s into the traffic
        kill -KILL "$styx_pid"
        wait "$styx_pid" 2>/dev/null || true
        t0=$(date +%s%N)
        launch_engine
        wait_ready_count $((i + 1))
        t_ready=$(date +%s%N)
        tunnel_up_by $((t0 + 10 * 1000000000)) ||
            fail "iteration $i: no traffic both ways within 10 s of the restart"
        ready_ms+=($(((t_ready - t0) / 1000000)))
        up_ms+=($((($(date +%s%N) - t0) / 1000000)))
    done
    # Per restart: to READY, and to one ping answered each way (both from
    # the restart; the ping step includes the new handshake).
    log "crashloop: $((i - 1)) kills; restart to READY ms: $(stats_ms "${ready_ms[@]}");" \
        "restart to traffic both ways ms: $(stats_ms "${up_ms[@]}")"
    (($(count_of ' ready$') == i)) || fail "expected $i starts, saw $(count_of ' ready$')"
}

stats_ms() { # VALUES...: "p50 X p90 Y max Z"
    printf '%s\n' "$@" | sort -n | awk '{v[NR] = $1} END {
        printf "p50 %d p90 %d max %d", v[int((NR + 1) / 2)], v[int((NR * 9 + 9) / 10)], v[NR]}'
}

# §12 M4: SIGTERM under load exits 0 within 1 s.
sigterm() {
    [[ -n $engine ]] || fail "sigterm runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820
    data_both_ways
    local size=$((mtu - 28))
    inA "$STYX_NETNS_STREAM" recv --port 7001 --seconds 15 --idle 15 >/dev/null &
    pids+=($!)
    inB "$STYX_NETNS_STREAM" recv --port 7002 --seconds 15 --idle 15 >/dev/null &
    pids+=($!)
    sleep 0.3
    inA "$STYX_NETNS_STREAM" send --dst 10.77.0.2:7002 --rate 20000 --seconds 10 --size "$size" >/dev/null &
    pids+=($!)
    inB "$STYX_NETNS_STREAM" send --dst 10.77.0.1:7001 --rate 20000 --seconds 10 --size "$size" >/dev/null &
    pids+=($!)
    sleep 3
    local t0 rc=0 took
    t0=$(date +%s%N)
    kill -TERM "$styx_pid"
    wait "$styx_pid" || rc=$?
    took=$((($(date +%s%N) - t0) / 1000000))
    log "SIGTERM under load: exit $rc after ${took} ms"
    ((rc == 0)) || fail "SIGTERM under load: exit status $rc"
    ((took <= 1000)) || fail "SIGTERM under load took ${took} ms (limit 1000)"
    grep -q ' stopping on SIGTERM' "$work/styx.log" || fail "no 'stopping on SIGTERM'"
}

# §12 M4: a testhooks-only hook wedges the peer's owner worker during
# traffic; the liveness check (§8.3) aborts the engine within 7 s.
wedge() {
    [[ -n $engine ]] || fail "wedge runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    local owner=$((1 % workers))
    start_styx --endpoint 192.0.2.2:51820 \
        --extra --test-wedge-worker --extra "$owner" --extra --test-wedge-after-ms --extra 6000
    # Up both ways well inside the 6 s before the wedge, then traffic.
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    background_pings
    local i t_wedge="" t_exit rc=0
    for ((i = 0; i < 200; i++)); do
        if grep -q "fault: wedging worker $owner" "$work/styx.log"; then
            t_wedge=$(date +%s%N)
            break
        fi
        sleep 0.05
    done
    [[ -n $t_wedge ]] || fail "the hook never wedged worker $owner"
    wait "$styx_pid" || rc=$?
    t_exit=$(date +%s%N)
    local took=$(((t_exit - t_wedge) / 1000000))
    log "wedged worker $owner: exit status $rc after ${took} ms"
    ((rc == 134)) || fail "expected SIGABRT (status 134), got $rc"
    grep -q " liveness: styx-w$owner has had pending work and no progress for 5 s" "$work/styx.log" ||
        fail "no liveness message naming styx-w$owner"
    ((took <= 7000)) || fail "the abort came ${took} ms after the wedge (limit 7000)"
    engine_stopped=1
}

# §8.3, the other side of wedge: a worker held back by a full UDP send
# buffer (it waits for EPOLLOUT and leaves TUN unread, §5.3) is not stuck.
# A token bucket at 8 kbit/s on the engine's link keeps the socket full for
# 12 s while A keeps sending into the tunnel (tbf, not netem: netem orphans
# queued packets, so the socket's buffer never fills). The engine must not
# abort, a worker must have waited for room, and the tunnel works both ways
# once the link is freed.
backpressure() {
    [[ -n $engine ]] || fail "backpressure runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    inA tc qdisc add dev "$vA" root tbf rate 8kbit burst 2000 limit 100000000
    inA "$STYX_NETNS_STREAM" send --dst 10.77.0.2:7002 --rate 20000 --seconds 12 --size $((mtu - 28)) >/dev/null &
    local sa=$!
    pids+=("$sa")
    local i
    for ((i = 0; i < 12; i += 3)); do
        sleep 3
        log "t+$((i + 3))s engine sockets: $(inA ss -u -a -n -m 'sport = :51820' | grep -o 'skmem:([^)]*)' | tr '\n' ' ')"
    done
    wait "$sa" || true
    sleep 1
    kill -0 "$styx_pid" 2>/dev/null || fail "the engine died while its send buffer was full"
    if grep -E ' liveness: ' "$work/styx.log" >&2; then fail "the liveness check fired under backpressure"; fi
    inA tc qdisc del dev "$vA" root
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    kill -TERM "$styx_pid" 2>/dev/null || true
    wait "$styx_pid" 2>/dev/null || true
    grep -E ' worker-summary .* send_blocked=[1-9]' "$work/styx.log" >&2 ||
        fail "no worker ever waited for room in its send buffer: the test did not apply backpressure"
}

udp_drops() { # NS: the kernel's UDP receive-buffer and input error totals
    ip netns exec "$1" awk '$1 == "Udp:" && $2 ~ /^[0-9]/ {print "RcvbufErrors " $6 " InErrors " $4}' /proc/net/snmp
}

# Decision 0028: datagrams the kernel drops at a worker's full UDP socket
# are counted and warned about. styx-engine-testhooks stalls worker 0 for
# 3 s (under the 5 s liveness limit); meanwhile B sends 20,000 junk data
# datagrams (28 MB) whose receiver index steers them to worker 0, into its
# 8 MiB buffer. The engine must warn naming worker 0, count the drops in
# its summary, carry traffic afterwards and stop normally.
socket_drops() {
    [[ -n $engine ]] || fail "socket-drops runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    start_styx --endpoint 192.0.2.2:51820 --extra --test-wedge-worker --extra 0 \
        --extra --test-wedge-after-ms --extra 0 --extra --test-wedge-for-ms --extra 3000
    [[ $(count_of 'fault: stalling worker') == 0 ]] || fail "worker 0 stalled before the test woke it"
    # A data header (type 4, receiver index 0: worker 0 under any W) and
    # junk; the engine drops whatever it reads as an unknown index.
    local flood='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
b = bytes([4, 0, 0, 0, 0, 0, 0, 0]) + bytes(1392)
s.sendto(b, ("192.0.2.1", 51820))
for _ in range(int(sys.argv[1])):
    s.sendto(b, ("192.0.2.1", 51820))'
    inB python3 -c "$flood" 0 # one datagram wakes worker 0, which stalls
    wait_for 'fault: stalling worker 0' 5
    inB python3 -c "$flood" 20000
    [[ $(count_of 'fault: worker 0 resumes') == 0 ]] ||
        fail "worker 0 resumed before the flood ended: the test proves nothing"
    log "udp drops in A after the flood: $(udp_drops "$nsA")"
    wait_for ' warning what=udp_socket_drops worker=0 ' 5
    wait_for 'fault: worker 0 resumes' 5
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    kill -TERM "$styx_pid"
    local rc=0
    wait "$styx_pid" || rc=$?
    engine_stopped=1
    ((rc == 0)) || fail "the engine exited $rc after the stall (expected a normal stop)"
    grep ' warning what=udp_socket_drops' "$work/styx.log" | while read -r line; do log "$line"; done
    local warned counted total
    warned=$(grep ' warning what=udp_socket_drops worker=0 ' "$work/styx.log" | tail -1 | sed 's/.* n=\([0-9]*\).*/\1/')
    counted=$(grep ' worker-summary worker=0 ' "$work/styx.log" | sed -n 's/.* socket_drops=\([0-9]*\).*/\1/p')
    total=$(grep ' summary rx_data=' "$work/styx.log" | sed -n 's/.* socket_drops=\([0-9]*\).*/\1/p')
    log "socket drops: last warning n=$warned, worker 0 summary $counted, total $total"
    ((${counted:-0} > 0)) || fail "worker 0's summary counted no socket drops"
    ((counted >= warned && total >= counted)) || fail "the counter fell behind its warning"
    if grep -q ' liveness: ' "$work/styx.log"; then fail "a 3 s stall was taken for a stuck worker"; fi
    if grep -E ' warning what=udp_socket_drops worker=[1-9]' "$work/styx.log" >&2; then
        fail "a worker that was not stalled reported socket drops"
    fi
}

# Feature 4 M3 gap (0041): engine to engine with GRO on the veth pair, so
# a GSO send arrives as a real multi-datagram GRO batch.
start_engine_b() {
    {
        printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n' "$(cat "$work/stock.key")"
        printf '[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.77.0.1/32%s\n' "$styx_pub" "$psk" "${allowed_b:-}"
        printf 'Endpoint = %s\n\n[Styx]\nInterfaceName = %s\nMTU = %s\nWorkers = %s\n' "${endpoint_b:-192.0.2.1:51820}" "$wgif" "$mtu" "$workers"
    } >"$work/engineB.conf"
    chmod 600 "$work/engineB.conf"
    ip netns exec "$nsB" env RUNTIME_DIRECTORY="$work/runB" \
        STYX_ALLOC_GUARD_OUT="$work/allocB.txt" ${STYX_ALLOC_GUARD:+LD_PRELOAD="$STYX_ALLOC_GUARD"} \
        "$engine" --config "$work/engineB.conf" "${steal_args[@]}" "$@" >"$work/styxB.log" 2>&1 &
    styxb_pid=$!
    pids+=("$styxb_pid")
}

# NS DST PORT SECONDS: one TCP flow of seeded bytes for SECONDS, from the
# other namespace to DST in NS; the byte count and SHA-256 must match.
bulk_tcp() {
    local ns=$1 dst=$2 port=$3 secs=$4 from=$nsA out
    [[ $ns == "$nsA" ]] && from=$nsB
    ip netns exec "$ns" python3 -c 'import socket, hashlib
s = socket.create_server(("0.0.0.0", '"$port"')); c, _ = s.accept(); h = hashlib.sha256(); n = 0
while b := c.recv(1 << 20):
    h.update(b); n += len(b)
print(n, h.hexdigest())' >"$work/bulk-$port.out" &
    local rx=$!
    sleep 0.5
    out=$(ip netns exec "$from" python3 -c 'import socket, hashlib, random, time
d = random.Random(4).randbytes(4 << 20); h = hashlib.sha256(); n = 0
s = socket.create_connection(("'"$dst"'", '"$port"')); end = time.monotonic() + '"$secs"'
while time.monotonic() < end:
    s.sendall(d); h.update(d); n += len(d)
s.close(); print(n, h.hexdigest())') || fail "bulk send to $dst failed"
    wait "$rx" || fail "bulk receive at $dst failed"
    [[ $(cat "$work/bulk-$port.out") == "$out" ]] ||
        fail "bulk TCP to $dst: sent [$out], received [$(cat "$work/bulk-$port.out")]"
}

sum_field() { # LOG FIELD: the field summed over the worker summaries
    grep -o " worker-summary .*" "$1" | sed -n "s/.* $2=\([0-9]*\).*/\1/p" | awk '{s += $1} END {print s + 0}'
}

gro() {
    [[ -n $engine && $impl == engine ]] || fail "gro runs engine to engine"
    inA ethtool -K "$vA" gro on >/dev/null
    inB ethtool -K "$vB" gro on >/dev/null
    start_engine_b
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    bulk_tcp "$nsB" 10.77.0.2 7101 3 # A sends
    bulk_tcp "$nsA" 10.77.0.1 7102 3 # B sends
    kill -TERM "$styxb_pid"
    wait "$styxb_pid" || fail "engine B exited $?"
    kill -TERM "$styx_pid"
    wait "$styx_pid" 2>/dev/null || true
    local f side l
    for side in A B; do
        l=$work/styx.log
        [[ $side == B ]] && l=$work/styxB.log
        local line="engine $side:"
        for f in tx_superpackets tx_gso_messages rx_gro_messages rx_gro_segments tun_coalesced misrouted vnet_bad inner_bad socket_drops; do
            line+=" $f=$(sum_field "$l" "$f")"
        done
        log "$line"
        (($(sum_field "$l" tx_gso_messages) > 0)) || fail "engine $side sent no GSO message"
        (($(sum_field "$l" rx_gro_messages) > 0)) || fail "engine $side received no multi-datagram GRO batch"
        (($(sum_field "$l" vnet_bad) + $(sum_field "$l" inner_bad) == 0)) || fail "engine $side counted bad headers"
    done
    if [[ -n ${STYX_ALLOC_GUARD:-} ]]; then
        grep -q '^armed=1' "$work/allocB.txt" || fail "engine B's alloc guard never saw READY"
        if grep -E '^thread=styx-(w[0-9]+|hs) allocations=[1-9]' "$work/allocB.txt" >&2; then
            fail "engine B allocated on a worker or the handshake thread after READY"
        fi
    fi
    if grep -E ' worker-summary .* misrouted=[1-9]' "$work/styxB.log" >&2; then
        fail "engine B: data packets arrived on a worker that does not own their peer"
    fi
}

retrans() { ip netns exec "$1" awk '$1 == "Tcp:" && $2 ~ /^[0-9]/ {print $13}' /proc/net/snmp; }

# Feature 4 §11.2 and §15: one 30 s TCP flow each way at the default buffer;
# the sender's retransmissions and the receiver's UDP drops are recorded.
tcp_drops() {
    [[ -n $engine ]] || fail "tcp-drops runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820
    ping_ok "$nsA" 10.77.0.2
    grep -E ' io: .* rcvbuf=8388608/4194304 sndbuf=8388608/4194304' "$work/styx.log" >/dev/null ||
        fail "the 4 MiB socket buffers were not forced"
    local r0 d0
    r0=$(retrans "$nsA") d0=$(udp_drops "$nsB")
    bulk_tcp "$nsB" 10.77.0.2 7103 30
    log "tcp-drops A->B (engine sends): retransmits $(($(retrans "$nsA") - r0)); B udp before [$d0] after [$(udp_drops "$nsB")]"
    r0=$(retrans "$nsB") d0=$(udp_drops "$nsA")
    bulk_tcp "$nsA" 10.77.0.1 7104 30
    log "tcp-drops B->A (engine receives): retransmits $(($(retrans "$nsB") - r0)); A udp before [$d0] after [$(udp_drops "$nsA")]"
}

# --- M5 baselines (run by hand; decision 0026) ------------------------------
# Not registered with ctest. Needs iperf3, and perf for the worker profile;
# meaningful only with a Release engine. Writes "baseline ..." lines to the
# log. Single flows, as §12 M5 asks: Feature 4's "before".
# STYX_BASELINE_RTT_ONLY=1 measures only the underlay and engine RTT.
# STYX_BASELINE_PROFILE_ONLY=1 runs only the two worker profiles (M5b).
# STYX_BASELINE_TCP_RX_RUNS=N runs only N TCP B->A flows, each with the
# kernel's counters in both namespaces before and after (decision 0027).
# STYX_BASELINE_M5=1 adds Feature 4's §15 items (needs WIREGUARD_GO).

report() { python3 "$(dirname "$0")/baseline_report.py" "$@"; }

# Feature 5 §11.3, the stall test (decides A1). Three kernel peers A, B and C
# on one owner (worker 1 of 2). A sends TCP to the engine at 300 Mbit/s, under
# saturation so queues stay short; B and C ping through it. StealAlways makes
# every job stealable; a helper that steals A's job sleeps 10 ms (at most
# every 100 ms). With STYX_STALL_IDLE=1 the helper (worker 0) also runs at
# SCHED_IDLE beside a CPU hog. B's and C's p99 RTT may grow by under 100 us.
stall_phase() { # LABEL [ENGINE-ARGS...]: one engine run, A's flow, B's and C's pings
    local label=$1 k
    shift
    for k in 1 2 3; do
        inB wg set "wg$k$id" peer "$styx_pub" remove
        inB wg set "wg$k$id" peer "$styx_pub" allowed-ips "10.78.$k.1/32" endpoint 192.0.2.1:51820
    done
    : >"$work/styx.log"
    steal_args=(--test-steal-always)
    [[ ${STYX_STALL_BULK:-0} == 1 ]] && steal_args=() # full jobs, as real load forms them (0064)
    launch_engine "$@"
    wait_for ' ready$' 10
    for k in 1 2 3; do ping_ok "$nsB" "10.78.$k.1"; done
    if [[ ${STYX_STALL_IDLE:-0} == 1 ]]; then
        local tid
        tid=$(ps -L -o tid=,comm= -p "$styx_pid" | awk '$2 == "styx-w0" {print $1}')
        [[ -n $tid ]] || fail "no styx-w0 thread"
        taskset -p -c 2 "$tid" >/dev/null
        chrt -i -p 0 "$tid"
        taskset -c 2 sh -c 'while :; do :; done' &
        pids+=($!)
        local hog=$!
    fi
    inA iperf3 -s -1 -p 5301 -B 10.78.1.1 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    # Bulk: A's flow leaves through the TUN, whose super-packets make full send jobs (0064).
    local rev=()
    [[ ${STYX_STALL_BULK:-0} == 1 ]] && rev=(-R)
    inB iperf3 -c 10.78.1.1 -p 5301 -t 12 -b "${STYX_STALL_RATE:-300M}" "${rev[@]}" -J >"$work/stall-$label-iperf.json" 2>&1 &
    local ip=$!
    sleep 2
    inB ping -n -c 3000 -i 0.002 -W 1 10.78.2.1 >"$work/stall-$label-b.txt" 2>&1 &
    local pb=$!
    inB ping -n -c 3000 -i 0.002 -W 1 10.78.3.1 >"$work/stall-$label-c.txt" 2>&1 || true
    wait "$pb" || true
    wait "$ip" || true
    if [[ -n ${hog:-} ]]; then kill "$hog" 2>/dev/null || true; fi
    kill -TERM "$styx_pid"
    wait "$styx_pid" 2>/dev/null || true
    log "stall $label: A $(report iperf "$work/stall-$label-iperf.json")"
    log "stall $label: B $(report rtt "$work/stall-$label-b.txt"); C $(report rtt "$work/stall-$label-c.txt")"
    log "stall $label: $(grep -c 'fault: stalling' "$work/styx.log" || true) stalls; $(grep -o ' pipeline-summary .*' "$work/styx.log" | tr '\n' ' ')"
    cp "$work/styx.log" "$work/styx-$label.log"
}

p99_of() { report rtt "$1" | sed -n 's/.*p99_us \([0-9]*\).*/\1/p'; }

stall() {
    [[ -n $engine && $impl == kernel && $workers == 2 ]] || fail "stall runs in engine mode, kernel, W=2"
    engine=${STYX_NETNS_TESTHOOKS:?}
    local k dummy
    {
        printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n' "$styx_key"
        for k in 1 2 3; do
            dummy=$(wg genkey | wg pubkey)
            printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.99.0.%s/32\n\n' "$dummy" "$k"
            wg genkey >"$work/wg$k.key"
            printf '[Peer]\nPublicKey = %s\nAllowedIPs = 10.78.%s.2/32\n\n' "$(wg pubkey <"$work/wg$k.key")" "$k"
        done
        printf '[Styx]\nInterfaceName = %s\nMTU = %s\nWorkers = 2\nMaxPeers = 8\n' "$tun" "$mtu"
    } >"$work/engine.conf"
    chmod 600 "$work/engine.conf"
    for k in 1 2 3; do
        inA ip addr add "10.78.$k.1/24" dev "$tun"
        inB ip link add "wg$k$id" type wireguard
        inB wg set "wg$k$id" private-key "$work/wg$k.key" listen-port $((51820 + k))
        inB ip addr add "10.78.$k.2/24" dev "wg$k$id"
        inB ip link set "wg$k$id" mtu "$mtu" up
    done
    inA ethtool -K "$vA" gro on >/dev/null
    # Peers 1, 3 and 5 (A, B, C) all belong to worker 1.
    stall_phase base
    stall_phase stall --test-stall-peer 1 --test-stall-ms 10
    local b0 c0 b1 c1
    b0=$(p99_of "$work/stall-base-b.txt"); c0=$(p99_of "$work/stall-base-c.txt")
    b1=$(p99_of "$work/stall-stall-b.txt"); c1=$(p99_of "$work/stall-stall-c.txt")
    [[ -n $b0 && -n $c0 && -n $b1 && -n $c1 ]] || fail "missing ping results"
    (($(grep -c 'fault: stalling' "$work/styx-stall.log" || true) > 0)) || fail "no helper ever stalled on A's job"
    if [[ ${STYX_STALL_BULK:-0} == 1 ]]; then # 0064: push mode and the stuck take-back ran
        local pp sk
        pp=$(grep -o ' pipeline-summary .*' "$work/styx-stall.log" | sed -n 's/.* push_passes=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')
        sk=$(grep -o ' pipeline-summary .*' "$work/styx-stall.log" | sed -n 's/.* stuck_takebacks=\([0-9]*\).*/\1/p' | awk '{s += $1} END {print s + 0}')
        log "stall bulk: push_passes $pp stuck_takebacks $sk"
        ((pp > 0 && sk > 0)) || fail "push mode never left a job to a stuck helper"
    fi
    log "stall: B p99 +$((b1 - b0)) us, C p99 +$((c1 - c0)) us (limit 100)"
    ((b1 - b0 < 100 && c1 - c0 < 100)) || fail "peers B and C waited behind A's stalled job"
}

rtt() { # NAME NS DST: 2000 pings 2 ms apart; p50 and p99 in microseconds
    local name=$1 ns=$2 dst=$3
    ip netns exec "$ns" ping -n -c 2000 -i 0.002 -W 1 "$dst" >"$work/rtt-$name.txt" 2>&1 || true
    log "baseline rtt $name: $(report rtt "$work/rtt-$name.txt")"
}

iperf() { # LABEL ARGS...: one 10 s single-flow run, A is the client
    local label=$1
    shift
    inB iperf3 -s -1 -p 5201 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5201 -t 10 -J "$@" >"$work/iperf-$label.json" 2>"$work/iperf-$label.err" || true
    log "baseline iperf $label: $(report iperf "$work/iperf-$label.json")"
}

all_iperf() { # PREFIX
    iperf "$1 tcp A->B"
    iperf "$1 tcp B->A" -R
    iperf "$1 udp A->B" -u -b 0 -l $((mtu - 28))
    iperf "$1 udp B->A" -u -b 0 -l $((mtu - 28)) -R
}

# A fresh engine, one saturating single UDP flow, perf on its workers. A->B
# is the send path (TUN read, encrypt, UDP send); B->A the receive path.
profile() { # DIR (tx | rx) [tcp]: tcp is Feature 4's bulk shape (A7)
    local dir=$1 shape=${2:-udp} rev=() flow=(-u -b 0 -l $((mtu - 28)))
    [[ $dir == rx ]] && rev=(-R)
    [[ $shape == tcp ]] && flow=()
    kill -TERM "$styx_pid" 2>/dev/null || true
    wait "$styx_pid" 2>/dev/null || true
    : >"$work/styx.log"
    launch_engine
    wait_for ' ready$' 10
    ping_ok "$nsA" 10.77.0.2
    inB iperf3 -s -1 -p 5201 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    local period=100003
    perf record -q -e cycles:u -c "$period" -p "$styx_pid" -o "$work/perf-$dir.data" 2>/dev/null &
    local perf_pid=$!
    perf stat -x, -e raw_syscalls:sys_enter -p "$styx_pid" -o "$work/sys-$dir.txt" 2>/dev/null &
    local stat_pid=$!
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5201 -t 10 "${flow[@]}" "${rev[@]}" >/dev/null 2>&1 || true
    kill -INT "$perf_pid" "$stat_pid"
    wait "$perf_pid" "$stat_pid" 2>/dev/null || true
    kill -TERM "$styx_pid"
    wait "$styx_pid" 2>/dev/null || true
    local field packets wakeups
    field=$([[ $dir == tx ]] && echo tx_data || echo rx_data)
    packets=$(sum_field "$work/styx.log" "$field")
    wakeups=$(sum_field "$work/styx.log" wakeups)
    dir=$dir${2:+-$2}
    grep ' worker-summary' "$work/styx.log" | while read -r line; do log "baseline profile $dir: $line"; done
    local calls
    calls=$(awk -F, '/raw_syscalls/ {print $1}' "$work/sys-${1}.txt" 2>/dev/null)
    log "baseline profile $dir: syscalls ${calls:-?} packets $packets per packet $(awk -v c="${calls:-0}" -v p="$packets" 'BEGIN {printf "%.4f", p ? c / p : 0}')"
    perf script -F comm,ip,sym,dso -i "$work/perf-${1}.data" 2>/dev/null |
        report profile --period "$period" --packets "$packets" --wakeups "$wakeups" \
            >"$work/profile-$dir.txt" 2>&1 || true
    while read -r line; do log "baseline profile $dir: $line"; done <"$work/profile-$dir.txt"
}

link_drops() { # NS DEV...: "dev rx_dropped/tx_dropped ..."
    local ns=$1 dev out=""
    shift
    for dev in "$@"; do
        out+="$dev $(ip netns exec "$ns" cat "/sys/class/net/$dev/statistics/rx_dropped")"
        out+="/$(ip netns exec "$ns" cat "/sys/class/net/$dev/statistics/tx_dropped") "
    done
    echo "$out"
}

snap() { # FILE-PREFIX: kernel counters in both namespaces, and softnet
    inA cat /proc/net/snmp /proc/net/netstat >"$1.A"
    inB cat /proc/net/snmp /proc/net/netstat >"$1.B"
    cat /proc/net/softnet_stat >"$1.softnet"
}

# One TCP flow B->A (kernel WireGuard sends, the engine receives), with
# what each layer counted. The sender's TCP is in B: its retransmissions,
# SACK and reordering counters say what it saw; A's say what reached it.
tcp_rx_probe() { # RUN
    local i=$1 f="$work/tcprx-$i" interesting
    interesting='Retrans|Lost|Loss|SACK|Reorder|OFO|Drop|Errors|DSACK|Timeouts|Prune|Collapse|Backlog|Recovery|Spurious|RTO'
    snap "$f-before"
    local la lb
    la=$(link_drops "$nsA" "$tun" "$vA") lb=$(link_drops "$nsB" "$wgif" "$vB")
    inB iperf3 -s -1 -J -p 5201 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    (for _ in $(seq 1 22); do date +%T.%N; inB ss -tin state established '( sport = :5201 )' 2>/dev/null | tail -n +2; sleep 0.5; done) >"$f-ss.txt" &
    local ss_pid=$!
    log "baseline tcp-rx $i: begin"
    inA iperf3 -c 10.77.0.2 -p 5201 -t 10 -J -R --get-server-output >"$f.json" 2>"$f.err" || true
    log "baseline tcp-rx $i: end"
    wait "$ss_pid" 2>/dev/null || true
    snap "$f-after"
    log "baseline tcp-rx $i: iperf $(report iperf "$f.json")"
    log "baseline tcp-rx $i: sender B: $(report netdiff --match "$interesting" "$f-before.B" "$f-after.B")"
    log "baseline tcp-rx $i: receiver A: $(report netdiff --match "$interesting" "$f-before.A" "$f-after.A")"
    log "baseline tcp-rx $i: softnet $(report softnet "$f-before.softnet" "$f-after.softnet")"
    log "baseline tcp-rx $i: link drops A before [$la] after [$(link_drops "$nsA" "$tun" "$vA")]"
    log "baseline tcp-rx $i: link drops B before [$lb] after [$(link_drops "$nsB" "$wgif" "$vB")]"
    log "baseline tcp-rx $i: sender retransmits by second: $(report retrans "$f.json")"
}

# Feature 4 M5 (§15). CPU per byte: a process's CPU time (all its threads)
# and the whole machine's busy time, each over the bytes received.
proc_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }
busy_ticks() { awk '$1 == "cpu" {print $2 + $3 + $4 + $7 + $8}' /proc/stat; }
cpu_flow() { # LABEL PID|- IPERF-ARGS...: one 10 s TCP flow, A is the client
    local label=$1 pid=$2 p0=0 p1=0 b0 b1 f="$work/cpu-${1// /_}.json"
    shift 2
    inB iperf3 -s -1 -p 5201 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    [[ $pid != - ]] && p0=$(proc_ticks "$pid")
    b0=$(busy_ticks)
    inA iperf3 -c 10.77.0.2 -p 5201 -t 10 -J "$@" >"$f" 2>/dev/null || true
    b1=$(busy_ticks)
    [[ $pid != - ]] && p1=$(proc_ticks "$pid")
    local bytes hz
    bytes=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["end"]["sum_received"]["bytes"])' "$f" 2>/dev/null || echo 0)
    hz=$(getconf CLK_TCK)
    log "baseline cpu $label: $(report iperf "$f"); $(awk -v p=$((p1 - p0)) -v m=$((b1 - b0)) -v b="$bytes" -v hz="$hz" \
        'BEGIN {if (b == 0) {print "no bytes"; exit}; printf "process %.3f ns/byte, machine %.3f ns/byte", p * 1e9 / hz / b, m * 1e9 / hz / b}')"
}
rtt_loaded() { # LABEL IPERF-ARGS...: RTT A->B while one TCP flow saturates the tunnel
    local label=$1
    shift
    inB iperf3 -s -1 -p 5201 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5201 -t 14 "$@" >/dev/null 2>&1 &
    local ip=$!
    sleep 2
    inA ping -n -c 2000 -i 0.005 -W 1 10.77.0.2 >"$work/rtt-load-${label// /_}.txt" 2>&1 || true
    wait "$ip" 2>/dev/null || true
    log "baseline rtt loaded $label: $(report rtt "$work/rtt-load-${label// /_}.txt")"
}
long_flow() { # DIR (tx | rx): a fresh engine, one 30 s TCP flow; retransmits and socket drops
    local dir=$1 rev=() f="$work/long-$1.json"
    [[ $dir == rx ]] && rev=(-R)
    kill -TERM "$styx_pid" 2>/dev/null || true
    wait "$styx_pid" 2>/dev/null || true
    : >"$work/styx.log"
    launch_engine
    wait_for ' ready$' 10
    ping_ok "$nsA" 10.77.0.2
    inB iperf3 -s -1 -p 5201 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5201 -t 30 -J "${rev[@]}" >"$f" 2>/dev/null || true
    kill -TERM "$styx_pid"
    wait "$styx_pid" 2>/dev/null || true
    log "baseline 30s $dir: $(report iperf "$f"); engine socket_drops $(sum_field "$work/styx.log" socket_drops)"
    launch_engine
    wait_for ' ready$' 10 2
    ping_ok "$nsA" 10.77.0.2
}
m5() { # the §15 items the baseline above does not cover
    : >"$work/styx.log" # profile() left the engine stopped
    launch_engine
    wait_for ' ready$' 10
    ping_ok "$nsA" 10.77.0.2
    inA ethtool -K "$vA" gro on >/dev/null || fail "m5 needs ethtool"
    inB ethtool -K "$vB" gro on >/dev/null || fail "m5 needs ethtool"
    log "baseline m5: veth GRO on from here"
    cpu_flow "engine tcp A->B" "$styx_pid"
    cpu_flow "engine tcp B->A" "$styx_pid" -R
    rtt_loaded "engine upload A->B"
    rtt_loaded "engine download B->A" -R
    long_flow tx
    long_flow rx
    profile tx tcp
    profile rx tcp
}

# By hand, engine to engine: the receive profile on real GRO batches, which
# a kernel WireGuard sender's single datagrams do not form on veth (M5).
m5_gro() {
    [[ -n $engine && $impl == engine ]] || fail "m5-gro runs engine to engine"
    inA ethtool -K "$vA" gro on >/dev/null
    inB ethtool -K "$vB" gro on >/dev/null
    start_engine_b
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    profile rx tcp
    profile tx tcp
    engine_stopped=1
}

# By hand (Feature 5 E1): engine to engine with GRO on, one TCP flow each
# way, STYX_CEILING_RUNS times. Both ends run styx-engine-testhooks without
# the AEAD unless STYX_CEILING_NULL=0, which runs STYX_NETNS_ENGINE as is.
ceiling() {
    [[ -n $engine && $impl == engine ]] || fail "ceiling runs engine to engine"
    local hook=() opt=() i
    if [[ ${STYX_CEILING_NULL:-1} == 1 ]]; then
        engine=${STYX_NETNS_TESTHOOKS:?}
        hook=(--test-null-aead) opt=(--extra --test-null-aead)
    fi
    inA ethtool -K "$vA" gro on >/dev/null
    inB ethtool -K "$vB" gro on >/dev/null
    start_engine_b "${hook[@]}"
    start_styx --endpoint 192.0.2.2:51820 --initiate "${opt[@]}"
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    log "ceiling W=$workers null_aead=${STYX_CEILING_NULL:-1}"
    for ((i = 1; i <= ${STYX_CEILING_RUNS:-3}; i++)); do
        cpu_flow "ceiling tcp A->B run $i" "$styx_pid"
        cpu_flow "ceiling tcp B->A run $i" "$styx_pid" -R
    done
}

baseline() {
    [[ -n $engine ]] || fail "baseline runs in engine mode"
    command -v iperf3 >/dev/null || fail "baseline needs iperf3"
    start_styx --endpoint 192.0.2.2:51820
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    log "baseline engine W=$workers: $("$engine" --version)"
    if [[ -n ${STYX_BASELINE_PROFILE_ONLY:-} ]]; then
        profile tx
        profile rx
        engine_stopped=1
        return
    fi
    if [[ -n ${STYX_BASELINE_TCP_RX_RUNS:-} ]]; then
        local i
        for ((i = 1; i <= STYX_BASELINE_TCP_RX_RUNS; i++)); do tcp_rx_probe "$i"; done
        kill -TERM "$styx_pid" 2>/dev/null || true
        wait "$styx_pid" 2>/dev/null || true
        grep -E ' (drop|worker-summary|summary) ' "$work/styx.log" | while read -r line; do log "baseline tcp-rx engine: $line"; done
        engine_stopped=1
        return
    fi
    rtt underlay "$nsA" 192.0.2.2
    rtt "engine W=$workers" "$nsA" 10.77.0.2
    if [[ ${STYX_BASELINE_RTT_ONLY:-0} == 1 ]]; then
        engine_stopped=1
        return
    fi
    all_iperf "engine W=$workers"
    if command -v perf >/dev/null; then
        profile tx
        profile rx
    else
        log "baseline: no perf, no worker profile"
    fi
    [[ -n ${STYX_BASELINE_M5:-} ]] && m5
    # Reference: kernel WireGuard on both sides, same topology and keys.
    kill -TERM "$styx_pid" 2>/dev/null || true
    wait "$styx_pid" 2>/dev/null || true
    inA ip link del "$tun"
    printf '%s\n' "$styx_key" >"$work/styx.key"
    inA ip link add "wa$id" type wireguard
    inA wg set "wa$id" private-key "$work/styx.key" listen-port 51820 \
        peer "$stock_pub" preshared-key "$work/psk" allowed-ips 10.77.0.2/32 endpoint 192.0.2.2:51820
    inA ip addr add 10.77.0.1/24 dev "wa$id"
    inA ip link set "wa$id" mtu "$mtu" up
    ping_ok "$nsA" 10.77.0.2
    rtt "kernel-kernel" "$nsA" 10.77.0.2
    all_iperf "kernel-kernel"
    if [[ -n ${STYX_BASELINE_M5:-} ]]; then
        cpu_flow "kernel tcp A->B" -
        cpu_flow "kernel tcp B->A" - -R
        rtt_loaded "kernel upload A->B"
        # wireguard-go in A, same keys (§15: CPU per byte against it).
        inA ip link del "wa$id"
        ip netns exec "$nsA" "${WIREGUARD_GO:?}" -f "wg$id" >"$work/wggo-a.log" 2>&1 &
        local wpid=$! n
        pids+=("$wpid")
        for ((n = 0; n < 50; n++)); do [[ -S /var/run/wireguard/wg$id.sock ]] && break; sleep 0.1; done
        inA wg set "wg$id" private-key "$work/styx.key" listen-port 51820 \
            peer "$stock_pub" preshared-key "$work/psk" allowed-ips 10.77.0.2/32 endpoint 192.0.2.2:51820
        inA ip addr add 10.77.0.1/24 dev "wg$id"
        inA ip link set "wg$id" mtu "$mtu" up
        ping_ok "$nsA" 10.77.0.2
        cpu_flow "wireguard-go tcp A->B" "$wpid"
        cpu_flow "wireguard-go tcp B->A" "$wpid" -R
    fi
    engine_stopped=1
}

# --- Feature 5 §11.2 (M3): the send pipeline --------------------------------

ofo_queue() { ip netns exec "$1" awk '$1 == "TcpExt:" {if (!h) {split($0, n); h = 1} else {for (i = 2; i <= NF; i++) if (n[i] == "TCPOFOQueue") print $i}}' /proc/net/netstat; }

# Nonce uniqueness: the testhooks engine logs every sealed counter block while
# four TCP flows saturate its send side (STYX_NONCE_SECONDS, default 60), so
# several workers reserve from one keypair at once. No (keypair, counter)
# pair may be sealed twice, and the log must cover every packet sent.
nonce() {
    [[ -n $engine ]] || fail "nonce runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-nonce-log --extra "$work/nonces.bin"
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    inB iperf3 -s -1 -p 5302 -B 10.77.0.2 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5302 -t "${STYX_NONCE_SECONDS:-60}" -P 4 -J >"$work/nonce-iperf.json" 2>&1 ||
        fail "iperf3 to B failed"
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $? (the nonce log is incomplete or unwritten)"
    log "nonce: $(report iperf "$work/nonce-iperf.json")"
    log "nonce: $(grep -o 'nonce-log .*' "$work/styx.log" || true); $(grep -o ' pipeline-summary .*' "$work/styx.log" | tr '\n' ' ')"
    local out rc=0
    out=$("${STYX_PYTHON:-python3}" -B "$(dirname "$0")/check_nonces.py" "$work/nonces.bin" \
        --sent "$(sum_field "$work/styx.log" tx_data)") || rc=$?
    log "$out"
    ((rc == 0)) || fail "a counter was sealed twice, or the log missed packets"
}

# Rekey under load: Styx initiates and rekeys at 120 s while TCP saturates the
# tunnel both ways; no data packet may be dropped for a keypair reason.
rekey_load() {
    [[ -n $engine ]] || fail "rekey-load runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    local secs=${STYX_REKEY_LOAD_SECONDS:-140}
    inB iperf3 -s -1 -p 5303 -B 10.77.0.2 >/dev/null 2>&1 &
    pids+=($!)
    inA iperf3 -s -1 -p 5304 -B 10.77.0.1 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5303 -t "$secs" -J >"$work/rekey-ab.json" 2>&1 &
    local ab=$!
    inB iperf3 -c 10.77.0.1 -p 5304 -t "$secs" -J >"$work/rekey-ba.json" 2>&1 || fail "iperf3 B->A failed"
    wait "$ab" || fail "iperf3 A->B failed"
    log "rekey-load: A->B $(report iperf "$work/rekey-ab.json"); B->A $(report iperf "$work/rekey-ba.json")"
    (($(count_of ' established') >= 2)) || fail "no rekey during the transfer"
    if grep -E ' drop what=(rx_drop_(unknown_index|expired|auth_failed)|queue_full_drop|staged_dropped)' "$work/styx.log" >&2; then
        fail "Styx dropped data for a keypair reason during the rekey"
    fi
}

# Features 1 to 5 together: TCP both ways for 150 s at W = 4 while the peer
# roams twice and a rekey runs at 120 s, with the nonce log and the TUN
# flow-order check on. Nothing may drop for a keypair reason.
combo() {
    [[ -n $engine ]] || fail "combo runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    local owner=$((1 % workers)) secs=${STYX_COMBO_SECONDS:-150}
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-nonce-log --extra "$work/nonces.bin" \
        --extra --test-flow-order
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    inB iperf3 -s -1 -p 5305 -B 10.77.0.2 >/dev/null 2>&1 &
    pids+=($!)
    inA iperf3 -s -1 -p 5306 -B 10.77.0.1 >/dev/null 2>&1 &
    pids+=($!)
    sleep 0.5
    inA iperf3 -c 10.77.0.2 -p 5305 -t "$secs" -J >"$work/combo-ab.json" 2>&1 &
    local ab=$!
    inB iperf3 -c 10.77.0.1 -p 5306 -t "$secs" -J >"$work/combo-ba.json" 2>&1 &
    local ba=$!
    inB sysctl -q -w "net.ipv4.conf.$vB.promote_secondaries=1"
    local n0
    n0=$(count_of " endpoint-changed peer=1 worker=$owner")
    sleep 40
    inB ip addr add 192.0.2.4/24 dev "$vB"
    inB ip addr del 192.0.2.2/24 dev "$vB"
    wait_for " endpoint-changed peer=1 worker=$owner" 10 $((n0 + 1))
    sleep 30
    inB ip addr add 192.0.2.2/24 dev "$vB"
    inB ip addr del 192.0.2.4/24 dev "$vB"
    wait_for " endpoint-changed peer=1 worker=$owner" 10 $((n0 + 2))
    log "combo: roamed 192.0.2.2 -> .4 -> .2"
    wait "$ab" || fail "iperf3 A->B failed"
    wait "$ba" || fail "iperf3 B->A failed"
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $? (the nonce log is incomplete or unwritten)"
    log "combo: A->B $(report iperf "$work/combo-ab.json"); B->A $(report iperf "$work/combo-ba.json")"
    (($(count_of ' established') >= 2)) || fail "no rekey during the transfer"
    if grep -E ' drop what=(rx_drop_(unknown_index|expired|auth_failed)|queue_full_drop|staged_dropped)' "$work/styx.log" >&2; then
        fail "Styx dropped data for a keypair reason"
    fi
    local order out rc=0
    order=$(grep -o 'flow-order .*' "$work/styx.log" || true)
    log "combo: $order"
    [[ $order =~ segments=([0-9]+)\ backwards=([0-9]+)\ refills=[0-9]+\ resends=[0-9]+\ untracked=([0-9]+) ]] ||
        fail "no flow-order line from the engine"
    ((BASH_REMATCH[1] > 0 && BASH_REMATCH[3] == 0)) || fail "the flow-order check saw no segments or lost flows"
    ((BASH_REMATCH[2] == 0)) || fail "an inner TCP segment went backwards at the TUN"
    out=$("${STYX_PYTHON:-python3}" -B "$(dirname "$0")/check_nonces.py" "$work/nonces.bin" \
        --sent "$(sum_field "$work/styx.log" tx_data)") || rc=$?
    log "$out"
    ((rc == 0)) || fail "a counter was sealed twice, or the log missed packets"
}

# Feature 6 check C6: the testhooks engine sends a §5 hello (plaintext 0xF1)
# each second while pings run. The receiver (kernel, wggo, or a second engine)
# must drop it after authentication: counted, no handshake, endpoint kept.
hello() {
    [[ -n $engine ]] || fail "hello runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    if [[ $impl == engine ]]; then start_engine_b; fi
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-send-hello --extra 1
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    local hs0 err0=0 hs1 err1=0 sent n=0 own0
    hs0=$(hello_peer_state)
    own0=$(count_of ' (established|initiation-sent|endpoint-changed)')
    if [[ $impl == kernel ]]; then err0=$(inB cat "/sys/class/net/$wgif/statistics/rx_frame_errors"); fi
    inA ping -q -n -c 40 -i 0.25 -W 2 10.77.0.2 >"$work/hello-ping.out" 2>&1 || fail "pings lost: $(cat "$work/hello-ping.out")"
    hs1=$(hello_peer_state)
    sent=$(count_of ' test-hello-tx peer=1$')
    ((sent >= 8)) || fail "only $sent hellos sent"
    case $impl in
    kernel)
        err1=$(inB cat "/sys/class/net/$wgif/statistics/rx_frame_errors")
        n=$((err1 - err0))
        ;;
    wggo) n=$(grep -c 'Packet with invalid IP version' "$work/wggo.log" || true) ;;
    engine) # Feature 6 M3: a Styx receiver acks them (0072)
        kill -TERM "$styxb_pid"
        wait "$styxb_pid" || fail "engine B exited $?"
        n=$(grep -o ' path-summary peer=0 .* acks_sent=[0-9]*' "$work/styxB.log" | sed 's/.*acks_sent=//')
        ;;
    esac
    log "hello: sent $sent, receiver dropped (stock) or acked (Styx) ${n:-0}; peer state [$hs0] -> [$hs1]"
    local want=$((sent - 2))
    ((${n:-0} >= want)) || fail "the receiver did not drop or ack the hellos"
    [[ $hs0 == "$hs1" ]] || fail "the receiver's handshake or endpoint changed"
    (($(count_of ' (established|initiation-sent|endpoint-changed)') == own0)) ||
        fail "Styx handshook again or saw an endpoint change"
}
# Feature 3 §8.1: after a resume (the engine stopped for 7 s, so its clock
# jumps) and after a path change (testhook SIGHUP), an idle peer with a
# usable key gets a keepalive within 1 s. PathMtu = off keeps Feature 6's
# hellos out of B's receive count.
resume() {
    [[ -n $engine && $impl == kernel ]] || fail "resume runs in engine mode, kernel"
    engine=${STYX_NETNS_TESTHOOKS:?}
    styx_peer_a='PathMtu = off'
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-path-change-on-hup
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    sleep 12 # both passive keepalives (10 s) are done; the tunnel is idle
    local rx0 ms
    rx0=$(b_rx)
    sleep 2
    [[ $(b_rx) == "$rx0" ]] || fail "the tunnel was not idle before the test"
    kill -STOP "$styx_pid"
    sleep 7
    kill -CONT "$styx_pid"
    ms=$(rx_within "$rx0" 1000) || fail "no keepalive within 1 s of resuming"
    wait_for ' time-jump' 2
    log "resume: keepalive ${ms} ms after SIGCONT"
    sleep 2
    rx0=$(b_rx)
    kill -HUP "$styx_pid"
    ms=$(rx_within "$rx0" 1000) || fail "no keepalive within 1 s of a path change"
    log "path change: keepalive ${ms} ms after SIGHUP"
    ping_ok "$nsA" 10.77.0.2
}
b_rx() { inB wg show "$wgif" transfer | awk '{print $2}'; }
rx_within() { # RX0 MS: milliseconds until B's receive count passes RX0
    local i
    for ((i = 0; i < $2 / 20; i++)); do
        if [[ $(b_rx) != "$1" ]]; then echo $((i * 20)); return 0; fi
        sleep 0.02
    done
    return 1
}

hello_peer_state() { # the receiver's handshake count or time, and its endpoint for A
    if [[ $impl == engine ]]; then
        printf 'hs=%s' "$(grep -c -E ' established| responded' "$work/styxB.log" || true)"
    else
        printf 'hs=%s ep=%s' "$(inB wg show "$wgif" latest-handshakes | awk '{print $2}')" \
            "$(inB wg show "$wgif" endpoints | awk '{print $2}')"
    fi
}

# Feature 6 §9 test 9 (M2): A's link MTU is 1400, so E = 1400 - 28 - 32 =
# 1340, not confirmed (0071). Bulk TCP both ways keeps GSO on (segments
# re-cut to fit, no 0048 split); a DF-set inner UDP datagram over E is sent
# whole (the outer packet fragmented) and arrives, with no PTB.
mtu_local() {
    [[ -n $engine ]] || fail "mtu-local runs in engine mode"
    inA ip link set "$vA" mtu 1400
    inB ip link set "$vB" mtu 1400
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    wait_for ' path peer=1 e=1340$' 20
    bulk_tcp "$nsB" 10.77.0.2 7205 3 # A sends
    bulk_tcp "$nsA" 10.77.0.1 7206 3 # B sends
    df_udp 1400 "big-arrived"
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $?"
    local splits gso recut ptb
    splits=$(sum_field "$work/styx.log" tx_gso_mtu_splits)
    gso=$(sum_field "$work/styx.log" tx_gso_messages)
    recut=$(mtu_field tx_recut_tcp)
    ptb=$(mtu_field ptb_sent)
    log "mtu-local: tx_gso_messages=$gso tx_gso_mtu_splits=$splits tx_recut_tcp=$recut ptb_sent=$ptb fragmented=$(mtu_field tx_over_mtu_fragmented) bytes: $(cut -d' ' -f1 "$work"/bulk-720[56].out | tr '\n' ' ')"
    if [[ ${STYX_ENGINE_OFFLOAD:-auto} != off ]]; then
        ((gso > 0 && splits == 0)) || fail "GSO did not stay on with segments that fit"
        ((recut > 0)) || fail "no TCP super-packet was re-cut"
    fi
    ((ptb == 0)) || fail "a PTB was sent for an unconfirmed E"
}

# df_udp SIZE EXPECT: A sends DF-set UDP datagrams of SIZE bytes (IP) to B,
# then one of E = 1340; prints what the sender saw. EXPECT is big-arrived
# (the big one reached B) or learned (the sender's socket learned E).
df_udp() {
    local size=$1 expect=$2 out
    inB python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.77.0.2", 7207)); s.settimeout(10)
while True:
    d, _ = s.recvfrom(65535); print(len(d), flush=True)' >"$work/udp-rx.txt" 2>&1 &
    pids+=($!)
    sleep 0.3
    out=$(inA python3 -c 'import socket, sys, time
size = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER = IP_PMTUDISC_DO
s.connect(("10.77.0.2", 7207))
for _ in range(2):
    try:
        s.send(bytes(size - 28)); print("big-sent")
    except OSError as e:
        print("big-refused", e.errno)
    time.sleep(0.5)
print("mtu", s.getsockopt(socket.IPPROTO_IP, 14))
try:
    s.send(bytes(1340 - 28))
except OSError:  # the PTB is also reported once as a pending socket error
    s.send(bytes(1340 - 28))
print("e-sent")' "$size") || fail "the DF UDP sender failed: $out"
    sleep 0.5
    log "df-udp $size: sender: $(tr '\n' ' ' <<<"$out"); received: $(tr '\n' ' ' <"$work/udp-rx.txt")"
    grep -qx 1312 "$work/udp-rx.txt" || fail "a datagram of size E did not arrive"
    case $expect in
    big-arrived) grep -qx $((size - 28)) "$work/udp-rx.txt" || fail "the DF datagram over E did not arrive" ;;
    learned) [[ $out == *"mtu 1340"* ]] || fail "the sender did not learn E = 1340" ;;
    esac
}

# Feature 6 §9 test 2 (M2, a fixed settled E): with --test-fixed-path 1340 a
# DF-set inner UDP datagram over E is dropped and answered with a PTB; the
# sender's socket learns E and a datagram of size E arrives.
mtu_fixed() {
    [[ -n $engine ]] || fail "mtu-fixed runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-fixed-path --extra 1340
    wait_for ' established'
    wait_for ' path peer=1 e=1340$' 20
    df_udp 1400 learned # first: TCP's PTBs would teach A's kernel E
    bulk_tcp "$nsB" 10.77.0.2 7208 3
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $?"
    log "mtu-fixed: ptb_sent=$(mtu_field ptb_sent) dropped=$(mtu_field tx_over_mtu_dropped) recut=$(mtu_field tx_recut_tcp)"
    (($(mtu_field ptb_sent) >= 1 && $(mtu_field tx_over_mtu_dropped) >= 1)) || fail "no drop and PTB over a settled E"
}
mtu_field() { # FIELD: summed over the mtu-summary lines
    grep -o " mtu-summary .*" "$work/styx.log" | sed -n "s/.* $1=\([0-9]*\).*/\1/p" | awk '{s += $1} END {print s + 0}'
}

# Feature 6 §9 test 7 (IPv4): a forged "fragmentation needed" (MTU 1300) for
# the tunnel's outer flow, sent to A. E and the outer packet size stay put:
# full-size inner pings still leave as unfragmented 1480-byte datagrams.
forged_icmp() {
    [[ -n $engine ]] || fail "forged-icmp runs in engine mode"
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    wait_for ' pmtu peer=1 phase=stock$' 15 # the stock peer ignored the hellos
    wait_for ' path peer=1 e=1420$' 20
    ping_ok "$nsA" 10.77.0.2 $((mtu - 28))
    local paths0
    paths0=$(count_of ' path peer=1 e=')
    inB python3 -c 'import socket, struct
def csum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 1480, 1, 0x4000, 64, 17, 0,
                 socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.2"))
quote = ip + struct.pack("!HHHH", 51820, 51820, 1460, 0)
icmp = struct.pack("!BBHHH", 3, 4, 0, 0, 1300) + quote
icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
for _ in range(5): s.sendto(icmp, ("192.0.2.1", 0))' || fail "could not send the forged ICMP"
    sleep 0.5
    log "forged-icmp: A's route after it: $(inA ip route get 192.0.2.2 | tr -s ' \n' ' ')"
    inA tcpdump -i "$vA" -n -v -c 5 udp port 51820 and greater 1400 >"$work/forged-td.txt" 2>&1 &
    local td=$!
    sleep 0.5
    ping_ok "$nsA" 10.77.0.2 $((mtu - 28))
    sleep 0.3
    kill "$td" 2>/dev/null || true
    wait "$td" 2>/dev/null || true
    grep -q 'length 1480' "$work/forged-td.txt" || fail "no 1480-byte outer packet after the forged ICMP: $(cat "$work/forged-td.txt")"
    if grep -q 'flags \[+\]\|offset [1-9]' "$work/forged-td.txt"; then fail "outer packets were fragmented"; fi
    (($(count_of ' path peer=1 e=') == paths0)) || fail "E changed after a forged ICMP"
}

# Feature 6 §9 test 10: a fixed settled E of 1340 (testhooks). One inner sender
# sends 1372-byte DF datagrams (IP_PMTUDISC_PROBE) at 50k a second for 10 s.
# PTBs stay within 20 + 100 a second per worker; in-load ping p99 is no worse
# than twice the baseline or the baseline + 1 ms (decision 0071).
ptb_flood() {
    [[ -n $engine ]] || fail "ptb-flood runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-fixed-path --extra 1340
    wait_for ' established'
    wait_for ' path peer=1 e=1340$' 20
    inA ping -n -c 2000 -i 0.005 -W 1 10.77.0.2 >"$work/flood-base.txt" 2>&1 || true
    inA python3 -c 'import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 10, 3)  # IP_PMTUDISC_PROBE: DF set, learned MTU ignored
start = time.monotonic()
n = 0
while (now := time.monotonic()) < start + 10:
    while n < (now - start) * 50000:  # paced: unpaced fills the shared TUN queue
        try:
            s.sendto(bytes(1372), ("10.77.0.2", 9))
        except OSError:
            pass
        n += 1
    time.sleep(0.001)' &
    local flood=$!
    pids+=("$flood")
    inA ping -n -c 1500 -i 0.005 -W 1 10.77.0.2 >"$work/flood-load.txt" 2>&1 || true
    wait "$flood" || true
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $?"
    local sent limited dropped b0 b1
    sent=$(mtu_field ptb_sent)
    limited=$(mtu_field ptb_limited)
    dropped=$(mtu_field tx_over_mtu_dropped)
    b0=$(p99_of "$work/flood-base.txt")
    b1=$(p99_of "$work/flood-load.txt")
    log "ptb-flood: dropped=$dropped ptb_sent=$sent ptb_limited=$limited; ping p99 ${b0} us -> ${b1} us"
    ((dropped > 2000 && limited > 0)) || fail "the flood did not reach the PTB limit"
    ((sent <= workers * (20 + 100 * 12))) || fail "more PTBs than the limit allows: $sent"
    local cap=$((2 * b0))
    ((cap >= b0 + 1000)) || cap=$((b0 + 1000))
    ((b1 <= cap)) || fail "in-load ping p99 ${b1} us over ${cap} us"
}

# Feature 6 §9 router harness (M3): A -- R1 == R2 -- B. The R1-R2 link has
# MTU PATH; both routers drop ICMP (IPv6: all but neighbour discovery), so
# a DF packet over PATH vanishes and IPv4 DF-clear packets are fragmented.
# FAMILY 4 or 6 is the outer family; sets peer_ep (B's endpoint for A) and
# endpoint_b (A's, for engine B). LOSS: netem loss on the R1-R2 link, in %.
router() { # PATH FAMILY [LOSS]
    local path=$1 fam=$2 loss=${3:-0} n
    inA ip link del "$vA"
    for n in "$nsR1" "$nsR2"; do
        ip netns add "$n"
        ip netns exec "$n" ip link set lo up
        ip netns exec "$n" sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
    done
    ip link add "$vA" netns "$nsA" type veth peer name r1a netns "$nsR1"
    ip link add r1r2 netns "$nsR1" type veth peer name r2r1 netns "$nsR2"
    ip link add r2b netns "$nsR2" type veth peer name "$vB" netns "$nsB"
    inR1() { ip netns exec "$nsR1" "$@"; }
    inR2() { ip netns exec "$nsR2" "$@"; }
    inA sysctl -q -w "net.ipv6.conf.$vA.disable_ipv6=0"
    inB sysctl -q -w "net.ipv6.conf.$vB.disable_ipv6=0"
    inA ip addr add 192.0.2.1/24 dev "$vA"
    inA ip addr add 2001:db8:a::1/64 dev "$vA" nodad
    inR1 ip addr add 192.0.2.254/24 dev r1a
    inR1 ip addr add 2001:db8:a::fe/64 dev r1a nodad
    inR1 ip addr add 203.0.113.1/30 dev r1r2
    inR1 ip addr add 2001:db8:c::1/64 dev r1r2 nodad
    inR2 ip addr add 203.0.113.2/30 dev r2r1
    inR2 ip addr add 2001:db8:c::2/64 dev r2r1 nodad
    inR2 ip addr add 198.51.100.254/24 dev r2b
    inR2 ip addr add 2001:db8:b::fe/64 dev r2b nodad
    inB ip addr add 198.51.100.2/24 dev "$vB"
    inB ip addr add 2001:db8:b::2/64 dev "$vB" nodad
    inA ip link set "$vA" up
    inB ip link set "$vB" up
    inR1 ip link set r1a up
    inR2 ip link set r2b up
    inR1 ip link set r1r2 mtu "$path" up
    inR2 ip link set r2r1 mtu "$path" up
    inA ip route add default via 192.0.2.254
    inA ip -6 route add default via 2001:db8:a::fe
    inB ip route add default via 198.51.100.254
    inB ip -6 route add default via 2001:db8:b::fe
    inR1 ip route add 198.51.100.0/24 via 203.0.113.2
    inR1 ip -6 route add 2001:db8:b::/64 via 2001:db8:c::2
    inR2 ip route add 192.0.2.0/24 via 203.0.113.1
    inR2 ip -6 route add 2001:db8:a::/64 via 2001:db8:c::1
    for n in "$nsR1" "$nsR2"; do
        ip netns exec "$n" nft -f - <<'NFT'
table inet noicmp {
    chain fw { type filter hook forward priority 0; meta l4proto icmp drop
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } drop; }
    chain out { type filter hook output priority 0; meta l4proto icmp drop
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } drop; }
}
NFT
    done
    if [[ $loss != 0 ]]; then
        inR1 tc qdisc add dev r1r2 root netem loss "$loss%"
        inR2 tc qdisc add dev r2r1 root netem loss "$loss%"
    fi
    if [[ $fam == 6 ]]; then
        peer_ep='[2001:db8:b::2]:51820' endpoint_b='[2001:db8:a::1]:51820'
    else
        peer_ep=198.51.100.2:51820 endpoint_b=192.0.2.1:51820
    fi
}

# Both engines up across the routers, data each way, until both settle (or
# reach WANT, a phase) within 40 s. ARGS go to both engines.
pmtu_up() { # WANT [ARGS...]
    local want=${1:-settled} i extra=()
    shift || true
    for i in "$@"; do extra+=(--extra "$i"); done
    start_engine_b "$@"
    start_styx --endpoint "$peer_ep" --initiate "${extra[@]}"
    wait_for ' established'
    for ((i = 0; i < 400; i++)); do
        inA ping -q -n -c 1 -W 1 10.77.0.2 >/dev/null 2>&1 || true
        if grep -q " pmtu peer=1 phase=$want\$" "$work/styx.log" &&
            grep -q " pmtu peer=0 phase=$want\$" "$work/styxB.log"; then
            return 0
        fi
        sleep 0.1
    done
    fail "the engines did not reach $want: A [$(grep ' pmtu ' "$work/styx.log" | tail -3 | tr '\n' ' ')] B [$(grep ' pmtu ' "$work/styxB.log" | tail -3 | tr '\n' ' ')]"
}
last_e() { grep -o " path peer=$2 e=[0-9]*" "$1" | tail -1 | sed 's/.*e=//'; }
check_e() { # LOG PEER WANT: E within 8 bytes below WANT
    local e
    e=$(last_e "$1" "$2")
    ((e <= $3 && e > $3 - 8)) || fail "E is ${e:-unset} in $(basename "$1"), want $(($3 - 7)) to $3"
}

# Feature 6 §9 test 1: path MTU PATH, ICMP dropped. Both ends settle at E to
# within 8 bytes; bulk TCP both ways; after settling no outer fragments.
pmtu_path() { # PATH FAMILY
    local path=$1 fam=$2 h=28 want
    [[ -n $engine && $impl == engine ]] || fail "pmtu-path runs engine against engine"
    [[ $fam == 6 ]] && h=48
    want=$((path - h - 32))
    ((want > mtu)) && want=$mtu
    router "$path" "$fam"
    pmtu_up settled
    check_e "$work/styx.log" 1 "$want"
    check_e "$work/styxB.log" 0 "$want"
    local filter='ip[6:2] & 0x3fff != 0'
    [[ $fam == 6 ]] && filter='ip6[6] == 44'
    ip netns exec "$nsR1" tcpdump -i r1r2 -n -c 100 "$filter" >"$work/frags.txt" 2>/dev/null &
    local td=$!
    pids+=("$td")
    sleep 0.5
    bulk_tcp "$nsB" 10.77.0.2 7301 3 # A sends
    bulk_tcp "$nsA" 10.77.0.1 7302 3 # B sends
    sleep 0.3
    kill "$td" 2>/dev/null || true
    wait "$td" 2>/dev/null || true
    log "pmtu-path $path/$fam: E A=$(last_e "$work/styx.log" 1) B=$(last_e "$work/styxB.log" 0); fragments after settling: $(grep -c . "$work/frags.txt" || true)"
    if grep -q . "$work/frags.txt"; then fail "outer packets were fragmented after settling: $(head -3 "$work/frags.txt")"; fi
    stop_b
}
stop_b() {
    kill -TERM "$styxb_pid" 2>/dev/null || true
    wait "$styxb_pid" || fail "engine B exited $?"
    grep ' path-summary ' "$work/styxB.log" >&2 || true
}

# Feature 6 §9 test 6: 5% loss each way on the 1400 link: E stays right.
pmtu_loss() {
    [[ -n $engine && $impl == engine ]] || fail "pmtu-loss runs engine against engine"
    router 1400 4 5
    pmtu_up settled
    check_e "$work/styx.log" 1 1340
    check_e "$work/styxB.log" 0 1340
    log "pmtu-loss: $(grep ' path-summary\| pmtu ' "$work/styx.log" | tail -2 | tr '\n' ' ')"
    stop_b
}

# Feature 6 §9 test 4: an IPv4 path of 1300 cannot carry inner 1280 whole
# (1300 - 60 = 1240): both ends go Small, and the routers' fragmentation
# carries inner IPv6 (1280 bytes, DF by definition) and TCP.
pmtu_small() {
    [[ -n $engine && $impl == engine ]] || fail "pmtu-small runs engine against engine"
    allowed_a=', fd77::2/128' allowed_b=', fd77::1/128'
    router 1300 4
    inA sysctl -q -w "net.ipv6.conf.$tun.disable_ipv6=0"
    inB sysctl -q -w "net.ipv6.conf.$wgif.disable_ipv6=0"
    inA ip addr add fd77::1/64 dev "$tun" nodad
    inB ip addr add fd77::2/64 dev "$wgif" nodad
    pmtu_up small
    [[ $(last_e "$work/styx.log" 1) == 1280 ]] || fail "E is not 1280 in Small"
    inA ping -6 -n -c 5 -i 0.2 -W 2 -M do -s 1232 fd77::2 >"$work/ping6.txt" 2>&1 ||
        fail "1280-byte inner IPv6 pings failed: $(tail -3 "$work/ping6.txt")"
    bulk_tcp "$nsB" 10.77.0.2 7303 3
    bulk_tcp "$nsA" 10.77.0.1 7304 3
    stop_b
}

# Feature 6 §9 test 8: against stock WireGuard, at most 3 hellos, then
# Stock; no extra handshake. (The earlier interop tests run with PathMtu
# = auto too.)
pmtu_stock() {
    [[ -n $engine && $impl != engine ]] || fail "pmtu-stock runs the engine against stock WireGuard"
    start_styx --endpoint 192.0.2.2:51820 --initiate
    wait_for ' established'
    inA ping -q -n -c 50 -i 0.2 -W 1 10.77.0.2 >/dev/null 2>&1 &
    local pp=$!
    wait_for ' pmtu peer=1 phase=stock$' 15
    wait "$pp" || true
    local hellos hs
    hellos=$(count_of ' pmtu-hello-tx peer=1$')
    hs=$(count_of ' (initiation-sent|established)')
    log "pmtu-stock: $hellos hellos; handshake lines $hs"
    ((hellos <= 3)) || fail "$hellos hellos sent, at most 3 allowed"
    ((hs == 2)) || fail "an extra handshake: $hs initiation/established lines"
    [[ $(last_e "$work/styx.log" 1) == "$mtu" ]] || fail "E is not the TUN MTU in Stock"
}

mono() { python3 -c 'import time; print(time.monotonic())'; }
# LOG PATTERN T0: seconds from T0 to the first matching line after T0, or "".
# One awk: no match yet is "", not a pipefail exit that ends the script.
after() {
    awk -v p="$2" -v t0="$3" '$0 ~ p {t = $0; sub(/^(styx-engine: )?t=/, "", t); sub(/[^0-9.].*/, "", t)
        if (t != "" && t + 0 > t0 + 0) {printf "%.1f\n", t - t0; exit}}' "$1"
}
wait_after() { # LOG PATTERN T0 TIMEOUT: seconds to the first matching line after T0
    local i d
    for ((i = 0; i < $4 * 10; i++)); do
        d=$(after "$1" "$2" "$3")
        if [[ -n $d ]]; then echo "$d"; return 0; fi
        sleep 0.1
    done
    fail "no '$2' in $(basename "$1") within $4 s"
}

# Feature 6 §9 test 3: the path shrinks from 1500 to 1400 under a TCP
# transfer. The verify probe finds it and probing restarts within 40 s; E
# settles to within 8 bytes; the transfer completes. Then the path grows
# back and the next raise finds it (testhooks: raise every 10 s).
pmtu_shrink() { # FAMILY
    local fam=$1 h=28
    [[ -n $engine && $impl == engine ]] || fail "pmtu-shrink runs engine against engine"
    engine=${STYX_NETNS_TESTHOOKS:?}
    [[ $fam == 6 ]] && h=48
    router 1500 "$fam"
    pmtu_up settled --test-pmtu-raise 10
    check_e "$work/styx.log" 1 "$mtu"
    (bulk_tcp "$nsB" 10.77.0.2 7311 55) &
    local flow=$!
    sleep 5
    local t0 restart settle grow
    t0=$(mono)
    ip netns exec "$nsR1" ip link set r1r2 mtu 1400
    ip netns exec "$nsR2" ip link set r2r1 mtu 1400
    restart=$(wait_after "$work/styx.log" ' pmtu peer=1 phase=hello$' "$t0" 45)
    settle=$(wait_after "$work/styx.log" ' pmtu peer=1 phase=settled$' "$t0" 90)
    wait "$flow" || fail "the TCP transfer across the shrink failed"
    check_e "$work/styx.log" 1 $((1400 - h - 32))
    log "pmtu-shrink $fam: restart after ${restart}s, settled after ${settle}s, E $(last_e "$work/styx.log" 1)"
    awk -v r="$restart" 'BEGIN {exit !(r <= 40)}' || fail "the shrink took ${restart}s to find, over 40 s"
    t0=$(mono)
    ip netns exec "$nsR1" ip link set r1r2 mtu 1500
    ip netns exec "$nsR2" ip link set r2r1 mtu 1500
    local i
    for ((i = 0; i < 400; i++)); do
        inA ping -q -n -c 1 -W 1 10.77.0.2 >/dev/null 2>&1 || true
        [[ $(last_e "$work/styx.log" 1) == "$mtu" ]] && break
        sleep 0.1
    done
    grow=$(after "$work/styx.log" " path peer=1 e=$mtu\$" "$t0")
    [[ -n $grow ]] || fail "the grown path was not found within 40 s (E $(last_e "$work/styx.log" 1))"
    log "pmtu-shrink $fam: grown path found after ${grow}s"
    stop_b
}

# Feature 6 §9 test 5: B moves from a 1500 path to a 1400 path (a second
# R1-R2 link for its second address) under a TCP transfer from A. The
# transfer does not stall, A settles at 1340, and A writes no PTB before it
# settles (ptb-sent lines are to the second).
pmtu_roam() {
    [[ -n $engine && $impl == engine ]] || fail "pmtu-roam runs engine against engine"
    router 1500 4
    ip link add r1r2b netns "$nsR1" type veth peer name r2r1b netns "$nsR2"
    ip netns exec "$nsR1" ip addr add 203.0.113.5/30 dev r1r2b
    ip netns exec "$nsR2" ip addr add 203.0.113.6/30 dev r2r1b
    ip netns exec "$nsR1" ip link set r1r2b mtu 1400 up
    ip netns exec "$nsR2" ip link set r2r1b mtu 1400 up
    ip netns exec "$nsR1" ip route add 198.51.100.3/32 via 203.0.113.6
    ip netns exec "$nsR2" ip rule add from 198.51.100.3 table 100 pref 100
    ip netns exec "$nsR2" ip route add default via 203.0.113.5 table 100
    pmtu_up settled
    check_e "$work/styx.log" 1 "$mtu"
    (bulk_tcp "$nsB" 10.77.0.2 7312 20) &
    local flow=$!
    sleep 4
    local t0 settle first
    t0=$(mono)
    inB sysctl -q -w "net.ipv4.conf.$vB.promote_secondaries=1"
    inB ip addr add 198.51.100.3/24 dev "$vB"
    inB ip addr del 198.51.100.2/24 dev "$vB"
    inB ip route replace default via 198.51.100.254
    wait_after "$work/styx.log" ' endpoint-changed peer=1 ' "$t0" 10 >/dev/null
    settle=$(wait_after "$work/styx.log" ' pmtu peer=1 phase=settled$' "$t0" 60)
    wait "$flow" || fail "the TCP transfer across the roam failed"
    check_e "$work/styx.log" 1 1340
    first=$(after "$work/styx.log" ' ptb-sent ' "$t0")
    log "pmtu-roam: settled ${settle}s after the move; first PTB ${first:-none}s"
    if [[ -n $first ]]; then
        awk -v p="$first" -v s="$settle" 'BEGIN {exit !(p >= s)}' || fail "a PTB at ${first}s, before settling at ${settle}s"
    fi
    stop_b
}

# Run-time peers under traffic (Feature 5 §6.3, §11.2): the testhooks engine
# removes the stock peer every 2 s and adds it back (into the least busy
# owner's free slot), 7 times each, while pings run both ways. The engine must
# keep running, stop traffic at each removal, handshake again after each add,
# and exit 0.
churn() {
    [[ -n $engine ]] || fail "churn runs in engine mode"
    engine=${STYX_NETNS_TESTHOOKS:?}
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-churn-every --extra 2 \
        --extra --test-churn-count --extra 14
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    local secs=${STYX_CHURN_SECONDS:-30}
    inA ping -q -n -i 0.01 -w "$secs" 10.77.0.2 >"$work/churn-a.out" 2>&1 &
    local pa=$!
    inB ping -q -n -i 0.01 -w "$secs" 10.77.0.1 >"$work/churn-b.out" 2>&1 &
    local pb=$!
    wait "$pa" "$pb" || true
    kill -0 "$styx_pid" 2>/dev/null || fail "the engine died during the churn"
    local removed added
    removed=$(count_of ' peer-removed ') added=$(count_of ' peer-added ')
    log "churn: removed $removed, added $added; A: $(tail -2 "$work/churn-a.out" | head -1); B: $(tail -2 "$work/churn-b.out" | head -1)"
    ((removed == 7 && added == 7)) || fail "expected 7 removals and 7 additions"
    # The live peer is gone for 14 of the 30 s: each re-add needs a new
    # handshake, and the removals must really stop traffic.
    local hs sent got
    hs=$(count_of ' established')
    ((hs >= 8)) || fail "only $hs handshakes; each re-added peer needs its own"
    read -r sent got < <(sed -n 's/^\([0-9]*\) packets transmitted, \([0-9]*\) received.*/\1 \2/p' "$work/churn-a.out")
    ((got * 4 >= sent)) || fail "A received $got of $sent pings: traffic did not come back"
    ((got * 10 <= sent * 9)) || fail "A received $got of $sent pings: a removal did not stop traffic"
    if grep -E ' peer-(refused|add-failed) ' "$work/styx.log" >&2; then
        fail "a re-add was refused"
    fi
    local i
    for ((i = 0; i < 50; i++)); do
        inA ping -q -n -c 1 -W 1 10.77.0.2 >/dev/null 2>&1 && break
    done
    ping_ok "$nsA" 10.77.0.2
    ping_ok "$nsB" 10.77.0.1
    kill -TERM "$styx_pid"
    wait "$styx_pid" || fail "the engine exited $? after the churn"
    log "churn: $(grep -o 'what=staged_dropped_removed n=[0-9]*' "$work/styx.log" | tail -1)"
}

# No added reordering (decision 0060): bulk TCP each way at W = 1, then at
# STYX_ENGINE_WORKERS, with the testhooks engine checking each inner TCP
# flow's order at its TUN writes. No segment may go backwards there. The
# receivers' TCPOFOQueue counts are logged, not judged.
ofo_phase() { # LABEL WORKERS: one engine run; sets ofo_result to "A-receives B-receives" OFO deltas
    local label=$1 w=$2
    inB wg set "$wgif" peer "$styx_pub" remove
    inB wg set "$wgif" peer "$styx_pub" preshared-key "$work/psk" allowed-ips 10.77.0.1/32 \
        endpoint 192.0.2.1:51820
    workers=$w
    : >"$work/styx.log"
    start_styx --endpoint 192.0.2.2:51820 --initiate --extra --test-flow-order
    wait_for ' established'
    ping_ok "$nsA" 10.77.0.2
    local a0 b0
    a0=$(ofo_queue "$nsA") b0=$(ofo_queue "$nsB")
    bulk_tcp "$nsB" 10.77.0.2 $((7110 + w)) 10 # A sends
    bulk_tcp "$nsA" 10.77.0.1 $((7120 + w)) 10 # A receives
    kill -TERM "$styx_pid"
    wait "$styx_pid" 2>/dev/null || true
    cp "$work/styx.log" "$work/styx-$label.log"
    ofo_result="$(($(ofo_queue "$nsA") - a0)) $(($(ofo_queue "$nsB") - b0))"
    local order
    order=$(grep -o 'flow-order .*' "$work/styx.log" || true)
    log "ofo: W=$w $order; TCPOFOQueue (A receives, B receives) [$ofo_result]"
    [[ $order =~ segments=([0-9]+)\ backwards=([0-9]+)\ refills=[0-9]+\ resends=[0-9]+\ untracked=([0-9]+) ]] ||
        fail "no flow-order line from the engine at W=$w"
    ((BASH_REMATCH[1] > 0)) || fail "the flow-order check saw no TCP segments at W=$w"
    ((BASH_REMATCH[3] == 0)) || fail "the flow-order check lost track of flows at W=$w"
    ((BASH_REMATCH[2] == 0)) || fail "an inner TCP segment went backwards at the TUN at W=$w"
}

ofo() {
    [[ -n $engine && $impl != engine ]] || fail "ofo runs in engine mode against a stock peer"
    engine=${STYX_NETNS_TESTHOOKS:?}
    local w=$workers
    ofo_phase w1 1
    ofo_phase "w$w" "$w"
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
lost-handshake)
    [[ -n $engine ]] || fail "lost-handshake runs in engine mode only"
    rekey "${STYX_LOST_K:?STYX_LOST_K}"
    ;;
transcript) transcript ;;
roam) roam ;;
stale-learned) stale_learned ;;
small-underlay) small_underlay ;;
tun-deleted) tun_deleted ;;
crashloop) crashloop ;;
sigterm) sigterm ;;
wedge) wedge ;;
backpressure) backpressure ;;
socket-drops) socket_drops ;;
gro) gro ;;
tcp-drops) tcp_drops ;;
stall) stall ;;
nonce) nonce ;;
rekey-load) rekey_load ;;
ofo) ofo ;;
churn) churn ;;
combo) combo ;;
hello) hello ;;
resume) resume ;;
mtu-local) mtu_local ;;
mtu-fixed) mtu_fixed ;;
forged-icmp) forged_icmp ;;
ptb-flood) ptb_flood ;;
pmtu-path-*)
    IFS=- read -r _ _ path_arg fam_arg <<<"$scenario"
    pmtu_path "$path_arg" "$fam_arg"
    ;;
pmtu-loss) pmtu_loss ;;
pmtu-small) pmtu_small ;;
pmtu-stock) pmtu_stock ;;
pmtu-shrink-*) pmtu_shrink "${scenario##*-}" ;;
pmtu-roam) pmtu_roam ;;
baseline) baseline ;;
m5-gro) m5_gro ;;
ceiling) ceiling ;;
*) fail "unknown scenario $scenario" ;;
esac
kill -TERM "$styx_pid" 2>/dev/null || true
wait "$styx_pid" 2>/dev/null || true
# A wedged engine aborted: no summary and no alloc report to check.
[[ -n ${engine_stopped:-} ]] || check_engine
grep ' summary' "$work/styx.log" >&2 || true
if grep -q 'rx_drop_auth_failed\|rx_drop_replay' "$work/styx.log"; then
    # Replays of in-flight duplicates are harmless; auth failures are not.
    grep -q 'rx_drop_auth_failed' "$work/styx.log" && fail "data packets failed authentication"
fi
log PASS
