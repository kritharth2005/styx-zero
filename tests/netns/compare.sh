#!/usr/bin/env bash
# Feature 5 §14, by hand (root, mains power, nothing else running): one
# WireGuard implementation on both ends of a veth pair, GRO on, then
#   - throughput: one TCP flow each way, RUNS times;
#   - CPU per byte: paced flows at each rate in RATES (Gbit/s) and unpaced,
#     machine-wide cycles (perf stat -a) minus an idle-tunnel baseline;
#   - ping RTT p50/p99, idle and under a saturating upload.
# Usage: compare.sh IMPL...   IMPL: styx | kernel | wggo | boringtun
# Env: STYX_NETNS_ENGINE, WIREGUARD_GO, BORINGTUN, W (styx workers, default 5),
#      RUNS (default 3), RATES (default "1 2 3"; "none" for unpaced only),
#      SECS (default 10), OUT (dir), TCP_BUF (bytes: raise the TCP buffer limits),
#      PATH_MTU (route through two routers whose link has this MTU and that drop ICMP),
#      FLOWS (parallel TCP flows, default 1), STYX_ARGS (extra engine arguments),
#      PROFILE (1: per-thread CPU and a perf profile of A's engine in each unpaced flow).
set -euo pipefail

runs=${RUNS:-3} rates=${RATES:-1 2 3}
[[ $rates == none ]] && rates=""
secs=${SECS:-10} workers=${W:-5}
out=${OUT:-/tmp/styx-compare}
mkdir -p "$out"
id=$(printf '%04x' $(($$ % 65536)))
nsA=cmpA$id nsB=cmpB$id nsR1=cmpR1$id nsR2=cmpR2$id vA=cA$id vB=cB$id ifA=tA$id ifB=tB$id
ipA=192.0.2.1 ipB=192.0.2.2
mtu=1420
pids=()
work=$(mktemp -d /tmp/styx-compare.XXXXXX)

log() { printf '%s\n' "$*" | tee -a "$out/compare.log" >&2; }
inA() { ip netns exec "$nsA" "$@"; }
inB() { ip netns exec "$nsB" "$@"; }
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    ip netns del "$nsA" 2>/dev/null || true
    ip netns del "$nsB" 2>/dev/null || true
    ip netns del "$nsR1" 2>/dev/null || true
    ip netns del "$nsR2" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

# A - R1 == R2 - B, the R1-R2 link at PATH_MTU; both routers drop ICMP (as run.sh's router).
routers() {
    local n
    for n in "$nsR1" "$nsR2"; do
        ip netns add "$n"
        ip netns exec "$n" ip link set lo up
        ip netns exec "$n" sysctl -q -w net.ipv4.ip_forward=1
    done
    ip link add "$vA" netns "$nsA" type veth peer name r1a netns "$nsR1"
    ip link add r1r2 netns "$nsR1" type veth peer name r2r1 netns "$nsR2"
    ip link add r2b netns "$nsR2" type veth peer name "$vB" netns "$nsB"
    ipB=198.51.100.2
    inA ip addr add 192.0.2.1/24 dev "$vA"
    inB ip addr add 198.51.100.2/24 dev "$vB"
    ip netns exec "$nsR1" ip addr add 192.0.2.254/24 dev r1a
    ip netns exec "$nsR1" ip addr add 203.0.113.1/30 dev r1r2
    ip netns exec "$nsR2" ip addr add 203.0.113.2/30 dev r2r1
    ip netns exec "$nsR2" ip addr add 198.51.100.254/24 dev r2b
    ip netns exec "$nsR1" ip link set r1a up
    ip netns exec "$nsR2" ip link set r2b up
    ip netns exec "$nsR1" ip link set r1r2 mtu "$PATH_MTU" up
    ip netns exec "$nsR2" ip link set r2r1 mtu "$PATH_MTU" up
    ip netns exec "$nsR1" ip route add 198.51.100.0/24 via 203.0.113.2
    ip netns exec "$nsR2" ip route add 192.0.2.0/24 via 203.0.113.1
    for n in "$nsR1" "$nsR2"; do
        ip netns exec "$n" nft -f - <<'NFT'
table inet noicmp {
    chain fw { type filter hook forward priority 0; meta l4proto icmp drop; }
    chain out { type filter hook output priority 0; meta l4proto icmp drop; }
}
NFT
    done
}

topology() {
    ip netns add "$nsA"
    ip netns add "$nsB"
    inA ip link set lo up
    inB ip link set lo up
    if [[ -n ${PATH_MTU:-} ]]; then
        routers
    else
        ip link add "$vA" netns "$nsA" type veth peer name "$vB" netns "$nsB"
        inA ip addr add 192.0.2.1/24 dev "$vA"
        inB ip addr add 192.0.2.2/24 dev "$vB"
    fi
    inA ip link set "$vA" up
    inB ip link set "$vB" up
    inA ethtool -K "$vA" gro on >/dev/null
    inB ethtool -K "$vB" gro on >/dev/null
    inA sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
    inB sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
    if [[ -n ${PATH_MTU:-} ]]; then
        inA ip route add default via 192.0.2.254
        inB ip route add default via 198.51.100.254
    fi
    if [[ -n ${TCP_BUF:-} ]]; then # a larger TCP window limit in both namespaces
        local ns
        for ns in "$nsA" "$nsB"; do
            ip netns exec "$ns" sysctl -q -w net.ipv4.tcp_rmem="4096 131072 $TCP_BUF" net.ipv4.tcp_wmem="4096 16384 $TCP_BUF"
        done
        sysctl -q -w net.core.rmem_max="$TCP_BUF" net.core.wmem_max="$TCP_BUF"
    fi
    keyA=$(wg genkey) keyB=$(wg genkey) psk=$(wg genpsk)
    pubA=$(wg pubkey <<<"$keyA") pubB=$(wg pubkey <<<"$keyB")
    printf '%s\n' "$keyA" >"$work/a.key"
    printf '%s\n' "$keyB" >"$work/b.key"
    printf '%s\n' "$psk" >"$work/psk"
}

# SIDE NS IF KEYFILE PEERPUB ENDPOINT: keys and peer on a UAPI or kernel device.
wg_conf() {
    local ns=$2 dev=$3 key=$4 peer=$5 ep=$6 allowed=$7
    ip netns exec "$ns" wg set "$dev" private-key "$key" listen-port 51820 \
        peer "$peer" preshared-key "$work/psk" allowed-ips "$allowed" endpoint "$ep"
}
addr_up() { # NS DEV ADDR
    ip netns exec "$1" ip addr add "$3/24" dev "$2"
    ip netns exec "$1" ip link set "$2" mtu "$mtu" txqueuelen 10000 up
}
wait_sock() {
    local i
    for ((i = 0; i < 100; i++)); do [[ -S /var/run/wireguard/$1.sock ]] && return 0; sleep 0.1; done
    log "no UAPI socket for $1"
    exit 1
}

styx_conf() { # KEY PEERPUB ENDPOINT ALLOWED IF FILE
    {
        printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n' "$1"
        printf '[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nEndpoint = %s\n\n' "$2" "$psk" "$4" "$3"
        printf '[Styx]\nInterfaceName = %s\nMTU = %s\nWorkers = %s\n' "$5" "$mtu" "$workers"
    } >"$6"
    chmod 600 "$6"
}

up() { # IMPL
    case $1 in
    kernel)
        inA ip link add "$ifA" type wireguard
        inB ip link add "$ifB" type wireguard
        ;;
    wggo)
        inA "${WIREGUARD_GO:?}" -f "$ifA" >"$work/wggo-a.log" 2>&1 &
        pids+=($!)
        inB "$WIREGUARD_GO" -f "$ifB" >"$work/wggo-b.log" 2>&1 &
        pids+=($!)
        wait_sock "$ifA"
        wait_sock "$ifB"
        ;;
    boringtun)
        inA env WG_SUDO=1 "${BORINGTUN:?}" --foreground --disable-drop-privileges "$ifA" >"$work/bt-a.log" 2>&1 &
        pids+=($!)
        inB env WG_SUDO=1 "$BORINGTUN" --foreground --disable-drop-privileges "$ifB" >"$work/bt-b.log" 2>&1 &
        pids+=($!)
        wait_sock "$ifA"
        wait_sock "$ifB"
        ;;
    styx)
        inA ip tuntap add dev "$ifA" mode tun multi_queue
        inB ip tuntap add dev "$ifB" mode tun multi_queue
        styx_conf "$keyA" "$pubB" "$ipB:51820" 10.77.0.2/32 "$ifA" "$work/a.conf"
        styx_conf "$keyB" "$pubA" "$ipA:51820" 10.77.0.1/32 "$ifB" "$work/b.conf"
        ;;
    esac
    if [[ $1 == styx ]]; then
        addr_up "$nsA" "$ifA" 10.77.0.1
        addr_up "$nsB" "$ifB" 10.77.0.2
        # shellcheck disable=SC2086 # STYX_ARGS is a list
        inA env RUNTIME_DIRECTORY="$work/runA" "${STYX_NETNS_ENGINE:?}" --config "$work/a.conf" ${STYX_ARGS:-} >"$work/styx-a.log" 2>&1 &
        pids+=($!)
        # shellcheck disable=SC2086
        inB env RUNTIME_DIRECTORY="$work/runB" "$STYX_NETNS_ENGINE" --config "$work/b.conf" ${STYX_ARGS:-} >"$work/styx-b.log" 2>&1 &
        pids+=($!)
    else
        wg_conf A "$nsA" "$ifA" "$work/a.key" "$pubB" "$ipB:51820" 10.77.0.2/32
        wg_conf B "$nsB" "$ifB" "$work/b.key" "$pubA" "$ipA:51820" 10.77.0.1/32
        addr_up "$nsA" "$ifA" 10.77.0.1
        addr_up "$nsB" "$ifB" 10.77.0.2
    fi
    local i
    for ((i = 0; i < 100; i++)); do inA ping -q -n -c 1 -W 1 10.77.0.2 >/dev/null 2>&1 && return 0; sleep 0.1; done
    log "$1: the tunnel never came up"
    exit 1
}

down() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    pids=()
    if [[ -f $work/styx-a.log ]]; then # the engines' drop counters at exit
        log "$impl drops: $(grep -hoE ' drop what=[a-z_]+ n=[0-9]+' "$work"/styx-[ab].log | sort | uniq | tr '\n' ' ')"
        rm -f "$work"/styx-[ab].log
    fi
    inA ip link del "$ifA" 2>/dev/null || true
    inB ip link del "$ifB" 2>/dev/null || true
    sleep 1
}

# Machine-wide cycles (every PMU: core and atom on hybrid CPUs) while CMD runs.
cycles_of() { # FILE CMD...
    local f=$1
    shift
    perf stat -a -x, -e cycles -o "$f" -- "$@" >/dev/null 2>&1 || true
    awk -F, '$3 ~ /cycles/ && $1 ~ /^[0-9]+$/ {s += $1} END {print s + 0}' "$f"
}

idle_rate() { # cycles per second with the tunnel up and idle
    local c
    c=$(cycles_of "$work/idle.perf" sleep "$secs")
    echo $((c / secs))
}

# Per-thread CPU ticks of A's engine, "comm/tid ticks" per line.
thread_ticks() {
    local t
    for t in /proc/"$eng_pid"/task/*; do
        printf '%s/%s %s\n' "$(cat "$t/comm")" "${t##*/}" "$(awk '{print $14 + $15}' "$t/stat")"
    done 2>/dev/null | sort
}

# Starts a profile of A's engine; profile_end LABEL logs per-thread CPU and the top symbols per thread.
profile_start() {
    eng_pid=$(pgrep -f -- "--config $work/a.conf" | head -1)
    thread_ticks >"$work/ticks0"
    perf record -q -e cycles:u -F 4999 -p "$eng_pid" -o "$work/prof.data" 2>/dev/null &
    prof_pid=$!
}
profile_end() {
    kill -INT "$prof_pid" 2>/dev/null
    wait "$prof_pid" 2>/dev/null || true
    thread_ticks >"$work/ticks1"
    log "$impl $1 thread-cpu%: $(join "$work/ticks0" "$work/ticks1" | awk -v s="$secs" -v hz="$(getconf CLK_TCK)" '{printf "%s=%.0f ", $1, ($3 - $2) * 100 / hz / s}')"
    local c
    for c in $(perf report -i "$work/prof.data" --no-children --sort comm --stdio 2>/dev/null | awk '$1 ~ /%$/ {print $2}'); do
        log "$impl $1 top $c: $(perf report -i "$work/prof.data" --no-children --comm "$c" --sort sym --stdio 2>/dev/null |
            awk '$1 ~ /%$/ {$2 = ""; print}' | head -6 | cut -c1-60 | tr '\n' ';')"
    done
}

# LABEL DIR RATE: FLOWS flows, A the client (-R for B->A); RATE in Gbit/s or 0.
flow() {
    local label=$1 dir=$2 rate=$3 f="$work/flow.json" args=(-P "${FLOWS:-1}") c bytes dur prof=0
    [[ $dir == rx ]] && args+=(-R)
    [[ $rate != 0 ]] && args+=(-b "${rate}G")
    [[ ${PROFILE:-0} == 1 && $impl == styx && $rate == 0 ]] && prof=1
    rm -f "$f" # --logfile appends
    inB iperf3 -s -1 -p 5201 >/dev/null 2>&1 &
    local srv=$!
    sleep 0.5
    ((prof)) && profile_start
    c=$(cycles_of "$work/flow.perf" ip netns exec "$nsA" iperf3 -c 10.77.0.2 -p 5201 -t "$secs" -J "${args[@]}" --logfile "$f")
    ((prof)) && profile_end "$label dir=$dir"
    wait "$srv" 2>/dev/null || true
    read -r bytes dur < <(python3 -c 'import json, sys
e = json.load(open(sys.argv[1]))["end"]["sum_received"]; print(e["bytes"], e["seconds"])' "$f" 2>/dev/null || echo "0 1")
    python3 -c 'import sys
impl, label, dirn, rate, c, idle, b, d, secs = sys.argv[1:]
c, idle, b, d, secs = int(c), int(idle), int(b), float(d), float(secs)
net = c - idle * secs
gbps = b * 8 / d / 1e9
cpb = net / b if b else float("nan")
print(f"{impl} {label} dir={dirn} rate={rate} gbps={gbps:.3f} cycles_per_byte={cpb:.3f} machine_cycles={c} idle_rate={idle}")' \
        "$impl" "$label" "$dir" "$rate" "$c" "$idle" "$bytes" "$dur" "$secs" | tee -a "$out/compare.log" >&2
}

rtt() { # idle | loaded
    local f="$work/rtt.txt" ip=""
    if [[ $1 == loaded ]]; then
        inB iperf3 -s -1 -p 5202 >/dev/null 2>&1 &
        sleep 0.5
        inA iperf3 -c 10.77.0.2 -p 5202 -t 14 >"$work/load.txt" 2>&1 &
        ip=$!
        sleep 2
    fi
    inA ping -n -c 2000 -i 0.005 -W 1 10.77.0.2 >"$f" 2>&1 || true
    if [[ -n $ip ]]; then
        wait "$ip" 2>/dev/null || true
        log "$impl load during rtt: $(grep -E 'sender|error' "$work/load.txt" | tail -1)"
    fi
    python3 -c 'import re, statistics, sys
v = sorted(float(m) * 1000 for m in re.findall(r"time=([0-9.]+) ms", open(sys.argv[1]).read()))
if not v: print(sys.argv[2], "no replies"); sys.exit()
q = statistics.quantiles(v, n=100)
print(f"{sys.argv[2]} {sys.argv[3]} replies={len(v)} p50_us={q[49]:.0f} p99_us={q[98]:.0f}")' "$f" "$impl" "rtt-$1" |
        tee -a "$out/compare.log" >&2
}

topology
log "compare $(date -u +%FT%TZ) kernel=$(uname -r) cpu=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a) styx_workers=$workers secs=$secs runs=$runs tcp_buf=${TCP_BUF:-default} path_mtu=${PATH_MTU:-none} flows=${FLOWS:-1} styx_args=${STYX_ARGS:-none} tcp_rmem=$(inA sysctl -n net.ipv4.tcp_rmem | tr '\t' ' ')"
for impl in "$@"; do
    up "$impl"
    case $impl in
    styx) log "$impl: $("$STYX_NETNS_ENGINE" --version 2>&1 | head -1)" ;;
    wggo) log "$impl: $("$WIREGUARD_GO" --version 2>&1 | head -1)" ;;
    boringtun) log "$impl: $("$BORINGTUN" --version 2>&1 | head -1)" ;;
    kernel) log "$impl: in-tree, $(uname -r)" ;;
    esac
    sleep 1
    idle=$(idle_rate)
    rtt idle
    for ((r = 1; r <= runs; r++)); do
        for dir in tx rx; do
            flow "max-run$r" "$dir" 0
            for g in $rates; do flow "paced-run$r" "$dir" "$g"; done
        done
    done
    rtt loaded
    down
done
