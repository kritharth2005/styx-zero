#!/usr/bin/env bash
# Two-machine comparison, run as root on host A; host B is reached over ssh
# (key login as root). One implementation on both ends, then:
#   - throughput: FLOWS_LIST parallel TCP flows each way, RUNS times;
#   - CPU per byte on each host: its own machine-wide cycles (perf stat -a)
#     minus its idle-tunnel baseline, over the bytes received;
#   - ping RTT p50/p99, idle.
# Usage: two-host.sh IMPL...   IMPL: styx | kernel | wggo | boringtun
# Env: B_HOST (ssh target), A_IP and B_IP (underlay addresses), STYX_ENGINE,
#      WIREGUARD_GO, BORINGTUN (same path on both hosts), W (styx workers,
#      default 5), FLOWS_LIST (default "1 4 8"), RUNS (default 3), SECS
#      (default 10), RATES (paced Gbit/s, default none), OUT (dir on A).
# LOCAL_TEST=1 runs both "hosts" as namespaces on this machine to check the
# script; its CPU numbers count the whole machine on both sides.
set -euo pipefail
runs=${RUNS:-3} secs=${SECS:-10} workers=${W:-5} flows_list=${FLOWS_LIST:-1 4 8} rates=${RATES:-}
out=${OUT:-/tmp/styx-two-host}
mtu=1420 tunA=10.77.0.1 tunB=10.77.0.2
wd0=/tmp/styx-two-host.work
mkdir -p "$out"
w() { if [[ ${LOCAL_TEST:-0} == 1 ]]; then echo "$wd0.$1"; else echo "$wd0"; fi; } # SIDE: its work dir
# SIDE: its tunnel name (two hosts: the same; one machine: Styx's reconcile
# sees every process, so each side needs its own)
ifname() { if [[ ${LOCAL_TEST:-0} == 1 ]]; then echo "styx2h$1"; else echo styx2h; fi; }
log() { printf '%s\n' "$*" | tee -a "$out/two-host.log" >&2; }

if [[ ${LOCAL_TEST:-0} == 1 ]]; then
    nsA=th2A$$ nsB=th2B$$ A_IP=192.0.2.1 B_IP=192.0.2.2
    ip netns add "$nsA"
    ip netns add "$nsB"
    ip link add v2hA netns "$nsA" type veth peer name v2hB netns "$nsB"
    ip -n "$nsA" addr add "$A_IP/24" dev v2hA
    ip -n "$nsB" addr add "$B_IP/24" dev v2hB
    for s in A B; do
        n=ns$s
        ip -n "${!n}" link set lo up
        ip -n "${!n}" link set "v2h$s" up
    done
fi
: "${A_IP:?}" "${B_IP:?}"
[[ ${LOCAL_TEST:-0} == 1 ]] || : "${B_HOST:?}"

on() { # SIDE CMD: CMD (one shell string) on host A or B
    if [[ ${LOCAL_TEST:-0} == 1 ]]; then
        local n=ns$1
        ip netns exec "${!n}" bash -c "$2"
    elif [[ $1 == A ]]; then
        bash -c "$2"
    else
        ssh -o BatchMode=yes "$B_HOST" "bash -c $(printf %q "$2")"
    fi
}
put() { on "$1" "umask 077; cat >$2"; } # SIDE FILE: stdin to FILE
bg() { local wd; wd=$(w "$1"); on "$1" "nohup $2 >$wd/$3.log 2>&1 & echo \$! >$wd/$3.pid"; } # SIDE CMD NAME
kill_all() {
    local s
    for s in A B; do
        local wd ifn; wd=$(w "$s") ifn=$(ifname "$s")
        on "$s" "for p in $wd/*.pid; do [ -f \"\$p\" ] && kill \$(cat \"\$p\") 2>/dev/null; rm -f \"\$p\"; done; sleep 1; ip link del $ifn 2>/dev/null; true" || true
    done
}
cleanup() {
    kill_all
    if [[ ${LOCAL_TEST:-0} == 1 ]]; then
        ip netns del "$nsA" 2>/dev/null || true
        ip netns del "$nsB" 2>/dev/null || true
    fi
}
trap cleanup EXIT

for s in A B; do on "$s" "mkdir -p $(w $s) && rm -rf $(w $s)/*"; done
keyA=$(wg genkey) keyB=$(wg genkey) psk=$(wg genpsk)
pubA=$(wg pubkey <<<"$keyA") pubB=$(wg pubkey <<<"$keyB")

up_side() { # SIDE IMPL KEY PEERPUB ENDPOINT ALLOWED ADDR
    local s=$1 impl=$2 key=$3 peer=$4 ep=$5 allowed=$6 addr=$7 wd ifn
    wd=$(w "$1") ifn=$(ifname "$1")
    case $impl in
    kernel) on "$s" "ip link add $ifn type wireguard" ;;
    wggo) bg "$s" "$WIREGUARD_GO -f $ifn" wggo ;;
    boringtun) bg "$s" "env WG_SUDO=1 $BORINGTUN --foreground --disable-drop-privileges $ifn" bt ;;
    styx)
        on "$s" "ip tuntap add dev $ifn mode tun multi_queue"
        printf '[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\nEndpoint = %s\n\n[Styx]\nInterfaceName = %s\nMTU = %s\nWorkers = %s\n' \
            "$key" "$peer" "$psk" "$allowed" "$ep" "$ifn" "$mtu" "$workers" | put "$s" "$wd/styx.conf"
        ;;
    esac
    if [[ $impl == wggo || $impl == boringtun ]]; then
        on "$s" "for i in \$(seq 100); do [ -S /var/run/wireguard/$ifn.sock ] && exit 0; sleep 0.1; done; exit 1"
    fi
    if [[ $impl != styx ]]; then
        printf '%s\n' "$key" | put "$s" "$wd/key"
        printf '%s\n' "$psk" | put "$s" "$wd/psk"
        on "$s" "wg set $ifn private-key $wd/key listen-port 51820 peer $peer preshared-key $wd/psk allowed-ips $allowed endpoint $ep"
    fi
    on "$s" "ip addr add $addr/24 dev $ifn && ip link set $ifn mtu $mtu txqueuelen 10000 up"
    if [[ $impl == styx ]]; then
        bg "$s" "env RUNTIME_DIRECTORY=$wd/run $STYX_ENGINE --config $wd/styx.conf" styx
    fi
}

up() {
    up_side A "$1" "$keyA" "$pubB" "$B_IP:51820" "$tunB/32" "$tunA"
    up_side B "$1" "$keyB" "$pubA" "$A_IP:51820" "$tunA/32" "$tunB"
    on A "for i in \$(seq 100); do ping -q -n -c 1 -W 1 $tunB >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1" ||
        { log "$1: the tunnel never came up"; for s in A B; do log "$s: $(on "$s" "tail -n 5 $(w $s)/*.log 2>/dev/null")"; done; exit 1; }
}

cycles_awk="awk -F, '\$3 ~ /cycles/ && \$1 ~ /^[0-9]+\$/ {s += \$1} END {print s + 0}'"
cycles() { # SIDE SECS: machine-wide cycles on SIDE over SECS seconds
    local wd; wd=$(w "$1")
    on "$1" "perf stat -a -x, -e cycles -o $wd/c.perf -- sleep $2 >/dev/null 2>&1; $cycles_awk $wd/c.perf"
}

flow() { # LABEL DIR FLOWS RATE
    local label=$1 dir=$2 n=$3 rate=$4 args="-P $3" ca cb res wd
    wd=$(w A)
    [[ $dir == rx ]] && args+=" -R"
    [[ $rate != 0 ]] && args+=" -b ${rate}G"
    bg B "iperf3 -s -1 -p 5201" iperf
    sleep 0.5
    cycles B "$secs" >"$out/.cb" &
    local cbp=$!
    ca=$(on A "perf stat -a -x, -e cycles -o $wd/f.perf -- iperf3 -c $tunB -p 5201 -t $secs -J $args >$wd/flow.json 2>&1; $cycles_awk $wd/f.perf")
    wait "$cbp"
    cb=$(cat "$out/.cb")
    res=$(on A "cat $wd/flow.json")
    python3 -c 'import json, sys
impl, label, dirn, n, rate, ca, cb, ia, ib, secs = sys.argv[1:]
try:
    e = json.loads(sys.stdin.read())["end"]["sum_received"]
    b, d = e["bytes"], e["seconds"]
except Exception:
    b, d = 0, 1.0
secs = float(secs)
gbps = b * 8 / d / 1e9
def cpb(c, idle): return (int(c) - int(idle) * secs) / b if b else float("nan")
print(f"{impl} {label} dir={dirn} flows={n} rate={rate} gbps={gbps:.3f} "
      f"cpb_A={cpb(ca, ia):.2f} cpb_B={cpb(cb, ib):.2f} cycles_A={ca} cycles_B={cb}")' \
        "$impl" "$label" "$dir" "$n" "$rate" "$ca" "$cb" "$idleA" "$idleB" "$secs" <<<"$res" |
        tee -a "$out/two-host.log" >&2
}

rtt() {
    on A "ping -n -c 2000 -i 0.005 -W 1 $tunB" 2>&1 | python3 -c 'import re, statistics, sys
v = sorted(float(m) * 1000 for m in re.findall(r"time=([0-9.]+) ms", sys.stdin.read()))
if not v: print(sys.argv[1], "rtt no replies"); sys.exit()
q = statistics.quantiles(v, n=100)
print(f"{sys.argv[1]} rtt-idle replies={len(v)} p50_us={q[49]:.0f} p99_us={q[98]:.0f}")' "$impl" |
        tee -a "$out/two-host.log" >&2
}

host_info() { on "$1" "echo \"$1: kernel=\$(uname -r) cpu=\$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs) cores=\$(nproc) governor=\$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)\""; }
log "two-host $(date -u +%FT%TZ) local_test=${LOCAL_TEST:-0} a=$A_IP b=$B_IP styx_workers=$workers secs=$secs runs=$runs flows=\"$flows_list\" rates=\"${rates:-none}\""
log "$(host_info A)"
log "$(host_info B)"
for impl in "$@"; do
    up "$impl"
    sleep 1
    idleA=$(($(cycles A "$secs") / secs)) idleB=$(($(cycles B "$secs") / secs))
    log "$impl idle cycles/s A=$idleA B=$idleB"
    rtt
    for ((r = 1; r <= runs; r++)); do
        for n in $flows_list; do
            for dir in tx rx; do
                flow "max-run$r" "$dir" "$n" 0
                for g in $rates; do flow "paced-run$r" "$dir" "$n" "$g"; done
            done
        done
    done
    kill_all
done
