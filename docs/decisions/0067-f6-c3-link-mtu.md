# 0067: Feature 6 check C3, how the link MTU is read

**Status:** checked 2026-12-31 in namespaces, script `build/f6/c3.sh`
(local, untracked).

## Run

A reaches B through R; R's link to B has MTU 1400, ICMP allowed. A sends one
DF ping of 1500 bytes, so R's "fragmentation needed" puts a PMTU exception
in A's route cache. Then, in A:

| Lookup | Result |
|---|---|
| `ip route get 198.51.100.2` (RTM_GETROUTE) | `cache expires 597sec mtu 1400` |
| `getsockopt(IP_MTU)` on a connected UDP socket | 1400 |
| `ip route get fibmatch` (RTM_GETROUTE with `RTM_F_FIB_MATCH`) | the FIB route: `dev a2r`, no `mtu` metric |
| RTM_GETLINK for `a2r` | 1500 |

## Decision

- Link MTU = the FIB route's `RTAX_MTU` metric if it has one, else the
  output device's MTU (RTM_GETLINK, which Feature 4 already does). One
  RTM_GETROUTE with `RTM_F_FIB_MATCH` for the endpoint gives `RTA_OIF` and
  `RTA_METRICS`.
- Not `IP_MTU` and not a plain RTM_GETROUTE: both return the cached
  exception, so a forged ICMP message could lower `HIGH`. That is the input
  §3.1 shuts out.
- The reply is parsed by a new generated validator (`RouteReply` in
  `Wire.3d`, invariant 7), next to `LinkReply`. About 60 more lines than
  `IP_MTU`, which the spec allows.
- Read by the control thread when a peer's endpoint or address family
  changes, and on a link change (Feature 4's RTM_NEWLINK path). No data
  path change.
