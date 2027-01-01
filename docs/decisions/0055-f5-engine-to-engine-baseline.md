# 0055: Feature 5, a new engine-to-engine baseline for the 3× target

**Status:** measured, 2026-12-25. The owner accepted the engine-to-engine
3× target (9.27 / 9.24 Gbit/s) for now on 2026-12-25; they may revisit it.

## Why

Feature 2's baseline (1.66 / 2.55 Gbit/s, 0026) was against kernel
WireGuard; 0053's runs are engine to engine. A ratio needs both sides on
the same topology, so this measures Feature 2's engine engine to engine.

## Method

- **Feature 2 engine:** `a289048` (the Feature 2 merge). Its `src/` is the
  same as `9f68781`, the last Feature 2 code commit. 0026's own figures
  came from the code before M5b (`fe293b0^`), which 0027 then made faster
  per packet. Release preset, GCC 13, built in a temporary worktree (removed
  afterwards).
- **Feature 5 engine, for the ratio today:** `527e544`, release preset,
  GCC 13.
- **Same method as 0053's control:** `run.sh ceiling engine styx` with
  `STYX_CEILING_NULL=0` (the AEAD on, `STYX_NETNS_ENGINE` on both ends),
  W = 1, GRO on the veth pair, one iperf3 TCP flow for 10 s each way, five
  runs each; mains power (checked), P-cores 0 to 11. The two ends are the
  same engine, so A → B and B → A differ only in which engine sends.
- The Feature 2 run ends with "the engine left no lifecycle summary": the
  scenario's final log check expects Feature 3's line, which Feature 2
  does not print. Every measurement before it completed.

## Results (Gbit/s received; median, range)

| Engine | A → B | B → A |
|---|---|---|
| Feature 2 (`a289048`) | **3.09** (2.91 to 3.12) | **3.08** (3.06 to 3.10) |
| Feature 5 M0 (`527e544`, release) | 6.41 (6.38 to 6.48) | 6.36 (6.34 to 6.45) |
| Ratio today | 2.07× | 2.06× |
| **3× target** | **9.27** | **9.24** |

Retransmits 0 in every run. Process CPU: Feature 2 2.10 to 2.26 ns per
byte, Feature 5 1.10 to 1.18.

0053's testhooks control (RelWithDebInfo at `-O3`) gave 6.44 / 6.46, in
line with the release figures here.

## Proposal

The Feature 5 throughput target (§14 row 1): one TCP flow each way, engine
to engine, GRO on, **≥ 9.27 Gbit/s A → B and ≥ 9.24 B → A**, with W per
A4 and the cores stated. The ceiling without the AEAD (0053, about 24
Gbit/s) leaves room for it. Kernel WireGuard and wireguard-go stay the §14
comparison, not the reference for the ratio.
