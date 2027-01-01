# 0069: Feature 6 check C6, unknown inner messages

**Status:** passed 2026-12-31. Test `NetnsMtu.{kernel,wggo,engine}.hello`
(`run.sh hello`), testhook `--test-send-hello S`.

## How it runs

The testhooks engine (W = 2) sends a §5 hello, a 16-byte plaintext that
starts `F1 01 10 00`, as an ordinary data message to its peer every second,
sealed with the next counter like a keepalive. Meanwhile 40 pings go through
the tunnel. Then:

| Receiver | hellos sent | counted as dropped | handshake | endpoint | pings |
|---|---|---|---|---|---|
| kernel WireGuard | 10 | 10 (`rx_frame_errors`) | unchanged | unchanged | 40 of 40 |
| wireguard-go | 10 | 10 ("Packet with invalid IP version") | unchanged | unchanged | 40 of 40 |
| Styx engine | 10 | `rx_drop_bad_inner_packet` (first 3 logged) | unchanged | unchanged | 40 of 40 |

Each receiver drops the message only after it decrypted and authenticated
it (the counter or log line is on that path). Styx, the sender, saw no new
initiation, handshake or endpoint change.

## Notes

- The engine logs only the first 3 drops of each kind (`logged_per_kind`),
  so the engine receiver's check asks for 3.
- BoringTun is not checked here; it joins in the tool comparison after M4.
- C6 holds, so M3 may go ahead.
