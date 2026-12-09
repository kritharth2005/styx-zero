# 0037: Feature 4 M1, the segmenter's and the coalescer's cycles against §15

**Status:** proposed, 2026-12-10, for the owner's review. Nothing here is
adopted until the owner says so. The code changes are committed on
`feature-04-data-plane-io` and can be reverted on their own.

## Context

M1's gate asks that §15's microbenchmark targets be met or explained in a
decision file. At ad43a22 (branch `feature-04-m1-io-kernels`) the M1 plan
recorded, Release, GCC 13.3 in styx-ci:

| Row | Cycles | §15 target |
|---|---|---|
| `copy_and_csum` AVX2, 1,400 B | 96.8 (0.069 per byte) | ≤ 0.15 per byte: met |
| Segmenter per segment, no-op checksum kernels | 117.1 | ≤ 20: missed |
| Segmenter per segment, AVX2 kernels (all work) | 317.2 | none |
| Coalescer per segment offered | 47.7 | ≤ 25: missed |

The host's GCC 16 built the same segmenter at 44 cycles, so the first
question was what GCC 13 does differently.

## What was found

1. **Not `_FORTIFY_SOURCE`.** Ubuntu's GCC 13 defines
   `_FORTIFY_SOURCE=3`. A build with `-U_FORTIFY_SOURCE
   -D_FORTIFY_SOURCE=0` measured the same 116 cycles, and the object
   file has no `__memcpy_chk` call.
2. **Not glibc.** The GCC 13 binary run on the host, with the host's
   glibc, measured the same 116. Clang 19 from the same container
   measured 44.
3. **`rep movsq`.** The disassembly shows GCC 13 expanding
   `memcpy(dst, packet, hdrs)` inline as `rep movsq`. It does this when
   it can bound the length: `hdrs` is the sum of two `u8` header
   lengths, so it is below 511. `rep movsq` has a start-up cost of tens
   of cycles on this CPU. GCC 14 and later, and Clang, call `memcpy` or
   use vector moves instead. The scalar `copy_and_csum` had the same
   problem: its pieces are at most 256 bytes, and GCC 13 measured 376
   cycles for 1,400 bytes against GCC 16's 188.
4. **The no-op row hid the header checksums.** With no-op kernels the
   IPv4 header checksum, the pseudo-header sum and the TCP header sum
   were also skipped. So 117 (and GCC 16's 44) was less than the header
   work the target means. A first fix that summed the headers inline
   measured worse (97 cycles on GCC 16). It read back each header right
   after writing its fields byte by byte, and 4-byte loads over 1- and
   2-byte stores stall on store forwarding.

## The changes (committed, revertible)

- **`detail::short_copy`** (`src/styx/io/short_copy.hpp`) copies fewer
  than 256 bytes with fixed-size moves, one branch per power of two and
  no loop. It is used for the header copy in the segmenter, the tail of
  the scalar `copy_and_csum` (whole 256-byte pieces keep a constant-size
  `memcpy`) and the AVX2 kernel's tail. It is tested for every length
  0 to 255 at 16 × 16 alignments.
- **Incremental header checksums in the segmenter** (RFC 1624 style).
  Once per `segment()` call it sums the original IPv4 header, the TCP or
  UDP header and the pseudo-header, each with the per-segment fields
  zeroed. Per segment it adds the new values of those fields (IPv4 total
  length and ID, TCP sequence number and offset/flags word, UDP length,
  the pseudo-header length) as 16-bit words. Nothing is read back from
  the bytes just written. The payload's `copy_and_csum` is the only call
  into the kernel table per segment, instead of four.
- **Coalescer fast path.** `offer()` first compares the packet with the
  last entry's head directly: family, protocol, addresses and ports, as
  64- and 32-bit words. Only on a miss does it build the 40-byte key,
  hash it and probe (`offer_slow`). The fast path keeps no key on the
  stack, so it also drops the stack-protector canary.

The outputs did not change. The C++ still matches the Python reference
model's vectors byte for byte (`IoVectors.*`), and all 399 debug tests
pass. The csum, segment and coalesce fuzz targets ran 10 minutes each,
clean, on the changed code.

## Results

Release, `--cpu 2`, mains power, governor `powersave` with turbo on.
Median [Q1, Q3] of one bench run each, in cycles per segment.

| Row | GCC 13.3 before | GCC 13.3 after | GCC 16 after | Clang 19 after | §15 |
|---|---|---|---|---|---|
| Segmenter, header work (no-op copy kernel) | 116 (header sums skipped) | **45** (header sums included) | 43 | 39 | ≤ 20 |
| Segmenter, all work, AVX2 | 317 | **199** | 202 | 187 | none |
| Segmenter, all work, scalar | 535 | **216** | 211 | 252 | none |
| `copy_and_csum` scalar, 1,400 B | 377 | **147** | 147 | 160 | reported |
| `copy_and_csum` AVX2, 1,400 B | 97 | 99 | 95 | 89 | ≤ 210: met |
| Coalescer per segment offered | 48 | | **40** (GCC 16) | | ≤ 25 |

On the AVX2 path the segmenter's whole per-segment cost fell by 118
cycles on GCC 13, from 317 to 199. That is about 0.14 cycles per byte of
payload, everything included.

## What is still missed, and the proposal

- **Segmenter header work: 45 against 20.** Most of what is left is fixed
  per segment: the 40-byte header copy, five 16-bit stores, about ten
  one's-complement adds and folds, and the indirect call to the copy
  kernel. Getting to 20 would mean dropping the indirect call per segment
  (a kernel that does a whole super-packet), or not copying headers at
  all (`writev` from a header template). Both change the M2 interface,
  and neither was tried.
- **Coalescer: 40 against 25.** Not profiled further. Left are the merge
  checks (TOS, TTL, DF, header length, options compare, sequence and
  acknowledgement compare), the 16-byte tail store, and the per-round
  flush, about 3 cycles a segment.

**Proposal:** accept these as M1's numbers and close M1. The §15
per-component targets are tools toward CF-4, which is measured on the
whole worker in M5. If M5 shows the segmenter or the coalescer is what
keeps CF-4 from being met, reopen them then with a real profile. The
alternative is to keep M1 open and try the two interface changes above
first.

## Reproducing

```
cmake --preset release && cmake --build --preset release --target styx_bench
build/release/bench/styx_bench --cpu 2 | grep io/
```

For GCC 13 and Clang 19, build `styx_bench` in styx-ci with
`-DCMAKE_CXX_COMPILER=g++-13` or `clang++-19` and run the binary on the
host. Cycle counts need `perf_event_paranoid` ≤ 2 for user-mode cycles,
which the host allows.
