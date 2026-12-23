# 0012: M2 message validators from EverParse

**Status:** decided for M2.
**Date:** 2026-11-24

## Context

Feature 1 M2: the EverParse description and generated validators for all
four messages, and a fuzz target for each validator. M2 is done when the
validators reject every wrong length and every non-zero reserved byte.
Invariant 7 requires all parsing of network bytes to go through the
generated validators.

## Decisions

**`src/styx/proto/Wire.3d`, not `wire.3d`.** §8 names the file `wire.3d`,
but 3d refuses it: "Input file name … must start with a capital letter".
The module name becomes the C prefix (`WireCheck…`).

**Five entry points.** `Initiation`, `Response`, `CookieReply` and `Data` follow
§1.2 to §1.5. `Header` checks only the header word. It exists so that §6.1
step 1 (route a datagram by its header word) goes through a generated
validator as well. It adds no field or constant: it is §1.1's word with the
constraint `1 <= header <= 4`.

**Whole-word header constraints.** Each message type constrains its
`UINT32` header to equal its type. Because the comparison covers the whole
little-endian word, §1.1's "upper three bytes must be zero" is enforced
without a separate rule.

**Exact lengths through `--complete_wrappers`.** The views call the
`WireCheckComplete…` wrappers, which also fail if bytes are left over, so a
handshake message must be exactly 148, 92 or 64 bytes. `Data` takes the
datagram length as a parameter, with `where (datagram_len >= 32)`, and
`ciphertext[datagram_len - 16]` fills the rest (decision 0005). The parameter
is named `datagram_len`, not `len`, because the generated wrapper already
has a `len` parameter, and the first generation produced
`WireCheckData(uint32_t len, uint8_t *base, uint32_t len)`, which is not valid C.

**Views read only after validation.** `styx/proto/messages.hpp` exposes
`classify()` and one view per message type. `parse()` runs the generated
validator. The accessors then read fixed offsets with explicit
little-endian loads, never by casting a struct over the buffer (docs/ENGINEERING.md, Integers).
Only `parse()` can construct a view.

**The error callback does nothing.** The generated wrappers call
`WireEverParseError(type, field, reason)` with static strings on failure.
Styx defines it as a no-op: a bad datagram is a normal drop and is not
logged (docs/ENGINEERING.md), and nothing derived from packet contents may be logged.
Counting drops belongs to feature 10.

**Build.** The generated C (`Wire.c`, `WireWrapper.c`, `EverParse.h`,
`EverParseEndianness.h`, `Wire.h`, `WireWrapper.h`) builds as its own target
without the first-party warning set, as HACL\* does: `EverParse.h` has two
`-Wconversion` warnings, and generated code is never edited. C++ includes it
as `SYSTEM`. `src/styx/proto/generated/.clang-format` disables formatting.

**Regeneration.** `tools/regen/proto-validators.sh` runs the pinned
EverParse image (decision 0009), which also verifies the generated code with
F\* and z3. It keeps only the C files and writes `MANIFEST`, recording the
`Wire.3d` sha256, the generator version and the flags.
`Proto.GeneratedValidatorsMatchWire3d` (ctest) fails when `Wire.3d` no
longer matches `MANIFEST`. CI has no EverParse, so this is how CI notices an
un-regenerated edit. Regenerating from an unchanged `Wire.3d` reproduces the
checked-in files byte for byte (checked 2026-11-24).

**Fuzzing.** `fuzz/wire_fuzz.cpp` builds five targets, one per entry point,
each checking the view against an exact oracle from §1. A handshake view
parses if and only if the length is exact and the header word is its type;
a data view parses if and only if the length is at least 32 and the word is 4;
and the accessors return the bytes at the documented offsets.
`tools/refimpl/gen_vectors.py` writes the golden messages to
`tests/vectors/generated/fuzz_seeds/` as seeds, so the fuzzers start from
accepted inputs. ctest runs each target for 200,000 inputs. The M0
placeholder `fuzz_toolchain_smoke` is removed (decision 0003).

## Verification (2026-11-24)

`tests/proto/messages_test.cpp`:

- golden initiation, response, cookie reply and all six data packets parse,
  with the vectors' indices, counters, ephemerals and MACs;
- every length from 0 to 400 other than the exact one is rejected, for each
  handshake type;
- every non-zero value of header bytes 1, 2 and 3, and every wrong type byte, is
  rejected for all four types (and by `classify`);
- each handshake type, resized to another type's length, is rejected as that
  type;
- data is accepted at exactly the lengths 32 to 2048 (with header word 4) and
  rejected below 32;
- `classify` accepts exactly the header words 1 to 4.

Negative controls, each caught by the named check:

| Mutation | Caught by |
|---|---|
| `InitiationView` uses `WireCheckInitiation` (trailing bytes allowed) | `HandshakeMessagesRejectEveryWrongLength`; `fuzz_wire_initiation` (in 0.03 s) |
| `Wire.3d` initiation header also accepts `0x101`, regenerated | `EveryNonZeroReservedHeaderByteIsRejected` |
| `Wire.3d` edited without regenerating | `Proto.GeneratedValidatorsMatchWire3d` |
