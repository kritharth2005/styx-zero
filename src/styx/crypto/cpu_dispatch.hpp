#pragma once

// HACL*'s one-time CPU-feature initialisation (feature 2, Check K4;
// decision 0018).
//
// EverCrypt_AutoConfig2_init() runs CPUID and stores the results in plain
// `static bool` flags that every EverCrypt dispatcher (ChaCha20-Poly1305,
// X25519) reads on each call, with no atomics or locks. Calling it while
// another thread calls it, or while another thread runs a dispatcher, is a
// data race. It must therefore run while the process has one thread.
//
// aead.cpp and x25519.cpp already call it from [[gnu::constructor]]
// functions, which run before main() and so before any thread exists.
// styx-engine calls it again explicitly in startup step 5 (feature 2 §8.1),
// before it starts any thread, so the engine does not depend on static
// initialisation having run. It is idempotent: it only sets flags from
// CPUID, which returns the same answer every time.

namespace styx::crypto {

// Single-threaded callers only (see above). Idempotent.
void init_cpu_dispatch() noexcept;

} // namespace styx::crypto
