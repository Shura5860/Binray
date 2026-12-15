# Binray Architecture & Engineering Rules

Binray is a two-layer universal file, data, and security inspection laboratory:

1. **Layer 1 — Zero-Upload Static WASM Engine (`crates/binray-*`)**
   - Runs directly in the user's browser inside a Dedicated Web Worker using `File.slice()` and `FileReaderSync` (or transferable `ArrayBuffer`).
   - **No `SharedArrayBuffer` / COOP-COEP:** Intentionally avoids `Cross-Origin-Opener-Policy` / `Cross-Origin-Embedder-Policy` headers so third-party ad networks (AdSense, Carbon Ads, EthicalAds) and embeds remain functional.
   - Streaming single-pass scanners (`StreamPipeline`) keep memory usage bounded (`O(1)` in file size) for entropy, hashes, strings, and IOCs; format analyzers read headers/pages via `ByteSource::read_at`.

2. **Layer 2 — Optional Dynamic Detonation (`rsb` / `binray-gateway`)**
   - Only invoked when the user explicitly requests live execution of untrusted scripts.
   - Isolated via `rust-sandbox` (`rsb daemon`) over `AF_UNIX` with strict fail-closed limits (timeout, memory/PID cgroups, sinkholed `--transparent-tap`).

## Strict Modularity Policy

- **One format or analyzer per file:** Each parser, scanner, or format analyzer lives in its own focused module/file.
- **File size target:** Keep source files `<= 300–400` lines. Split growing modules into cohesive submodules early.
- **Trait-based registration:** Format analyzers implement `binray_core::FormatAnalyzer` and register with `AnalyzerRegistry` to avoid monolithic `match` dispatchers and merge conflicts.
- **WASM-safe core:** Library crates (`binray-core`, `binray-binary`, `binray-doc`, etc.) must stay free of `std::fs` and platform-specific OS calls so they compile cleanly to `wasm32-unknown-unknown`.

## Best-Effort Partial Reporting

- Malformed or intentionally adversarial files (e.g., corrupted ELF headers or truncated PDFs) must never discard streaming telemetry.
- If a `FormatAnalyzer` returns an error, `AnalyzerRegistry` records a structured `parser.error` `Finding` while preserving SHA-256, file overview, Shannon entropy windows, extracted strings, and IOCs.

## WASM Packaging & Test Fixtures

- **Single `binray-wasm` crate with Cargo feature flags** (`binary`, `doc`, future `net`, `data`) for straightforward local development and route-level bundle splitting in production.
- **Deterministic programmatic fixtures:** Test inputs and "Try Sample" artifacts are generated deterministically by code rather than committing binary blobs into git.
