# Binray — Zero-Upload File, Network & Sandbox Autopsy Lab

[![Binray CI](https://github.com/Shura5860/Binray/actions/workflows/ci.yml/badge.svg)](https://github.com/Shura5860/Binray/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-E03C28.svg)](LICENSE)
[![Live App](https://img.shields.io/badge/Live-binray.pages.dev-EDEAE4.svg)](https://binray.pages.dev)

**Binray** is a zero-upload file, network, data, and security autopsy workbench powered by **Rust → WebAssembly** in browser memory and an optional isolated **Linux sandbox (`rust-sandbox` / `rsb`)** backend.

**Live Application:** [https://binray.pages.dev](https://binray.pages.dev) · [Türkçe (TR)](https://binray.pages.dev/tr/)

---

## Forensic Tools

| Tool | Layer | Supported Formats & Capabilities | Link |
| :--- | :--- | :--- | :--- |
| **Binary & Malware X-Ray** | WASM (Zero-Upload) | ELF, PE/EXE, Mach-O, WASM · NX/PIE/RELRO/Canary flags, section entropy, imports/exports, IOC scan | [Open Inspector →](https://binray.pages.dev/inspect/elf-pe-binary) |
| **PCAP & Network Forensics** | WASM (Zero-Upload) | PCAP, PCAPNG · DNS queries, TLS ClientHello SNI, JA3 MD5 fingerprints, host topology | [Open PCAP Viewer →](https://binray.pages.dev/inspect/pcap-viewer) |
| **Data & Storage Schemas** | WASM (Zero-Upload) | SQLite 3, Apache Parquet · B-tree schema explorer, sample rows, Thrift footer reader | [Open Data Explorer →](https://binray.pages.dev/inspect/sqlite-viewer) |
| **Model & VRAM Telemetry** | WASM (Zero-Upload) | GGUF v3, Safetensors · Tensor inspection, quantization summary, interactive KV-cache VRAM simulator | [Open Model Inspector →](https://binray.pages.dev/inspect/gguf-model) |
| **Document & Archive Audit** | WASM (Zero-Upload) | PDF, ZIP, TAR · Embedded `/JavaScript` & `/OpenAction` detection, ZipSlip traversal & compression ratio checks | [Open Doc Auditor →](https://binray.pages.dev/inspect/pdf-security) |
| **Isolated Sandbox Detonation** | Linux (`rsb` v0.3) | Python, Node.js, Shell · Ephemeral CoW diffs, `smoltcp` sinkhole capture, downloadable `sandbox.toml` | [Launch Terminal →](https://binray.pages.dev/sandbox/detonate) |

---

## Privacy & Security Architecture

- **Zero-Upload Static Analysis:** Layer-1 parsers run exclusively inside a client-side Web Worker using streaming `File.slice()` reads — inspected binaries, packet captures, databases, weights, and documents never leave the user's browser.
- **Hardened Web Delivery:** Shipped with hash-locked `Content-Security-Policy` (no `unsafe-inline` in `script-src`), `Strict-Transport-Security`, `COOP: same-origin`, `COEP: credentialless`, and `X-Frame-Options: DENY`.
- **Fail-Closed Dynamic Detonation (Layer 2):** When enabled, untrusted scripts execute in rootless `clone3` namespaces, Landlock LSM, Seccomp-BPF, OverlayFS CoW (`--cow`), and delegated cgroups v2 (`5s` timeout, `128 MB` RAM, `32` PIDs), backed by Cloudflare Turnstile and per-IP concurrency/rate limits.

---

## Powered by `rust-sandbox`

Binray also serves as the live interactive showcase and automatic `sandbox.toml` policy generator for **[`rust-sandbox` (`rsb`)](https://github.com/Shura5860/rust-sandbox)**.

- Architecture & crate overview: [`ARCHITECTURE.md`](ARCHITECTURE.md)
- Self-hosted Layer-2 VPS deployment & hardening: [`deploy/README.md`](deploy/README.md)
- License: [`LICENSE`](LICENSE)
