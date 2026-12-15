# Binray — Zero-Upload File & Security Autopsy Lab

Binray is a two-layer file, network, data, and security inspection workbench combining a zero-upload **Rust → WebAssembly** static engine with an isolated **Linux sandbox (`rust-sandbox` / `rsb`)** detonation backend.

## Architecture

- **Layer 1 — Static WASM Engine (`crates/binray-*` → `pkg/all`)**
  Runs 100% inside a browser Web Worker using streaming `File.slice()` reads:
  - **Binary & Malware (`binray-binary`):** ELF, PE/COFF, Mach-O, WASM headers, NX/PIE/RELRO/Canary flags, section entropy, imports/exports.
  - **Network Forensics (`binray-net`):** PCAP & PCAPNG DNS queries, TLS ClientHello SNI, JA3 MD5 fingerprints, host topology.
  - **Data & AI Models (`binray-data`):** SQLite 3 B-tree explorer, Apache Parquet Thrift footer inspection, GGUF/Safetensors header + interactive KV-cache VRAM simulator.
  - **Document & Archive Audit (`binray-doc`):** PDF hidden `/JavaScript`, `/OpenAction`, URI indicators, ZIP/TAR ZipSlip traversal & bomb checks.
- **Layer 2 — Dynamic Sandbox (`crates/binray-gateway` + `rsb-sandbox`)**
  Optional Linux worker executing untrusted Python, Node.js, and Shell snippets in rootless `clone3` namespaces, Landlock LSM, Seccomp BPF, OverlayFS CoW (`--cow`), and Cgroups v2 (`128 MB` RAM, `5s` timeout), exporting behavioral telemetry and downloadable `sandbox.toml`.

## Workspace Layout

- `crates/`: Rust crates (`binray-core`, `binray-binary`, `binray-net`, `binray-data`, `binray-doc`, `binray-wasm`, `binray-gateway`, `binray-samples`)
- `web/`: Astro + React 19 + Tailwind CSS v4 frontend (`en` and `tr` routes)
- `deploy/`: Systemd unit files and Caddy reverse-proxy config for Linux VPS deployment

## Quick Start

```bash
# Rust checks & tests
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Frontend dev & static production build
npm --prefix web install
npm --prefix web run dev
npm --prefix web run typecheck && npm --prefix web run build && npm --prefix web run test:smoke
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md), [`DESIGN.md`](DESIGN.md), and [`deploy/README.md`](deploy/README.md) for full details.
