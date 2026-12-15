# Binray Layer-2 VPS Deployment Guide

This directory contains `systemd` units, reverse-proxy config, and host hardening scripts for running the optional dynamic detonation backend (`rsb daemon` + `binray-gateway`) on a dedicated Linux VPS with **cgroups v2**.

## Prerequisites

1. Dedicated VPS (do not co-locate databases, personal keys, or unrelated services).
2. Linux kernel with unified cgroups v2 (`stat -fc %T /sys/fs/cgroup` prints `cgroup2fs`).
3. `rust-sandbox` (`rsb` v0.3.0+) installed at `/usr/local/bin/rsb`.
4. `binray-gateway` built in release mode (`cargo build --release -p binray-gateway`) and installed at `/usr/local/bin/binray-gateway`.

## Setup

```bash
sudo bash deploy/harden-vps.sh
sudo nano /etc/binray/secrets.env          # Set real TURNSTILE_SECRET
sudo nft -f /etc/nftables.d/binray-egress.nft
sudo cp deploy/rsb-daemon.service deploy/binray-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rsb-daemon binray-gateway
```

## Origin Protection & Reverse Proxy

- Serve `api.binray.dev` behind **Cloudflare Tunnel (`cloudflared`)** or lock inbound `80/443` to Cloudflare origin IPs so the VPS origin IP is not exposed directly.
- [Caddyfile](Caddyfile) strips spoofable `CF-Connecting-IP` / `X-Forwarded-For` headers, injects `X-Real-IP {remote_host}`, enforces a `512KB` request body cap, and sets `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

## Fail-Closed Security Defaults

- **Production Guard (`BINRAY_ENV=production`):** Refuses to start if `TURNSTILE_SECRET` is missing or `BINRAY_ALLOWED_ORIGIN` is `*`.
- **Unprivileged Gateway (`binray-gw:rsb`):** Runs isolated from `root` with `CapabilityBoundingSet=`, `RestrictNamespaces=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes`, and `/run/binray-cow` on a 64 MiB `tmpfs`.
- **Timeout & Limits:** `5,000 ms` (`BINRAY_TIMEOUT_MS`), `128 MB` (`BINRAY_MEMORY_LIMIT_MB`), `32` PIDs (`BINRAY_PIDS_MAX`), `128 KB` script cap (`BINRAY_MAX_SCRIPT_BYTES`).
- **Rate & Concurrency Limits:** `20 req/hr/IP` (`BINRAY_RATE_LIMIT_PER_HOUR`) + `1` active run per IP (`BINRAY_MAX_CONCURRENT_PER_IP`).
- **Egress Firewall:** `/etc/nftables.d/binray-egress.nft` blocks `169.254.169.254` IMDS and RFC1918 lateral networks while restricting outbound host traffic.
