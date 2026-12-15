#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash deploy/harden-vps.sh" >&2
  exit 1
fi

if ! getent group rsb >/dev/null; then
  groupadd --system rsb
fi

if ! id -u binray-gw >/dev/null 2>&1; then
  useradd --system --gid rsb --no-create-home --shell /usr/sbin/nologin binray-gw
fi

install -d -m 0750 -o root -g rsb /etc/binray
if [[ ! -f /etc/binray/secrets.env ]]; then
  cat >/etc/binray/secrets.env <<'EOF'
# Fill in your real Cloudflare Turnstile secret before starting binray-gateway:
TURNSTILE_SECRET=replace-with-turnstile-secret
EOF
fi
chown binray-gw:rsb /etc/binray/secrets.env
chmod 0600 /etc/binray/secrets.env

cat >/etc/sysctl.d/99-binray.conf <<'EOF'
kernel.unprivileged_bpf_disabled = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
sysctl --system >/dev/null

install -d -m 0755 /etc/nftables.d
cat >/etc/nftables.d/binray-egress.nft <<'EOF'
table inet binray_egress {
  chain output {
    type filter hook output priority 0; policy drop;

    oifname "lo" accept
    ct state established,related accept

    # Block cloud metadata service (IMDS) and RFC1918 lateral egress
    ip daddr { 169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop
    ip6 daddr { fe80::/10, fc00::/7 } drop

    # Permit minimal host-level DNS + HTTPS (Turnstile siteverify & apt security updates)
    udp dport 53 accept
    tcp dport { 53, 443 } accept
  }
}
EOF

echo "Binray VPS baseline prepared."
echo "Next steps:"
echo "  1) Edit /etc/binray/secrets.env with TURNSTILE_SECRET"
echo "  2) Review and load nftables rules: nft -f /etc/nftables.d/binray-egress.nft"
echo "  3) Install systemd units and enable rsb-daemon & binray-gateway"
