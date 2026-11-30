#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo bash deploy/vps-setup.sh"
  exit 1
fi

echo "[1/3] Checking systemd-resolved stub listener on UDP 53..."
if systemctl is-active --quiet systemd-resolved; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/wfc-no-stub.conf << 'EOF'
[Resolve]
DNSStubListener=no
EOF
  if [ -e /run/systemd/resolve/resolv.conf ]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
  fi
  systemctl restart systemd-resolved
  echo "  -> Disabled DNSStubListener so UDP/53 is free for WFC DNS."
else
  echo "  -> systemd-resolved not active; skipping."
fi

echo "[2/3] Configuring UFW firewall rules (if installed)..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow 53/udp comment "HgReloaded WFC DNS"
  ufw allow 80/tcp comment "HgReloaded WFC HTTP NAS/Conntest"
  ufw allow 27900/udp comment "GameSpy QR2"
  ufw allow 27901/udp comment "GameSpy NATNeg"
  ufw allow 28910/tcp comment "GameSpy ServerBrowser"
  ufw allow 29900/tcp comment "GameSpy GPCM"
  ufw allow 29901/tcp comment "GameSpy GPSP"
  ufw allow 29920/tcp comment "GameSpy GameStats"
  echo "  -> UFW rules added."
  if ufw status | grep -qi "Status: inactive"; then
    echo "  -> Note: UFW is currently inactive. Allow your SSH port first before enabling UFW."
  fi
else
  echo "  -> ufw not installed; configure iptables/nftables manually."
fi

echo "[3/3] Cloud provider firewall reminder:"
echo "  Open these SAME ports in your cloud provider's Security Group / Ingress List"
echo "  (Oracle Cloud VCN, Hetzner Cloud Firewall, DigitalOcean, Vultr, AWS EC2):"
echo "    UDP: 53, 27900, 27901"
echo "    TCP: 80, 28910, 29900, 29901, 29920"
echo ""
echo "Next steps:"
echo "  cp .env.example .env"
echo "  # Edit .env and set WFC_PUBLIC_IP=<YOUR_VPS_PUBLIC_IPV4>"
echo "  docker compose up -d --build"
