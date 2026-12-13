#!/usr/bin/env bash
set -euo pipefail

echo "=== QuantaDAG: Oracle Cloud Always Free (ARM64 / Ubuntu) Setup ==="

# 1. Install Docker & Git if missing
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y ca-certificates curl gnupg git
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "$USER"
fi

# 2. Open Oracle Ubuntu iptables ports for Testnet Explorer/RPC (8545-8548) and P2P (9000-9003)
for port in 80 443 8545 8546 8547 8548 9000 9001 9002 9003; do
  sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport "$port" -j ACCEPT || true
done
if command -v netfilter-persistent >/dev/null 2>&1; then
  sudo netfilter-persistent save || true
fi

# 3. Clone or update QuantaDAG and launch 4-validator Testnet
if [ ! -d "quanta-dag" ]; then
  git clone https://github.com/salch-cred/quanta-dag.git
fi
cd quanta-dag
git pull origin master

sudo docker compose up -d --build

echo ""
echo "=== QuantaDAG 4-Node Testnet is LIVE ==="
echo "Explorer & RPC: http://$(curl -s ifconfig.me):8545"
