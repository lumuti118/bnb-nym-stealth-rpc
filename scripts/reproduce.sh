#!/usr/bin/env bash
# One-command reproduction of the routing evidence.
#  1. unit tests (mock SOCKS5 + mock RPC, no network)
#  2. direct baseline against BNB Chain testnet RPC + leak-check
#  3. if a SOCKS5 proxy answers on NYM_SOCKS5, the same queries via Nym
#  4. render the static dashboard from the newest evidence
set -euo pipefail
cd "$(dirname "$0")/.."
export NYM_SOCKS5="${NYM_SOCKS5:-socks5h://127.0.0.1:1080}"

echo "== unit tests =="
npm test

echo "== direct baseline (BNB testnet) =="
node src/agent.mjs --mode direct --leak-check --out evidence/direct.json

echo "== nym mode =="
if node -e "const net=require('net');const u=new URL(process.env.NYM_SOCKS5);const s=net.connect(+u.port,u.hostname.replace(/^\[|\]$/g,''));s.on('connect',()=>{s.end();process.exit(0)});s.on('error',()=>process.exit(1));setTimeout(()=>process.exit(1),3000)"; then
  # Something listening is NOT proof it is nym-socks5-client. This script
  # never sets NYM_CLIENT_ATTESTED itself: export it (=1) only if you
  # started the official client (scripts/run-nym-client.sh) yourself,
  # otherwise the verdict honestly stays ROUTED_VIA_SOCKS5_UNATTESTED.
  node src/agent.mjs --mode nym --leak-check --out evidence/nym.json
  cp evidence/nym.json evidence/latest.json
else
  echo "no SOCKS5 proxy on $NYM_SOCKS5 — nym-socks5-client not running."
  echo "start it with scripts/run-nym-client.sh, then re-run this script."
  echo "evidence/latest.json stays at the direct baseline (no mixnet claim)."
  cp evidence/direct.json evidence/latest.json
fi

echo "== dashboard =="
node src/dashboard.mjs evidence/latest.json public/index.html
echo "open public/index.html (IPs masked; do NOT publish evidence/*.json raw)"
