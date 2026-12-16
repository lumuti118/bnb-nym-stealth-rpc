#!/usr/bin/env bash
# ONE-COMMAND end-to-end mixnet evidence run on a fresh VPS.
# Run from the project root:   bash scripts/vps-e2e.sh
# Does: deps -> official nym-socks5-client (sha256-verified) -> fresh exit
# provider from nym-api -> init -> run SOCKS5 -> direct baseline ->
# nym-mode leak-check + BNB testnet (chain 97) read-only queries ->
# evidence/nym.json + dashboard -> stops the client. No keys, no signing,
# no transactions, no account/KYC. Read VPS.md first (start/stop + cost).
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${NYM_PORT:-1080}"
ID="${NYM_CLIENT_ID:-stealth-rpc-vps}"
export NYM_SOCKS5="socks5h://127.0.0.1:$PORT"

echo "== deps =="
if command -v apk >/dev/null 2>&1; then
  # Alpine (smolmachines default): the official binary is glibc-linked,
  # so gcompat is required or it will not exec at all.
  apk add --no-cache nodejs python3 curl ca-certificates bash gcompat libgcc >/dev/null
elif command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq nodejs python3 curl ca-certificates >/dev/null
fi
node --version; python3 --version

echo "== unit tests =="
npm test

echo "== official nym-socks5-client (hash-verified) =="
scripts/setup-nym-client.sh

echo "== start client (fresh exit provider unless NYM_PROVIDER pinned) =="
NYM_CLIENT_ID="$ID" NYM_PORT="$PORT" scripts/run-nym-client.sh > /tmp/nym-client.log 2>&1 &
CLIENT_PID=$!
trap 'kill "$CLIENT_PID" 2>/dev/null || true' EXIT
for i in $(seq 1 60); do
  grep -q "Serving Connections" /tmp/nym-client.log 2>/dev/null && break
  kill -0 "$CLIENT_PID" 2>/dev/null || { echo "client died:"; tail -20 /tmp/nym-client.log; exit 1; }
  sleep 2
done
grep -q "Serving Connections" /tmp/nym-client.log || { echo "client not ready in 120s:"; tail -20 /tmp/nym-client.log; exit 1; }
echo "SOCKS5 up on $NYM_SOCKS5"

echo "== direct baseline (BNB testnet, chain 97) =="
node src/agent.mjs --mode direct --leak-check --out evidence/direct.json

echo "== nym mode: leak-check preflight + read-only RPC via mixnet =="
# We started the hash-verified official client ourselves above, so
# attestation is honest here. If IPs match, the agent aborts pre-query.
NYM_CLIENT_ATTESTED=1 node src/agent.mjs --mode nym --leak-check --out evidence/nym.json
cp evidence/nym.json evidence/latest.json

echo "== dashboard =="
node src/dashboard.mjs evidence/latest.json public/index.html
python3 - <<'EOF'
import json
ev = json.load(open("evidence/nym.json"))
lc = ev["leakCheck"]
mask = lambda ip: ".".join(ip.split(".")[:2]) + ".*.*" if ip and "." in ip else ip
print(f"VERDICT: {ev['verdict']}")
print(f"direct IP (masked): {mask(lc['directIp'])}  exit IP (masked): {mask(lc['exitIp'])}  differ: {lc['ipsDiffer']}")
print(f"chainId: {ev['queries']['eth_chainId']['decimal']}  block: {ev['queries']['eth_blockNumber']['decimal']}  balance: {ev['queries']['eth_getBalance']['bnb']} tBNB")
EOF
echo "Done. Publish public/index.html (IPs masked), NOT evidence/*.json (full IPs)."
echo "REMINDER: stop the VPS now if you started it only for this run (see VPS.md)."
