#!/usr/bin/env bash
# Initialise (once) and run the official nym-socks5-client, exposing a
# local SOCKS5 proxy on 127.0.0.1:${NYM_PORT:-1080} that forwards through
# the Nym mixnet to a Network Requester on an Exit Gateway.
#
# NYM_PROVIDER = Nym address of an Exit Gateway / Network Requester.
# Pick a current one from the mixnet explorer (copy its Client ID) or
# Harbourmaster — see https://nym.com/docs/developers/clients/socks5/setup
# The default below is the example provider from the official docs; if it
# is offline, replace it. Exit choice matters: prefer a requester you can
# pin by address/country (docs: "Exit security").
set -euo pipefail
BIN="${NYM_BIN:-$HOME/.local/share/stealth-rpc/nym/nym-socks5-client}"
ID="${NYM_CLIENT_ID:-stealth-rpc}"
PORT="${NYM_PORT:-1080}"
# No hardcoded default: the docs-example provider is dead (absent from the
# nym-api described set, traffic blackholes). Discover a fresh exit, or
# pin one with NYM_PROVIDER.
PROVIDER="${NYM_PROVIDER:-$(python3 "$(dirname "$0")/pick-provider.py")}"
[ -x "$BIN" ] || { echo "binary not found — run scripts/setup-nym-client.sh first"; exit 1; }

# Re-verify the binary against the release hashes.json at run time too:
# setup verified it at download, but a swapped binary afterwards must
# not inherit that trust (or the NYM_CLIENT_ATTESTED=1 printed below).
HASHES="$(dirname "$BIN")/hashes.json"
if [ -f "$HASHES" ]; then
  python3 - "$BIN" "$HASHES" <<'EOF' || { echo "SHA256 MISMATCH — refusing to run this binary"; exit 1; }
import json, hashlib, sys
expected = json.load(open(sys.argv[2]))["assets"]["nym-socks5-client"]["sha256"]
actual = hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()
sys.exit(0 if expected == actual else 1)
EOF
else
  echo "warning: no hashes.json next to binary — cannot re-verify it; run scripts/setup-nym-client.sh" >&2
fi

if [ ! -d "$HOME/.nym/socks5-clients/$ID" ]; then
  # --use-reply-surbs true: anonymous replies, exit cannot profile sender.
  "$BIN" init --id "$ID" --use-reply-surbs true --port "$PORT" --provider "$PROVIDER"
  # nym-socks5-client 1.1.86 init omits credential_requests_database from
  # config.toml but its own run loader requires it; patch it in.
  python3 - "$HOME/.nym/socks5-clients/$ID" <<'PYEOF'
import sys
base = sys.argv[1]
cfg = f"{base}/config/config.toml"
s = open(cfg).read()
if "credential_requests_database" not in s:
    anchor = [l for l in s.splitlines() if l.startswith("credentials_database")][0]
    s = s.replace(anchor, anchor + f"\ncredential_requests_database = '{base}/data/credential_requests_database.db'")
    open(cfg, "w").write(s)
    print("patched config.toml: added credential_requests_database (1.1.86 init bug)")
PYEOF
else
  echo "note: existing client config '$ID' is reused as-is; NYM_PORT/NYM_PROVIDER changes are IGNORED until you delete ~/.nym/socks5-clients/$ID and re-init. The port printed below is only correct if it matches the stored config."
fi
echo "starting nym-socks5-client id=$ID socks5h://127.0.0.1:$PORT"
echo "in another terminal:  NYM_CLIENT_ATTESTED=1 NYM_SOCKS5=socks5h://127.0.0.1:$PORT npm run nym"
exec "$BIN" run --id "$ID"
