#!/usr/bin/env bash
# Download the OFFICIAL nym-socks5-client release binary and verify its
# sha256 against the release's own hashes.json before trusting it.
# Caveat: hashes.json comes from the same release, so this catches
# corruption/mix-ups, not a compromised release. For stronger assurance
# compare the hash against an independent source before attesting.
# Free, no account, no KYC. Linux x86_64 (build from source elsewhere:
# https://nym.com/docs/developers/clients/socks5/setup).
set -euo pipefail
[ "$(uname -m)" = "x86_64" ] || { echo "release binary is x86_64 only; this host is $(uname -m) — build from source"; exit 1; }
RELEASE="${NYM_RELEASE:-nym-binaries-v2026.19-fuqing}"
DEST="${NYM_BIN_DIR:-$HOME/.local/share/stealth-rpc/nym}"
mkdir -p "$DEST"; cd "$DEST"
base="https://github.com/nymtech/nym/releases/download/$RELEASE"
echo "downloading $RELEASE/nym-socks5-client"
curl -fsSL -O "$base/nym-socks5-client" -O "$base/hashes.json"
if ! python3 - <<'EOF'
import json, hashlib, sys
expected = json.load(open("hashes.json"))["assets"]["nym-socks5-client"]["sha256"]
actual = hashlib.sha256(open("nym-socks5-client", "rb").read()).hexdigest()
print("expected", expected); print("actual  ", actual)
sys.exit(0 if expected == actual else 1)
EOF
then
  echo "SHA256 MISMATCH — deleting the unverified binary" >&2
  rm -f nym-socks5-client
  exit 1
fi
chmod +x nym-socks5-client
./nym-socks5-client --version
echo "OK: $DEST/nym-socks5-client"
