#!/usr/bin/env python3
"""Print a fresh Network Requester (exit) address from the public nym-api.

The provider address hardcoded in the official docs example is no longer
present in the described set (checked 2026-12-16) and silently blackholes
traffic, so scripts must discover a current one instead. Selection:
exit gateways (role ExitGateway) whose description carries a
network_requester address and a hostname; highest node_id wins only as a
deterministic tie-break — set NYM_PROVIDER to pin a specific exit.
"""
import json
import sys
import urllib.request

URL = "https://validator.nymtech.net/api/v1/nym-nodes/described"

def main() -> int:
    with urllib.request.urlopen(URL, timeout=60) as r:
        data = json.load(r)["data"]
    candidates = []
    for node in data:
        desc = node.get("description") or {}
        addr = (desc.get("network_requester") or {}).get("address")
        host = (desc.get("host_information") or {}).get("hostname")
        if addr and host and "@" in addr:
            candidates.append((node.get("node_id", 0), host, addr))
    if not candidates:
        print("no network requester found in nym-api described set", file=sys.stderr)
        return 1
    candidates.sort()
    node_id, host, addr = candidates[-1]
    print(f"# exit gateway node {node_id} ({host})", file=sys.stderr)
    print(addr)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
