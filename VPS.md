# Clean-egress replication (any small VPS)

End-to-end mixnet routing is already evidenced from the build machine
(2026-12-16, `evidence/nym-e2e-2026-12-16.txt`), where the entry-gateway
websocket traversed an authorised egress proxy. This run replicates it on
clean egress — no proxy tunnel — as independent second evidence.

Any small Linux VPS with direct outbound access works (the run takes
roughly 5–10 minutes). Clone the repo there, then one command:

```bash
bash scripts/vps-e2e.sh
```

The script installs dependencies (Alpine: `apk add nodejs python3 curl
ca-certificates bash gcompat libgcc` — `gcompat` is required because the
official binary is glibc-linked), runs the tests, downloads and
sha256-verifies the official `nym-socks5-client`, picks a fresh exit
provider from nym-api (the docs-example provider is dead), inits and
patches the 1.1.86 config bug, starts SOCKS5, runs the direct baseline
and the nym mode (leak-check preflight before any query, chain 97,
read-only), renders the dashboard, and stops the client itself.

Expected output: `VERDICT: MIXNET_ROUTING_EVIDENCED`, masked direct vs
exit IPs, chainId 97, a block number. Share `public/index.html` (IPs
masked); raw `evidence/*.json` contains full IPs — do not publish it,
publish `evidence/*.redacted.json` instead.

## If it fails

- `Serving Connections` does not appear within 120 s → check
  `/tmp/nym-client.log`.
- Queries time out but the client is up → the exit provider may be
  dead; re-run (a fresh provider is picked per init; remove
  `~/.nym/socks5-clients/stealth-rpc-vps` first) or pin `NYM_PROVIDER`.
- Verdict is not `MIXNET_ROUTING_EVIDENCED` → do not claim it; report
  the log as-is.
