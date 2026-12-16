# Stealth RPC Agent — BNB Chain × Nym Mixnet

**BNB Chain Privacy Hackathon · Nym track: “Network Privacy for Wallets, Apps and Agents”**

A read-only BNB Chain agent that routes its RPC traffic through the
Nym mixnet, so the RPC provider sees the exit gateway's IP instead of
yours. End-to-end mixnet routing is evidenced (2026-12-16, verdict
`MIXNET_ROUTING_EVIDENCED` — see Status for the exact setup and caveats).

## Links

- Repo: https://github.com/lumuti118/bnb-nym-stealth-rpc
- Website / live evidence dashboard: https://lumuti118.github.io/bnb-nym-stealth-rpc
- Video pitch (88 s): https://lumuti118.github.io/bnb-nym-stealth-rpc/public/pitch.mp4
- Redacted evidence: `evidence/nym.redacted.json`,
  `evidence/nym-e2e-2026-12-16.txt` (direct IP masked; raw evidence
  JSON is gitignored and never published)

## Why

Every wallet/agent query to a public RPC leaks a triple:
**(your IP, the address you query, timing)**. Providers can link addresses
to people, and anyone observing the provider (or compelling it) inherits
that map. Stealth RPC Agent breaks the IP leg of the triple:

```
agent ──SOCKS5h──▶ nym-socks5-client ──Sphinx──▶ entry gateway
      ─▶ 3 mix layers ─▶ exit gateway (Network Requester) ─▶ BNB RPC
      └──────────── TLS end-to-end inside the tunnel ───────────┘
RPC provider sees: exit IP + query.  It does not see: your IP.
DNS is resolved at the exit (socks5h / ATYP=domain) — no local DNS leak.
```

## What it does

- Queries BNB Chain testnet (chain 97) over HTTPS/443:
  `eth_blockNumber`, `eth_getBalance` (public watch-only address),
  `eth_chainId`. Read-only allow-list enforced in code — no keys, no
  signing, no transactions, ever.
- Two modes: `direct` (baseline) and `nym` (via local
  `nym-socks5-client` at `NYM_SOCKS5`, default `socks5h://127.0.0.1:1080`;
  the proxy must be on loopback — a remote proxy is refused).
- Leak-check (default on in nym mode): measures direct IP vs exit IP
  **before any RPC query** and aborts the run if the proxy is down, the
  IPs match, or either measurement fails — the watched address is never
  sent through an unproven path, and nothing ever falls back to direct.
  `--no-leak-check` is an explicit opt-out (no direct traffic at all,
  routing unevidenced) for hosts where direct egress is firewalled.
  Note: the IP-echo service sees both measurements seconds apart, so a
  logging echo service could link direct↔exit by timing.
- Writes a routing-evidence JSON with an **honest verdict**:
  `DIRECT_BASELINE` · `ROUTED_VIA_SOCKS5_UNATTESTED` · `LEAK_SUSPECTED` ·
  `MIXNET_ROUTING_EVIDENCED`. Mixnet is only claimed when both IPs were
  measured and differ *and* the operator attests
  (`NYM_CLIENT_ATTESTED=1`) that the local proxy is the official client.
  Attestation is an operator assertion, not a process/crypto proof: a
  malicious local proxy could route the echo check via an exit while
  sending RPC direct, and no client-side check can rule that out.
- Renders a zero-tracking static dashboard (`public/index.html`) from the
  evidence, with IPs masked and the RPC URL redacted (provider API keys
  in path/query never reach evidence or dashboard). The raw evidence
  JSON still contains full IPs + address + timestamp — publish the
  dashboard, not the evidence. Zero npm dependencies; the SOCKS5 client
  is a few hundred lines of auditable stdlib Node.

## Quick start

```bash
npm test                                   # 30 tests (unit + adversarial), mock SOCKS5+RPC
node src/agent.mjs --mode direct --leak-check   # live baseline

scripts/setup-nym-client.sh                # official binary + sha256 verify
scripts/run-nym-client.sh                  # init + run (terminal 1)
NYM_CLIENT_ATTESTED=1 npm run nym          # same queries via mixnet (terminal 2)

scripts/reproduce.sh                       # all of the above + dashboard
```

Config: see `.env.example` (`NYM_SOCKS5`, `BNB_RPC_URL`, `WATCH_ADDRESS`).
RPC must be HTTPS (http only for a loopback dev RPC) and, in nym mode,
must not be a private/loopback host. Prefer port 443 — the Nym exit policy
(deny-list, Tor-reduced-style) likely refuses `:8545` at the exit, and the
agent warns when you configure a non-443 endpoint.

Alternative embedding: Rust SDK `Socks5MixnetClient` in-process
(auto-discovery / pinned / country-selected requester) —
`docs/rust-socks5-example.rs`. Design research: `RESEARCH.md`.

## Status — what is proven

**Proven (2026-12-16, this repo; full log `evidence/nym-e2e-2026-12-16.txt`):**

- ✅ **End-to-end mixnet routing**: official `nym-socks5-client` 1.1.86
  (sha256 `24193bfa…d534f` == release `hashes.json`) registered at an
  entry gateway, exit via a fresh Network Requester from the nym-api
  described set (node 2783). Agent nym mode: direct IP `104.29.*.*`,
  exit IP `38.247.64.27` (the exit gateway), `ipsDiffer=true`,
  `eth_chainId` 97, block `148728771`, balance query OK, per-query
  latency ≈2.2–2.6 s, verdict **`MIXNET_ROUTING_EVIDENCED`**
  (`evidence/nym.redacted.json`, dashboard `public/index.html`).
- ✅ Live direct baseline vs BNB testnet RPC (block `148728528`,
  chainId 97, `evidence/direct.redacted.json`).
- ✅ SOCKS5h wire behaviour in unit tests: greeting, CONNECT with
  ATYP=domain for a locally-unresolvable hostname (remote DNS), chunked
  responses, read-only guard, verdict logic never overclaims.
- ✅ Adversarial audits round 1+2 (`AUDIT.md`): 30/30 tests pass,
  including fail-closed preflight (dead/leaking proxy ⇒ zero RPC
  queries sent), malicious-provider validation, redirect refusal,
  TLS-stall deadline, malformed/oversize HTTP refusal, CGNAT/NAT64/
  trailing-dot private-host refusal, and evidence/dashboard redaction.
- ✅ Nym mode fails cleanly when no client is listening (exit 1,
  aborted in leak-check preflight — no silent fallback to direct).

**Caveats, stated plainly:**

- The build VM has proxy-only egress, so the entry-gateway websocket
  was tunnelled through the VM's authorised egress proxy
  (`scripts/proxy-tunnel/`; the proxy sees a connection to a Nym
  gateway, as an ISP would). The mixnet leg itself is real, and the
  measured "direct IP" is that egress proxy's IP. Independent
  replication on clean egress is one command on any VPS:
  `bash scripts/vps-e2e.sh` (see `VPS.md`).
- The docs-example exit provider is dead (absent from the described
  set, traffic blackholes); scripts now discover a fresh provider
  (`scripts/pick-provider.py`) or take a pinned `NYM_PROVIDER`.
- `nym-socks5-client` 1.1.86 `init` writes a config its own `run`
  rejects (missing `credential_requests_database`); the run script
  patches it automatically.

## Roadmap

- Polling agent loop with jitter (timing-correlation resistance).
- Multiple RPC providers rotated per query through different exits.
- `eth_call` read-only contract reads (token balances) behind same guard.
- Optional Rust embedding (`Socks5MixnetClient::connect_with`) so the
  client ships inside the agent binary.
- Wallet-side: route `eth_sendRawTransaction` broadcast the same way
  (signing stays local; only the broadcast crosses the mixnet).

## License

MIT. Nym, BNB Chain trademarks belong to their owners.
