# Research notes — Nym integration (official sources, checked 2026-12-16)

## The right integration shape for a BNB Chain wallet/agent

A BNB Chain RPC endpoint is clearnet HTTPS; it does not run a Nym client.
So end-to-end mixnet messaging is impossible here — the correct Nym
pattern is **proxy mode**:

```
agent ──SOCKS5h──▶ nym-socks5-client (local) ──Sphinx packets──▶
entry gateway ─▶ 3 mix layers ─▶ exit gateway (Network Requester)
──▶ BNB Chain RPC over the public internet, TLS end-to-end inside
```

- Rust SDK SOCKS5 module (`Socks5MixnetClient`): local SOCKS5 proxy,
  forwards over the mixnet to a Network Requester on an Exit Gateway,
  which makes the real request. Explicitly proxy-mode, not end-to-end;
  TLS for payload protection is the application's job.
  https://nym.com/docs/developers/rust/socks5
- Same logic ships as standalone `nym-socks5-client` binary
  (language-agnostic). Download from GitHub releases (Debian/macOS) or
  `cargo build --release`. Init needs `--provider` = Nym address of an
  Exit Gateway (mixnet explorer Client ID, or Harbourmaster);
  `--use-reply-surbs true` for anonymous replies.
  https://nym.com/docs/developers/clients/socks5/setup
  https://nym.com/docs/developers/clients/socks5
- **socks5h, not socks5**: the `h` hands the hostname to the proxy so the
  Network Requester resolves DNS at the exit; local resolution would leak
  the destination hostname. This agent always sends ATYP=domain.
  https://nym.com/docs/developers/rust/socks5
- **Exit policy**: both exit services (Network Requester = SOCKS proxy,
  IP Packet Router) enforce a deny-list exit policy shaped like Tor's
  reduced exit policy, replacing the old `allowed.list` allow-list.
  Consequence for us: use RPC over **HTTPS port 443**; classic `:8545`
  endpoints are likely refused at the exit, and no client-side config
  changes that (governance proposal is the route for new ports).
  https://nym.com/docs/network/infrastructure/exit-services
  https://nym.com/docs/operators/community-counsel/exit-gateway
- **Auto-discovery** (Rust SDK): `Socks5MixnetClient::connect_with(
  NetworkRequesterSelector::any(), None)` picks a requester weighted by
  performance; `exact(addr)` pins one; `in_countries(["CH","DE"])`
  constrains exit jurisdiction (self-reported location, no silent
  fallback). See `docs/rust-socks5-example.rs`.
  https://nym.com/docs/developers/rust/socks5
- Mixnet core: Sphinx packet encryption, 5-hop routing in message mode
  (entry + 3 mix + exit in proxy mode), SURBs for anonymous replies,
  ephemeral vs persistent identity via `MixnetClientBuilder`.
  https://nym.com/docs/developers/rust/mixnet
  https://nym.com/docs/developers/rust/tour
- JS/TS SDK (`@nymproject/sdk`) exists for browser message-mode clients;
  for clearnet RPC the SOCKS5 path is the applicable one, which is why
  this agent speaks SOCKS5h directly instead of embedding a JS mixnet
  client that still could not talk to a clearnet RPC provider.
  https://nym.com/docs/developers/service-providers

## What counts as routing evidence (judging: coverage + evidence)

1. Same queries succeed in `direct` and `nym` mode (functional parity).
2. Observed exit IP (via IP-echo through the tunnel) ≠ direct IP.
3. The local proxy is attested as the official `nym-socks5-client`
   (binary sha256 verified against the release `hashes.json`).
4. DNS: hostname sent to proxy (ATYP=domain), proven in unit tests with
   a deliberately unresolvable hostname.
5. Honest verdict enum in every evidence file — the agent labels
   unattested SOCKS5 and IP-equal cases instead of claiming mixnet.

## Known limits / threats that remain

- Exit gateway sees destination host:port + timing + ciphertext volume
  (TLS protects content; the queried address is inside TLS). Pinning a
  requester / country selection is the mitigation surface.
- RPC provider still sees the queried address and query timing, just
  not your IP. Address reuse across sessions still links activity.
- Mixnet latency: expect seconds, not milliseconds. Fine for balance /
  block polling agents; not for HFT-style loops.
- Cover traffic / timing obfuscation come from the mixnet itself; this
  agent adds minimal, generic headers and no cookies/identifiers.
