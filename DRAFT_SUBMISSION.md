# SUBMISSION TEXT — ready to paste into HackQuest (parent/browser submits)
# BNB Chain Privacy Hackathon · Nym track ($10,000)
# Deadline: 15 Jan 2027 23:59 UTC / 16 Jan 2027 06:59 WIB
# Remaining: [ ] X post URL (fill after posting)

## Project name
Stealth RPC Agent

## One-liner
A BNB Chain agent that queries RPC through the Nym mixnet, so the RPC
provider sees the exit gateway's IP instead of yours — with fail-closed
leak-check routing evidence built into every run (verdict
MIXNET_ROUTING_EVIDENCED, 2026-12-16).

## Problem
Wallets and agents leak (IP, queried address, timing) to public RPC
providers on every query. That triple links on-chain addresses to
real-world identities, and it is collected by default, at scale, by
infrastructure users never chose to trust.

## Solution
Stealth RPC Agent sends read-only BNB Chain JSON-RPC
(eth_blockNumber, eth_getBalance, eth_chainId) through a local official
nym-socks5-client: SOCKS5h to the client, Sphinx packets across entry
gateway → 3 mix layers → exit gateway Network Requester, then HTTPS to
the RPC with TLS end-to-end inside the tunnel. DNS resolves at the exit
(ATYP=domain), headers are minimal/generic, and a hard read-only
allow-list means no keys or signing ever touch the agent.

Routing evidence is a first-class output: each run emits JSON + a static
dashboard (IPs masked, RPC URL redacted) comparing direct vs exit IP,
with an honest verdict enum. In nym mode the leak-check runs before any
RPC query and aborts the run if the proxy is down or the IPs match, so
the watched address is never sent through an unproven path and nothing
falls back to direct. The agent refuses to claim mixnet routing unless
both IPs were measured and differ and the operator attests the local
proxy is the official nym-socks5-client (binary sha256-verified against
the release hashes.json at setup and again at run time; attestation
itself is an operator assertion, not a process proof). It also warns on
non-443 RPC endpoints, because the Nym exit policy will likely refuse
:8545 at the exit — a real integration detail most demos miss.

## Nym integration / mixnet coverage
- Proxy-mode integration per official docs (clearnet RPC cannot run a
  Nym client, so Network Requester exit is the correct shape).
- Standalone nym-socks5-client path implemented + scripted
  (setup with hash verification, init with --use-reply-surbs true).
- Rust SDK embedding path documented (Socks5MixnetClient::connect_with,
  any/exact/in_countries requester selection).
- Coverage: all RPC queries and the exit-IP check run through the proxy
  in nym mode. The one deliberate exception is the leak-check's direct
  baseline measurement (a single IP-echo request, no address/query), and
  `--no-leak-check` removes even that. Direct mode exists only as the
  measured baseline. No silent fallback: if the client is down or the
  exit IP matches the direct IP, nym mode aborts before any RPC query
  instead of leaking.

## Current status (honest)
End-to-end mixnet run live-verified 2026-12-16: official
nym-socks5-client 1.1.86 (sha256-verified), entry gateway registration,
fresh exit Network Requester from nym-api, direct IP 104.29.*.* vs exit
IP 38.247.64.27, chainId 97, block 148728771, ~2.2-2.6s/query, verdict
MIXNET_ROUTING_EVIDENCED. Direct baseline block 148728528. 30/30 tests
including SOCKS5h remote-DNS wire test and two adversarial audit rounds
(fail-closed preflight, malicious-provider validation,
redirect/TLS-stall/malformed-HTTP refusal, CGNAT/NAT64 private-host
refusal — see AUDIT.md). Honest caveat: the build VM is proxy-only, so
the entry-gateway websocket traversed its egress proxy (as an ISP
would see); one-command replication on clean egress:
scripts/vps-e2e.sh.

## Links
- Codebase: https://github.com/lumuti118/bnb-nym-stealth-rpc
- Website/dashboard: https://lumuti118.github.io/bnb-nym-stealth-rpc
- X post: TODO (parent posts, then paste URL here)
- Video pitch: https://lumuti118.github.io/bnb-nym-stealth-rpc/public/pitch.mp4

## Roadmap
Jittered polling loop; multi-provider/multi-exit rotation; read-only
eth_call token reads; in-process Rust client; signed-transaction
broadcast routing (signing stays local).
