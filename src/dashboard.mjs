#!/usr/bin/env node
// Render evidence/latest.json into a static routing-evidence dashboard.
// Static on purpose: deployable to any free static host, no backend,
// and the page itself makes zero network requests (no trackers, no fonts).
//
// The dashboard is the publishable artefact, so it must not undo the
// privacy the agent provides: direct/exit IPs are masked (publishing
// "direct IP + watch address" would hand out exactly the link the
// mixnet breaks), and the RPC URL is re-redacted here in case it was
// rendered from an older evidence file. Full IPs stay in the local
// evidence JSON only — do not publish that file.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';

export const esc = (s) => String(s ?? '—').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function maskIp(ip) {
  if (typeof ip !== 'string' || !ip) return null;
  const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (v4) return `${v4[1]}.${v4[2]}.*.*`;
  if (ip.includes(':')) return `${ip.split(':').slice(0, 2).join(':')}:…`;
  return '(masked)';
}

export function redactRpcUrl(raw) {
  if (typeof raw !== 'string' || !raw) return null;
  try {
    const u = new URL(raw);
    const suffix = (u.pathname && u.pathname !== '/') || u.search || u.hash ? '/…' : '';
    return `${u.protocol}//${u.host}${suffix}`;
  } catch {
    return '(invalid URL)';
  }
}

export function renderDashboard(ev) {
  const proven = ev.mixnetProven === true;
  const flow = ev.mode !== 'nym'
    ? `wallet/agent ──direct HTTPS──▶ BNB Chain RPC
RPC provider sees: this machine's egress IP + the queried address.
This is the measured baseline — no privacy routing is claimed.`
    : proven
      ? `wallet/agent ──SOCKS5h──▶ nym-socks5-client (local, operator-attested)
   ──Sphinx packets──▶ entry gateway ─▶ 3 mix layers ─▶ exit gateway
   ──Network Requester──▶ BNB Chain RPC (TLS end-to-end inside tunnel)
RPC provider sees: exit gateway IP + the queried address. It does not
see this machine's IP.`
      : `wallet/agent ──SOCKS5h──▶ local proxy (configured for Nym mixnet)
   ──▶ exit ──▶ BNB Chain RPC (TLS end-to-end inside tunnel)
Routing via the mixnet is NOT proven by this evidence — see verdict.`;
  const rows = [
    ['Mode', ev.mode],
    ['Verdict', ev.verdict],
    ['Mixnet routing proven', proven ? 'YES' : 'NOT YET — see explanation'],
    ['RPC endpoint', redactRpcUrl(ev.rpc?.url)],
    ['Chain ID', ev.queries?.eth_chainId ? `${ev.queries.eth_chainId.decimal} (${ev.queries.eth_chainId.hex})` : null],
    ['Latest block', ev.queries?.eth_blockNumber ? `${ev.queries.eth_blockNumber.decimal} (${ev.queries.eth_blockNumber.hex}) · ${ev.queries.eth_blockNumber.latencyMs} ms` : null],
    ['Watch address (public)', ev.watchAddress],
    ['Balance', ev.queries?.eth_getBalance ? `${ev.queries.eth_getBalance.bnb} tBNB · ${ev.queries.eth_getBalance.latencyMs} ms` : null],
    ['SOCKS5 proxy', ev.proxy ? `${ev.proxy.scheme}://${ev.proxy.host}:${ev.proxy.port} (remote DNS: ${ev.proxy.remoteDns}, operator-attested nym-socks5-client: ${ev.proxy.attestedNymClient})` : 'none (direct)'],
    ['Direct IP (masked)', maskIp(ev.leakCheck?.directIp)],
    ['Exit IP (masked)', maskIp(ev.leakCheck?.exitIp)],
    ['IPs differ', ev.leakCheck ? String(ev.leakCheck.ipsDiffer) : null],
    ['Generated', ev.generatedAt],
  ];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Stealth RPC Agent — Nym routing evidence</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:760px;padding:0 1rem;background:#0b0e14;color:#e6e6e6}h1{font-size:1.4rem}.badge{display:inline-block;padding:.25rem .6rem;border-radius:999px;font-weight:700;background:${proven ? '#14532d' : '#713f12'};color:#fff}table{width:100%;border-collapse:collapse;margin:1rem 0}td{border-bottom:1px solid #2a2f3a;padding:.5rem .4rem;vertical-align:top}td:first-child{color:#9aa4b2;width:38%}.flow{background:#11151f;border:1px solid #2a2f3a;border-radius:12px;padding:1rem;white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:.85rem}a{color:#7dd3fc}</style></head>
<body>
<h1>Stealth RPC Agent — BNB Chain × Nym</h1>
<p><span class="badge">${esc(ev.verdict)}</span></p>
<p>${esc(ev.explanation)}</p>
<div class="flow">${esc(flow)}</div>
<table>${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('\n')}</table>
${(ev.warnings || []).map((w) => `<p>⚠ ${esc(w)}</p>`).join('\n')}
<p>IPs are masked on this page; full values stay in the local evidence JSON (do not publish it — it links direct IP, watch address and timestamp).
Read-only agent: <code>eth_blockNumber</code>, <code>eth_getBalance</code>, <code>eth_chainId</code>. No keys, no signing, no transactions.
Reproduce: <code>scripts/reproduce.sh</code>.</p>
</body></html>\n`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [src = 'evidence/latest.json', dst = 'public/index.html'] = process.argv.slice(2);
  const ev = JSON.parse(await readFile(src, 'utf8'));
  await mkdir(dirname(dst), { recursive: true });
  await writeFile(dst, renderDashboard(ev));
  console.log(`dashboard: ${src} -> ${dst} (verdict=${ev.verdict})`);
}
