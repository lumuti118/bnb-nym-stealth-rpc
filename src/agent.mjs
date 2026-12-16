#!/usr/bin/env node
// Stealth RPC Agent — BNB Chain read-only queries routed through Nym.
//
// Threat model: a public RPC provider normally sees (your IP, the wallet
// address you query, timing) and can link them. This agent sends the same
// JSON-RPC queries through a local nym-socks5-client, so traffic crosses
// the Nym mixnet (entry gateway -> 3 mix layers -> exit gateway / Network
// Requester) and the RPC provider only sees the exit gateway's IP.
// TLS stays end-to-end inside the tunnel, so the exit sees ciphertext.
//
// Read-only by design: eth_blockNumber / eth_getBalance / eth_chainId only.
// No private keys, no signing, no transactions, ever.
//
// Fail-closed rules (audit-hardened):
// - In nym mode the leak-check runs BEFORE any RPC query, and a failed /
//   equal-IP check aborts the run. The watched address is never sent to
//   the RPC through a proxy that has not just demonstrated a different
//   exit IP. (--no-leak-check is an explicit operator opt-out for hosts
//   where direct egress is firewalled; routing is then unevidenced.)
// - eth_chainId is checked first; a wrong-chain provider never receives
//   the eth_getBalance address query.
// - Any proxy failure throws. Nothing ever retries direct.
import { writeFile, mkdir, chmod } from 'node:fs/promises';
import { dirname } from 'node:path';
import { parseSocks5Url, httpRequest, normalizeIp, isLoopbackHost, isPrivateOrLoopbackHost } from './socks5.mjs';

export const DEFAULT_RPC = 'https://bsc-testnet-rpc.publicnode.com'; // BNB Chain testnet, HTTPS/443
export const DEFAULT_ADDRESS = '0xE127BA7A41B49E9B64bF17aD870b3d7274347c1b'; // public agent wallet, watch-only
export const IP_ECHO = 'https://api.ipify.org?format=json';
const READ_ONLY_METHODS = new Set(['eth_blockNumber', 'eth_getBalance', 'eth_chainId', 'eth_gasPrice']);
// Every method we allow returns a single hex quantity (<= 32 bytes).
const HEX_QUANTITY = /^0x(?:0|[0-9a-fA-F]{1,64})$/;

export function parseArgs(argv, env = process.env) {
  const args = {
    mode: env.AGENT_MODE || 'direct',
    rpc: env.BNB_RPC_URL || DEFAULT_RPC,
    address: env.WATCH_ADDRESS || DEFAULT_ADDRESS,
    socks5: env.NYM_SOCKS5 || 'socks5h://127.0.0.1:1080',
    leakCheck: null, // null = default by mode (on for nym, off for direct)
    out: 'evidence/latest.json',
    timeoutMs: 90000,
    expectedChainId: env.EXPECTED_CHAIN_ID ? Number(env.EXPECTED_CHAIN_ID) : 97,
  };
  const value = (flag, i) => {
    if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) throw new Error(`${flag} requires a value`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--mode') args.mode = value(a, i++);
    else if (a === '--rpc') args.rpc = value(a, i++);
    else if (a === '--address') args.address = value(a, i++);
    else if (a === '--socks5') args.socks5 = value(a, i++);
    else if (a === '--leak-check') args.leakCheck = true;
    else if (a === '--no-leak-check') args.leakCheck = false;
    else if (a === '--out') args.out = value(a, i++);
    else if (a === '--timeout') args.timeoutMs = Number(value(a, i++));
    else if (a === '--chain-id') args.expectedChainId = Number(value(a, i++));
    else if (a === '--help' || a === '-h') args.help = true;
    else throw new Error(`unknown argument: ${a}`);
  }
  if (args.help) return args;
  if (!['direct', 'nym'].includes(args.mode)) throw new Error(`--mode must be "direct" or "nym", got "${args.mode}"`);
  if (args.leakCheck === null) args.leakCheck = args.mode === 'nym';
  if (!/^0x[0-9a-fA-F]{40}$/.test(args.address)) throw new Error(`--address must be a public 0x address, got "${args.address}"`);
  if (!Number.isInteger(args.timeoutMs) || args.timeoutMs < 100 || args.timeoutMs > 300000) {
    throw new Error(`--timeout must be an integer 100-300000 ms, got "${args.timeoutMs}"`);
  }
  if (!Number.isInteger(args.expectedChainId) || args.expectedChainId < 1) {
    throw new Error(`--chain-id / EXPECTED_CHAIN_ID must be a positive integer, got "${args.expectedChainId}"`);
  }
  let rpcUrl;
  try { rpcUrl = new URL(args.rpc); } catch { throw new Error(`--rpc is not a valid URL: "${args.rpc}"`); }
  if (rpcUrl.username || rpcUrl.password) throw new Error('--rpc must not contain credentials (put provider API keys in the path/query if required; evidence redacts them)');
  const rpcHost = rpcUrl.hostname.replace(/^\[|\]$/g, '');
  if (rpcUrl.protocol !== 'https:' && !(rpcUrl.protocol === 'http:' && isLoopbackHost(rpcHost))) {
    throw new Error(args.mode === 'nym'
      ? 'nym mode requires an https:// RPC URL (TLS inside the tunnel; plain HTTP would expose queries to the exit gateway)'
      : 'RPC URL must be https:// (plain HTTP would expose the queried address in cleartext; http is allowed only for a loopback dev RPC)');
  }
  if (args.mode === 'nym') {
    if (isPrivateOrLoopbackHost(rpcHost)) {
      throw new Error(`nym mode refuses private/loopback RPC host "${rpcHost}" (the exit gateway would dial its own localhost/LAN, not a public RPC)`);
    }
    parseSocks5Url(args.socks5); // fail on a bad/remote proxy before any query
  }
  return args;
}

export function rpcWarnings(args, env = process.env) {
  const warnings = [];
  if (env.HTTP_PROXY || env.HTTPS_PROXY || env.http_proxy || env.https_proxy || env.ALL_PROXY || env.all_proxy) {
    warnings.push('HTTP(S)_PROXY/ALL_PROXY is set in the environment: the "direct" baseline and the leak-check direct leg may traverse that egress proxy (Node fetch honours it when NODE_USE_ENV_PROXY is on), so the measured direct IP is that proxy\'s egress, not necessarily this machine\'s own address. The nym leg is unaffected (raw SOCKS5 socket).');
  }
  const u = new URL(args.rpc);
  const port = Number(u.port || (u.protocol === 'https:' ? 443 : 80));
  if (args.mode === 'nym' && port !== 443) {
    warnings.push(`RPC port ${port} is not 443: the Nym exit policy is a deny-list shaped like Tor's reduced exit policy, so non-standard ports (e.g. 8545) are likely refused at the exit. Prefer an HTTPS RPC on 443.`);
  }
  if (args.mode === 'nym' && !args.leakCheck) {
    warnings.push('Leak-check disabled by operator (--no-leak-check): queries go through the configured proxy, but routing is NOT evidenced and a leaking proxy would not be caught before the address query.');
  }
  return warnings;
}

/** Evidence/dashboard-safe form of a URL: scheme + host + port only.
 *  Provider URLs often carry API keys in the path/query — those must
 *  never land in evidence JSON or the published dashboard. */
export function redactUrl(raw) {
  try {
    const u = new URL(raw);
    const suffix = (u.pathname && u.pathname !== '/') || u.search || u.hash ? '/…' : '';
    return `${u.protocol}//${u.host}${suffix}`;
  } catch {
    return '(invalid URL)';
  }
}

function checkHexQuantity(hex, what) {
  if (typeof hex !== 'string' || !HEX_QUANTITY.test(hex)) {
    throw new Error(`${what} is not a valid hex quantity (<=32 bytes): ${JSON.stringify(hex)?.slice(0, 80)}`);
  }
  return hex;
}
export function hexToDecimal(hex) {
  return BigInt(checkHexQuantity(hex, 'hex value')).toString(10);
}
export function weiToBnb(weiHex) {
  const wei = BigInt(checkHexQuantity(weiHex, 'wei value'));
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : `${whole}`;
}

let rpcId = 0;
export async function rpcCall({ rpc, method, params = [], proxy = null, timeoutMs }) {
  if (!READ_ONLY_METHODS.has(method)) throw new Error(`refusing non-read-only RPC method "${method}" — this agent never signs or sends transactions`);
  const id = ++rpcId;
  const res = await httpRequest({ url: rpc, method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id, method, params }), proxy, timeoutMs });
  if (res.status !== 200) throw new Error(`RPC ${method} HTTP ${res.status}: ${res.body.slice(0, 200)}`);
  let json;
  try { json = JSON.parse(res.body); } catch { throw new Error(`RPC ${method} returned non-JSON body: ${res.body.slice(0, 120)}`); }
  // A malicious or confused provider must not be able to feed us values
  // that get recorded as chain truth: shape, id, and result are checked.
  if (!json || typeof json !== 'object' || Array.isArray(json)) throw new Error(`RPC ${method} returned a non-object JSON body`);
  if (json.jsonrpc !== undefined && json.jsonrpc !== '2.0') throw new Error(`RPC ${method} returned jsonrpc="${json.jsonrpc}"`);
  if (json.id !== id) throw new Error(`RPC ${method} response id ${JSON.stringify(json.id)} does not match request id ${id} (refusing mismatched response)`);
  if (json.error && 'result' in json) throw new Error(`RPC ${method} returned both error and result (refusing ambiguous response)`);
  if (json.error) throw new Error(`RPC ${method} error: ${JSON.stringify(json.error).slice(0, 300)}`);
  checkHexQuantity(json.result, `RPC ${method} result`);
  return { result: json.result, latencyMs: res.latencyMs, responseHeaders: res.headers };
}

export async function fetchExitIp({ proxy = null, timeoutMs, echoUrl = IP_ECHO }) {
  const u = new URL(echoUrl);
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopbackHost(host))) {
    throw new Error('IP echo URL must be https:// (http only for loopback tests)');
  }
  const res = await httpRequest({ url: echoUrl, proxy, timeoutMs });
  if (res.status !== 200) throw new Error(`IP echo HTTP ${res.status}`);
  let json;
  try { json = JSON.parse(res.body); } catch { throw new Error('IP echo returned non-JSON body'); }
  const ip = normalizeIp(json?.ip);
  if (!ip) throw new Error(`IP echo returned an invalid IP value: ${JSON.stringify(json?.ip)?.slice(0, 80)}`);
  return { ip, latencyMs: res.latencyMs };
}

/**
 * Honest verdict logic. A SOCKS5 tunnel alone does not prove the proxy is
 * Nym — that depends on what is listening on NYM_SOCKS5, which only the
 * operator can assert (NYM_CLIENT_ATTESTED=1). That attestation is an
 * operator assertion, not a process/cryptographic proof, and the wording
 * below says so. Mixnet routing is claimed only when (a) nym mode,
 * (b) BOTH direct and exit IPs were measured, are valid, and differ
 * after canonicalisation, and (c) the operator attests the local proxy.
 */
export function assessEvidence({ mode, directIp, exitIp, attested }) {
  if (mode !== 'nym') return { verdict: 'DIRECT_BASELINE', mixnetProven: false, explanation: 'Direct mode: baseline only, no privacy routing. The RPC provider sees this machine\'s egress IP.' };
  const direct = normalizeIp(directIp);
  const exit = normalizeIp(exitIp);
  if (!exitIp) return { verdict: 'NYM_MODE_NO_EXIT_IP', mixnetProven: false, explanation: 'Nym mode ran but no exit IP was measured (leak-check off or failed). Routing is configured, not evidenced.' };
  if (!exit || (directIp && !direct)) return { verdict: 'LEAK_CHECK_INVALID', mixnetProven: false, explanation: 'Leak-check returned an invalid IP value, so routing cannot be evidenced. Treat as unproven.' };
  if (!direct) return { verdict: 'NYM_MODE_NO_DIRECT_IP', mixnetProven: false, explanation: 'Exit IP was measured but the direct IP was not, so "IPs differ" cannot be established. Mixnet routing is not claimed.' };
  if (exit === direct) return { verdict: 'LEAK_SUSPECTED', mixnetProven: false, explanation: 'Exit IP equals direct IP: traffic is NOT leaving via a different exit. Treat as a leak — check that nym-socks5-client is really the process on NYM_SOCKS5.' };
  if (!attested) return { verdict: 'ROUTED_VIA_SOCKS5_UNATTESTED', mixnetProven: false, explanation: 'Traffic left via a loopback SOCKS5 proxy with a different exit IP, but the operator did not attest that the proxy is the official nym-socks5-client, so mixnet routing is not claimed.' };
  return { verdict: 'MIXNET_ROUTING_EVIDENCED', mixnetProven: true, explanation: 'RPC answers arrived through the operator-attested local nym-socks5-client and the observed exit IP differs from the direct IP: the RPC provider saw the exit gateway, not this machine. (Attestation is the operator\'s assertion about the local process, not a cryptographic proof.)' };
}

async function measureLeakCheck({ proxy, timeoutMs, echoUrl, fetchIp = fetchExitIp }) {
  // Note the inherent trade-off: the echo service sees both the direct
  // request and (via the exit) the proxied request seconds apart, so a
  // logging echo service could link the two IPs by timing. That is the
  // cost of measuring; --no-leak-check avoids direct traffic entirely.
  let directIp = null, exitIp = null, directError = null, exitError = null;
  try { directIp = (await fetchIp({ proxy: null, timeoutMs, echoUrl })).ip; } catch (e) { directError = e.message; }
  if (proxy) {
    try { exitIp = (await fetchIp({ proxy, timeoutMs, echoUrl })).ip; } catch (e) { exitError = e.message; }
  }
  return {
    echoService: redactUrl(echoUrl), directIp, exitIp, directError, exitError,
    ipsDiffer: Boolean(directIp && exitIp && normalizeIp(directIp) !== normalizeIp(exitIp)),
  };
}

// deps.fetchExitIp is a test seam only (echo stub); production uses the real one.
export async function runAgent(args, env = process.env, deps = {}) {
  const proxy = args.mode === 'nym' ? parseSocks5Url(args.socks5) : null;
  const echoUrl = args.echoUrl || IP_ECHO; // overridable for tests only; CLI always uses IP_ECHO
  const expectedChainId = args.expectedChainId ?? 97;
  const evidence = {
    tool: 'stealth-rpc-agent/0.1.0',
    generatedAt: new Date().toISOString(),
    mode: args.mode,
    rpc: { url: redactUrl(args.rpc), host: new URL(args.rpc).hostname },
    watchAddress: args.address,
    proxy: proxy ? { scheme: proxy.scheme, host: proxy.host, port: proxy.port, remoteDns: proxy.remoteDns, attestedNymClient: env.NYM_CLIENT_ATTESTED === '1' } : null,
    warnings: rpcWarnings(args, env),
    queries: {},
    leakCheck: null,
  };

  if (args.mode === 'nym' && args.leakCheck) {
    // Preflight BEFORE any RPC query: if the proxy is down, leaking
    // (exit == direct), or unmeasurable, abort — the watched address
    // must not be sent through an unproven path. No direct fallback.
    evidence.leakCheck = await measureLeakCheck({ proxy, timeoutMs: args.timeoutMs, echoUrl, fetchIp: deps.fetchExitIp });
    const { directIp, exitIp, directError, exitError } = evidence.leakCheck;
    if (!exitIp) throw new Error(`leak-check preflight failed: could not measure exit IP through the proxy (${exitError}). Aborting before any RPC query — no direct fallback. Is nym-socks5-client running and connected?`);
    if (!directIp) throw new Error(`leak-check preflight failed: could not measure direct IP (${directError}), so a leak cannot be ruled out. Aborting before any RPC query. Use --no-leak-check only if direct egress is intentionally firewalled.`);
    if (normalizeIp(exitIp) === normalizeIp(directIp)) throw new Error('LEAK_SUSPECTED: exit IP equals direct IP — the proxy is not routing via a different exit. Aborting before any RPC query; the watched address was not sent.');
  }

  // Chain first: a wrong-chain / impersonating provider is rejected
  // before it ever sees the eth_getBalance address query.
  const chain = await rpcCall({ rpc: args.rpc, method: 'eth_chainId', proxy, timeoutMs: args.timeoutMs });
  const chainDecimal = hexToDecimal(chain.result);
  if (Number(chainDecimal) !== expectedChainId) {
    throw new Error(`RPC chainId ${chainDecimal} does not match expected ${expectedChainId} — refusing to query balance from this provider (wrong network or impersonator). Set --chain-id if you really mean another chain.`);
  }
  evidence.queries.eth_chainId = { hex: chain.result, decimal: chainDecimal, latencyMs: chain.latencyMs };
  const block = await rpcCall({ rpc: args.rpc, method: 'eth_blockNumber', proxy, timeoutMs: args.timeoutMs });
  evidence.queries.eth_blockNumber = { hex: block.result, decimal: hexToDecimal(block.result), latencyMs: block.latencyMs };
  const balance = await rpcCall({ rpc: args.rpc, method: 'eth_getBalance', params: [args.address, 'latest'], proxy, timeoutMs: args.timeoutMs });
  evidence.queries.eth_getBalance = { address: args.address, weiHex: balance.result, bnb: weiToBnb(balance.result), latencyMs: balance.latencyMs };

  if (args.mode === 'direct' && args.leakCheck) {
    evidence.leakCheck = await measureLeakCheck({ proxy: null, timeoutMs: args.timeoutMs, echoUrl, fetchIp: deps.fetchExitIp });
  }

  Object.assign(evidence, assessEvidence({
    mode: args.mode,
    directIp: evidence.leakCheck?.directIp ?? null,
    exitIp: evidence.leakCheck?.exitIp ?? null,
    attested: env.NYM_CLIENT_ATTESTED === '1',
  }));
  return evidence;
}

const HELP = `Stealth RPC Agent — BNB Chain read-only RPC via Nym mixnet (SOCKS5)

Usage:
  node src/agent.mjs --mode direct [--leak-check]
  NYM_SOCKS5=socks5h://127.0.0.1:1080 node src/agent.mjs --mode nym

Options:
  --mode direct|nym     direct = baseline; nym = via local nym-socks5-client
  --rpc URL             default ${DEFAULT_RPC} (BNB testnet, HTTPS/443)
  --address 0x...       public watch-only address for eth_getBalance
  --socks5 URL          default $NYM_SOCKS5 or socks5h://127.0.0.1:1080 (loopback only)
  --leak-check          compare direct IP vs exit IP (default ON in nym mode,
                        checked before any RPC query; failure aborts the run)
  --no-leak-check       skip the check (no direct traffic, routing unevidenced)
  --chain-id N          expected chain id (default 97, BNB testnet)
  --timeout MS          per-request deadline 100-300000 (default 90000)
  --out PATH            evidence JSON (default evidence/latest.json)
`;

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) { console.log(HELP); process.exit(0); }
    const evidence = await runAgent(args);
    await mkdir(dirname(args.out), { recursive: true });
    // Evidence contains full direct/exit IPs: owner-only permissions.
    await writeFile(args.out, JSON.stringify(evidence, null, 2) + '\n', { mode: 0o600 });
    await chmod(args.out, 0o600).catch(() => {});
    console.log(JSON.stringify(evidence, null, 2));
    console.error(`\n[stealth-rpc] mode=${evidence.mode} block=${evidence.queries.eth_blockNumber.decimal} balance=${evidence.queries.eth_getBalance.bnb} tBNB verdict=${evidence.verdict} -> ${args.out}`);
    console.error('[stealth-rpc] NOTE: evidence JSON contains full direct/exit IPs + watch address + timestamp. Publish the dashboard (IPs masked), not the raw evidence.');
    if (evidence.verdict === 'LEAK_SUSPECTED') process.exit(2);
  } catch (e) {
    console.error(`[stealth-rpc] ERROR: ${e.message}`);
    process.exit(1);
  }
}
