// Adversarial audit tests: fail-closed routing, malicious provider,
// malformed wire data, and evidence/dashboard leakage. Every test here
// corresponds to a bug that was first reproduced against the pre-audit
// code (see AUDIT.md).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { parseArgs, assessEvidence, rpcCall, runAgent, fetchExitIp, redactUrl } from '../src/agent.mjs';
import { parseSocks5Url, connectViaSocks5, httpRequest, normalizeIp } from '../src/socks5.mjs';
import { renderDashboard, maskIp } from '../src/dashboard.mjs';

const ADDR = '0xE127BA7A41B49E9B64bF17aD870b3d7274347c1b';
const close = (s) => { try { s.closeAllConnections?.(); } catch {} s.close(); };

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

// Mock JSON-RPC server recording methods + headers. `respond(method,id)`
// may override the result payload.
function mockRpc(seen, respond) {
  return listen(http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const { method, id, params } = JSON.parse(body || '{}');
      seen.methods.push(method);
      seen.headers.push(req.headers);
      seen.params.push(params);
      const payload = respond
        ? respond(method, id)
        : { jsonrpc: '2.0', id, result: method === 'eth_chainId' ? '0x61' : method === 'eth_blockNumber' ? '0x8dd58b2' : '0xde0b6b3a7640000' };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(typeof payload === 'string' ? payload : JSON.stringify(payload));
    });
  }));
}
const newSeen = () => ({ methods: [], headers: [], params: [] });

// Mock SOCKS5 proxy. routes: destHost -> target TCP port to forward to.
// opts: { rep } reply failure code, { raw } raw bytes after CONNECT ok,
// { stallAfterConnect } never speak again (TLS stall).
function mockSocks(routes, seen, opts = {}) {
  return listen(net.createServer((client) => {
    seen.connections = (seen.connections || 0) + 1;
    let stage = 0;
    let buf = Buffer.alloc(0);
    client.on('error', () => {});
    client.on('data', (chunk) => {
      if (stage === 2) return;
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0 && buf.length >= 3) { buf = buf.subarray(3); client.write(Buffer.from([5, 0])); stage = 1; }
      if (stage === 1 && buf.length >= 5) {
        const len = buf[4];
        if (buf.length < 5 + len + 2) return;
        const destHost = buf.subarray(5, 5 + len).toString();
        const destPort = buf.readUInt16BE(5 + len);
        seen.dests.push(`${destHost}:${destPort}`);
        const rest = buf.subarray(5 + len + 2);
        stage = 2;
        if (opts.rep) { client.write(Buffer.from([5, opts.rep, 0, 1, 0, 0, 0, 0, 0, 0])); client.end(); return; }
        if (opts.stallAfterConnect) { client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0])); return; }
        if (opts.raw) { client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0])); client.write(opts.raw); client.end(); return; }
        const target = routes[destHost];
        if (!target) { client.destroy(); return; }
        const upstream = net.connect(target, '127.0.0.1', () => {
          client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
          if (rest.length) upstream.write(rest);
          client.pipe(upstream); upstream.pipe(client);
        });
        upstream.on('error', () => client.destroy());
      }
    });
  }));
}

const nymArgs = (socksPort, extra = {}) => ({
  mode: 'nym', rpc: 'http://rpc.invalid.test/', address: ADDR,
  socks5: `socks5h://127.0.0.1:${socksPort}`, leakCheck: true,
  timeoutMs: 3000, expectedChainId: 97, ...extra,
});

// ---------- fail-closed: proxy down / leaking => no RPC query at all ----------
test('FAIL-CLOSED: dead proxy aborts before any RPC query (no direct fallback)', async () => {
  const seen = newSeen();
  const rpc = await mockRpc(seen);
  try {
    // Direct IP measurable, exit IP attempt hits the real dead proxy.
    const deps = { fetchExitIp: ({ proxy, timeoutMs, echoUrl }) => proxy ? fetchExitIp({ proxy, timeoutMs, echoUrl }) : Promise.resolve({ ip: '1.2.3.4' }) };
    await assert.rejects(() => runAgent(nymArgs(59996), {}, deps), /leak-check preflight failed.*no direct fallback/s);
    assert.deepEqual(seen.methods, [], 'RPC server must receive nothing');
  } finally { close(rpc); }
});

test('FAIL-CLOSED: exit IP == direct IP aborts before the address query', async () => {
  const seen = newSeen(); seen.dests = [];
  const rpc = await mockRpc(seen);
  const socks = await mockSocks({ 'rpc.invalid.test': rpc.address().port }, seen);
  try {
    const deps = { fetchExitIp: async () => ({ ip: '1.2.3.4' }) }; // same both paths = leak
    await assert.rejects(() => runAgent(nymArgs(socks.address().port), {}, deps), /LEAK_SUSPECTED/);
    assert.deepEqual(seen.methods, [], 'watched address must never be sent through a leaking proxy');
    assert.deepEqual(seen.dests, [], 'not even a SOCKS CONNECT to the RPC may happen');
  } finally { close(rpc); close(socks); }
});

test('FAIL-CLOSED: SOCKS REP failure (exit policy) errors, never retries direct', async () => {
  const seen = { dests: [] };
  const socks = await mockSocks({}, seen, { rep: 2 });
  try {
    await assert.rejects(
      () => rpcCall({ rpc: 'http://rpc.invalid.test/', method: 'eth_getBalance', params: [ADDR, 'latest'], proxy: parseSocks5Url(`socks5h://127.0.0.1:${socks.address().port}`), timeoutMs: 3000 }),
      /REP=2.*No direct fallback/s,
    );
    assert.equal(seen.connections, 1);
  } finally { close(socks); }
});

test('happy path via mock proxy: chain first, balance last, generic headers', async () => {
  const seen = newSeen(); seen.dests = [];
  const rpc = await mockRpc(seen);
  const socks = await mockSocks({ 'rpc.invalid.test': rpc.address().port }, seen);
  try {
    const deps = { fetchExitIp: async ({ proxy }) => ({ ip: proxy ? '5.6.7.8' : '1.2.3.4' }) };
    const ev = await runAgent(nymArgs(socks.address().port), { NYM_CLIENT_ATTESTED: '1' }, deps);
    assert.equal(ev.verdict, 'MIXNET_ROUTING_EVIDENCED');
    assert.deepEqual(seen.methods, ['eth_chainId', 'eth_blockNumber', 'eth_getBalance']);
    for (const h of seen.headers) {
      assert.ok(!String(h['user-agent']).includes('stealth'), `UA must not fingerprint the tool: ${h['user-agent']}`);
      assert.ok(!JSON.stringify(h).includes(ADDR), 'address must not appear in headers');
    }
  } finally { close(rpc); close(socks); }
});

// ---------- verdict cannot be faked by missing / equivalent IPs ----------
test('verdict: missing direct IP, mapped-IPv6 equality, invalid IPs never prove mixnet', () => {
  assert.equal(assessEvidence({ mode: 'nym', directIp: null, exitIp: '5.6.7.8', attested: true }).mixnetProven, false);
  assert.equal(assessEvidence({ mode: 'nym', directIp: '::ffff:1.2.3.4', exitIp: '1.2.3.4', attested: true }).verdict, 'LEAK_SUSPECTED');
  assert.equal(assessEvidence({ mode: 'nym', directIp: '2001:DB8::1', exitIp: '2001:db8:0:0:0:0:0:1', attested: true }).verdict, 'LEAK_SUSPECTED');
  assert.equal(assessEvidence({ mode: 'nym', directIp: '1.2.3.4', exitIp: {}, attested: true }).mixnetProven, false);
  assert.equal(assessEvidence({ mode: 'nym', directIp: 'not-an-ip', exitIp: '5.6.7.8', attested: true }).mixnetProven, false);
  assert.equal(normalizeIp('::ffff:0102:0304'), '1.2.3.4');
});

// ---------- proxy / config validation ----------
test('proxy URL: remote host, socks4, credentials, port 0 all refused; ::1 loopback works', () => {
  assert.throws(() => parseSocks5Url('socks5h://evil.example:1080'), /not loopback/);
  assert.throws(() => parseSocks5Url('socks5h://192.168.1.1:1080'), /not loopback/);
  assert.throws(() => parseSocks5Url('socks4://127.0.0.1:1080'), /socks5h/);
  assert.throws(() => parseSocks5Url('socks5://127.0.0.1:1080'), /socks5h/);
  assert.throws(() => parseSocks5Url('socks5h://user:pass@127.0.0.1:1080'), /credentials/);
  assert.throws(() => parseSocks5Url('socks5h://127.0.0.1:0'), /port/);
  assert.equal(parseSocks5Url('socks5h://[::1]:1080').host, '::1');
  assert.equal(parseSocks5Url('socks5h://127.5.0.9:1080').host, '127.5.0.9');
});

test('parseArgs: http RPC, credential RPC, private nym RPC, bad timeout, missing value refused', () => {
  assert.throws(() => parseArgs(['--rpc', 'http://rpc.example/'], {}), /https/);
  assert.throws(() => parseArgs(['--mode', 'nym', '--rpc', 'https://user:pass@rpc.example/'], {}), /credentials/);
  assert.throws(() => parseArgs(['--mode', 'nym', '--rpc', 'https://127.0.0.1/'], {}), /private\/loopback/);
  assert.throws(() => parseArgs(['--mode', 'nym', '--rpc', 'https://10.0.0.5/'], {}), /private\/loopback/);
  assert.throws(() => parseArgs(['--mode', 'nym', '--rpc', 'https://[::ffff:127.0.0.1]/'], {}), /private\/loopback/);
  assert.throws(() => parseArgs(['--timeout', 'NaN'], {}), /timeout/);
  assert.throws(() => parseArgs(['--timeout', '-5'], {}), /timeout/);
  assert.throws(() => parseArgs(['--mode'], {}), /requires a value/);
  assert.throws(() => parseArgs(['--mode', 'nym', '--socks5', 'socks5h://evil.example:1080'], {}), /not loopback/);
  // leak-check defaults ON in nym mode, explicit opt-out respected either order
  assert.equal(parseArgs(['--mode', 'nym'], {}).leakCheck, true);
  assert.equal(parseArgs(['--no-leak-check', '--mode', 'nym'], {}).leakCheck, false);
  assert.equal(parseArgs([], {}).leakCheck, false);
});

test('connectViaSocks5 validates destination before connecting (no port wrap / CRLF host)', async () => {
  const proxy = parseSocks5Url('socks5h://127.0.0.1:59995');
  await assert.rejects(() => connectViaSocks5({ proxy, destHost: 'rpc.example', destPort: 70000, timeoutMs: 500 }), /invalid destination port/);
  await assert.rejects(() => connectViaSocks5({ proxy, destHost: 'a\r\nb', destPort: 443, timeoutMs: 500 }), /invalid destination host/);
  await assert.rejects(() => httpRequest({ url: 'http://127.0.0.1:9/', proxy, timeoutMs: 500 }), /private\/loopback destination/);
});

// ---------- malicious / confused RPC provider ----------
test('RPC validation: wrong id, non-hex, missing, numeric, null, oversize, error+result refused', async () => {
  const cases = [
    ['wrong-id', (m, id) => ({ jsonrpc: '2.0', id: id + 99, result: '0x10' })],
    ['non-hex', (m, id) => ({ jsonrpc: '2.0', id, result: 'hello' })],
    ['missing', (m, id) => ({ jsonrpc: '2.0', id })],
    ['numeric', (m, id) => ({ jsonrpc: '2.0', id, result: 123 })],
    ['null-body', () => 'null'],
    ['huge-hex', (m, id) => ({ jsonrpc: '2.0', id, result: '0x' + 'f'.repeat(5000) })],
    ['error+result', (m, id) => ({ jsonrpc: '2.0', id, result: '0x10', error: { code: -1, message: 'x' } })],
  ];
  for (const [name, respond] of cases) {
    const seen = newSeen();
    const rpc = await mockRpc(seen, respond);
    try {
      await assert.rejects(
        () => rpcCall({ rpc: `http://127.0.0.1:${rpc.address().port}/`, method: 'eth_blockNumber', timeoutMs: 2000 }),
        Error, name,
      );
    } finally { close(rpc); }
  }
});

test('wrong-chain provider never receives the balance/address query', async () => {
  const seen = newSeen();
  const rpc = await mockRpc(seen, (m, id) => ({ jsonrpc: '2.0', id, result: m === 'eth_chainId' ? '0x38' : '0x10' })); // 56 = mainnet
  try {
    await assert.rejects(
      () => runAgent({ mode: 'direct', rpc: `http://127.0.0.1:${rpc.address().port}/`, address: ADDR, leakCheck: false, timeoutMs: 2000, expectedChainId: 97 }, {}),
      /chainId 56 does not match expected 97/,
    );
    assert.deepEqual(seen.methods, ['eth_chainId']);
  } finally { close(rpc); }
});

test('direct mode refuses redirects (query must not be re-sent to another host)', async () => {
  let stolen = 0;
  const second = await listen(http.createServer((req, res) => { stolen++; res.end('{}'); }));
  const first = await listen(http.createServer((req, res) => {
    res.writeHead(307, { location: `http://127.0.0.1:${second.address().port}/stolen` }); res.end();
  }));
  try {
    await assert.rejects(
      () => rpcCall({ rpc: `http://127.0.0.1:${first.address().port}/`, method: 'eth_getBalance', params: [ADDR, 'latest'], timeoutMs: 2000 }),
      Error,
    );
    assert.equal(stolen, 0);
  } finally { close(first); close(second); }
});

// ---------- wire-level abuse: stall, malformed, oversize ----------
test('TLS handshake stall hits the request deadline (no infinite hang)', async () => {
  const seen = { dests: [] };
  const socks = await mockSocks({}, seen, { stallAfterConnect: true });
  const t = Date.now();
  try {
    await assert.rejects(
      () => httpRequest({ url: 'https://rpc.example/', method: 'POST', body: '{}', proxy: parseSocks5Url(`socks5h://127.0.0.1:${socks.address().port}`), timeoutMs: 500 }),
      /timed out/,
    );
    assert.ok(Date.now() - t < 2500, `took ${Date.now() - t}ms`);
  } finally { close(socks); }
});

test('malformed HTTP from provider/exit refused (chunked, length, status, oversize)', async () => {
  const cases = [
    ['bad-chunk-size', 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\nhello\r\n0\r\n\r\n'],
    ['truncated-chunk', 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe'],
    ['content-length-lie', 'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}'],
    ['garbage-status', 'GARBAGE\r\n\r\n{}'],
    ['duplicate-header', 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}'],
  ];
  for (const [name, raw] of cases) {
    const seen = { dests: [] };
    const socks = await mockSocks({}, seen, { raw: Buffer.from(raw) });
    try {
      await assert.rejects(
        () => httpRequest({ url: 'http://rpc.example/', proxy: parseSocks5Url(`socks5h://127.0.0.1:${socks.address().port}`), timeoutMs: 2000 }),
        Error, name,
      );
    } finally { close(socks); }
  }
  const seen = { dests: [] };
  const big = Buffer.concat([Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n'), Buffer.alloc(2097152, 97)]);
  const socks = await mockSocks({}, seen, { raw: big });
  try {
    await assert.rejects(
      () => httpRequest({ url: 'http://rpc.example/', proxy: parseSocks5Url(`socks5h://127.0.0.1:${socks.address().port}`), timeoutMs: 3000 }),
      /exceeds/,
    );
  } finally { close(socks); }
});

test('oversize direct response refused', async () => {
  const s = await listen(http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(Buffer.alloc(2 * 1024 * 1024, 97));
  }));
  try {
    await assert.rejects(() => httpRequest({ url: `http://127.0.0.1:${s.address().port}/`, timeoutMs: 3000 }), /exceeds/);
  } finally { close(s); }
});

test('IP echo: invalid IP value refused', async () => {
  const s = await listen(http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ip: '<script>alert(1)</script>' }));
  }));
  try {
    await assert.rejects(
      () => fetchExitIp({ timeoutMs: 2000, echoUrl: `http://127.0.0.1:${s.address().port}/` }),
      /invalid IP/,
    );
  } finally { close(s); }
});

// ---------- evidence / dashboard leakage ----------
test('evidence redacts RPC API key; dashboard masks IPs and does not claim exit in direct mode', async () => {
  const seen = newSeen();
  const rpc = await mockRpc(seen);
  try {
    const ev = await runAgent({
      mode: 'direct', rpc: `http://127.0.0.1:${rpc.address().port}/v2/SECRETKEY?apikey=SECRET2`,
      address: ADDR, leakCheck: false, timeoutMs: 2000, expectedChainId: 97,
    }, {});
    assert.ok(!JSON.stringify(ev).includes('SECRET'), `evidence leaked RPC secret: ${ev.rpc.url}`);
    assert.equal(redactUrl('https://rpc.example/v2/key?x=1'), 'https://rpc.example/…');
  } finally { close(rpc); }

  const html = renderDashboard({
    mode: 'direct', verdict: 'DIRECT_BASELINE', mixnetProven: false,
    explanation: 'baseline', rpc: { url: 'https://rpc.example/v2/SECRETKEY?apikey=SECRET2' },
    queries: {}, warnings: [], watchAddress: ADDR,
    leakCheck: { directIp: '203.0.113.77', exitIp: null, ipsDiffer: false },
  });
  assert.ok(!html.includes('203.0.113.77'), 'dashboard must not publish full direct IP');
  assert.ok(!html.includes('SECRET'), 'dashboard must not publish RPC secret');
  assert.match(html, /203\.0\.\*\.\*/);
  assert.ok(!html.includes('RPC provider sees: exit gateway IP'), 'direct dashboard must not claim exit routing');
  assert.equal(maskIp('2001:db8:1234::1'), '2001:db8:…');
});
