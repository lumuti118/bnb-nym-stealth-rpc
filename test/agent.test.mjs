import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { parseArgs, rpcWarnings, hexToDecimal, weiToBnb, assessEvidence, rpcCall } from '../src/agent.mjs';
import { parseSocks5Url, connectViaSocks5 } from '../src/socks5.mjs';
import { renderDashboard, esc } from '../src/dashboard.mjs';

// --- config / validation ---
test('parseArgs defaults to direct BNB testnet HTTPS RPC', () => {
  const a = parseArgs([], {});
  assert.equal(a.mode, 'direct');
  assert.match(a.rpc, /^https:\/\//);
});
test('nym mode rejects plain-http RPC (exit would see queries)', () => {
  assert.throws(() => parseArgs(['--mode', 'nym', '--rpc', 'http://example.com'], {}), /https/);
});
test('rejects bad address and bad mode', () => {
  assert.throws(() => parseArgs(['--address', '0x123'], {}), /address/);
  assert.throws(() => parseArgs(['--mode', 'tor'], {}), /mode/);
});
test('warns on non-443 RPC port in nym mode (exit policy)', () => {
  const a = parseArgs(['--mode', 'nym', '--rpc', 'https://data-seed-prebsc-1-s1.bnbchain.org:8545/'], {});
  assert.equal(rpcWarnings(a, {}).length, 1);
  assert.match(rpcWarnings(a, {})[0], /exit policy/);
  assert.equal(rpcWarnings(parseArgs(['--mode', 'nym'], {}), {}).length, 0);
});
test('parseSocks5Url enforces socks scheme + remote DNS', () => {
  assert.deepEqual(parseSocks5Url('socks5h://127.0.0.1:1080'), { scheme: 'socks5h', host: '127.0.0.1', port: 1080, remoteDns: true });
  assert.throws(() => parseSocks5Url('http://127.0.0.1:8080'), /scheme/);
  assert.throws(() => parseSocks5Url(''), /NYM_SOCKS5/);
});

// --- value conversion ---
test('hex / wei conversion', () => {
  assert.equal(hexToDecimal('0x8dd58b2'), '148723890');
  assert.equal(weiToBnb('0x0'), '0');
  assert.equal(weiToBnb('0xde0b6b3a7640000'), '1');
  assert.equal(weiToBnb('0x6f05b59d3b20000'), '0.5');
});

// --- honest verdict logic ---
test('verdict never overclaims', () => {
  assert.equal(assessEvidence({ mode: 'direct', directIp: '1.2.3.4', exitIp: null, attested: false }).verdict, 'DIRECT_BASELINE');
  assert.equal(assessEvidence({ mode: 'nym', directIp: '1.2.3.4', exitIp: null, attested: true }).mixnetProven, false);
  assert.equal(assessEvidence({ mode: 'nym', directIp: '1.2.3.4', exitIp: '1.2.3.4', attested: true }).verdict, 'LEAK_SUSPECTED');
  assert.equal(assessEvidence({ mode: 'nym', directIp: '1.2.3.4', exitIp: '5.6.7.8', attested: false }).verdict, 'ROUTED_VIA_SOCKS5_UNATTESTED');
  const ok = assessEvidence({ mode: 'nym', directIp: '1.2.3.4', exitIp: '5.6.7.8', attested: true });
  assert.equal(ok.verdict, 'MIXNET_ROUTING_EVIDENCED');
  assert.equal(ok.mixnetProven, true);
});

// --- mock SOCKS5 + mock RPC: proves wire behaviour without the mixnet ---
function startMockRpc() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const { method, id } = JSON.parse(body);
        const result = method === 'eth_blockNumber' ? '0x8dd58b2' : method === 'eth_chainId' ? '0x61' : '0xde0b6b3a7640000';
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

// Records exactly what the client sends, then forwards to the mock RPC.
function startMockSocks5(targetPort, seen) {
  return new Promise((resolve) => {
    const server = net.createServer((client) => {
      let stage = 0;
      let buf = Buffer.alloc(0);
      client.on('data', (chunk) => {
        if (stage === 2) return; // piping handles the rest
        buf = Buffer.concat([buf, chunk]);
        if (stage === 0 && buf.length >= 3) {
          seen.greeting = [...buf.subarray(0, 3)];
          buf = buf.subarray(3);
          client.write(Buffer.from([0x05, 0x00]));
          stage = 1;
        }
        if (stage === 1 && buf.length >= 5) {
          const atyp = buf[3];
          const len = buf[4];
          if (buf.length < 5 + len + 2) return;
          seen.atyp = atyp;
          seen.destHost = buf.subarray(5, 5 + len).toString();
          seen.destPort = buf.readUInt16BE(5 + len);
          const rest = buf.subarray(5 + len + 2);
          stage = 2;
          const upstream = net.connect(targetPort, '127.0.0.1', () => {
            client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            if (rest.length) upstream.write(rest);
            client.pipe(upstream);
            upstream.pipe(client);
          });
        }
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

test('RPC over SOCKS5 sends hostname (ATYP=domain), never a local DNS lookup', async () => {
  const rpc = await startMockRpc();
  const seen = {};
  const socks = await startMockSocks5(rpc.address().port, seen);
  try {
    const proxy = parseSocks5Url(`socks5h://127.0.0.1:${socks.address().port}`);
    // Deliberately unresolvable locally: only works if hostname is handed to proxy.
    const { result } = await rpcCall({ rpc: 'http://rpc.invalid.test/', method: 'eth_blockNumber', proxy, timeoutMs: 5000 }).catch((e) => { throw e; });
    assert.equal(result, '0x8dd58b2');
    assert.deepEqual(seen.greeting, [0x05, 0x01, 0x00]);
    assert.equal(seen.atyp, 0x03, 'ATYP must be domain (remote DNS / socks5h)');
    assert.equal(seen.destHost, 'rpc.invalid.test');
    assert.equal(seen.destPort, 80);
  } finally {
    rpc.close(); socks.close();
  }
});

test('read-only guard refuses transaction methods', async () => {
  await assert.rejects(() => rpcCall({ rpc: 'http://127.0.0.1:1/', method: 'eth_sendRawTransaction', timeoutMs: 1000 }), /read-only/);
});

test('connectViaSocks5 fails clearly when no client is listening', async () => {
  await assert.rejects(
    () => connectViaSocks5({ proxy: parseSocks5Url('socks5h://127.0.0.1:59999'), destHost: 'example.com', destPort: 443, timeoutMs: 2000 }),
    /nym-socks5-client/,
  );
});

// --- dashboard ---
test('dashboard escapes evidence and shows verdict', () => {
  const html = renderDashboard({ mode: 'direct', verdict: 'DIRECT_BASELINE', mixnetProven: false, explanation: '<script>x</script>', rpc: { url: 'https://example.com' }, queries: {}, warnings: [] });
  assert.match(html, /DIRECT_BASELINE/);
  assert.doesNotMatch(html, /<script>x<\/script>/);
  assert.equal(esc('<a>'), '&lt;a&gt;');
});
