// Round-2 adversarial audit tests (2026-12-16). Each case was first
// reproduced against the round-1 code; see AUDIT.md "Putaran dua".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseArgs, rpcWarnings } from '../src/agent.mjs';
import { parseSocks5Url, isPrivateOrLoopbackHost } from '../src/socks5.mjs';

test('round2: CGNAT / documentation / NAT64-embedded / trailing-dot loopback refused in nym mode', () => {
  for (const host of ['100.64.0.1', '100.127.255.254', '192.0.2.1', '198.51.100.1', '203.0.113.1',
    '[64:ff9b::a00:1]', '[64:ff9b::7f00:1]', '[2002:7f00:1::]', '[2001:db8::1]', '[100::1]', 'localhost.']) {
    assert.throws(() => parseArgs(['--mode', 'nym', '--rpc', `https://${host}/`], {}), /private\/loopback/, host);
  }
  // NAT64/6to4 wrapping a PUBLIC address stays allowed.
  assert.equal(isPrivateOrLoopbackHost('64:ff9b::808:808'), false); // 8.8.8.8
  assert.equal(isPrivateOrLoopbackHost('100.63.255.255'), false); // just below CGNAT
  assert.equal(isPrivateOrLoopbackHost('100.128.0.1'), false); // just above CGNAT
});

test('round2: proxy hostname never reaches DNS (localhost pinned, *.localhost refused)', () => {
  assert.equal(parseSocks5Url('socks5h://localhost:1080').host, '127.0.0.1');
  assert.equal(parseSocks5Url('socks5h://localhost.:1080').host, '127.0.0.1');
  assert.throws(() => parseSocks5Url('socks5h://evil.localhost:1080'), /127\.0\.0\.1/);
});

test('round2: env egress proxy is disclosed in warnings (direct IP may be the proxy)', () => {
  const args = parseArgs(['--mode', 'nym'], {});
  assert.equal(rpcWarnings(args, {}).length, 0);
  const w = rpcWarnings(args, { HTTPS_PROXY: 'http://proxy.invalid:3128' });
  assert.equal(w.length, 1);
  assert.match(w[0], /direct IP is that proxy/);
});
