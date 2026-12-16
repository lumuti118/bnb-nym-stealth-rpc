// Minimal SOCKS5 client (RFC 1928, no-auth, CONNECT only) + HTTP/1.1 over it.
// Zero dependencies on purpose: the whole routing path stays auditable.
//
// Privacy-critical choices:
// - The destination is always sent as ATYP=0x03 (domain name), never as a
//   locally-resolved IP. That is the "socks5h" behaviour Nym's docs
//   require, so DNS resolution happens at the exit (Network Requester),
//   not on this machine — no local DNS leak of the RPC hostname.
// - The proxy itself must be on loopback. A remote "proxy" would see this
//   machine's IP plus every destination, which defeats the entire point,
//   and a hostname proxy would add a local DNS lookup of its own.
// - Fail-closed: any proxy/TLS/HTTP failure throws. There is deliberately
//   no code path here that retries a proxied request directly.
import net from 'node:net';
import tls from 'node:tls';

export const MAX_RESPONSE_BYTES = 1024 * 1024; // RPC/echo answers are tiny
// Uniform, generic UA: naming the tool (and version) in every request
// would fingerprint its users into a tiny anonymity set at the provider.
export const GENERIC_USER_AGENT = 'Mozilla/5.0';

const stripBrackets = (h) => (h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h);

/** Canonicalise an IP for comparison, or return null if it is not an IP.
 *  Handles the v4-mapped-v6 form (::ffff:1.2.3.4 === 1.2.3.4) and IPv6
 *  compression/case variants, so string tricks cannot fake "IPs differ". */
export function normalizeIp(raw) {
  if (typeof raw !== 'string') return null;
  const ip = stripBrackets(raw.trim().toLowerCase());
  const kind = net.isIP(ip);
  if (kind === 4) return ip;
  if (kind !== 6) return null;
  let addr = ip;
  const mapped = addr.match(/^(?:::ffff:|0:0:0:0:0:ffff:)(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return mapped[1];
  if (addr.includes('.')) { // other embedded-v4 forms: expand last 32 bits
    const i = addr.lastIndexOf(':');
    const v4 = addr.slice(i + 1).split('.').map(Number);
    if (v4.length !== 4 || v4.some((n) => !(n >= 0 && n <= 255))) return null;
    addr = `${addr.slice(0, i)}:${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const [left, right] = addr.split('::');
  const l = left ? left.split(':') : [];
  const r = right ? right.split(':') : [];
  const groups = addr.includes('::')
    ? [...l, ...Array(8 - l.length - r.length).fill('0'), ...r]
    : l;
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => parseInt(g || '0', 16));
  // v4-mapped in hex form (::ffff:7f00:0001 === 127.0.0.1) — URL parsers
  // normalise the dotted form into this one, so it must not slip past.
  if (nums.slice(0, 5).every((n) => n === 0) && nums[5] === 0xffff) {
    return `${nums[6] >> 8}.${nums[6] & 0xff}.${nums[7] >> 8}.${nums[7] & 0xff}`;
  }
  return nums.map((n) => n.toString(16).padStart(4, '0')).join(':');
}

function ipv4Octets(host) {
  return net.isIP(host) === 4 ? host.split('.').map(Number) : null;
}

export function isLoopbackHost(rawHost) {
  const host = stripBrackets(String(rawHost || '').toLowerCase());
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  const o = ipv4Octets(host);
  if (o) return o[0] === 127;
  const norm = normalizeIp(host);
  return norm === '0000:0000:0000:0000:0000:0000:0000:0001' || norm === '127.0.0.1';
}

/** Loopback / private / link-local / reserved destinations. In nym mode
 *  these would be dialled by the exit gateway (its localhost/LAN, not
 *  ours) — never a legitimate public RPC, so they are refused. */
export function isPrivateOrLoopbackHost(rawHost) {
  // Trailing dot is the same host to a resolver ("localhost." == loopback),
  // so strip it before any check — round-2 audit found it slipped through.
  const host = stripBrackets(String(rawHost || '').toLowerCase()).replace(/\.$/, '');
  if (isLoopbackHost(host) || host.endsWith('.local') || host.endsWith('.internal')) return true;
  const o = ipv4Octets(host);
  if (o) {
    const [a, b, c] = o;
    return a === 0 || a === 10 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) ||
      (a === 100 && b >= 64 && b <= 127) || // 100.64/10 CGNAT shared space
      (a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113) || // TEST-NET-1/2/3 documentation
      a >= 224; // multicast + reserved + broadcast
  }
  const norm = normalizeIp(host);
  if (norm && norm.includes(':')) {
    const g = norm.split(':').map((x) => parseInt(x, 16));
    const first = g[0];
    if (norm === '0000:0000:0000:0000:0000:0000:0000:0000' ||
      (first & 0xffc0) === 0xfe80 || // fe80::/10 link-local
      (first & 0xfe00) === 0xfc00 || // fc00::/7 unique-local
      (first & 0xff00) === 0xff00 || // multicast
      (first === 0x2001 && g[1] === 0x0db8) || // documentation
      (first === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0)) return true; // 100::/64 discard
    // NAT64 (64:ff9b::/96, 64:ff9b:1::/48) and 6to4 (2002::/16) embed an
    // IPv4 address — judge the embedded address, not the wrapper.
    const embedded = (hi, lo) => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
    if (g[0] === 0x0064 && g[1] === 0xff9b) return isPrivateOrLoopbackHost(embedded(g[6], g[7]));
    if (g[0] === 0x2002) return isPrivateOrLoopbackHost(embedded(g[1], g[2]));
    return false;
  }
  if (norm) return isPrivateOrLoopbackHost(norm); // v4-mapped form
  return false;
}

export function parseSocks5Url(raw) {
  if (!raw) throw new Error('NYM_SOCKS5 is not set (expected e.g. socks5h://127.0.0.1:1080)');
  let u;
  try { u = new URL(raw); } catch { throw new Error(`NYM_SOCKS5 is not a valid URL: "${raw}"`); }
  if (u.protocol !== 'socks5h:') {
    throw new Error(`unsupported proxy scheme "${u.protocol}" — expected socks5h:// (remote DNS at the exit; socks4/socks5 labels are refused so the config cannot silently mean something else)`);
  }
  if (u.username || u.password) throw new Error('NYM_SOCKS5 must not contain credentials (the local nym-socks5-client is no-auth; credentials would be silently ignored)');
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash) throw new Error('NYM_SOCKS5 must be just socks5h://host:port (no path/query/fragment)');
  let host = stripBrackets(u.hostname.toLowerCase()).replace(/\.$/, '');
  if (!host) throw new Error('NYM_SOCKS5 must name a loopback host, e.g. socks5h://127.0.0.1:1080');
  // Never hand a hostname to the resolver for the proxy itself: a wildcard
  // DNS answer for "*.localhost" could point the "local" proxy off-box.
  // Exact "localhost" is pinned to 127.0.0.1 without any lookup.
  if (host === 'localhost') host = '127.0.0.1';
  else if (host.endsWith('.localhost')) {
    throw new Error(`NYM_SOCKS5 host "${host}" refused: use 127.0.0.1 (a "*.localhost" name would be resolved by DNS and could point off-box)`);
  }
  if (!isLoopbackHost(host)) {
    throw new Error(`NYM_SOCKS5 host "${host}" is not loopback — refusing: a remote proxy would see this machine's IP and every destination, defeating the mixnet. Run nym-socks5-client locally.`);
  }
  const port = u.port ? Number(u.port) : 1080;
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`NYM_SOCKS5 port must be 1-65535, got "${u.port}"`);
  return { scheme: 'socks5h', host, port, remoteDns: true };
}

function checkTimeout(timeoutMs) {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 300000) {
    throw new Error(`timeoutMs must be a positive number <= 300000, got ${timeoutMs}`);
  }
}

// Buffered exact-length reader for the handshake. (socket.unshift() of
// surplus bytes deadlocks here: the next readExact never sees a 'data'
// event for already-buffered bytes, so surplus is kept in this buffer.)
class HandshakeReader {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.waiters = [];
    this.dead = null;
    this.onData = (chunk) => { this.buf = Buffer.concat([this.buf, chunk]); this.pump(); };
    this.onErr = (e) => this.fail(e);
    this.onClose = () => this.fail(new Error('SOCKS5 proxy closed the connection during handshake'));
    socket.on('data', this.onData);
    socket.on('error', this.onErr);
    socket.on('close', this.onClose);
  }
  fail(e) {
    if (!this.dead) this.dead = e;
    for (const w of this.waiters.splice(0)) { clearTimeout(w.timer); w.reject(this.dead); }
  }
  pump() {
    while (this.waiters.length && this.buf.length >= this.waiters[0].n) {
      const w = this.waiters.shift();
      const out = this.buf.subarray(0, w.n);
      this.buf = this.buf.subarray(w.n);
      clearTimeout(w.timer);
      w.resolve(out);
    }
  }
  read(n, timeoutMs) {
    if (this.dead) return Promise.reject(this.dead);
    return new Promise((resolve, reject) => {
      const w = { n, resolve, reject, timer: null };
      w.timer = setTimeout(() => {
        // Remove the waiter: leaving it queued would let a late reply be
        // consumed by a dead read and misalign every following read.
        this.waiters = this.waiters.filter((x) => x !== w);
        reject(new Error('SOCKS5 handshake timeout'));
      }, Math.max(1, timeoutMs));
      this.waiters.push(w);
      this.pump();
    });
  }
  // Detach and hand any surplus bytes back to the stream for the caller
  // (e.g. the first TLS record arriving in the same TCP segment).
  release() {
    this.socket.off('data', this.onData);
    this.socket.off('error', this.onErr);
    this.socket.off('close', this.onClose);
    if (this.buf.length) this.socket.unshift(this.buf);
    this.buf = Buffer.alloc(0);
  }
}

/**
 * Open a TCP stream to destHost:destPort through a SOCKS5 proxy.
 * destHost is sent as a domain name (remote DNS), never resolved locally.
 * One deadline covers connect + the whole handshake. Throws on any
 * failure — callers must not fall back to a direct connection.
 */
export async function connectViaSocks5({ proxy, destHost, destPort, timeoutMs = 30000 }) {
  checkTimeout(timeoutMs);
  if (!proxy || !isLoopbackHost(proxy.host)) throw new Error('SOCKS5 proxy must be on loopback (see parseSocks5Url)');
  if (String(proxy.host).toLowerCase().endsWith('.localhost')) throw new Error('SOCKS5 proxy host "*.localhost" refused (DNS could point it off-box); use 127.0.0.1');
  const proxyHost = String(proxy.host).toLowerCase().replace(/\.$/, '') === 'localhost' ? '127.0.0.1' : proxy.host;
  if (typeof destHost !== 'string' || !destHost || destHost.length > 255 || /[\s\x00-\x1f\x7f]/.test(destHost)) {
    throw new Error(`invalid destination host "${destHost}"`);
  }
  if (!Number.isInteger(destPort) || destPort < 1 || destPort > 65535) {
    throw new Error(`invalid destination port ${destPort} (must be 1-65535; refusing to wrap it into a different port)`);
  }
  const deadline = Date.now() + timeoutMs;
  const remaining = () => {
    const ms = deadline - Date.now();
    if (ms <= 0) throw new Error(`SOCKS5 connect to ${destHost}:${destPort} timed out after ${timeoutMs}ms`);
    return ms;
  };
  const socket = net.connect({ host: proxyHost, port: proxy.port });
  // Permanent swallow handler: specific phases add their own error
  // handlers, but a late socket error after destroy must never crash
  // the process as an unhandled 'error' event.
  socket.on('error', () => {});
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`connect to SOCKS5 proxy ${proxyHost}:${proxy.port} timed out — is nym-socks5-client running?`)), remaining());
      socket.once('connect', () => { clearTimeout(timer); resolve(); });
      socket.once('error', (e) => { clearTimeout(timer); reject(e); });
    }).catch((e) => {
      throw new Error(`cannot reach SOCKS5 proxy ${proxyHost}:${proxy.port} (${e.code || e.message}). Start nym-socks5-client first (scripts/run-nym-client.sh). No direct fallback was attempted.`);
    });

    const reader = new HandshakeReader(socket);
    try {
      // Greeting: VER=5, 1 method, NO-AUTH (0x00). nym-socks5-client is local-only.
      socket.write(Buffer.from([0x05, 0x01, 0x00]));
      const greet = await reader.read(2, remaining());
      if (greet[0] !== 0x05 || greet[1] !== 0x00) {
        throw new Error(`SOCKS5 greeting rejected (ver=${greet[0]}, method=${greet[1]})`);
      }
      // Request: VER, CMD=CONNECT, RSV, ATYP=domain, len, host, port.
      const hostBuf = Buffer.from(destHost, 'utf8');
      if (hostBuf.length > 255) throw new Error('destination hostname too long for SOCKS5');
      socket.write(Buffer.concat([
        Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
        hostBuf,
        Buffer.from([(destPort >> 8) & 0xff, destPort & 0xff]),
      ]));
      const head = await reader.read(4, remaining());
      if (head[0] !== 0x05) throw new Error('SOCKS5 reply has wrong version');
      if (head[2] !== 0x00) throw new Error('SOCKS5 reply has non-zero RSV byte');
      if (head[1] !== 0x00) {
        const reasons = { 1: 'general failure', 2: 'not allowed by ruleset (exit policy?)', 3: 'network unreachable', 4: 'host unreachable', 5: 'connection refused', 6: 'TTL expired', 7: 'command not supported', 8: 'address type not supported' };
        throw new Error(`SOCKS5 CONNECT to ${destHost}:${destPort} failed: REP=${head[1]} (${reasons[head[1]] || 'unknown'}). If this is the Nym exit, the destination port may be denied by the Nym exit policy — use an HTTPS RPC on port 443. No direct fallback was attempted.`);
      }
      const atyp = head[3];
      let addrLen;
      if (atyp === 0x01) addrLen = 4;
      else if (atyp === 0x04) addrLen = 16;
      else if (atyp === 0x03) addrLen = (await reader.read(1, remaining()))[0];
      else throw new Error(`SOCKS5 reply bad ATYP ${atyp}`);
      await reader.read(addrLen + 2, remaining()); // bound addr + port, discarded
      reader.release();
    } catch (e) {
      reader.release();
      throw e;
    }
  } catch (e) {
    socket.destroy();
    throw e;
  }
  return socket;
}

function parseHttpResponse(raw) {
  const sep = raw.indexOf('\r\n\r\n');
  if (sep === -1) throw new Error('malformed HTTP response (no header terminator)');
  const head = raw.subarray(0, sep).toString('latin1');
  let body = raw.subarray(sep + 4);
  const [statusLine, ...headerLines] = head.split('\r\n');
  const m = statusLine.match(/^HTTP\/1\.[01] (\d{3})(?: |$)/);
  if (!m) throw new Error(`malformed HTTP status line: "${statusLine.slice(0, 80)}"`);
  const status = Number(m[1]);
  const headers = {};
  for (const line of headerLines) {
    const i = line.indexOf(':');
    if (i <= 0) throw new Error(`malformed HTTP header line: "${line.slice(0, 80)}"`);
    const name = line.slice(0, i).trim().toLowerCase();
    if (name in headers) throw new Error(`duplicate HTTP header "${name}" (refusing ambiguous response)`);
    headers[name] = line.slice(i + 1).trim();
  }
  const chunked = (headers['transfer-encoding'] || '').toLowerCase().includes('chunked');
  if (chunked && headers['content-length'] !== undefined) {
    throw new Error('HTTP response has both chunked encoding and Content-Length (refusing ambiguous response)');
  }
  if (chunked) {
    const chunks = [];
    let rest = body;
    for (;;) {
      const eol = rest.indexOf('\r\n');
      if (eol === -1) throw new Error('truncated chunked HTTP response (no chunk size)');
      const sizeText = rest.subarray(0, eol).toString('latin1').split(';')[0].trim();
      if (!/^[0-9a-fA-F]+$/.test(sizeText)) throw new Error(`malformed chunk size "${sizeText.slice(0, 20)}"`);
      const size = parseInt(sizeText, 16);
      rest = rest.subarray(eol + 2);
      if (size === 0) {
        // Optional trailers end with an empty line; anything else is junk.
        if (rest.length && !rest.toString('latin1').startsWith('\r\n') && !rest.includes('\r\n\r\n')) {
          throw new Error('malformed chunked HTTP response trailer');
        }
        break;
      }
      if (rest.length < size + 2) throw new Error('truncated chunked HTTP response (chunk body incomplete)');
      if (rest[size] !== 0x0d || rest[size + 1] !== 0x0a) throw new Error('malformed chunked HTTP response (missing CRLF after chunk)');
      chunks.push(rest.subarray(0, size));
      rest = rest.subarray(size + 2);
    }
    body = Buffer.concat(chunks);
  } else if (headers['content-length'] !== undefined) {
    if (!/^\d+$/.test(headers['content-length'])) throw new Error('malformed Content-Length header');
    const len = Number(headers['content-length']);
    if (body.length !== len) throw new Error(`HTTP body length ${body.length} does not match Content-Length ${len} (truncated or padded response)`);
  }
  if (body.length > MAX_RESPONSE_BYTES) throw new Error(`HTTP response body exceeds ${MAX_RESPONSE_BYTES} bytes`);
  return { status, headers, body: body.toString('utf8') };
}

async function readDirectBody(res) {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new Error(`HTTP response body exceeds ${MAX_RESPONSE_BYTES} bytes`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString('utf8');
}

/**
 * One HTTP(S) request, either direct or through the SOCKS5 proxy.
 * Headers are deliberately minimal and generic: no wallet address, no
 * tool-identifying User-Agent, no cookies — the RPC provider should
 * learn as little as possible beyond the query itself. Redirects are
 * refused in both modes: following one could re-send the query (with
 * the watched address) to a different host, or downgrade HTTPS to HTTP.
 * One deadline covers connect + handshake + TLS + response.
 */
export async function httpRequest({ url, method = 'GET', body = null, proxy = null, timeoutMs = 60000 }) {
  checkTimeout(timeoutMs);
  const u = new URL(url);
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error(`unsupported URL scheme "${u.protocol}"`);
  if (u.username || u.password) throw new Error('URL must not contain credentials (they would be handled differently direct vs proxied, and could leak into evidence)');
  const isTls = u.protocol === 'https:';
  const port = Number(u.port || (isTls ? 443 : 80));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`invalid destination port "${u.port}"`);
  const hostname = stripBrackets(u.hostname.toLowerCase());
  if (proxy && isPrivateOrLoopbackHost(hostname)) {
    throw new Error(`refusing to route to private/loopback destination "${hostname}" through the proxy (the exit gateway would dial its own localhost/LAN)`);
  }
  const started = Date.now();
  const deadline = started + timeoutMs;
  const remaining = () => Math.max(1, deadline - Date.now());

  if (!proxy) {
    // Direct mode uses the platform fetch. Note: Node's fetch does not
    // honour HTTP_PROXY-style env vars by default, so "direct" really is
    // this machine's egress (whatever NAT/proxy the network imposes).
    const res = await fetch(url, {
      method,
      headers: { 'User-Agent': GENERIC_USER_AGENT, Accept: 'application/json', ...(body != null ? { 'Content-Type': 'application/json' } : {}) },
      body: body ?? undefined,
      redirect: 'error',
      signal: AbortSignal.timeout(remaining()),
    });
    return { status: res.status, headers: Object.fromEntries(res.headers), body: await readDirectBody(res), latencyMs: Date.now() - started };
  }

  let socket = await connectViaSocks5({ proxy, destHost: hostname, destPort: port, timeoutMs: remaining() });
  try {
    if (isTls) {
      // TLS is end-to-end to the RPC provider, *inside* the mixnet tunnel:
      // the exit gateway sees only ciphertext + destination host:port.
      // Certificate verification stays on, with SNI = destination host
      // (omitted for IP literals, where the cert is checked against the IP).
      const rawSocket = socket;
      socket = tls.connect({
        socket: rawSocket,
        servername: net.isIP(hostname) ? undefined : hostname,
        // With an IP literal and no SNI, Node would check the cert against
        // "localhost" and always fail; check it against the IP instead.
        ...(net.isIP(hostname)
          ? { checkServerIdentity: (_host, cert) => tls.checkServerIdentity(hostname, cert) }
          : {}),
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        ALPNProtocols: ['http/1.1'],
      });
      socket.on('error', () => {}); // see connectViaSocks5: no unhandled late errors
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          socket.destroy();
          reject(new Error(`TLS handshake with ${hostname} timed out after ${timeoutMs}ms (deadline covers the whole request)`));
        }, remaining());
        socket.once('secureConnect', () => { clearTimeout(timer); resolve(); });
        socket.once('error', (e) => { clearTimeout(timer); reject(e); });
      });
    }

    const payload = body == null ? null : Buffer.from(body, 'utf8');
    const lines = [
      `${method} ${u.pathname}${u.search} HTTP/1.1`,
      `Host: ${u.host}`,
      `User-Agent: ${GENERIC_USER_AGENT}`,
      'Accept: application/json',
      ...(payload ? ['Content-Type: application/json', `Content-Length: ${payload.length}`] : []),
      'Connection: close',
      '',
      '',
    ];
    const raw = await new Promise((resolve, reject) => {
      const chunks = [];
      let total = 0;
      const timer = setTimeout(() => { socket.destroy(); reject(new Error(`HTTP request to ${hostname} timed out after ${timeoutMs}ms`)); }, remaining());
      socket.on('data', (c) => {
        total += c.length;
        if (total > MAX_RESPONSE_BYTES + 65536) { // body cap + header slack
          clearTimeout(timer);
          socket.destroy();
          reject(new Error(`HTTP response exceeds ${MAX_RESPONSE_BYTES} bytes (refusing unbounded body from provider/exit)`));
          return;
        }
        chunks.push(c);
      });
      socket.on('end', () => { clearTimeout(timer); resolve(Buffer.concat(chunks)); });
      socket.on('error', (e) => { clearTimeout(timer); reject(e); });
      socket.write(lines.join('\r\n'));
      if (payload) socket.write(payload);
    });
    const res = parseHttpResponse(raw);
    return { ...res, latencyMs: Date.now() - started };
  } catch (e) {
    socket.destroy();
    throw e;
  }
}
