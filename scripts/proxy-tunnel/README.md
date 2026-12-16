# Proxy-tunnel workaround (build VM only — not needed on a normal network)

The build VM has proxy-only egress: direct TCP is intercepted and the
nym client's entry-gateway websocket (`ws://<gateway>:9000`) cannot
connect directly. The VM's authorised egress proxy, however, accepts
HTTP `CONNECT` to the gateway on port 9000. This folder tunnels just
that one connection through the proxy so the official client can run
unmodified:

- `redirect9000.c` — LD_PRELOAD shim: intercepts `connect()` to a
  non-loopback `:9000`, redirects it to `127.0.0.1:19000`, and prepends
  a `TARGET ip:9000` line (handles Tokio's non-blocking connect).
- `forwarder.py` — loopback-only forwarder: reads the TARGET line
  (port 9000 only — it refuses to be a general open proxy), opens
  `CONNECT` via the proxy from the `https_proxy` env (credentials are
  read from env, never logged), then relays bytes.

Build & use:

```bash
gcc -shared -fPIC -o /tmp/redirect9000.so scripts/proxy-tunnel/redirect9000.c -ldl
python3 scripts/proxy-tunnel/forwarder.py &
LD_PRELOAD=/tmp/redirect9000.so scripts/run-nym-client.sh
```

Honesty note: this makes the egress proxy see *that* we connect to a
Nym entry gateway (exactly what an ISP sees on a normal network). It
does not weaken the mixnet leg: entry → 3 mix layers → exit Network
Requester → RPC, and the RPC provider still sees only the exit IP.
The measured "direct IP" on such a VM is the egress proxy's IP.
