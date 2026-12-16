import os, socket, threading, base64
from urllib.parse import urlparse, unquote
proxy = urlparse(os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or "")
assert proxy.hostname and proxy.port, "no egress proxy in env"
def relay(a,b):
    try:
        while True:
            d=a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a,b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
def handle(c):
    try:
        buf=b""
        while b"\n" not in buf:
            chunk=c.recv(4096)
            if not chunk: raise OSError("client closed before TARGET")
            buf+=chunk
            if len(buf)>8192: raise OSError("TARGET header too large")
        line, leftover_client = buf.split(b"\n",1)
        line=line.decode().strip()
        assert line.startswith("TARGET "), line[:40]
        target=line[7:]; host,port=target.rsplit(":",1)
        assert int(port)==9000, "only gateway ws port allowed"
        print(f"tunnel -> {target} (leftover {len(leftover_client)}B)",flush=True)
        up=socket.create_connection((proxy.hostname,proxy.port),timeout=30)
        auth=""
        if proxy.username:
            cred=f"{unquote(proxy.username)}:{unquote(proxy.password or '')}"
            auth="Proxy-Authorization: Basic "+base64.b64encode(cred.encode()).decode()+"\r\n"
        up.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}Proxy-Connection: Keep-Alive\r\n\r\n".encode())
        resp=b""
        while b"\r\n\r\n" not in resp:
            chunk=up.recv(4096)
            if not chunk: raise OSError("proxy closed during CONNECT")
            resp+=chunk
        status=resp.split(b"\r\n",1)[0].decode(errors="replace")
        print(f"proxy CONNECT {target}: {status}",flush=True)
        assert " 200 " in status, status
        leftover_up=resp.split(b"\r\n\r\n",1)[1]
        if leftover_client: up.sendall(leftover_client)
        if leftover_up: c.sendall(leftover_up)
        t=threading.Thread(target=relay,args=(c,up),daemon=True); t.start()
        relay(up,c)
    except Exception as e:
        print(f"tunnel error: {e}",flush=True)
        try: c.close()
        except OSError: pass
srv=socket.socket(); srv.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
srv.bind(("127.0.0.1",19000)); srv.listen(16)
print("forwarder listening 127.0.0.1:19000",flush=True)
while True:
    c,_=srv.accept(); threading.Thread(target=handle,args=(c,),daemon=True).start()
