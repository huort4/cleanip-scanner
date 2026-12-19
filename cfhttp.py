#!/usr/bin/env python3
"""
cfhttp.py — fast, exact HTTP+TLS probe with full response-body read.

v2 bug fixed: probes hit /cdn-cgi/trace on the edge IP with Host=cloudflare.com,
which returns a ~200 byte trace. Treating that as "throughput" produced the fake
6.3 Mbps number. Now each probe can stream a real payload from
speed.cloudflare.com (the documented speed endpoint) through any edge IP, and
the scanner measures actual bytes/sec.
"""
import socket, ssl, time

def _ctx():
    c = ssl.create_default_context()
    c.check_hostname = True
    c.verify_mode = ssl.CERT_REQUIRED
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    return c

def fetch(ip, port, host, path, timeout=10, expect_min=0):
    """GET https://host/path via edge ip:port. Returns dict or {'ok':False,'err'}"""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    ss = None
    try:
        t0 = time.perf_counter()
        raw.connect((ip, port))
        t_conn = (time.perf_counter() - t0) * 1000
        ss = _ctx().wrap_socket(raw, server_hostname=host)
        t_tls = (time.perf_counter() - t0) * 1000
        ver = ss.version()
        ss.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: CleanIPScanner/3\r\n"
                    "Accept: */*\r\nConnection: close\r\n\r\n" % (path, host)).encode())
        head = b""
        ttfb = None
        while b"\r\n\r\n" not in head:
            c = ss.recv(4096)
            if not c:
                break
            head += c
            if ttfb is None:
                ttfb = (time.perf_counter() - t0) * 1000
        h, _, rest = head.partition(b"\r\n\r\n")
        lines = h.decode(errors="ignore").split("\r\n")
        code = 0
        try: code = int(lines[0].split(" ")[1])
        except Exception: pass
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        body = rest
        te = hdrs.get("transfer-encoding", "").lower()
        cl = int(hdrs.get("content-length", -1) or -1)
        target = int(hdrs["cleanip-bytes"]) if "cleanip-bytes" in hdrs else None
        t_first = time.perf_counter()
        content = 0
        first_body = None
        if target:
            # server length known via header we inject below (not used by CF)
            pass
        if cl >= 0 and cl < 200000:
            while len(body) < cl:
                c = ss.recv(65536)
                if not c: break
                body += c
            content = len(body)
        elif cl >= 200000:
            content = len(body)
            t_mark = time.perf_counter()
            while True:
                c = ss.recv(1 << 16)
                if not c: break
                if first_body is None: first_body = time.perf_counter()
                content += len(c)
            if first_body: t_first = first_body
        else:
            # chunked
            content = len(body)
            if first_body is None: first_body = t_first
            while True:
                c = ss.recv(1 << 16)
                if not c: break
                if first_body is None or first_body == t_first: first_body = time.perf_counter()
                content += len(c)
            if first_body: t_first = first_body
        t_end = time.perf_counter()
        ss.close()
        dt_body = max(t_end - t_first, 0.001)
        mbps = (content * 8 / dt_body) / 1e6 if content > 0 else 0.0
        return {"ok": code == 200, "status": code, "conn_ms": round(t_conn, 1),
                "tls_ms": round(t_tls, 1), "tls_ver": ver,
                "ttfb_ms": round(ttfb or t_tls, 1), "total_ms": round((t_end - t0) * 1000, 1),
                "bytes": content, "mbps": round(mbps, 2), "body": body if cl < 2000 else b"",
                "headers": hdrs}
    except Exception as e:
        return {"ok": False, "err": str(e)[:90]}
    finally:
        try: raw.close()
        except Exception: pass

def trace(ip, port, host, timeout=6):
    r = fetch(ip, port, host, "/cdn-cgi/trace", timeout=timeout)
    if r.get("ok"):
        meta = {}
        for line in r["body"].decode(errors="ignore").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k] = v
        r["meta"] = meta
        r["colo"] = meta.get("colo", "")
        r["sni_sent"] = meta.get("sni", "")
        r["http"] = meta.get("http", "")
    return r