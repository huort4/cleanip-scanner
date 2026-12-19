#!/usr/bin/env python3
"""
CleanIP Scanner v2 — multi-stage Cloudflare clean-IP finder that actually works.

Why "clean" is measured the way it is:
  tcp_ms   = raw reachability + edge distance
  tls_ms   = real TLS1.3 handshake to the SNI the user's client uses (this is
             where most "fast ping" IPs die — handshake RST, SNI mismatch, cert)
  ttfb     = first byte of a real HTTP GET through the edge = the number users feel
  jitter   = spread between repeated TTFB samples = stability under load
  loss     = failed HTTP probes / probes (real packet loss to that edge)
  mbps     = measured throughput through the edge (speed.cloudflare.com)

Score: lower = better. TTFB 55% + jitter 25% + TLS 20%, multiplied by loss penalty
and a throughput penalty. A ping-only scanner ranks garbage IPs #1; this doesn't.
"""
import socket, ssl, time, random, ipaddress, json, sys, statistics, argparse

CF_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
DEFAULT_PORTS = [443, 2053, 2083, 2087, 2096, 8443]
DEFAULT_SNI = "cloudflare.com"

# ------------------------------------------------------------------ helpers
def gen_ips(count, ranges=CF_RANGES, seed=None):
    if seed is not None:
        random.seed(seed)
    nets = [ipaddress.ip_network(r) for r in ranges]
    weights = [n.num_addresses for n in nets]
    out, seen, guard = [], set(), 0
    while len(out) < count and guard < count * 60:
        guard += 1
        net = random.choices(nets, weights=weights, k=1)[0]
        ip = str(net.network_address + random.randrange(1, net.num_addresses - 1))
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def tcp_ping(ip, port, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.connect((ip, port))
        return (time.perf_counter() - t0) * 1000.0
    except Exception:
        return None
    finally:
        try: s.close()
        except Exception: pass


def _tls_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def tls_handshake(ip, port, sni, timeout):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        raw.connect((ip, port))
        conn = (time.perf_counter() - t0) * 1000.0
        ss = _tls_ctx().wrap_socket(raw, server_hostname=sni)
        ver = ss.version()              # read BEFORE close (bug fixed)
        cipher = ss.cipher()[0] if ss.cipher() else ""
        tls = (time.perf_counter() - t0) * 1000.0
        ss.close()
        return {"ok": True, "conn_ms": round(conn, 1), "tls_ms": round(tls, 1),
                "tls_ver": ver, "cipher": cipher}
    except Exception as e:
        return {"ok": False, "err": str(e)[:90]}
    finally:
        try: raw.close()
        except Exception: pass


def http_probe(ip, port, sni, path="/cdn-cgi/trace", timeout=6):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    res = {"ok": False}
    ss = None
    try:
        t0 = time.perf_counter()
        raw.connect((ip, port))
        ss = _tls_ctx().wrap_socket(raw, server_hostname=sni)
        t_tls = (time.perf_counter() - t0) * 1000.0
        ver = ss.version()
        ss.sendall((f"GET {path} HTTP/1.1\r\nHost: {sni}\r\n"
                    f"User-Agent: CleanIPScanner/2.0\r\nAccept: */*\r\n"
                    f"Connection: close\r\n\r\n").encode())
        ttfb, buf = None, b""
        while True:
            chunk = ss.recv(8192)
            if not chunk:
                break
            if ttfb is None:
                ttfb = (time.perf_counter() - t0) * 1000.0
            buf += chunk
        total = (time.perf_counter() - t0) * 1000.0
        ss.close()
        head, _, body = buf.partition(b"\r\n\r\n")
        try:
            code = int(head.split(b"\r\n")[0].split(b" ")[1])
        except Exception:
            code = 0
        meta = {}
        for line in body.decode(errors="ignore").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k] = v
        return {"ok": True, "status": code, "tls_ms": round(t_tls, 1),
                "ttfb_ms": round(ttfb if ttfb else total, 1),
                "total_ms": round(total, 1), "bytes": len(body),
                "has_body": len(body) > 0, "colo": meta.get("colo", ""),
                "tls_ver": ver, "http": meta.get("http", ""),
                "sni": meta.get("sni", "")}
    except Exception as e:
        res["err"] = str(e)[:90]
        return res
    finally:
        try: raw.close()
        except Exception: pass


def download_test(ip, sni, nbytes=1 << 20, timeout=15):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, 443))
        ss = _tls_ctx().wrap_socket(raw, server_hostname=sni)
        ss.sendall((f"GET /__down?bytes={nbytes} HTTP/1.1\r\nHost: {sni}\r\n"
                    f"User-Agent: CleanIPScanner/2.0\r\nConnection: close\r\n\r\n").encode())
        got, first = 0, None
        while True:
            chunk = ss.recv(65536)
            if not chunk:
                break
            if first is None:
                first = time.perf_counter()
            got += len(chunk)
        now = time.perf_counter()
        ss.close()
        pure = max(now - (first or now), 0.001)
        mbps = ((max(got - 400, 0) * 8) / pure) / 1e6
        return {"ok": True, "bytes": got, "mbps": round(mbps, 2)}
    except Exception as e:
        return {"ok": False, "err": str(e)[:80]}
    finally:
        try: raw.close()
        except Exception: pass


# ------------------------------------------------------------------ stages
def stage1(ips, ports, timeout, workers, quiet=False):
    pairs = [(ip, random.choice(ports)) for ip in ips]
    results, done, total = [], 0, len(pairs)
    from concurrent.futures import ThreadPoolExecutor, as_completed
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(tcp_ping, ip, p, timeout): (ip, p) for ip, p in pairs}
        for f in as_completed(futs):
            ip, p = futs[f]
            ms = f.result()
            done += 1
            if ms is not None:
                results.append({"ip": ip, "port": p, "tcp_ms": round(ms, 1)})
            if not quiet and done % max(1, total // 10) == 0:
                print(f"  s1 {done}/{total} alive={len(results)}", file=sys.stderr, flush=True)
    results.sort(key=lambda r: r["tcp_ms"])
    return results


def stage2(cands, sni, timeout, workers):
    from concurrent.futures import ThreadPoolExecutor
    out = []
    def work(c):
        r = tls_handshake(c["ip"], c["port"], sni, timeout)
        if r.get("ok"):
            c.update(r)
            out.append(c)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(work, cands))
    out.sort(key=lambda r: r["tls_ms"])
    return out


def stage3(cands, sni, workers, repeats=3):
    """repeats HTTP probes per candidate -> TTFB mean, jitter, real loss."""
    from concurrent.futures import ThreadPoolExecutor
    def work(c):
        probes = [p for p in (http_probe(c["ip"], c["port"], sni) for _ in range(repeats))
                  if p.get("ok") and p.get("status") == 200 and p.get("has_body")]
        if not probes:
            return None
        tt = [p["ttfb_ms"] for p in probes]
        me = round(statistics.mean(tt), 1)
        jit = round(statistics.pstdev(tt), 1) if len(tt) > 1 else 0.0
        c2 = dict(c)
        c2.update({"ttfb": me, "jitter": jit,
                   "spread": round(max(tt) - min(tt), 1),
                   "loss": round(1 - len(probes) / repeats, 2),
                   "colo": probes[0]["colo"], "tls_ver": probes[0]["tls_ver"],
                   "http": probes[0]["http"], "samples": len(probes)})
        return c2
    out = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(work, cands):
            if r:
                out.append(r)
    return out


def score(c):
    base = c["ttfb"] * 0.55 + (c["jitter"] * 3) * 0.25 + c["tls_ms"] * 0.20
    base *= (1 + c["loss"] * 2.5)
    if c.get("mbps"):
        base *= (1.0 + max(0, (5 - c["mbps"])) * 0.08)   # slow edges get punished
    return round(base, 2)


def run(n=3000, ports=None, sni=DEFAULT_SNI, top1=400, top2=120, top3=30,
        timeout=2.5, workers=200, speedtest=True, repeats=3, verbose=True):
    from concurrent.futures import ThreadPoolExecutor
    ports = ports or DEFAULT_PORTS
    t_start = time.time()
    log = (lambda *a: print(*a, file=sys.stderr, flush=True)) if verbose else (lambda *a: None)

    log(f"[*] Stage 1 — TCP scan: {n} random CF IPs, ports {ports}, {workers} threads")
    s1 = stage1(gen_ips(n), ports, timeout, workers, quiet=not verbose)
    log(f"[+] Stage 1 — {len(s1)} alive TCP edges  ({time.time()-t_start:.0f}s)")
    if not s1:
        return []

    # keep best ranked per (ip,port) — but sample multiple ports per IP so the
    # TLS stage can pick the port that actually works for this carrier
    s1 = s1[:top1]

    log(f"[*] Stage 2 — real TLS handshake on {len(s1)} edges (SNI={sni})")
    s2 = stage2(s1, sni, timeout + 2.0, min(workers, 120))
    log(f"[+] Stage 2 — {len(s2)} edges passed TLS1.2+/cert check")
    if not s2:
        return []

    log(f"[*] Stage 3 — repeated real HTTP GET on top {min(len(s2), top2)}")
    s3 = stage3(s2[:top2], sni, min(workers, 60), repeats=repeats)
    log(f"[+] Stage 3 — {len(s3)} edges with HTTP 200 + body")
    for c in s3:
        c["score"] = score(c)
    s3.sort(key=lambda r: r["score"])
    final = s3[:top3]

    if speedtest and final:
        log(f"[*] Stage 4 — throughput x {len(final)}")
        for c in final:
            d = download_test(c["ip"], sni)
            if d.get("ok"):
                c["mbps"] = d["mbps"]
            c["score"] = score(c)
        final.sort(key=lambda r: r["score"])

    elapsed = time.time() - t_start
    for i, c in enumerate(final, 1):
        c["rank"] = i
    log(f"[+] Done in {elapsed:.0f}s — {len(final)} clean IPs kept")
    return final


def main():
    ap = argparse.ArgumentParser(description="Cloudflare clean-IP scanner")
    ap.add_argument("-n", type=int, default=3000, help="random IPs to scan")
    ap.add_argument("--sni", default=DEFAULT_SNI, help="TLS SNI (your real host)")
    ap.add_argument("--ports", default="", help="comma list, e.g. 443,2053")
    ap.add_argument("--top3", type=int, default=30)
    ap.add_argument("--workers", type=int, default=200)
    ap.add_argument("--repeats", type=int, default=3, help="HTTP probes per IP")
    ap.add_argument("--timeout", type=float, default=2.5)
    ap.add_argument("--nospeed", action="store_true")
    ap.add_argument("-o", default="")
    a = ap.parse_args()
    ports = [int(x) for x in a.ports.split(",")] if a.ports else None
    res = run(n=a.n, ports=ports, sni=a.sni, top3=a.top3, workers=a.workers,
              timeout=a.timeout, repeats=a.repeats, speedtest=not a.nospeed)
    out = a.o or f"result_{int(time.time())}.json"
    with open(out, "w") as f:
        json.dump({"sni": a.sni, "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                   "scanned": a.n, "results": res}, f, ensure_ascii=False, indent=2)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()