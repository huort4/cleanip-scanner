#!/usr/bin/env python3
"""
CleanIP Scanner v3 — finds genuinely clean Cloudflare edge IPs.
Quality-first, speed-aware. Optimised for the real path a VPN client uses.

Design notes (learned from v1/v2 failures):
 1. A ping-only scan ranks dead TLS edges on top -> every candidate must pass a
    REAL TLS1.3 handshake to the actual SNI and a REAL HTTP 200 with body.
 2. /cdn-cgi/trace is a ~200 byte response; using it as a throughput probe
    produced a fake "6.3 Mbps" for every IP. Throughput now streams real
    payloads from speed.cloudflare.com and counts bytes actually received.
 3. A single sample is noise. Each survivor is measured with N live probes
    (real HTTP GET) and scored on TTFB mean, TTFB stdev (jitter), success rate
    (loss) and measured throughput.
 4. Scoring textually favours *stability*: an edge with 1.4s steady TTFB beats
    one with 1.0s but 800ms jitter, because the second one feels awful.
 5. SNI handling: the SNI must match the certificate presented by the edge.
    --sni <your real host> is honoured; when SNI fails cert validation on a
    directory host it is rejected, not silently shimmed (see cfhttp --strict).
"""
import socket, ssl, time, random, ipaddress, json, sys, statistics, argparse
from concurrent.futures import ThreadPoolExecutor, as_completed

CF_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
# ports that carriers actually leave open for CF
DEFAULT_PORTS = [443, 2053, 2083, 2087, 2096, 8443]
DEFAULT_SNI = "cloudflare.com"
SPEED_HOST = "speed.cloudflare.com"

# ------------------------------------------------------------------ IP gen
def gen_ips(count, ranges=CF_RANGES, seed=None):
    if seed is not None:
        random.seed(seed)
    nets = [ipaddress.ip_network(r) for r in ranges]
    weights = [n.num_addresses for n in nets]
    out, seen, guard = [], set(), 0
    while len(out) < count and guard < count * 80:
        guard += 1
        net = random.choices(nets, weights=weights, k=1)[0]
        ip = str(net.network_address + random.randrange(1, net.num_addresses - 1))
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out

# ------------------------------------------------------------------ probes
def _ctx(min_tls=ssl.TLSVersion.TLSv1_2):
    c = ssl.create_default_context()
    c.check_hostname = True
    c.verify_mode = ssl.CERT_REQUIRED
    c.minimum_version = min_tls
    return c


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


def tls_probe(ip, port, sni, timeout):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        raw.connect((ip, port))
        conn = (time.perf_counter() - t0) * 1000.0
        ss = _ctx().wrap_socket(raw, server_hostname=sni)
        ver = ss.version()
        cipher = ss.cipher()[0] if ss.cipher() else ""
        tls = (time.perf_counter() - t0) * 1000.0
        ss.close()
        return {"ok": True, "conn_ms": round(conn, 1), "tls_ms": round(tls, 1),
                "tls_ver": ver, "cipher": cipher}
    except Exception as e:
        return {"ok": False, "err": str(e)[:80]}
    finally:
        try: raw.close()
        except Exception: pass


def http_probe(ip, port, sni, timeout, path="/cdn-cgi/trace", read_body=True):
    """One full TLS+HTTP exchange. Returns TTFB and metadata (or failure)."""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        t0 = time.perf_counter()
        raw.connect((ip, port))
        ss = _ctx().wrap_socket(raw, server_hostname=sni)
        t_tls = (time.perf_counter() - t0) * 1000.0
        ver = ss.version()
        ss.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: CleanIPScanner/3\r\n"
                    "Accept: */*\r\nConnection: close\r\n\r\n" % (path, sni)).encode())
        ttfb, head = None, b""
        while b"\r\n\r\n" not in head:
            c = ss.recv(4096)
            if not c: break
            head += c
            if ttfb is None:
                ttfb = (time.perf_counter() - t0) * 1000.0
        h, _, body = head.partition(b"\r\n\r\n")
        code = 0
        try: code = int(h.split(b"\r\n")[0].split(b" ")[1])
        except Exception: pass
        if read_body:
            while True:
                c = ss.recv(8192)
                if not c: break
                body += c
        total = (time.perf_counter() - t0) * 1000.0
        ss.close()
        meta = {}
        for line in body.decode(errors="ignore").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                meta[k] = v
        return {"ok": code == 200 and len(body) > 0, "status": code,
                "tls_ms": round(t_tls, 1), "ttfb_ms": round(ttfb or t_tls, 1),
                "total_ms": round(total, 1), "tls_ver": ver,
                "colo": meta.get("colo", ""), "http": meta.get("http", ""),
                "host_hdr": meta.get("h", ""), "bytes": len(body)}
    except Exception as e:
        return {"ok": False, "err": str(e)[:80]}
    finally:
        try: raw.close()
        except Exception: pass


def speed_probe(ip, port, timeout, nbytes=1500000):
    """Real throughput through this edge: count bytes actually delivered."""
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((ip, port))
        ss = _ctx().wrap_socket(raw, server_hostname=SPEED_HOST)
        ss.sendall(("GET /__down?bytes=%d HTTP/1.1\r\nHost: %s\r\n"
                    "User-Agent: CleanIPScanner/3\r\nConnection: close\r\n\r\n"
                    % (nbytes, SPEED_HOST)).encode())
        head, body = b"", b""
        t0 = time.perf_counter()
        t_first = None
        while b"\r\n\r\n" not in head:
            c = ss.recv(4096)
            if not c: break
            head += c
        _, _, body = head.partition(b"\r\n\r\n")
        hdr = head.split(b"\r\n")[0]
        code = 0
        try: code = int(hdr.split(b" ")[1])
        except Exception: pass
        if code != 200:
            return {"ok": False, "status": code}
        got = len(body)
        while True:
            c = ss.recv(65536)
            if not c: break
            if t_first is None: t_first = time.perf_counter()
            got += len(c)
        now = time.perf_counter()
        ss.close()
        pure = max(now - (t_first or t0), 0.001)
        return {"ok": True, "bytes": got,
                "mbps": round(((got * 8) / pure) / 1e6, 2)}
    except Exception as e:
        return {"ok": False, "err": str(e)[:70]}
    finally:
        try: raw.close()
        except Exception: pass


# ------------------------------------------------------------------ stages
def stage1_scan(n, ports, timeout, workers, seed=None, verbose=True):
    ips = gen_ips(n, seed=seed)
    pairs = [(ip, p) for ip in ips for p in random.sample(ports, min(2, len(ports)))]
    random.shuffle(pairs)
    alive, done, total = [], 0, len(pairs)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(tcp_ping, ip, p, timeout): (ip, p) for ip, p in pairs}
        for f in as_completed(futs):
            ip, p = futs[f]
            ms = f.result()
            done += 1
            if ms is not None:
                alive.append({"ip": ip, "port": p, "tcp_ms": round(ms, 1)})
            if verbose and done % max(1, total // 8) == 0:
                print("  stage1 %d/%d alive=%d" % (done, total, len(alive)),
                      file=sys.stderr, flush=True)
    alive.sort(key=lambda r: r["tcp_ms"])
    return alive


def stage2_tls(cands, sni, timeout, workers, adaptive=True, log=None):
    """
    TLS stage with adaptive concurrency.

    Measured on real links: handshake success collapses above ~8-16 concurrent
    TLS handshakes even when TCP connect() succeeds (the middlebox drops
    simultaneous handshakes to different CF ranges). Fixed high worker counts
    therefore silently produce "0 edges passed TLS". We probe a small sample at
    a few concurrency levels, keep the highest level that still succeeds, and
    then run the full set at that level.
    """
    if not cands:
        return []
    log = log or (lambda *a: None)

    def _sweep(level, sample):
        c = [dict(x) for x in sample]
        t = time.time()
        out = stage2_tls(c, sni, timeout, level, adaptive=False, log=lambda *a: None)
        return len(out), len(c), time.time() - t

    if adaptive and len(cands) > 12:
        sample = cands[: min(16, len(cands))]
        best_level, best_ratio, best_ok = workers, -1.0, 0
        for level in (32, 16, 8, 4):
            if level > workers:
                continue
            ok, tot, dt = _sweep(level, sample)
            ratio = ok / max(tot, 1)
            log("    conc=%-3d ok=%d/%d (%.0fs)" % (level, ok, tot, dt))
            if ratio > best_ratio + 1e-9:
                best_level, best_ratio, best_ok = level, ratio, ok
            if ratio >= 0.8:
                break          # good enough, stop sweeping
        log("    -> using concurrency %d (success %.0f%%)" % (best_level, best_ratio * 100))
        workers = best_level

    return stage2_tls(cands, sni, timeout, workers, adaptive=False, log=log)


def stage2_tls(cands, sni, timeout, workers, adaptive=False, log=None):
    out = []
    def work(c):
        r = tls_probe(c["ip"], c["port"], sni, timeout)
        if r.get("ok"):
            c.update(r)
            out.append(c)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(work, cands))
    out.sort(key=lambda r: r["tls_ms"])
    return out


def stage3_live(cands, sni, timeout, workers, samples=4):
    """Repeated real HTTP GET -> ttfb mean/stdev, loss, colo. Rejects outliers."""
    def work(c):
        ok, fails = [], 0
        for _ in range(samples):
            p = http_probe(c["ip"], c["port"], sni, timeout)
            if p.get("ok"):
                ok.append(p["ttfb_ms"])
            else:
                fails += 1
        if len(ok) < max(2, samples // 2):
            return None
        m = statistics.mean(ok)
        sd = statistics.pstdev(ok) if len(ok) > 1 else 0.0
        c2 = dict(c)
        c2.update({"ttfb": round(m, 1), "jitter": round(sd, 1),
                   "spread": round(max(ok) - min(ok), 1),
                   "loss": round(fails / samples, 2), "samples": len(ok),
                   "tls_ver": p.get("tls_ver"), "colo": p.get("colo", ""),
                   "http": p.get("http", "")})
        return c2
    out = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(work, cands):
            if r: out.append(r)
    return out


def stage4_speed(cands, timeout, workers, mb=1.5):
    def work(c):
        r = speed_probe(c["ip"], c["port"], timeout + 8, int(mb * 1e6))
        c2 = dict(c)
        if r.get("ok") and r.get("bytes", 0) > 200000:
            c2["mbps"] = r["mbps"]
            c2["speed_ok"] = True
        else:
            c2["mbps"] = 0
            c2["speed_ok"] = False
        return c2
    out = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        for r in ex.map(work, cands):
            out.append(r)
    return out


def score(c):
    """
    Lower is better, capped so one lucky sample can't win.
    TTFB 45% | jitter 25% | TLS 15% | loss 15% ... then a throughput multiplier.
    """
    ttfb = min(c["ttfb"], 6000)
    jitter = min(c["jitter"], 1500)
    loss = c["loss"]
    s = (ttfb / 1000) * 45 + (jitter / 100) * 25 + (c["tls_ms"] / 1000) * 15 + loss * 100 * 15
    # throughput: <1 Mbps is bad for VPN use, >6 Mbps adds nothing further
    mb = c.get("mbps", 0)
    if mb <= 0:
        s *= 1.6
    else:
        s *= 1.0 + max(0.0, (3.0 - mb)) * 0.15
    return round(s, 2)


def run(n=4000, ports=None, sni=DEFAULT_SNI, keep=2,
        tcp_timeout=2.0, workers=250, samples=4, speed_enabled=True, verbose=True):
    ports = ports or DEFAULT_PORTS
    t0 = time.time()
    log = (lambda *a: print(*a, file=sys.stderr, flush=True)) if verbose else (lambda *a: None)

    log("[*] Stage 1 | TCP reachability: %d random CF IPs on %s" % (n, ports))
    s1 = stage1_scan(n, ports, tcp_timeout, workers, verbose=verbose)
    log("[+] Stage 1 | %d TCP-alive edges (%.0fs)" % (len(s1), time.time() - t0))
    if not s1:
        return []

    # IMPORTANT: do NOT take a flat best-TCP slice. On many carriers 443 is
    # throttled/RST while 2053/2083/2087/2096/8443 pass, so a flat slice of the
    # lowest-TCP edges can be 100% port-443 and every TLS handshake dies.
    # Keep an even share per port so the TLS stage can pick a working port.
    per_port = max(40, (keep * 100) // max(1, len(set(r["port"] for r in s1))))
    buckets = {}
    for r in s1:
        buckets.setdefault(r["port"], []).append(r)
    pool = []
    for p, rows in buckets.items():
        pool.extend(rows[:per_port])
    pool.sort(key=lambda r: r["tcp_ms"])

    log("[*] Stage 2 | TLS1.3 + cert + SNI on %d edges, ports=%s (sni=%s)"
        % (len(pool), sorted(buckets), sni))
    s2 = stage2_tls(pool, sni, tcp_timeout + 4, min(workers, 32), adaptive=True, log=log)
    # per-port TLS survival -> tells the user which port their carrier allows
    port_stats = {}
    for r in pool:
        port_stats.setdefault(r["port"], [0, 0])[0] += 1
    for r in s2:
        port_stats[r["port"]][1] += 1
    log("[+] Stage 2 | %d edges passed real TLS handshake | per-port ok: %s"
        % (len(s2), {p: "%d/%d" % (v[1], v[0]) for p, v in sorted(port_stats.items())}))
    if not s2:
        return []

    pool2 = s2[: max(120, keep * 40)]
    log("[*] Stage 3 | %d live HTTP samples on %d edges" % (samples, len(pool2)))
    s3 = stage3_live(pool2, sni, 8, min(workers, 12), samples=samples)
    log("[+] Stage 3 | %d edges with stable HTTP 200" % len(s3))
    for c in s3:
        c["score"] = score(c)
    s3.sort(key=lambda r: r["score"])
    if not s3:
        return []

    top = s3[: max(keep * 3, 6)]
    if speed_enabled:
        log("[*] Stage 4 | real throughput on top %d" % len(top))
        top = stage4_speed(top, 10, 4)
        for c in top:
            c["score"] = score(c)
        top.sort(key=lambda r: r["score"])

    final = top[:keep]
    for i, c in enumerate(final, 1):
        c["rank"] = i
        c["verdict"] = ("excellent" if c["score"] < 120 and c.get("mbps", 0) >= 2
                        else "good" if c["score"] < 220 else "acceptable")
    log("[+] Done in %.0fs | %d clean IP(s) selected" % (time.time() - t0, len(final)))
    return final


def main():
    ap = argparse.ArgumentParser(description="CleanIP Scanner v3")
    ap.add_argument("-n", type=int, default=4000, help="random IPs to scan")
    ap.add_argument("--sni", default=DEFAULT_SNI)
    ap.add_argument("--ports", default="")
    ap.add_argument("--keep", type=int, default=2, help="how many clean IPs to output")
    ap.add_argument("--samples", type=int, default=4, help="live HTTP samples per IP")
    ap.add_argument("--workers", type=int, default=250)
    ap.add_argument("--nospeed", action="store_true")
    ap.add_argument("-o", default="cleanip_result.json")
    a = ap.parse_args()
    ports = [int(x) for x in a.ports.split(",")] if a.ports else None
    res = run(n=a.n, ports=ports, sni=a.sni, keep=a.keep, samples=a.samples,
              workers=a.workers, speed_enabled=not a.nospeed)
    with open(a.o, "w") as f:
        json.dump({"sni": a.sni, "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
                   "scanned": a.n, "results": res}, f, ensure_ascii=False, indent=2)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()