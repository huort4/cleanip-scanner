#!/usr/bin/env python3
"""diag.py — why did EVERY TLS handshake fail? Are the edges real, or is the
local censor/proxy killing TLS so we rank dead IPs as clean?"""
import socket, ssl, time, json, statistics, sys
import scanner as S

def tls_once(ip, port, sni, timeout=8):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        raw.connect((ip, port))
        conn = (time.perf_counter() - t0) * 1000
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ss = ctx.wrap_socket(raw, server_hostname=sni)
        v = ss.version(); c = ss.cipher()[0] if ss.cipher() else ""
        ss.close()
        return {"ok": True, "conn_ms": round(conn, 1),
                "tls_ms": round((time.perf_counter()-t0)*1000, 1), "ver": v, "cipher": c}
    except Exception as e:
        return {"ok": False, "conn_ms": round(conn, 1), "err": type(e).__name__ + ": " + str(e)[:70]}
    finally:
        try: raw.close()
        except Exception: pass

def plain(ip, port, timeout=6):
    """Connect and send a TLS ClientHello-ish byte; does anything answer?"""
    try:
        s = socket.create_connection((ip, port), timeout)
        s.sendall(b"\x16\x03\x01\x00\x00")
        data = s.recv(16)
        s.close()
        return {"ok": True, "bytes_back": len(data)}
    except Exception as e:
        return {"ok": False, "err": type(e).__name__}

def run(ips, sni="cloudflare.com"):
    rows = []
    for ip in ips:
        t = tls_once(ip, 443, sni)
        p = plain(ip, 443)
        rows.append({"ip": ip, "tls": t, "raw": p})
    # control: the real hostname, resolved normally
    import socket as sk
    try:
        ctrl_ip = sk.gethostbyname(sni)
    except Exception:
        ctrl_ip = None
    ctrl = None
    if ctrl_ip:
        ctrl = {"ip": ctrl_ip, "tls": tls_once(ctrl_ip, 443, sni),
                "raw": plain(ctrl_ip, 443)}
    return {"results": rows, "control": ctrl}

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    ips = S.gen_ips(n, seed=7)
    out = run(ips)
    ok = sum(1 for r in out["results"] if r["tls"]["ok"])
    print(json.dumps({"tls_ok": ok, "of": len(ips), "results": out["results"][:6],
                      "control_vs_direct": out["control"]}, ensure_ascii=False, indent=1))