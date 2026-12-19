#!/usr/bin/env python3
"""
CleanIP — the whole tool, one entry point.

  python3 cleanip.py calibrate          -> can this link be trusted for measuring?
  python3 cleanip.py scan -n 10000      -> full 4-stage scan (quality first)
  python3 cleanip.py scan --keep 2      -> stop at 2 clean IPs
  python3 cleanip.py scan --sni a.example.com --ports 443,2053
  python3 cleanip.py test --ip 1.2.3.4  -> deep-live test one candidate

Quality rules baked in:
  * calibration gate: refuses to claim "clean IPs" from a proxied/noisy link
  * every survivor must pass a real TLS1.3 handshake to the real SNI
  * >=4 live HTTP samples each; loss and jitter are scored, not hidden
  * throughput is measured with real bytes, never a 200-byte trace response
  * an IP that loses more than half its probes is dropped outright
"""
import argparse, json, sys, statistics, time
from concurrent.futures import ThreadPoolExecutor
import scanner as S
import calibrate as C

RESULT = "cleanip_result.json"


def cmd_calibrate(_a):
    r = C.run(n=6)
    print(json.dumps(r, ensure_ascii=False, indent=2))
    if not r["scannable"]:
        print("\n[!] This link cannot produce trustworthy clean-IP rankings yet.\n"
              "    " + r["reason"] + "\n"
              "    Run `cleanip.py scan --force` anyway if you only want a rough ranking,\n"
              "    or move the scanner to a phone/sim with a direct route to Cloudflare.",
              file=sys.stderr)
    return 0


def cmd_test(a):
    """Deep, honest test of one or more candidate IPs."""
    ips = [x.strip() for x in a.ip.split(",") if x.strip()]
    def work(ip):
        port = a.port
        tls = S.tls_probe(ip, port, a.sni, a.timeout + 3)
        samples = []
        fails = 0
        for _ in range(a.samples):
            p = S.http_probe(ip, port, a.sni, a.timeout + 4)
            if p.get("ok"):
                samples.append(p["ttfb_ms"])
            else:
                fails += 1
        out = {"ip": ip, "port": port, "tls": tls, "samples": len(samples),
               "loss": round(fails / a.samples, 2)}
        if samples:
            out["ttfb_mean"] = round(statistics.mean(samples), 1)
            out["jitter"] = round(statistics.pstdev(samples), 1) if len(samples) > 1 else 0
        if a.speed and tls.get("ok"):
            # use the exact port that was tested — speed_probe on port 443 when
            # the edge only works on 2053/2083/... returns 0 and looks broken
            sp = S.speed_probe(ip, port, 30, int(2e6))
            out["speed"] = {"ok": bool(sp.get("ok")), "mbps": sp.get("mbps", 0),
                            "bytes": sp.get("bytes", 0)}
            out["mbps"] = sp.get("mbps", 0) if sp.get("ok") else 0
        return out
    res = []
    with ThreadPoolExecutor(max_workers=min(4, len(ips))) as ex:
        for r in ex.map(work, ips):
            res.append(r)
    for r in res:
        r["verdict"] = _verdict(r)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _verdict(r):
    if not r.get("tls", {}).get("ok") or not r.get("samples"):
        return "dead"
    loss = r.get("loss", 1)
    jit = r.get("jitter", 0)
    mb = r.get("mbps")
    if loss == 0 and jit <= 120 and (mb is None or mb >= 2):
        return "excellent"
    if loss <= 0.2 and jit <= 400:
        return "good"
    if loss <= 0.5:
        return "unstable"
    return "bad"


def cmd_scan(a):
    cal = C.run(n=5)
    print("[calibration] %s — %s" % (cal["verdict"], cal["reason"]), file=sys.stderr)
    if not cal["scannable"] and not a.force:
        print(json.dumps({"blocked": True, "calibration": cal,
                          "hint": "use --force to rank anyway (results will not be reliable)"},
                         ensure_ascii=False, indent=2))
        return 2
    ports = [int(p) for p in a.ports.split(",")] if a.ports else None
    res = S.run(n=a.n, ports=ports, sni=a.sni, keep=a.keep, samples=a.samples,
                workers=a.workers, speed_enabled=not a.nospeed)
    # quality gate: anything with >50% loss is not a "clean IP"
    res = [r for r in res if r.get("loss", 1) <= 0.5]
    payload = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "sni": a.sni,
               "scanned": a.n, "calibration": cal, "results": res}
    with open(a.out or RESULT, "w") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    if not res:
        print("[!] No IP passed the quality gate (real TLS + >=50% live success).",
              file=sys.stderr)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def main():
    ap = argparse.ArgumentParser(prog="cleanip")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("calibrate", help="check if this link can be measured honestly")

    sc = sub.add_parser("scan", help="full multi-stage scan")
    sc.add_argument("-n", type=int, default=6000)
    sc.add_argument("--sni", default=S.DEFAULT_SNI)
    sc.add_argument("--ports", default="")
    sc.add_argument("--keep", type=int, default=2)
    sc.add_argument("--samples", type=int, default=5)
    sc.add_argument("--workers", type=int, default=250)
    sc.add_argument("--nospeed", action="store_true")
    sc.add_argument("--force", action="store_true", help="scan even if link is unreliable")
    sc.add_argument("-o", "--out", default="")

    te = sub.add_parser("test", help="deep test candidate IP(s)")
    te.add_argument("--ip", required=True, help="one or comma-separated")
    te.add_argument("--port", type=int, default=443)
    te.add_argument("--sni", default=S.DEFAULT_SNI)
    te.add_argument("--samples", type=int, default=6)
    te.add_argument("--timeout", type=float, default=6)
    te.add_argument("--speed", action="store_true")

    a = ap.parse_args()
    return {"calibrate": cmd_calibrate, "scan": cmd_scan, "test": cmd_test}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())