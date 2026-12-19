#!/usr/bin/env python3
"""
calibrate.py — is this network capable of honest clean-IP measurement?

A scanner that reports "2 clean IPs" from a proxy / shared-segment / high-noise
link is lying: every edge inherits the same multi-second base latency and the
variance swamps the real differences between IPs. This calibrates the link
against a stable reference before trusting any scan result.
"""
import statistics, sys, time
from concurrent.futures import ThreadPoolExecutor
import scanner as S

REF_IP = "104.16.0.1"          # any CF edge, used only as a stability ref
REF_HOST = "cloudflare.com"


def measure(ip=REF_IP, port=443, n=6, host=REF_HOST):
    lat, tls = [], []
    def one(_):
        r = S.http_probe(ip, port, host, 8)
        if r.get("ok"):
            return r["ttfb_ms"], r["tls_ms"]
        return None
    with ThreadPoolExecutor(max_workers=6) as ex:
        for res in ex.map(one, range(n)):
            if res:
                lat.append(res[0])
                tls.append(res[1])
    if not lat:
        return None
    return {"samples": len(lat),
            "ttfb_mean": round(statistics.mean(lat), 1),
            "ttfb_stdev": round(statistics.pstdev(lat), 1) if len(lat) > 1 else 0.0,
            "tls_mean": round(statistics.mean(tls), 1),
            "loss": round(1 - len(lat) / n, 2)}


def verdict(m):
    """Thresholds that decide whether a clean-IP scan can be trusted here."""
    if m is None:
        return "unusable", "no successful reference probe at all"
    if m["ttfb_mean"] > 1200:
        return "unusable", ("reference TTFB %.0fms > 1200ms — traffic is going through a "
                            "proxy/relay, so per-IP latency differences are hidden"
                            % m["ttfb_mean"])
    if m["ttfb_stdev"] > 300:
        return "unusable", ("reference jitter %.0fms > 300ms — link noise is larger than "
                            "the difference between clean and dirty IPs" % m["ttfb_stdev"])
    if m["loss"] > 0.2:
        return "unusable", "reference loss %.0f%% — too lossy to rank edges" % (m["loss"] * 100)
    if m["ttfb_mean"] < 300 and m["ttfb_stdev"] < 120 and m["loss"] == 0:
        return "good", "link is clean: direct-ish, low jitter, zero loss"
    return "marginal", ("results possible but noisy: %.0fms ± %.0fms, loss %.0f%%"
                        % (m["ttfb_mean"], m["ttfb_stdev"], m["loss"] * 100))


def run(n=6):
    m = measure(n=n)
    v, why = verdict(m)
    return {"reference": REF_IP, "measurement": m, "verdict": v, "reason": why,
            "scannable": v in ("good", "marginal")}


if __name__ == "__main__":
    import json
    print(json.dumps(run(), ensure_ascii=False, indent=2))