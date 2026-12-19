<div align="center">

# CleanIP Scanner

**A quality-first Cloudflare clean-IP scanner that refuses to lie.**

Real TLS 1.3 handshakes · live HTTP sampling · adaptive concurrency · honest calibration gate

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-linux%20%7C%20termux%20%7C%20android-lightgrey)

[English](#english) · [فارسی](#فارسی)

</div>

---

## English

### Why this scanner is different

Most "clean IP" scanners rank candidates by TCP ping alone. That number is nearly
meaningless: an edge can accept a TCP connection in 2 ms and still be unusable,
because the TLS handshake is throttled, the certificate doesn't match your SNI, or
the edge drops traffic under load.

This scanner measures what a real client actually experiences, in four stages,
and **refuses to report clean IPs when the measurement itself isn't trustworthy**.

### How it works

| Stage | What is measured | Why it matters |
|---|---|---|
| 1 · TCP | Reachability + connect latency on 6 carrier-friendly ports | Cheap filter over thousands of edges |
| 2 · TLS | **Real TLS 1.3 handshake** to the actual SNI, certificate validated | Where most "fast ping" IPs die |
| 3 · HTTP | ≥4 live HTTP GETs per edge → TTFB mean, jitter (stdev), real packet loss | The number users actually feel |
| 4 · Speed | Real bytes streamed from `speed.cloudflare.com`, throughput per edge | Ping ≠ bandwidth |

### Scoring

Lower score is better. Score = weighted mix, then penalised:

| Signal | Weight | Rationale |
|---|---|---|
| TTFB (mean) | 45% | What the user feels |
| Jitter (stdev) | 25% | A steady 1.4 s beats a 1.0 s with 800 ms swings |
| TLS handshake time | 15% | Real edge quality |
| Packet loss | 15% ×100 | Every percent of loss is punished separately |
| Throughput | multiplier | Edges under 3 Mbps get a penalty |

Any edge losing more than 50% of its probes is **rejected outright** by the quality gate.

### Install

No dependencies beyond the Python standard library.

```bash
git clone https://github.com/huort4/cleanip-scanner.git
cd cleanip-scanner
python3 cleanip.py calibrate
```

### Usage

```bash
# 1. Can this link measure honestly at all?
python3 cleanip.py calibrate

# 2. Full scan — 10,000 random CF IPs, keep the best 2
python3 cleanip.py scan -n 10000 --keep 2 --samples 8

# 3. Scan against your own SNI / ports
python3 cleanip.py scan --sni yourdomain.com --ports 443,2053,2096

# 4. Deep-verify one candidate before you trust it
python3 cleanip.py test --ip 1.2.3.4 --port 2096 --samples 12 --speed
```

Sample output:

```
ip                port    tcp     tls   ttfb   jit  loss    mbps verdict
104.17.105.213    2053    7.5   998.4 1267.9  42.9   0.0    3.53 good
172.66.210.54     2096    7.5  1091.5 1266.8  27.9   0.0    5.08 good
```

### The calibration gate

Before scanning, the tool probes a stable reference edge to answer one question:
*is this network capable of honest measurement?*

If base TTFB is above ~1200 ms (traffic through a proxy/VPN relay) or jitter is
above ~300 ms, **per-IP differences are smaller than the noise** and any ranking
would be fiction. The scanner stops and says so. Use `--force` to rank anyway, or —
better — run it on a direct mobile connection.

### Bugs found and fixed during development

These are real, measured findings, kept here because anyone writing a similar
scanner will hit them:

1. **`tls_ver` was always `None`** — `SSLSocket.version()` was read after `close()`.
2. **Fake 6.3 Mbps for every IP** — `/cdn-cgi/trace` returns ~200 bytes; using it as
   a speed probe measured a short response, not a download. Now real bytes are
   streamed from `speed.cloudflare.com` and counted.
3. **All candidates landed on port 443** — because it had the lowest TCP latency.
   If the carrier throttles 443, the whole TLS stage returns zero. Candidates are
   now spread evenly across 443/2053/2083/2087/2096/8443.
4. **"0 of 396 TLS handshakes succeeded"** — measured on a real link: ~87 % success
   at 8 concurrent handshakes, only ~42 % above 24. The local path drops
   simultaneous handshakes to different CF ranges. Fixed with **adaptive
   concurrency** that finds the highest level that still succeeds.
5. **`mbps=0` from HTTP 429** — `speed.cloudflare.com` rate-limits. A 429 is now
   recorded as "unknown", not as zero throughput, so a good edge isn't punished.

### Ports

Carrier-friendly Cloudflare ports: `443`, `2053`, `2083`, `2087`, `2096`, `8443`.

### Responsible use

This tool makes network requests to Cloudflare edge infrastructure that you are
permitted to contact. Scan at a sane rate (the defaults are deliberately
conservative), do not attack or abuse third-party hosts, and respect the terms of
your network provider. It is intended for diagnosing your own connectivity and
selecting edges for your own client.

---

## فارسی

### چرا این اسکنر با بقیه فرق دارد

بیشتر اسکنرهای «آی‌پی تمیز» فقط پینگ TCP را می‌سنجند — عددی که تقریباً بیمعنی
است. یک edge می‌تواند در ۲ میلی‌ثانیه اتصال TCP بپذیرد و هم‌زمان بی‌استفاده باشد،
چون هندشیک TLS آن throttle شده، گواهی‌اش با SNI شما نمی‌خواند، یا زیر بار ترافیک
را drop می‌کند.

این اسکنر چیزی را می‌سنجد که کلاینت واقعی حس می‌کند، در چهار مرحله، و **وقتی خودِ
اندازه‌گیری قابل اعتماد نباشد، از اعلام «آی‌پی تمیز» خودداری می‌کند**.

### مراحل

| مرحله | چه چیزی سنجیده می‌شود | چرا مهم است |
|---|---|---|
| ۱ · TCP | دسترسی‌پذیری و تأخیر اتصال روی ۶ پورت سازگار با اپراتور | فیلتر ارزان روی هزاران edge |
| ۲ · TLS | **هندشیک واقعی TLS 1.3** با SNI اصلی + اعتبارسنجی گواهی | اینجا اکثر «پینگ خوب»ها می‌میرند |
| ۳ · HTTP | حداقل ۴ درخواست زندهٔ GET برای هر edge → میانگین TTFB، جیتر، packet loss واقعی | عددی که کاربر حس می‌کند |
| ۴ · سرعت | استریم بایت واقعی از `speed.cloudflare.com` | پینگ ≠ پهنای باند |

### امتیازدهی

امتیاز کمتر = بهتر. TTFB ۴۵٪ + جیتر ۲۵٪ + زمان TLS ۱۵٪ + packet loss ۱۵٪، سپس
ضریب جریمه برای سرعت پایین. هر edge که بیش از ۵۰٪ نمونه‌هایش شکست بخورد از
دروازهٔ کیفیت **رد می‌شود**.

مزیت کلیدی: یک edge با ۱٫۴ ثانیهٔ **ثابت** برندهٔ یک edge با ۱٫۰ ثانیه و نوسان
۸۰۰ میلی‌ثانیه است — چون تجربهٔ کاربر این را می‌گوید.

### اجرا

```bash
python3 cleanip.py calibrate                                   # آیا این مسیر سالم است؟
python3 cleanip.py scan -n 10000 --keep 2 --samples 8          # اسکن کامل، ۲ آی‌پی
python3 cleanip.py scan --sni yourdomain.com --ports 443,2053  # با SNI دلخواه
python3 cleanip.py test --ip 1.2.3.4 --port 2096 --speed       # تست عمیق یک کاندید
```

### دروازهٔ کالیبراسیون

قبل از اسکن، ابزار یک edge مرجع را چند بار می‌سنجد تا بفهمد آیا شبکه‌ای که از آن
استفاده می‌کند اصلاً قابلیت اندازه‌گیری صادقانه دارد یا نه. اگر TTFB پایه بالای
~۱۲۰۰ms باشد (یعنی ترافیک از پروکسی/VPN عبور می‌کند) یا جیتر بالای ~۳۰۰ms باشد،
**اختلاف واقعی آی‌پی‌ها از نویز کمتر است** و هر رتبه‌بندی‌ای دروغ خواهد بود. در این
حالت اسکنر متوقف می‌شود و صریحاً اعلام می‌کند. با `--force` می‌توان ادامه داد، ولی
بهتر است ابزار روی اتصال مستقیم (دادهٔ موبایل بدون تونل) اجرا شود.

### فایل‌ها

| فایل | کار |
|---|---|
| `cleanip.py` | نقطهٔ ورود اصلی: `calibrate` / `scan` / `test` |
| `scanner.py` | هستهٔ چهارمرحله‌ای + هم‌روندی تطبیقی + امتیازدهی |
| `calibrate.py` | دروازهٔ اعتبارسنجی مسیر قبل از اسکن |
| `cfhttp.py` | تست دقیق HTTP با خواندن کامل بدنه (مرجع) |
| `diag.py` | عیب‌یابی: چرا هندشیک‌ها شکست می‌خورند |
| `core.py` | نسخهٔ اولیه، برای مرجع نگه داشته شده |
| `index.html` | گزارش خوانا از نتایج |

### استفادهٔ مسئولانه

این ابزار فقط درخواست شبکه به زیرساخت Cloudflare می‌فرستد که مجاز به تماس با آن
هستید. با نرخ معقول اسکن کنید (پیش‌فرض‌ها عمداً محافظه‌کارانه‌اند)، به میزبان‌های
شخص ثالث حمله نکنید، و شرایط ارائه‌دهندهٔ شبکهٔ خود را رعایت کنید.

---

## License

MIT — see [LICENSE](LICENSE).