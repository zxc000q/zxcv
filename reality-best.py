#!/usr/bin/env python3
"""
reality-best.py — находит лучший target (dest + serverName) для VLESS+REALITY
среди сайтов по соседству с твоим сервером. Выводит только ответ.

  python3 reality-best.py                 # всё автоматически
  python3 reality-best.py --network 1.2.3.0/22
  python3 reality-best.py -v              # + топ-10 с причинами

Как работает: сканирует от ближайших соседей к дальним (/24 -> /22 -> /20 -> /18,
в пределах BGP-префикса), пока не найдёт достаточно хороших; затем финалистов
прогоняет несколько раз на стабильность и выбирает лучшего.
Нужно: Python 3.9+, ca-certificates. Желательно: openssl, curl(http2), dig, xray.
"""
import argparse, concurrent.futures as cf, ipaddress, re, shutil, socket, ssl
import statistics, subprocess, sys, time
from urllib.parse import urlparse

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0 Safari/537.36")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
BAD_LABEL = {"mail", "smtp", "imap", "pop", "pop3", "mx", "ftp", "sftp", "cpanel", "whm",
             "webmail", "webdisk", "autodiscover", "autoconfig", "cpcalendars", "cpcontacts",
             "vpn", "ns", "ns1", "ns2", "ns3", "admin", "panel", "ssh", "rdp", "vps",
             "server", "host", "node", "gw", "router", "ip", "dedic", "plesk", "ispmanager",
             "mysql", "db", "git", "ci", "jenkins", "grafana", "zabbix", "proxy", "relay"}
STEPS = [24, 22, 20, 18]          # ступени расширения вокруг сервера
ENOUGH_GOOD = 3                   # сколько GOOD достаточно, чтобы не расширяться


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def run(cmd, timeout, input_text=None):
    kw = {"input": input_text} if input_text is not None else {"stdin": subprocess.DEVNULL}
    try:
        p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, **kw)
        return p.returncode, p.stdout or ""
    except subprocess.TimeoutExpired as e:
        out = e.stdout or ""
        return 124, out.decode("utf-8", "replace") if isinstance(out, bytes) else out
    except OSError:
        return 127, ""


def norm(raw):
    n = raw.strip().rstrip(".").lower()
    if n.startswith("*."):
        return [x for x in (n[2:], "www." + n[2:]) if HOST_RE.match(x)]
    return [n] if HOST_RE.match(n) else []


def local_ip_and_net():
    ip = net = None
    rc, r = run(["ip", "-4", "route", "get", "1.1.1.1"], 3)
    if rc == 0:
        m = re.search(r"\bsrc\s+(\S+)", r); d = re.search(r"\bdev\s+(\S+)", r)
        ip = m.group(1) if m else None
        if d:
            _, a = run(["ip", "-o", "-4", "addr", "show", "dev", d.group(1)], 3)
            mm = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", a)
            net = ipaddress.ip_interface(mm.group(1)).network if mm else None
    if not ip:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("1.1.1.1", 53)); ip = s.getsockname()[0]
        finally:
            s.close()
    return ip, net


def bgp_prefix(ip):
    if not shutil.which("dig"):
        return None
    rev = ".".join(reversed(ip.split(".")))
    _, out = run(["dig", "+short", "+time=3", "+tries=1", "TXT", f"{rev}.origin.asn.cymru.com"], 8)
    m = re.search(r'\|\s*(\d+\.\d+\.\d+\.\d+/\d+)\s*\|', out)
    return ipaddress.ip_network(m.group(1), strict=False) if m else None


def resolve_a(host):
    if shutil.which("dig"):
        rc, out = run(["dig", "+time=2", "+tries=1", "+short", "A", host], 5)
        if rc == 0:
            res = set()
            for l in out.splitlines():
                try:
                    a = ipaddress.ip_address(l.strip().rstrip("."))
                    if a.version == 4:
                        res.add(str(a))
                except ValueError:
                    pass
            return sorted(res)
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError:
        return []


# ---------- discovery ----------
def discover_ip(ip, port, timeout):
    try:
        socket.create_connection((ip, port), timeout=min(timeout, 2.5)).close()
    except OSError:
        return []
    names = set()
    try:
        names.update(norm(socket.gethostbyaddr(ip)[0]))
    except OSError:
        pass
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_default_certs()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw) as tls:
                cert = tls.getpeercert() or {}
        for k, v in cert.get("subjectAltName", ()):
            if k == "DNS":
                names.update(norm(v))
        for rdn in cert.get("subject", ()):
            for k, v in rdn:
                if k == "commonName":
                    names.update(norm(v))
    except (OSError, ssl.SSLError):
        pass
    return sorted(names)


# ---------- checks ----------
def tls_probe(host, ip, port, timeout):
    r = {"ok": False, "reason": "", "alpn": "", "ms": 0, "days": None}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_default_certs()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    t0 = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                r["ms"] = (time.perf_counter() - t0) * 1000
                r["alpn"] = tls.selected_alpn_protocol() or ""
                try:
                    r["days"] = int((ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]) - time.time()) // 86400)
                except Exception:
                    pass
                r["ok"] = tls.version() == "TLSv1.3"
                r["reason"] = "ok" if r["ok"] else "no-tls1.3"
    except ssl.SSLCertVerificationError:
        r["reason"] = "cert"
    except ssl.SSLError:
        r["reason"] = "tls"
    except OSError:
        r["reason"] = "conn"
    return r


def check_x25519(host, ip, port, timeout):
    if not shutil.which("openssl"):
        return "unknown"
    _, out = run(["openssl", "s_client", "-connect", f"{ip}:{port}", "-servername", host,
                  "-tls1_3", "-groups", "X25519", "-brief"], timeout + 3)
    low = out.lower()
    if "tlsv1.3" in low and "alert" not in low:
        return "yes"
    return "no" if ("alert" in low or "handshake failure" in low or "no shared group" in low) else "unknown"


def check_http(host, ip, port, timeout):
    h = {"ver": "", "code": 0, "redirect": "", "size": 0}
    if not shutil.which("curl"):
        return h
    fmt = "%{http_version}|%{http_code}|%{redirect_url}|%{size_download}"
    _, out = run(["curl", "-k", "-s", "--http2", "--max-time", str(timeout),
                  "--resolve", f"{host}:{port}:{ip}", "-A", UA, "-o", "/dev/null",
                  "-w", fmt, f"https://{host}:{port}/"], timeout + 3)
    p = (out.strip().splitlines() or [""])[-1].split("|")
    if len(p) == 4 and p[1].isdigit() and p[1] != "000":
        h.update(ver=p[0], code=int(p[1]), redirect=p[2], size=int(float(p[3] or 0)))
    return h


def check_xray(host, port):
    b = shutil.which("xray")
    if not b:
        return "none"
    rc, out = run([b, "tls", "ping", f"{host}:{port}"], 20)
    low = out.lower()
    if "handshake succeeded" in low or (rc == 0 and "1.3" in low):
        return "pass"
    return "fail" if out.strip() else "none"


def deep(host, ip, port, timeout):
    return {"x25519": check_x25519(host, ip, port, timeout),
            "http": check_http(host, ip, port, timeout),
            "xray": check_xray(host, port)}


def stability(host, ip, port, timeout, n=6):
    ms, fails = [], 0
    for _ in range(n):
        r = tls_probe(host, ip, port, timeout)
        if r["ok"] and r["alpn"] == "h2":
            ms.append(r["ms"])
        else:
            fails += 1
        time.sleep(0.4)
    return {"fails": fails, "median": statistics.median(ms) if ms else 9999,
            "spread": (max(ms) - min(ms)) if ms else 9999}


# ---------- scoring ----------
def score(c, server_ip):
    host, ip, t, d, s = c["domain"], c["ip"], c["tls"], c.get("deep"), c.get("stab")
    notes, sc = [], 0.0
    if not t["ok"] or t["alpn"] != "h2":
        return -99, "REJECT", ["tls13/h2"]
    sc += 7
    first = host.split(".")[0]
    if first in BAD_LABEL:
        sc -= 5; notes.append("service-name")
    if re.search(r"\d+[-.]\d+[-.]\d+[-.]\d+", host):
        sc -= 5; notes.append("ip-like-name")
    if host.count(".") == 1 or first == "www":
        sc += 1
    a, b = ipaddress.ip_address(ip), ipaddress.ip_address(server_ip)
    if (int(a) >> 8) == (int(b) >> 8):
        sc += 2
    elif (int(a) >> 10) == (int(b) >> 10):
        sc += 1
    if isinstance(t["days"], int):
        if t["days"] < 14: sc -= 4; notes.append("cert-soon-expires")
        elif t["days"] >= 30: sc += 1
    if d is None:
        return sc, "UNTESTED", notes
    if d["x25519"] == "no":
        return sc, "REJECT", notes + ["no-x25519"]
    if d["x25519"] == "yes":
        sc += 3
    h = d["http"]; ok_http = False
    if 200 <= h["code"] < 300:
        sc += 4; ok_http = True
        if h["ver"] == "2": sc += 1
        if h["size"] >= 2000: sc += 1
    elif 300 <= h["code"] < 400:
        tgt = urlparse(h["redirect"]).hostname or ""
        if tgt and tgt != host: sc -= 6; notes.append("offsite-redirect")
        else: sc += 1
    else:
        notes.append(f"http-{h['code'] or 'fail'}")
    if d["xray"] == "pass": sc += 1
    elif d["xray"] == "fail": sc -= 5; notes.append("xray-fail")
    m = t["ms"]
    sc += 3 if m < 20 else 2 if m < 60 else 1 if m < 150 else 0
    if s:
        sc -= 4 * s["fails"]
        if s["fails"] == 0:
            sc += 3
            sc += 1 if s["spread"] < 15 else 0
        if s["fails"]: notes.append("unstable")
    good = ok_http and d["xray"] != "fail" and (not s or s["fails"] == 0) and not notes
    return sc, ("GOOD" if good else "REVIEW"), notes


# ---------- pipeline ----------
def scan_round(net, server_ip, scanned, seen, port, timeout, workers, extra):
    hosts = [str(h) for h in net.hosts() if str(h) != server_ip and str(h) not in scanned]
    scanned.update(hosts)
    found = {n: set() for n in extra}
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        for ip, names in zip(hosts, pool.map(lambda i: discover_ip(i, port, timeout), hosts)):
            for n in names:
                found.setdefault(n, set()).add(ip)
    cands = []
    names = [n for n in found if n not in seen.get("names", set())]
    seen.setdefault("names", set()).update(names)
    with cf.ThreadPoolExecutor(max_workers=min(64, workers)) as pool:
        for n, ips in zip(names, pool.map(resolve_a, names)):
            for ip in ips:
                if ipaddress.ip_address(ip) in net and ip != server_ip and (n, ip) not in seen.setdefault("pairs", set()):
                    seen["pairs"].add((n, ip))
                    cands.append({"domain": n, "ip": ip})
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        for c, t in zip(cands, pool.map(lambda c: tls_probe(c["domain"], c["ip"], port, timeout), cands)):
            c["tls"] = t
    ok = sorted([c for c in cands if c["tls"]["ok"] and c["tls"]["alpn"] == "h2"], key=lambda c: c["tls"]["ms"])[:40]
    with cf.ThreadPoolExecutor(max_workers=6) as pool:
        for c, d in zip(ok, pool.map(lambda c: deep(c["domain"], c["ip"], port, timeout), ok)):
            c["deep"] = d
    return cands


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--network")
    ap.add_argument("--domains-file")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--timeout", type=float, default=4.0)
    ap.add_argument("--workers", type=int, default=128)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    timeout, port = max(2.0, a.timeout), a.port

    server_ip, iface_net = local_ip_and_net()
    extra = []
    if a.domains_file:
        for l in open(a.domains_file, encoding="utf-8"):
            extra += norm(l.split("#")[0])

    if a.network:
        nets = [ipaddress.ip_network(a.network, strict=False)]
    else:
        bound = bgp_prefix(server_ip) or iface_net
        if bound is None or bound.prefixlen >= 31:
            sys.exit("Не удалось определить соседей. Запусти с --network CIDR.")
        nets = []
        for p in STEPS:
            n = ipaddress.ip_network(f"{server_ip}/{max(p, bound.prefixlen)}", strict=False)
            if not nets or n != nets[-1]:
                nets.append(n)
    log(f"Ищу лучший target рядом с {server_ip} ...")

    scanned, seen, allc = set(), {}, []
    for net in nets:
        log(f"  сканирую {net}")
        allc += scan_round(net, server_ip, scanned, seen, port, timeout, a.workers, extra if net is nets[0] else [])
        good = sum(score(c, server_ip)[1] == "GOOD" for c in allc)
        if good >= ENOUGH_GOOD:
            break

    ranked = sorted(allc, key=lambda c: -score(c, server_ip)[0])
    finalists = [c for c in ranked if c.get("deep") and score(c, server_ip)[1] != "REJECT"][:10]
    with cf.ThreadPoolExecutor(max_workers=5) as pool:
        for c, s in zip(finalists, pool.map(lambda c: stability(c["domain"], c["ip"], port, timeout), finalists)):
            c["stab"] = s

    final = []
    for c in finalists:
        sc, v, notes = score(c, server_ip)
        final.append((v != "GOOD", -sc, c, v, sc, notes))
    final.sort(key=lambda x: (x[0], x[1]))

    if a.verbose:
        for _, _, c, v, sc, notes in final:
            print(f"{v:7} {sc:6.1f} {c['domain']:40} {c['ip']:15} {c['tls']['ms']:.0f}ms {','.join(notes)}", file=sys.stderr)

    if not final:
        print("Подходящих сайтов не найдено. Попробуй --network шире или --domains-file.")
        sys.exit(1)
    _, _, c, v, sc, notes = final[0]
    print(f'\ntarget:      {c["domain"]}:{port}')
    print(f'serverNames: {c["domain"]}')
    if v != "GOOD":
        print(f'(лучший из найденных, но с оговорками: {", ".join(notes) or "не все проверки пройдены"})')


if __name__ == "__main__":
    main()
