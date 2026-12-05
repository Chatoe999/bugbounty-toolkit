#!/usr/bin/env python3
"""
misconfig.py — проверка живых хостов на небезопасные конфигурации:

  * чувствительные/служебные файлы: /.git/HEAD, /.env, /.svn/entries,
    /.DS_Store, /server-status, /.htaccess, /backup и т.п.
  * открытые админ-панели и дашборды: /admin, /phpmyadmin, /jenkins, ...
  * отсутствующие security headers (CSP, HSTS, X-Content-Type-Options, ...)
  * CORS-мизсконфиг с отражением Origin
  * перечисление методов (OPTIONS / TRACE)

Только GET/OPTIONS, ничего не создаёт и не изменяет. Использовать в scope программы.

Пример:
    python3 misconfig.py recon_out/example.com_live.txt -o output/
    (файл *_live.txt от recon.py: строки "https://host [200] ...")
"""

import argparse
import concurrent.futures as cf
import os
import re
import ssl
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
UA = "Mozilla/5.0 (compatible; bugbounty-misconfig/1.0)"

# путь -> (признак в теле, описание находки)
SENSITIVE_PATHS = {
    "/.git/HEAD":            (r"ref:\s*refs/", "открытый .git — можно выкачать весь исходник (git-dumper)"),
    "/.git/config":          (r"\[core\]", "открытый .git/config"),
    "/.env":                 (r"APP_KEY|DB_PASSWORD|AWS_|SECRET", ".env с секретами в открытом доступе"),
    "/.svn/entries":         (r"\d+", "открытый SVN"),
    "/.DS_Store":            (r"\x00|bud1", ".DS_Store (macOS) — имена файлов/папок"),
    "/server-status":        (r"Apache Server Status|Server uptime", "mod_status открыт — данные запросов"),
    "/.htaccess":            (r"<Directory|RewriteRule", ".htaccess доступен"),
    "/composer.json":        (r'"require"', "composer.json — список зависимостей"),
    "/package.json":         (r'"dependencies"', "package.json — список зависимостей"),
    "/debug/vars":           (r"cmdline|memstats", "Go expvar/debug endpoint открыт"),
    "/actuator/health":      (r'"status"', "Spring Boot Actuator"),
    "/actuator/env":         (r"propertySources", "Spring Boot /actuator/env (секреты!)"),
    "/swagger.json":         (r'"openapi"|"swagger"', "Swagger/OpenAPI спецификация открыта"),
    "/api-docs":             (r'"openapi"|"swagger"', "api-docs открыты"),
    "/graphql":              (r'"data"|"errors"', "GraphQL endpoint (проверь introspection)"),
    "/robots.txt":           (r"Disallow", "robots.txt (инфо для разведки, не уязвимость)"),
}

ADMIN_PATHS = {
    "/admin":          "админ-панель без авторизации? (смотри код ответа)",
    "/administrator":  "Joomla admin",
    "/wp-admin/":      "WordPress admin (норм, если закрыт авторизацией)",
    "/phpmyadmin":     "phpMyAdmin открыт",
    "/jenkins":        "Jenkins открыт",
    "/kibana":         "Kibana открыт",
    "/solr":           "Apache Solr админка",
    "/rabbitmq":       "RabbitMQ management",
    "/portal":         "портал (инфо)",
}

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
]

STATUS_RE = re.compile(r"^(https?://\S+?)\s*\[(\d+)\]", re.I)


def request(url: str, method: str = "GET", timeout: int = 10):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA}, method=method)
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, dict(r.headers), r.read(100_000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(50_000)
    except Exception:
        return None, {}, b""


def extract_urls(live_file: str) -> list:
    urls = []
    with open(live_file) as f:
        for line in f:
            m = STATUS_RE.match(line.strip())
            if m:
                urls.append(m.group(1))
            elif line.strip().startswith("http"):
                urls.append(line.strip().split()[0])
    return list(dict.fromkeys(urls))


def check_base_url(base: str, timeout: int) -> list:
    findings = []
    base = base.rstrip("/")

    status, headers, body = request(base, timeout=timeout)
    if status is None:
        return findings

    # security headers
    missing = [h for h in SECURITY_HEADERS if not headers.get(h)]
    if missing:
        findings.append({"url": base, "type": "missing_headers",
                         "note": f"нет заголовков: {', '.join(missing)}", "status": "INFO"})

    # CORS с отражением Origin
    try:
        req = urllib.request.Request(base, headers={"User-Agent": UA, "Origin": "https://evil.example.com"})
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            acao = r.headers.get("Access-Control-Allow-Origin", "")
        if acao == "https://evil.example.com":
            acac = request(base + "/", timeout)[1].get("Access-Control-Allow-Credentials", "")
            sev = "HIGH" if acac.lower() == "true" else "MEDIUM"
            findings.append({"url": base, "type": "cors_reflection",
                             "note": "Access-Control-Allow-Origin отражает произвольный Origin"
                                     + (" + Allow-Credentials: true" if sev == "HIGH" else ""),
                             "status": sev})
    except Exception:
        pass

    # TRACE-метод
    try:
        req = urllib.request.Request(base, headers={"User-Agent": UA}, method="TRACE")
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            if r.status == 200:
                findings.append({"url": base, "type": "trace_enabled",
                                 "note": "метод TRACE разрешён (Cross-Site Tracing)", "status": "LOW"})
    except Exception:
        pass

    # чувствительные пути
    for path, (sig, desc) in SENSITIVE_PATHS.items():
        st, hd, bd = request(base + path, timeout=timeout)
        if st is None:
            continue
        text = bd[:20_000].decode("utf-8", "replace")
        if st == 200 and re.search(sig, text, re.I):
            sev = "HIGH" if path in ("/.git/HEAD", "/.env", "/actuator/env") else "MEDIUM"
            if path == "/robots.txt":
                sev = "INFO"
            findings.append({"url": base + path, "type": "sensitive_path",
                             "note": desc, "status": sev})

    # админ-панели
    for path, desc in ADMIN_PATHS.items():
        st, hd, bd = request(base + path, timeout=timeout)
        if st is not None and st < 400 and st != 401 and st != 403:
            title_like = bd[:5000].decode("utf-8", "replace")
            if len(title_like) > 200:  # не пустая заглушка
                findings.append({"url": base + path, "type": "admin_panel",
                                 "note": f"{desc} (HTTP {st}) — проверь, нужна ли авторизация",
                                 "status": "MEDIUM"})
    return findings


def main():
    ap = argparse.ArgumentParser(description="Misconfig: чувствительные файлы, headers, CORS, админки")
    ap.add_argument("hosts_file", help="файл от recon.py (*_live.txt) или список URL")
    ap.add_argument("-o", "--outdir", default="misconfig_out")
    ap.add_argument("-t", "--threads", type=int, default=15)
    ap.add_argument("--timeout", type=int, default=10)
    args = ap.parse_args()

    urls = extract_urls(args.hosts_file)
    print(f"[*] Проверяю {len(urls)} хостов ...")

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {ex.submit(check_base_url, u, args.timeout): u for u in urls}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            results.extend(fut.result())
            if i % 20 == 0:
                print(f"    ... {i}/{len(urls)}, находок: {len(results)}")

    os.makedirs(args.outdir, exist_ok=True)
    out = os.path.join(args.outdir, "misconfig_findings.txt")
    with open(out, "w") as f:
        for r in sorted(results, key=lambda x: {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}[x["status"]]):
            f.write(f"[{r['status']}] [{r['type']}] {r['url']}\n    {r['note']}\n\n")
    print(f"[+] Находок: {len(results)} -> {out}")


if __name__ == "__main__":
    main()
