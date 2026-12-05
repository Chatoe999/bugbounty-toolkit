#!/usr/bin/env python3
"""
web_checks.py — лёгкие проверки веб-уязвимостей на URL с параметрами.

Проверки (безопасный, "мягкий" режим по умолчанию):
  * reflect  — XSS: рефлексия уникального маркера в HTML-ответе
               (маркер не содержит исполняемого кода, это только разведка.
               Рабочий payload подбирается ВРУЧНУЮ и проверяется вручную).
  * redirect — open redirect: подменяем redirect-параметр на междоменный маркер
               и смотрим Location. Не ходит по редиректу.
  * ssrf     — эвристика: URL-подобные параметры (url=, path=, src=, callback=...)
               помечаются как кандидаты для ручной проверки SSRF.
  * error    — SQLi-эхо: строковые SQL-ошибки в ответе (признак уязвимости
               или чувствительного вывода).

Этика: эти проверки не ломают данные и не запускают разрушающих действий.
Использовать ТОЛЬКО в scope программы bug bounty.

Примеры:
    python3 web_checks.py recon_out/example.com_urls_with_params.txt -o output/
    python3 web_checks.py urls.txt --deep   # + лёгкие LFI-пробы (../etc/passwd маркер)
"""

import argparse
import concurrent.futures as cf
import os
import re
import ssl
import urllib.parse
import urllib.request

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE
UA = "Mozilla/5.0 (compatible; bugbounty-webchecks/1.0)"

MARKER = "x1y2z3q9MARKER"          # уникальный, не-исполняемый маркер
REDIRECT_CANARY = "https://example.com/.well-known/bb-canary"

SQL_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql",
    "unclosed quotation mark", "quoted string not properly terminated",
    "sql syntax", "psql:", "pg_query()", "sqlite3.operationalerror",
    "odbc", "ORA-", "Microsoft Access Driver", "DB2 SQL error",
]

SSRF_PARAM_HINTS = {
    "url", "uri", "path", "dest", "redirect", "redirect_uri", "redirect_url",
    "return", "return_url", "returnTo", "next", "target", "rurl", "continue",
    "callback", "link", "site", "src", "source", "file", "page", "fetch",
    "img", "domain", "from", "proxy", "host", "feed",
}

XSS_CONTEXT_RE = re.compile(re.escape(MARKER), re.I)


def _http_request(url: str, timeout: int):
    """GET-запрос через urllib. Возвращает (status, headers, body_str) или None."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, dict(r.headers), r.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(50_000).decode("utf-8", "replace")
    except Exception:
        return None, {}, ""


def http_get(url: str, timeout: int = 10):
    """Обычный GET (редиректы следуются)."""
    return _http_request(url, timeout)


def http_get_noredirect(url: str, timeout: int = 10):
    """GET без следования за редиректами — для проверки open redirect."""
    handler = urllib.request.HTTPRedirectHandler()
    handler.redirect_request = lambda *a, **k: None
    opener = urllib.request.build_opener(handler)

    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with opener.open(req, timeout=timeout) as r:
                return r.status, dict(r.headers), r.read(200_000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            # redirect_request вернул None -> 3xx приходит как HTTPError
            return e.code, dict(e.headers), e.read(50_000).decode("utf-8", "replace")
    except Exception:
        return None, {}, ""


def classify_param(name: str) -> "str | None":
    return "ssrf_candidate" if name.lower() in SSRF_PARAM_HINTS else None


def check_url(url: str, timeout: int = 10, deep: bool = False) -> list:
    """Возвращает список находок: dict(type, url, param, note)."""
    findings = []
    parts = urllib.parse.urlsplit(url)
    qs = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
    if not qs:
        return findings

    for pname in qs:
        kind = classify_param(pname)
        if kind:
            findings.append({"type": kind, "url": url, "param": pname,
                             "note": "URL-подобный параметр — проверь SSRF/redirect вручную"})

    # --- 1. Рефлексия маркера (XSS-разведка): подменяем КАЖДЫЙ параметр ---
    for pname, values in qs.items():
        new_qs = {k: [MARKER if k == pname else v[0]] for k, v in qs.items()}
        probe = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(new_qs, doseq=True)))
        status, headers, body = http_get(probe, timeout)
        if not status or MARKER not in body:
            continue

        # как именно отражается? сырой (не закодированный) — опаснее
        ctx = ""
        idx = body.find(MARKER)
        if idx != -1:
            ctx = body[max(0, idx - 60): idx + 80].replace("\n", " ")
        encoded = urllib.parse.quote(MARKER) in body and MARKER in body
        findings.append({
            "type": "xss_reflection",
            "url": url,
            "param": pname,
            "note": f"сырая рефлексия; контекст: ...{ctx[:140]}..."
                    + (" (частично закодирован)" if encoded else ""),
        })

    # --- 2. Open redirect (только redirect-подобные параметры) ---
    for pname in qs:
        if pname.lower() not in SSRF_PARAM_HINTS:
            continue
        new_qs = {k: [REDIRECT_CANARY if k == pname else v[0]] for k, v in qs.items()}
        probe = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(new_qs, doseq=True)))
        status, headers, body = http_get_noredirect(probe, timeout)
        loc = headers.get("Location", "")
        if loc and "example.com" in urllib.parse.urlsplit(loc).netloc:
            findings.append({"type": "open_redirect", "url": url, "param": pname,
                             "note": f"Location: {loc}"})
        elif status and status in (301, 302, 303, 307) and "example.com" in body[:500]:
            findings.append({"type": "open_redirect", "url": url, "param": pname,
                             "note": "домен-канарейка в теле редиректа"})

    # --- 3. SQL-ошибки в ответе ---
    status, headers, body = http_get(url, timeout)
    if body:
        low = body.lower()
        for err in SQL_ERRORS:
            if err.lower() in low:
                findings.append({"type": "sql_error_echo", "url": url, "param": "*",
                                 "note": f"строка ошибки: '{err}'"})
                break

    # --- 4. (deep) LFI-проба: ../-маркер, без чтения реальных файлов ---
    if deep:
        for pname, values in qs.items():
            if pname.lower() not in {"file", "path", "page", "template", "include", "load", "read", "doc", "view"}:
                continue
            new_qs = {k: [("....//....//etc/hostname" if k == pname else v[0])] for k, v in qs.items()}
            probe = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(new_qs, doseq=True)))
            status, headers, body = http_get(probe, timeout)
            if body and ("root:" in body or "boot" in body[:200] and "localhost" in body):
                findings.append({"type": "lfi_possible", "url": url, "param": pname,
                                 "note": "похож на вывод файла — проверь вручную"})
    return findings


def main():
    ap = argparse.ArgumentParser(description="Лёгкие веб-проверки (XSS-рефлексия, redirect, SSRF-кандидаты, SQL-эхо)")
    ap.add_argument("urls_file", help="файл с URL (лучше *_urls_with_params.txt)")
    ap.add_argument("-o", "--outdir", default="webfinds")
    ap.add_argument("-t", "--threads", type=int, default=20)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--limit", type=int, default=300, help="максимум URL для проверки")
    ap.add_argument("--deep", action="store_true", help="включить LFI-пробы")
    args = ap.parse_args()

    with open(args.urls_file) as f:
        urls = [l.strip() for l in f if l.strip().startswith("http")][:args.limit]
    print(f"[*] Проверяю {len(urls)} URL ...")

    all_findings: list = []
    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {ex.submit(check_url, u, args.timeout, args.deep): u for u in urls}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            all_findings.extend(fut.result())
            if i % 25 == 0:
                print(f"    ... {i}/{len(urls)}, находок: {len(all_findings)}")

    os.makedirs(args.outdir, exist_ok=True)
    out = os.path.join(args.outdir, "web_checks_findings.txt")
    by_type: dict = {}
    with open(out, "w") as f:
        for fd in all_findings:
            by_type.setdefault(fd["type"], []).append(fd)
            f.write(f"[{fd['type']}] {fd['url']}  param={fd['param']}\n"
                    f"    {fd['note']}\n\n")

    print(f"[+] Находки: {len(all_findings)} -> {out}")
    for t, items in by_type.items():
        print(f"    {t}: {len(items)}")
    print("[i] XSS-рефлексия = только маркер. Рабочие payload'ы и подтверждение — ВРУЧНУЮ.")


if __name__ == "__main__":
    main()
