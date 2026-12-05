# Bug Bounty Toolkit (Python)

Набор скриптов для авторизованного поиска уязвимостей в bug bounty программах.
Основной язык — Python (только стандартная библиотека, ничего ставить не нужно).
Опциональные внешние инструменты (subfinder, nuclei, ffuf, waybackurls) автоматически
подхватываются, если установлены.

> **Важно — легальность.** Используй эти скрипты ТОЛЬКО на доменах, которые входят
> в scope программы bug bounty (HackerOne, Bugcrowd, Intigriti, YesWeHack, платформа
> самой компании). Тестирование без разрешения — незаконно. Перед запуском перечитай
> policy программы: некоторые запрещают автоматизированное сканирование или требуют
> ограничения скорости. Все проверки здесь — "мягкие": GET-запросы, без деструктивных
> payload'ов, без брутфорса, без DoS.

---

## 1. Состав набора

| Скрипт | Что делает | На вход | На выход |
|---|---|---|---|
| `recon.py` | Субдомены (crt.sh, OTX, HackerTarget, subfinder) + probe живых хостов (статус, тайтл, сервер) | домен | `*_subdomains.txt`, `*_live.txt` |
| `urls.py` | Исторические URL и параметры (Wayback CDX, OTX) | домен | `*_urls.txt`, `*_urls_with_params.txt`, `*_params.txt` |
| `misconfig.py` | Чувствительные файлы (.git, .env, actuator, swagger), security headers, CORS-рефлексия, TRACE, админ-панели | `*_live.txt` | `misconfig_findings.txt` |
| `takeover.py` | Субдоменный takeover по сигнатурам (S3, Heroku, GitHub Pages, Azure, ... 20+ сервисов) | `*_subdomains.txt` | `takeover_findings.txt` |
| `web_checks.py` | Рефлексия маркера (XSS-разведка), open redirect, SSRF-кандидаты, SQL-эхо, (опц.) LFI-проба | `*_urls_with_params.txt` | `web_checks_findings.txt` |
| `pipeline.py` | Оркестратор — гонит всю цепочку одним запуском | домен | всё сразу в `output/<domain>/` |
| `install.sh` | Ставит опциональные Go-инструменты | — | — |

## 2. Установка

```bash
# ничего не нужно — Python 3.8+ и стандартная библиотека
python3 recon.py --help   # проверь, что всё работает

# опционально: внешние инструменты (нужен Go)
./install.sh
# после установки добавь в ~/.bashrc:  export PATH="$PATH:$HOME/go/bin"
```

## 3. Быстрый старт: полный pipeline

```bash
python3 pipeline.py target.com -o output/
```

Результат будет в `output/target.com/`:

```
output/target.com/
├── recon_out/
│   ├── target.com_subdomains.txt       # все субдомены
│   ├── target.com_live.txt             # живые хосты + статус + тайтл
│   ├── target.com_urls.txt             # исторические URL
│   ├── target.com_urls_with_params.txt # URL с параметрами (главный файл для веб-проверок)
│   └── target.com_params.txt           # уникальные имена параметров
├── misconfig_out/misconfig_findings.txt
├── takeover_out/takeover_findings.txt
└── webfinds/web_checks_findings.txt
```

Частичные запуски:

```bash
python3 pipeline.py target.com --skip web_checks      # без веб-проверок
python3 pipeline.py target.com --deep                 # + LFI-пробы
python3 pipeline.py target.com -t 40                  # больше потоков
```

## 4. Отдельные скрипты

```bash
# 1. Разведка
python3 recon.py target.com -o recon_out/ -t 30
python3 recon.py target.com --no-probe        # только субдомены, быстрее

# 2. URL и параметры (после recon)
python3 urls.py target.com -o recon_out/

# 3. Misconfig на живых хостах
python3 misconfig.py recon_out/target.com_live.txt -o misconfig_out/

# 4. Takeover по субдоменам
python3 takeover.py recon_out/target.com_subdomains.txt -o takeover_out/

# 5. Веб-проверки по URL с параметрами
python3 web_checks.py recon_out/target.com_urls_with_params.txt -o webfinds/ --limit 500
```

Если установлен **nuclei**, добавь его поверх живых хостов — это даст максимум находок:

```bash
nuclei -l recon_out/target.com_live.txt -severity low,medium,high,critical -o nuclei_out.txt
```

## 5. Как читать результаты и что делать дальше

### Приоритизация находок (в каком порядке разбирать)

1. **`takeover_findings.txt` [HIGH]** — почти готовый репорт. Но подтверждение всегда
   вручную: проверь CNAME (`dig CNAME sub.target.com`), открой хост, сверь текст-страницу
   с документацией сервиса ("No such app" у Heroku и т.д.). Только если не можешь
   зарегистрировать это имя сам — не репорти.
2. **`misconfig_findings.txt` [HIGH]** — открытый `/.git/HEAD` и `/.env` с секретами.
   Для .git: не выкачивай всё, достаточно продемонстрировать доступ (например,
   показать, что `/.git/config` читается). Для .env — покажи наличие секретов,
   НЕ публикуй значения в репорте.
3. **`web_checks_findings.txt` [xss_reflection]** — это только *рефлексия*, не XSS.
   Открой URL, посмотри контекст рефлексии (`note` в файле подсказывает: в атрибуте,
   в тексте, в JS). Подбери payload вручную под контекст, подтверди исполнение
   (alert(1) / своей куки-меткой) — и только потом репорт.
4. **`cors_reflection` [MEDIUM/HIGH]** — значимо, только если `Allow-Credentials: true`.
   Напиши PoC-страницу с fetch и покажи, что читаешь чужие данные.
5. **`sql_error_echo`** — признак, не уязвимость. Проверь параметр вручную
   (кавычка, `1' OR '1'='1`) — в основном режиме скрипт SQLi не эксплуатирует.
6. **`ssrf_candidate`** — список параметров-кандидатов. Проверяй вручную через
   Burp Collaborator / webhook.site: подставь свой URL и смотри, приходит ли запрос.
7. **`open_redirect`** — подтвердись вручную; сильнее, если redirect идёт с токенами в URL.
8. **`missing_headers` [INFO]** — это находка low/info, репортить стоит только
   если программа принимает такие.

### Ручные проверки, которые скрипты НЕ делают (и не должны)

- Работающие XSS payload'ы под конкретный контекст (после xss_reflection).
- SQLi-инъекции (после sql_error_echo): используй sqlmap ТОЛЬКО если программа
  явно разрешает, со сбережением данных (`--risk=1 --level=1 --threads=1`).
- SSRF через Collaborator, обход редиректов, `gopher://`.
- Аутентификация, IDOR, бизнес-логика — это ручная работа в Burp, самый
  плодоносный класс багов в bounty.

## 6. Типичный рабочий цикл

1. Выбери программу, выпиши scope (main domains, wildcards, исключения) — держи под рукой.
2. `pipeline.py <домен>` — получи карту активов и первичные находки.
3. Открой `*_live.txt`, отсортируй глазами: нестандартные тайтлы, API-хосты,
   staging, старые панели — они чаще всего уязвимы.
4. `misconfig` + `takeover` + `web_checks` находки — разбери по приоритетам выше.
5. Нуклеи (если стоит) поверх live-хостов.
6. Дальше — Burp: пройди по интересным хостам руками (авторизация, IDOR, логика).
7. Репорти по правилам программы: шаги воспроизведения, impact, PoC, без лишних данных.

## 7. Ограничения и советы

- Скрипты делают GET-запросы с умеренной скоростью; для больших программ поднимай
  `--limit` и `-t` постепенно, следи за rate-limit и ответами 429.
- crt.sh иногда отвечает медленно — скрипт делает 3 попытки, иначе просто двигается дальше.
- OTX-сбор по субдоменам ограничен топ-20, чтобы не зависать; увеличь срез в `urls.py`
  (строка с `[:20]`), если доменов много.
- Takeover-сигнатуры — вероятностные. False positive нормальны; подтверждение вручную.
- Все находки — гипотезы, а не готовые уязвимости. Репорт без подтверждённого PoC
  почти всегда уходит в N/A и портит репутацию на платформе.

## 8. Дальше можно добавить

- сканирование с nuclei-шаблонами прямо из pipeline;
- перебор каталогов (ffuf/dirsearch) по живым хостам;
- JS-анализ: выкачивать `.js` файлы, доставать endpoint'ы и ключи (`jsluice`, `trufflehog`);
- мониторинг: cron-запуск pipeline раз в день и diff субдоменов (новые активы = новые баги).
