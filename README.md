# Автоматизированный мониторинг и реагирование на угрозы

Учебный проект на Python 3.8+, который анализирует логи Suricata, проверяет IP-адреса через VirusTotal API v3, получает сведения о CVE через **Vulners API**, рассчитывает риск, имитирует реагирование и сохраняет отчёты с графиками.

> Проект предназначен для безопасной демонстрации. Он не эксплуатирует уязвимости и не меняет настройки межсетевого экрана. «Блокировка» IP — только сообщение в консоли и запись в журнал.

## Источники данных

1. **Suricata EVE JSON** — `logs/sample_suricata.json`. Из событий `alert` извлекаются исходные IP, идентификаторы CVE, сигнатуры, временные метки и severity.
2. **VirusTotal IP address API v3** — `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}`. Для исходных IP из событий Suricata запрашиваются `last_analysis_stats` (malicious, suspicious, harmless, undetected, timeout) и `reputation`. Авторизация выполняется заголовком `x-apikey`. Клиент: `src/security_monitoring/virustotal_client.py`.
3. **Vulners API v3 — Full data by ID** — `POST https://vulners.com/api/v3/search/id/` с телом `{"id": ["CVE-..."], "fields": ["*"]}`. Для CVE из сигнатур Suricata извлекаются CVSS, описание, название, дата публикации и ссылка на бюллетень. Авторизация выполняется заголовком `X-Api-Key`. Клиент: `src/security_monitoring/vulners_client.py`.

Таким образом, проект использует два внешних API — VirusTotal и Vulners — и локальный источник событий Suricata. Для полноценной работы обоих внешних сервисов нужны собственные API-ключи. 

Документация API:
- [Vulners Quickstart](https://docs.vulners.com/docs/quickstart/)
- [Vulners Search API: Full data by ID](https://docs.vulners.com/docs/api/search/)
- [VirusTotal IP address report](https://docs.virustotal.com/reference/ip-info)
- [VirusTotal API overview](https://docs.virustotal.com/docs/api-overview)

## Ключи API и приватность

Ключи читаются из локального `.env` или переменных окружения. В репозитории хранится только `.env.example`:

```dotenv
VT_API_KEY=
VULNERS_API_KEY=
```

Получить ключи можно в личных кабинетах [VirusTotal](https://www.virustotal.com/gui/my-apikey) и [Vulners](https://vulners.com/). Файл `.env` исключён через `.gitignore`.

Для VirusTotal в проекте действует дополнительная проверка: наружу отправляются только глобально маршрутизируемые IP. Частные, loopback, link-local и зарезервированные адреса (включая TEST-NET из демонстрационного файла) не отправляются. Не передавай во внешние сервисы внутренние, конфиденциальные или персональные индикаторы без разрешения.

## Офлайн-демонстрация

`data/vulners_cache.json` и `data/virustotal_cache.json` содержат небольшие учебные фикстуры, чтобы программа могла продемонстрировать полный конвейер без API-ключей и сетевого доступа. Они явно помечаются как локальные демонстрационные данные и **не выдаются за актуальный ответ API**. В режиме `--offline` внешние API не вызываются.

В обычном режиме реальные ответы API имеют приоритет; при отсутствии ключа, недоступности сервиса, превышении лимита или отсутствии CVE программа продолжает работу и использует совпадающую локальную запись, если она имеется.

## Корреляция и оценка риска (блок А)

События Suricata группируются по паре `source_ip + CVE ID`. Если CVE в событии отсутствует, оно относится к сетевой аномалии. Результат VirusTotal сопоставляется с группой по `source_ip`, сведения Vulners — по `CVE ID`.

Формула итогового риска (0–100):

```text
Risk = 0.50 × CVSS_norm
     + 0.20 × Frequency
     + 0.15 × SuricataSeverity
     + 0.15 × VirusTotalDetection
```

Где:
- `CVSS_norm = CVSS × 10`; если CVSS неизвестен — нейтральное значение 50/100;
- `Frequency = min(число событий / frequency_reference, 1) × 100`;
- `SuricataSeverity = ((4 − минимальный severity) / 3) × 100` — в Suricata значение 1 серьёзнее 4;
- `VirusTotalDetection = malicious / total_engines × 100`.

Если CVSS или VirusTotal недоступны, соответствующий фактор получает нейтральное значение 50, а неизвестность отдельно отражается полями `cvss_known` и `virustotal_known`. Неизвестный результат не означает, что объект безопасен. 

Пороги в `config.example.json`:

| Итоговая оценка | Уровень |
|---:|---|
| 0–24,99 | Низкий (`low`) |
| 25–49,99 | Средний (`medium`) |
| 50–74,99 | Высокий (`high`) |
| 75–100 | Критический (`critical`) |

## Реагирование

- Низкий риск — запись события в журнал.
- Средний — предупреждение в консоли и журнале.
- Высокий — уведомление в консоли и журнале.
- Критический — уведомление и имитация блокировки IP.

Реальное правило firewall не создаётся.

## Отчёты и графики

По умолчанию создаются:

- `reports/threat_report.json`;
- `reports/threat_report.csv`;
- `reports/top_source_ips.png`;
- `reports/risk_distribution.png`.

Отчёт содержит IP, CVE, число событий, CVSS, источник и ссылку на сведения об уязвимости, число срабатываний VirusTotal, Risk Score, уровень риска и предпринятое действие. В метаданных указывается, какие источники доступны и откуда получены данные (API или локальная фикстура).

## Структура проекта

```text
security-monitoring/
├── main.py
├── config.example.json
├── .env.example
├── .gitignore
├── requirements.txt
├── pyproject.toml
├── README.md
├── data/
│   ├── vulners_cache.json
│   └── virustotal_cache.json
├── logs/
│   └── sample_suricata.json
├── reports/
│   ├── threat_report.json
│   ├── threat_report.csv
│   ├── top_source_ips.png
│   └── risk_distribution.png
├── src/security_monitoring/
│   ├── analyzer.py
│   ├── config.py
│   ├── data_collector.py
│   ├── vulners_client.py
│   ├── virustotal_client.py
│   ├── reporter.py
│   └── responder.py
└── tests/
    └── test_monitor.py
```

## Установка

Python 3.8 или новее:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
Copy-Item .env.example .env
python -m pip install -r requirements.txt
```

Linux / macOS:

```bash
python -m venv .venv
source .venv/bin/activate
cp .env.example .env
python -m pip install -r requirements.txt
```

Заполнить локальный `.env` ключами VirusTotal и Vulners. Если ключа одного из сервисов нет, соответствующая онлайн-проверка будет пропущена; обработка логов и доступные локальные данные продолжат использоваться.

## Запуск

Офлайн-демонстрация без обращений к внешним API:

```bash
python main.py --offline
```

Обычный запуск с обращением к Vulners и VirusTotal (для CVE в журнале нужен `VULNERS_API_KEY`, для проверки глобальных IP — `VT_API_KEY`):

```bash
python main.py
```

Пример с параметрами:

```bash
python main.py --logs logs/sample_suricata.json --cvss-threshold 8.0 --report-format both --output-dir reports
```

Демонстрационные IP из `logs/sample_suricata.json` принадлежат TEST-NET и намеренно не отправляются в VirusTotal. Для настоящего запроса VT используй собственный журнал с глобально маршрутизируемыми IP, передачу которых внешнему сервису разрешено выполнять.

Параметры командной строки:

| Параметр | Назначение |
|---|---|
| `--logs` | Путь к Suricata EVE JSON / JSONL |
| `--config` | Путь к JSON-файлу настроек |
| `--output-dir` | Каталог отчётов и графиков |
| `--cvss-threshold` | Порог CVSS от 0 до 10 |
| `--report-format` | `json`, `csv` или `both` |
| `--offline` | Не обращаться к Vulners и VirusTotal, использовать локальные учебные фикстуры |

## Тестирование

```bash
python -m pytest
```

Тесты проверяют чтение логов, извлечение CVE, корреляцию, расчёт риска, извлечение CVSS из ответа Vulners, корректный POST-запрос и заголовок `X-Api-Key`, повтор при HTTP 429, обработку ошибки API, VirusTotal-клиент, реагирование и генерацию отчётов.

## Задание повышенной сложности

**Блок А выполнен:** данные Suricata коррелируются с ответами VirusTotal по IP и Vulners по CVE; риск рассчитывается по четырём факторам; каждой угрозе присваивается уровень риска; реализованы разные реакции; отчёт содержит Risk Score и уровень, построены графики.

**Блок Б выполнен:** ключи и настройки вынесены из кода; ключи читаются из `.env`; доступны параметры CLI; ошибки источников обрабатываются без аварийного завершения; ведётся журналирование через `logging`; автотесты находятся в `tests/`.

Команды итоговой проверки:

```bash
python main.py --offline
python -m pytest
```

