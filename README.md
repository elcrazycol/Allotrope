# Allotrope (ATP/1)

**Allotrope Transport Protocol** — цензуроустойчивый полиморфный туннель для жёсткого DPI: игры с низким пингом, обход блокировок, полный VPN, стриминг и выживание при шатдаунах.

> Инженерное имя зафиксировано: **Allotrope** (вещество, существующее в нескольких структурных формах). Протокол: **ATP/1**, CLI: `atp`. Историческое рабочее имя — UTBP.
>
> **Топология v1:** self-hosted, direct (один узел = ингресс + exit, одна VPS/сервер), без multi-hop. Пул серверов и auto-select — этап M4.

## Идея

Одно зашифрованное ядро туннеля и сменные **носители** с легитимными «легендами»: TLS 1.3 + WebSocket/HTTPS с decoy-сайтом (M2), WebRTC-звонок (DTLS-SRTP поверх UDP) для игр и голоса (M3), HTTP/3 (QUIC), CDN-фронт и аварийный низкоскоростной канал.

## Статус

| Этап | Статус |
|---|---|
| **M0** Дизайн | ✅ `docs/DESIGN.md` v0.3 |
| **M1** Ядро + plain UDP PoC | ✅ OSH (X25519+ML-KEM-768), AEAD-кадры, anti-replay, RS-FEC, надёжные потоки (ACK/SACK, ARQ, NewReno), CLI `ping`/`echo`/`bench` |
| **M2** TLS/WS-носитель + decoy + SOCKS5 | ✅ PoC: TLS 1.3 + WebSocket, decoy-сайт «Kestrel Metrics», dev-PKI (`certgen`), SOCKS5 CONNECT-прокси через exit, `ping`/`echo`/`bench` поверх TLS |
| **M3** Медиа-носитель DTLS-SRTP | ⏳ следующий |
| **M4** Пул, auto-select, миграция | ⏳ |
| **M5** TUN-клиенты Windows/macOS/Android | ⏳ |
| **M6** QUIC/CDN/survival | ⏳ |

### M2: что именно сделано (и чего пока нет)

Сделано:
- **TLS 1.3 + HTTP/1.1 WebSocket** носитель (`rustls` + `tokio-tungstenite`), ALPN `http/1.1`. На проводе — настоящий TLS 1.3 (`TLS_AES_256_GCM_SHA384`) и WebSocket upgrade на `GET /api/events`; внутри бинарных WS-сообщений — конверт `[kind][payload]` (OSH init / OSH resp / ATP-кадр).
- **Decoy-сайт**: `GET /` отдаёт HTML-дашборд «Kestrel Metrics — Status», `/assets/app.css`, `/assets/app.js` (сам открывает WebSocket на тот же `/api/events`), `/healthz` → JSON 200, `/favicon.ico` → 204, остальное → 404. Обычный запрос на `/api/events` без Upgrade получает 404, а не 101. После 101 без валидного OSH соединение закрывается — туннель не раскрывается.
- **`atp certgen`**: dev CA + сертификат сервера (PEM). Сервер также принимает любые PEM `--cert/--key`, включая полноценные ACME/Let's Encrypt-сертификаты; клиент без `--tls-ca` проверяет по системным/WebPKI-корням.
- **SOCKS5-прокси** (`atp socks`): TCP CONNECT, no-auth, IPv4/IPv6/domain (домен резолвится на exit-узле), коды ошибок SOCKS5, один мультиплексированный ATP-сеанс на множество локальных TCP-соединений.
- **Мультиплексированный node** (`crates/atp-cli/src/node.rs`): `OPEN_TCP` / `OPEN_OK` / `OPEN_ERR` / `CLOSE` control-кадры, потоки с независимыми `StreamSender`/`StreamReceiver`, отложенный `CLOSE` после `sender.is_drained()` (без обрезания ответов).
- Обратная совместимость: plain-UDP режим (`--carrier udp`) продолжает работать для `ping`/`echo`/`bench`.

Пока нет (честные ограничения M2-PoC):
- HTTP/2-вариант носителя и ротация **браузерных** ClientHello-отпечатков (сейчас TLS-стек — `rustls` со своим ClientHello, не Chrome JA3/JA4).
- Автоматический ACME-клиент (сервер просто принимает готовые PEM-сертификаты).
- UDP ASSOCIATE и BIND в SOCKS5 (только TCP CONNECT); per-stream flow control (окно получателя), keepalive/timeout закрытия «мёртвых» потоков.
- `atp socks` работает только с `--carrier tls`; сервер `--carrier udp` не обслуживает proxy-план (UDP-сервер пока про `ping`/`echo`/`bench`).
- Реальные DPI-замеры в сетях РФ (следующие этапы).

## Быстрый старт

```bash
cargo build --release
BIN=./target/release/atp

# 1. Идентичность сервера и dev-сертификаты
$BIN keygen > /tmp/atp_key.txt        # seed=..., pubkey=...
SEED=$(grep '^seed=' /tmp/atp_key.txt | cut -d= -f2)
PUB=$(grep '^pubkey=' /tmp/atp_key.txt | cut -d= -f2)
$BIN certgen --domains localhost,decoy.allotrope.test --out-dir certs

# 2. TLS/WS-сервер (self-hosted ingress+exit) с decoy-сайтом
$BIN server --carrier tls --bind 0.0.0.0:4433 --seed "$SEED" \
  --cert certs/cert.pem --key certs/key.pem

# 3. Клиент
$BIN ping  --server 127.0.0.1:4433 --pubkey "$PUB" --carrier tls --sni localhost --tls-ca certs/ca.pem --count 20
$BIN echo  --server 127.0.0.1:4433 --pubkey "$PUB" --carrier tls --sni localhost --tls-ca certs/ca.pem --message "hello"
$BIN bench --server 127.0.0.1:4433 --pubkey "$PUB" --carrier tls --sni localhost --tls-ca certs/ca.pem --size-mb 64

# 4. SOCKS5-прокси через exit (в другом терминале)
$BIN socks --server 127.0.0.1:4433 --pubkey "$PUB" --carrier tls --sni localhost --tls-ca certs/ca.pem \
  --listen 127.0.0.1:1080 --verbose
curl --socks5-hostname 127.0.0.1:1080 https://example.com/

# 5. Проверка decoy-сайта (активное зондирование)
curl --cacert certs/ca.pem --resolve localhost:4433:127.0.0.1 https://localhost:4433/        # 200, дашборд
curl --cacert certs/ca.pem --resolve localhost:4433:127.0.0.1 https://localhost:4433/admin   # 404
curl --cacert certs/ca.pem --resolve localhost:4433:127.0.0.1 https://localhost:4433/healthz # 200 JSON
```

> Если в окружении выставлен `NO_PROXY` с `localhost`/`127.0.0.1`, curl пойдёт мимо SOCKS: для локальных проверок добавляйте `--noproxy ''`.
>
> Для продакшена: получите обычный сертификат (например, Let's Encrypt) на decoy-домен, укажите `--cert fullchain.pem --key privkey.pem`; клиент — `--server <домен>:443 --carrier tls --sni <домен>` без `--tls-ca`. Путь WebSocket меняется `--ws-path` (одинаково на сервере и клиенте; JS decoy-сайта подхватывает его автоматически).

### M1-режим (plain UDP, не stealthy)

Оставлен для отладки ядра и бенчмарков:

```bash
$BIN server --carrier udp --bind 127.0.0.1:4433 --seed "$SEED"
$BIN ping  --server 127.0.0.1:4433 --pubkey "$PUB" --count 20
$BIN bench --server 127.0.0.1:4433 --pubkey "$PUB" --size-mb 64
```

## Результаты проверки (локально, Apple Silicon arm64, release)

- `cargo test --workspace`: **49 тестов** (38 core + 7 carriers + 4 proxy/SOCKS), все зелёные; `cargo clippy` без замечаний.
- **TLS/WS:** `openssl s_client` подтверждает `TLSv1.3`, `TLS_AES_256_GCM_SHA384`, `Verify return code: 0`; curl по HTTPS получает decoy-дашборд (200), `/admin` → 404, `/api/events` без Upgrade → 404, JS ссылается на `/api/events`.
- **Ping/echo поверх TLS/WS:** OSH handshake ~0.4–0.7 мс (loopback), echo ~0.37 мс, ping p50 ~0.3–1.8 мс (loopback, с шумом планировщика).
- **Bench поверх TLS/WS:** 16 MiB ≈ 58 MiB/s (~485 Мбит/с), 64 MiB ≈ 65.5 MiB/s (~550 Мбит/с) — практически как plain UDP (ядро и WS-обвязка не стали узким местом на loopback).
- **SOCKS5 через TLS/WS exit:** локальные `127.0.0.1` и `localhost` (резолв на exit), 200 КиБ и 2 МиБ скачаны побайтово идентично (~54 MiB/s на loopback), закрытый порт → SOCKS5 rep `0x05`, внешний `https://example.com/` → 200 (~0.4–0.7 с).
- **UDP-регрессия:** ping/echo/bench работают как в M1 (16 MiB ≈ 68 MiB/s).

Это loopback-проверки корректности и производительности ядра/обвязки. Это **не** DPI-тест: TLS-отпечаток пока не браузерный, реальные ТСПУ-замеры и ML-оценка — впереди.

## Структура репозитория

```
crates/
  atp-core/       # crypto, OSH, frame, replay, fec, session, stream, cc
  atp-carriers/   # Carrier trait; plain UDP; TLS 1.3 + WebSocket; decoy site; certgen
  atp-cli/        # бинарь `atp`: keygen, certgen, server, ping, echo, bench, socks
                  #   node.rs — мультиплексированный proxy-рантайм
                  #   proxy_proto.rs — SOCKS5 и control-кодеки
docs/
  DESIGN.md       # дизайн-док v0.3
```

## Дальше

- **M3:** медиа-носитель **DTLS-SRTP** (WebRTC-совместимый транспорт поверх UDP) с decoy-поведением и SRTP-обёрткой кадров для игр/голоса; пейсинг и FEC-профиль для `INTERACTIVE`.
- Затем **M5** (TUN-клиенты Windows/macOS/Android) и **M4** (пул, авто-выбор, миграция).
