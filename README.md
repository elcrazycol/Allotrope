# Allotrope (ATP/1)

**Allotrope Transport Protocol** — цензуроустойчивый полиморфный туннель для жёсткого DPI: игры с низким пингом, обход блокировок, полный VPN, стриминг и выживание при шатдаунах.

> Инженерное имя зафиксировано: **Allotrope** (вещество, существующее в нескольких структурных формах). Протокол: **ATP/1**, CLI: `atp`. Историческое рабочее имя — UTBP.
>
> **Топология v1:** self-hosted, direct (один узел = ингресс + exit, одна VPS/сервер), без multi-hop. Пул серверов и auto-select — этап M4.

## Идея

Одно зашифрованное ядро туннеля и сменные **носители** с легитимными «легендами»: TLS 1.3 + WebSocket/HTTPS с decoy-сайтом (M2), WebRTC-звонок (DTLS-SRTP поверх UDP) для игр и голоса (M3), HTTP/3 (QUIC), CDN-фронт и аварийный низкоскоростной канал (позже).

## Статус

| Этап | Статус |
|---|---|
| **M0** Дизайн | ✅ `docs/DESIGN.md` v0.4 |
| **M1** Ядро + plain UDP PoC | ✅ OSH (X25519+ML-KEM-768), AEAD-кадры, anti-replay, RS-FEC, надёжные потоки (ACK/SACK, ARQ, NewReno), CLI `ping`/`echo`/`bench` |
| **M2** TLS/WS-носитель + decoy + SOCKS5 | ✅ PoC: TLS 1.3 + WebSocket, decoy-сайт «Kestrel Metrics», dev-PKI (`certgen`), SOCKS5 CONNECT-прокси через exit, `ping`/`echo`/`bench` поверх TLS |
| **M3** Медиа-носитель DTLS-SRTP | ✅ PoC: DTLS 1.2 + SRTP (AEAD_AES_128_GCM), RTP-обёртка, STUN Binding Success (decoy ICE), `--carrier media` для `ping`/`echo`/`bench`/`socks` |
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
- `atp socks` работает с `--carrier tls|media` (plain UDP-сервер пока про `ping`/`echo`/`bench`).
- Реальные DPI-замеры в сетях РФ (следующие этапы).

### M3: медиа-носитель DTLS-SRTP (WebRTC-стиль)

Сделано:
- **DTLS 1.2 + `use_srtp`** (`webrtc-dtls`) с self-signed сертификатами и профилями `SRTP_AEAD_AES_128_GCM` / `SRTP_AES128_CM_HMAC_SHA1_80` (выбирается AEAD_AES_128_GCM). Клиент и сервер проходят полноценный DTLS handshake, затем экспортируют SRTP-ключи через `EXTRACTOR-dtls_srtp` (RFC 5764) и создают SRTP-контексты (`webrtc-srtp`).
- **SRTP-обёртка**: конверт ATP `[kind][payload]` укладывается в RTP-пакет (PT 111, 48 кГц Opus-подобный timestamp, случайные SSRC/seq/ts) и шифруется настоящим SRTP (RFC 3711/7714). На проводе — RTP/SRTP с видимым RTP-заголовком и SRTP-тегом.
- **Decoy-поведение**: UDP-порт отвечает на STUN Binding Request валидным **Binding Success Response** с XOR-MAPPED-ADDRESS (как ICE-агент медиа-сервера); DTLS-хендшейк выглядит как у WebRTC-пира; обычный мусор и недешифруемые пакеты молча дропаются.
- **CLI `--carrier media`** для `server`, `ping`, `echo`, `bench`, `socks`. SOCKS5-прокси работает поверх медиа-носителя (ATP-потоки едут в SRTP-датаграммах).
- Серверное ядро для медиа использует тот же OSH + мультиплексированный `Node`, что и TLS-носитель; общий server-session обработчик для всех носителей.

Ограничения M3-PoC:
- Нет полноценного ICE (только STUN-ответ), RTCP, renegotiation, DTLS 1.3; клиент не проверяет DTLS-сертификат (`insecure_skip_verify`, как в WebRTC — аутентификация идёт через Ed25519-подпись в OSH).
- Пока нет шейпинга под медиа-профиль (padding/размеры/каденция 20 мс) и пейсинга — это следующий шаг полировки M3; текущие пакеты меньше типичного видео/аудио и без фонового «комфортного шума».
- Не реализована поддержка реальных браузерных/WebRTC-пиров (ICE/SDP/DTLS role negotiation) — это наш собственный клиент с WebRTC-совместимым wire image.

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

### M3-режим: медиа-носитель DTLS-SRTP (UDP)

```bash
# Сервер (отдельный UDP-порт; можно совмещать с TLS/WS на другом порту)
$BIN server --carrier media --bind 0.0.0.0:4433 --seed "$SEED"

# Клиент
$BIN ping  --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --count 20
$BIN echo  --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --message "hello media"
$BIN bench --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --size-mb 64

# SOCKS5 поверх DTLS-SRTP
$BIN socks --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --listen 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

> В продакшене оба носителя (`tls` на TCP/443 и `media` на UDP/443 или 3478) можно поднять двумя процессами `atp server` с одним и тем же `--seed`/`pubkey` и разными `--bind` (или развернуть за одним хостом). В v1 это self-hosted direct.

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

- `cargo test --workspace`: **54 теста** (38 core + 12 carriers + 4 proxy/SOCKS), все зелёные; `cargo clippy` без замечаний.
- **TLS/WS:** `openssl s_client` подтверждает `TLSv1.3`, `TLS_AES_256_GCM_SHA384`, `Verify return code: 0`; curl по HTTPS получает decoy-дашборд (200), `/admin` → 404, `/api/events` без Upgrade → 404, JS ссылается на `/api/events`.
- **Ping/echo поверх TLS/WS:** OSH handshake ~0.4–0.7 мс (loopback), echo ~0.37 мс, ping p50 ~0.3–1.8 мс (loopback, с шумом планировщика).
- **Bench поверх TLS/WS:** 16 МиБ ≈ 58 МиБ/с (~485 Мбит/с), 64 МиБ ≈ 65.5 МиБ/с (~550 Мбит/с) — практически как plain UDP (ядро и WS-обвязка не стали узким местом на loopback).
- **SOCKS5 через TLS/WS exit:** локальные `127.0.0.1` и `localhost` (резолв на exit), 200 КиБ и 2 МиБ скачаны побайтово идентично (~54 МиБ/с на loopback), закрытый порт → SOCKS5 rep `0x05`, внешний `https://example.com/` → 200 (~0.4–0.7 с).
- **DTLS-SRTP (M3):** handshake (включая DTLS 1.2 + OSH) ~0.47–0.70 мс на loopback; профиль `SRTP_AEAD_AES_128_GCM`; ping p50 ~0.28 мс, echo ~0.15 мс; bench 16 МиБ ≈ 33.6 МиБ/с, 64 МиБ ≈ 34.8 МиБ/с (~292 Мбит/с); STUN Binding Request → валидный Binding Success (type 0x0101, XOR-MAPPED-ADDRESS декодируется в адрес клиента); SOCKS5 поверх media — 200 КиБ побайтово и `https://example.com/` → 200.
- **UDP-регрессия:** ping/echo/bench работают как в M1 (16 МиБ ≈ 68 МиБ/с).

Это loopback-проверки корректности и производительности ядра/обвязки. Это **не** DPI-тест: TLS-отпечаток пока не браузерный, реальные ТСПУ-замеры и ML-оценка — впереди.

## Структура репозитория

```
crates/
  atp-core/       # crypto, OSH, frame, replay, fec, session, stream, cc
  atp-carriers/   # Carrier trait; plain UDP; TLS 1.3 + WebSocket; DTLS-SRTP media;
                  #   decoy site; STUN decoy; certgen
  atp-cli/        # бинарь `atp`: keygen, certgen, server, ping, echo, bench, socks
                  #   node.rs — мультиплексированный proxy-рантайм
                  #   proxy_proto.rs — SOCKS5 и control-кодеки
docs/
  DESIGN.md       # дизайн-док v0.4
```

## Дальше

- **M5:** TUN-клиенты для Windows (Wintun), macOS (utun) и Android (VpnService), split tunneling, kill switch — чтобы `--carrier tls|media` работал как полноценный VPN для всего трафика, а не только SOCKS5.
- **M4:** пул серверов, карта сети, auto-select, ATTACH/миграция и dual-path.
- **Полировка M3:** медиа-профиль (padding/размеры/20-мс каденция, фоновый комфорт-шум), пейсинг, FEC-профиль для `INTERACTIVE`, замеры на реальных сетях.
