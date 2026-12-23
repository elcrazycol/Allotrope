# Allotrope (ATP/1)

**Allotrope Transport Protocol** — цензуроустойчивый полиморфный туннель для жёсткого DPI: игры с низким пингом, обход блокировок, полный VPN, стриминг и выживание при шатдаунах.

> Инженерное имя зафиксировано: **Allotrope** (вещество, существующее в нескольких структурных формах). Протокол: **ATP/1**, CLI: `atp`. Историческое рабочее имя — UTBP.
>
> **Топология v1:** self-hosted, direct (один узел = ингресс + exit, одна VPS/сервер), без multi-hop. Пул серверов и auto-select — этап M4.

## Идея

Одно зашифрованное ядро туннеля и сменные **носители** с легитимными «легендами»: WebRTC-звонок (DTLS-SRTP поверх UDP) для игр и голоса, HTTPS-сайт (TLS 1.3 + HTTP/2/WebSocket) для веба, HTTP/3 (QUIC), CDN-фронт, экспериментальный игровой UDP и аварийный низкоскоростной канал.

## Статус: M1 — PoC ядра (plain UDP)

**Важно:** текущий транспорт — обычный UDP с 1-байтовым тегом конверта. Он **не маскируется** и нужен только для проверки ядра. Stealth-носители (TLS/decoy, DTLS-SRTP) — M2/M3.

Что уже работает:

| Компонент | Статус |
|---|---|
| Гибридный KEM X25519 + ML-KEM-768, Ed25519 identity, ChaCha20-Poly1305, HKDF-SHA256 | ✅ |
| OSH — Oblivious Stealth Handshake, 1-RTT, привязка к cover-exporter | ✅ |
| ATP-кадры: типы, AAD-аутентификация заголовка, 48-битный PN, anti-replay окно 256 | ✅ |
| Мультиплексирование: datagram / stream / ACK / ping / pong / control | ✅ |
| FEC: систематический Reed-Solomon над GF(256), восстановление до `r` потерянных шардов | ✅ |
| Надёжный поток: ACK + SACK, RTO с backoff, fast retransmit, reassembly | ✅ |
| Congestion control: NewReno + RFC 6298 RTT/RTO, cwnd cap 4 MiB | ✅ (baseline) |
| CLI: `keygen`, `server`, `ping`, `echo`, `bench` | ✅ |
| Медиа/TLS/CDN-носители, decoy, пул, TUN, Android/iOS | ⏳ M2–M6 |

### Быстрый старт

```bash
cargo build --release

# 1. Идентичность сервера
./target/release/atp keygen
# seed=...   (сохранить в секрете)
# pubkey=... (передать клиентам)

# 2. Сервер (self-hosted узел: ингресс + exit)
./target/release/atp server --bind 0.0.0.0:4433 --seed <seed>

# 3. Клиент (в другом терминале)
./target/release/atp ping  --server <ip>:4433 --pubkey <pubkey> --count 20
./target/release/atp echo  --server <ip>:4433 --pubkey <pubkey> --message "hello allotrope"
./target/release/atp bench --server <ip>:4433 --pubkey <pubkey> --size-mb 64
```

`bench` — загрузка через надёжный поток (MSS 1100 по умолчанию, SACK/ARQ/NewReno); сервер печатает свой замер и подтверждает приём всех данных.

### Результаты M1 (local loopback, Apple Silicon arm64, release)

| Метрика | Значение |
|---|---|
| OSH handshake | ~0.4–0.9 мс |
| PING/PONG RTT (10 замеров) | avg ~0.3 мс, p95 ~1 мс |
| Echo RTT | ~0.14 мс |
| Upload 64 MiB (MSS 1100) | ~65 MiB/s (~550 Мбит/с), 1 поток |
| Upload 64 MiB (MSS 1200) | ~73 MiB/s (~610 Мбит/с), 1 поток |
| Unit-тесты | 38 + 1 (envelope), все зелёные |

Это проверка корректности ядра на loopback, а не DPI-тест и не показатель на реальной сети (там добавятся RTT до узла, потери, троттлинг и стоимость cover-слоя).

## Структура репозитория

```
crates/
  atp-core/       # crypto, OSH, frame, replay, fec, session, stream, cc
  atp-carriers/   # M1: plain UDP carrier (каркас под будущие cover-носители)
  atp-cli/        # бинарь `atp`: keygen, server, ping, echo, bench
docs/
  DESIGN.md       # дизайн-док v0.2: угрозы, архитектура, протокол, носители, roadmap
```

## Документация

- [docs/DESIGN.md](docs/DESIGN.md) — полный дизайн: модель угроз, полиморфная архитектура, каталог носителей, ATP/1, OSH, криптография, выбор из пула, платформы, методика испытаний, дорожная карта.

## Дальше

- **M2:** TLS 1.3 + H2/WS носитель с decoy reverse proxy и ACME, браузерный ClientHello-шаблон, прокси-план (SOCKS5).
- **M3:** медиа-носитель DTLS-SRTP (WebRTC-совместимый), decoy-поведение, SRTP-обёртка кадров, пейсинг.
- **M5:** TUN-клиенты Windows/macOS и Android VpnService.
- **M4/M6:** пул и auto-select, миграция, QUIC/CDN, survival-режим.
