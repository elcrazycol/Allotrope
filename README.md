# Allotrope (ATP/1)

<img src="assets/logo/allotrope-logo-256.png" width="132" alt="Allotrope logo">

**Allotrope Transport Protocol** — цензуроустойчивый полиморфный туннель для жёсткого DPI: игры с низким пингом, обход блокировок, полный VPN, стриминг и выживание при шатдаунах.

> Инженерное имя зафиксировано: **Allotrope** (вещество, существующее в нескольких структурных формах). Протокол: **ATP/1**, CLI: `atp`. Историческое рабочее имя — UTBP.
>
> **Топология v1:** self-hosted, direct (один узел = ингресс + exit, одна VPS/сервер), без multi-hop. Пул серверов и auto-select — этап M4.

## Логотип

Ассеты лежат в [`assets/logo/`](assets/logo/): исходник `allotrope-logo.png` (прозрачный фон), `allotrope-logo.svg`, экспорты 16–1024 px и `allotrope-app-icon-1024.png`. Из них собраны иконка/меню-бар macOS (`clients/macos/Resources/`) и адаптивные + legacy иконки Android (`clients/android/app/src/main/res/mipmap-*`).

## Установка сервера одной командой

Готовый установщик для чистого KVM VPS (Debian 12/13, Ubuntu 22.04/24.04). Сам ставит пакеты, бинарник (или собирает из исходников), Let's Encrypt, NAT и systemd, затем печатает ключ подписки `ATP1-…`:

```bash
curl -fsSL https://raw.githubusercontent.com/elcrazycol/Allotrope/main/scripts/install.sh | sudo bash
```

Документация сервера: **[Wiki — сервер Allotrope](https://elcrazycol.github.io/Allotrope/server.html)** · [Параметры VPS и домен](https://elcrazycol.github.io/Allotrope/server-plan.html) · [Установка](https://elcrazycol.github.io/Allotrope/server-install.html) · [Панель, подписки и мультисервер](https://elcrazycol.github.io/Allotrope/server-panel.html) · [Обслуживание и аддоны](https://elcrazycol.github.io/Allotrope/server-extras.html) · [Клиенты](https://elcrazycol.github.io/Allotrope/clients.html) · [Помощь](https://elcrazycol.github.io/Allotrope/troubleshooting.html)

Без интерактива:

```bash
curl -fsSL https://raw.githubusercontent.com/elcrazycol/Allotrope/main/scripts/install.sh | sudo bash -s -- \
  --domain status.example.com --email you@example.com --name "My server" --yes
# только Media (UDP/443), без домена и certbot:
curl -fsSL https://raw.githubusercontent.com/elcrazycol/Allotrope/main/scripts/install.sh | sudo bash -s -- --no-tls --name "My server" --yes
```

Исходник установщика: [`scripts/install.sh`](scripts/install.sh). Скрипт идемпотентен: повторный запуск обновляет бинарник/юниты, сохраняя seed и сертификат.

Обновить уже установленный сервер и перезапустить службы:

```bash
sudo atp update
```

## Пользователи и встроенная панель

На сервере с включённой multi-user схемой (`--users-db /etc/allotrope/users.db`) доступна минималистичная админ-панель на `127.0.0.1:8088` (только через SSH-туннель):

```bash
ssh -L 8088:127.0.0.1:8088 root@your-server
# токен: sudo cat /etc/allotrope/panel.token
```

Панель позволяет создавать пользователей с одним ключом на несколько устройств (с лимитом одновременных подключений), задавать квоту трафика и срок действия, сбрасывать счётчик, отзывать/перевыпускать ключ, выключать и удалять пользователя, а также кикать активные сессии. Ключи кодируются в формате `ATP1-…` v3 с per-server `auth` (токен, user/key/device id, quota, expires, max_devices); старые `v1/v2` читаются. Сервер проверяет токен через `AUTH` после OSH/resume и выдаёт каждому устройству уникальный tunnel IP.

**Центральная панель и агенты.** Каждый сервер поднимает агент на `0.0.0.0:8443` (TLS тем же сертификатом, токен в `/etc/allotrope/agent.token`). В панели на главном сервере добавь остальные VPS (`https://домен:8443` + agent token): центральная панель синхронизирует пользователей/ключи/лимиты на все серверы и собирает usage, а общая квота делится между серверами (каждому серверу выдаётся эффективный локальный лимит). Ключ пользователя получается один на все серверы. Порт 8443 должен быть открыт в облачном файрволе/security group.

**Живые подписки и устройства.** У каждого пользователя есть персональная подписная ссылка `https://<сервер>/sub/<secret>` (отдаётся на TLS 443 через тот же decoy-сайт, без нового порта; ответ `no-store`, ключ/серверы/трафик/срок собираются на лету). В панели у пользователя — QR/копирование ссылки, перевыпуск ключа одновременно ротирует и ссылку; отдельный QR ключа остаётся для ручного режима. Клиенты принимают и `ATP1-…`, и ссылку подписки: Android, macOS и Windows обновляют её автоматически (в настройках 15 минут / 1 час / 3 часа, по умолчанию 15 минут) и вручную кнопкой «Обновить» в панели/шторке выбора серверов (на macOS — «Обновить подписку»), показывают реальный расход из подписки (`12.4 / 100 ГБ`) и статус. Устройства: клиенты передают стабильное имя устройства, панель показывает активные сессии по всем серверам (устройство, сервер, tunnel IP, протокол, последняя активность) и позволяет кикнуть одно устройство (на удалённых серверах нужен агент v0.10.0+; старые агенты продолжают работать, но без списка устройств). Серверы можно переименовывать прямо в панели (имя попадает в ключи/подписки), а установщик настраивает ежедневный бэкап SQLite-баз в `/var/backups/allotrope` (03:30, хранение 30 дней).

### API панели, тарифы и Telegram-боты

В панели появились разделы **«Тарифы»** и **«API»**, а у сервера — версионированный REST API `/api/v1` для ботов и платёжных интеграций:

- **API-токены с правами** (`users:read`, `users:write`, `plans:read`, `plans:write`) создаются и отзываются в панели; секрет вида `atp_…` показывается один раз и хранится в SQLite только как SHA-256. Мастер-токен `panel.token` тоже принимается API как полный доступ.
- **Тарифы**: код, название, описание, срок в днях, лимит трафика (или без лимита), число устройств, справочная цена/валюта. Создаются в панели или через `POST /api/v1/plans`.
- **Подписки**: создание (`POST /api/v1/subscriptions`) сразу по тарифу или вручную, список с фильтрами по имени, `external_id`, статусу, тарифу и сроку (`expiring_before`), детальный просмотр с серверами/устройствами, `PATCH` (лимит, срок, устройства, вкл/выкл, `external_id`, `metadata`), удаление.
- **Жизненный цикл**: `POST /api/v1/subscriptions/{id}/renew` по тарифу или на дни (с умным продлением от текущего срока, сбросом трафика по умолчанию), `/reset-traffic`, `/kick`, `/rekey`, кик одного устройства по `lease_id`.
- **Для бота**: `external_id` вроде `tg:123456789` и произвольный `metadata` JSON; готовый пример на Python и все curl-запросы — в [документации API](https://elcrazycol.github.io/Allotrope/server-api.html). API работает и в центральной панели (сразу все серверы), и локально (тогда без `subscription_url`, выдаётся статический `ATP1-…`).
- Токены, тарифы и метаданные лежат в `central.db`/`users.db` и попадают в ежедневный бэкап.

## Несколько серверов в одном ключе

Один ключ подписки `ATP1-…` может содержать несколько серверов с именами. Объединить ключи с разных VPS:

```bash
# в atp из релиза или собранном локально
./target/release/atp profile-merge --name "Мои серверы" --output my-subscription.txt server1.txt server2.txt server3.txt
```

Старые одиночные ключи (`v1`) тоже принимаются и автоматически превращаются в подписку из одного сервера. Одинаковые серверы при слиянии дублируются один раз, совпадающие имена получают суффикс ` 2`, ` 3`.

В Android-, macOS- и Windows-клиентах:
- над переключателем показывается текущий сервер (или `Авто · <выбранный>`);
- тап/клик по названию открывает минималистичный список: **Авто** сверху и сервера по порядку с пингом;
- кнопка **«Пропинговать все»** параллельно проверяет все серверы (шифрованный ATP PING/PONG);
- выбранный сервер запоминается; **Авто** при подключении выбирает сервер с наименьшим пингом;
- смена сервера на лету перезапускает туннель на выбранном сервере.

Команда слияния доступна в `atp` из релиза `v0.2.0+`; ключи, созданные старым установщиком, полностью совместимы.

## Идея

Одно зашифрованное ядро туннеля и сменные **носители** с легитимными «легендами»: TLS 1.3 + WebSocket/HTTPS с decoy-сайтом (M2), WebRTC-звонок (DTLS-SRTP поверх UDP) для игр и голоса (M3), HTTP/3 (QUIC), CDN-фронт и аварийный низкоскоростной канал (позже).

## Статус

| Этап | Статус |
|---|---|
| **M0** Дизайн | ✅ `docs/DESIGN.md` v0.8 |
| **M1** Ядро + plain UDP PoC | ✅ OSH (X25519+ML-KEM-768), AEAD-кадры, anti-replay, RS-FEC, надёжные потоки (ACK/SACK, ARQ, NewReno), CLI `ping`/`echo`/`bench` |
| **M2** TLS/WS-носитель + decoy + SOCKS5 | ✅ PoC: TLS 1.3 + WebSocket, decoy-сайт «Kestrel Metrics», dev-PKI (`certgen`), SOCKS5 CONNECT-прокси через exit, `ping`/`echo`/`bench` поверх TLS |
| **M3** Медиа-носитель DTLS-SRTP | ✅ PoC: DTLS 1.2 + SRTP (AEAD_AES_128_GCM), RTP-обёртка, STUN Binding Success (decoy ICE), `--carrier media` для `ping`/`echo`/`bench`/`socks`, шейпинг `--media-profile plain|voice|video` |
| **M4** Мульти-серверы, auto-select, миграция | 🟡 несколько серверов в одном ключе `ATP1-…`: выбор сервера и «Авто» с выбором первого ответившего сервера в Android/macOS/Windows, пинг всех серверов без ожидания мёртвых, `atp profile-merge`, автоматический failover при недоступности активного сервера; пул серверов/карта сети — дальше |
| **M5** TUN-клиенты Windows/macOS/Android | ✅ Готовы: Windows (`clients/windows`, Tauri + Wintun + служба `AllotropeHelper`), macOS (`clients/macos`, menu bar + helper) и Android (`clients/android`, `VpnService` + виджет), L3 data plane + FEC, `atp tun`, авто-выбор и переключение TLS ↔ Media |
| **M6** QUIC/CDN/survival | ⏳ |

### M2: что именно сделано (и чего пока нет)

Сделано:
- **TLS 1.3 + HTTP/1.1 WebSocket** носитель (`rustls` + `tokio-tungstenite`), ALPN `http/1.1`. На проводе — настоящий TLS 1.3 (`TLS_AES_256_GCM_SHA384`) и WebSocket upgrade на `GET /api/events`; внутри бинарных WS-сообщений — конверт `[kind][payload]` (OSH init / OSH resp / ATP-кадр).
- **Decoy-сайт**: `GET /` отдаёт HTML-дашборд «Kestrel Metrics — Status», `/assets/app.css`, `/assets/app.js` (сам открывает WebSocket на тот же `/api/events`), `/healthz` → JSON 200, `/favicon.ico` → 204, остальное → 404. Обычный запрос на `/api/events` без Upgrade получает 404, а не 101. После 101 без валидного OSH соединение закрывается — туннель не раскрывается.
- **`atp certgen`**: dev CA + сертификат сервера (PEM). Сервер также принимает любые PEM `--cert/--key`, включая полноценные ACME/Let's Encrypt-сертификаты; клиент без `--tls-ca` проверяет по системным/WebPKI-корням.
- **SOCKS5-прокси** (`atp socks`): TCP CONNECT, no-auth, IPv4/IPv6/domain (домен резолвится на exit-узле), коды ошибок SOCKS5, один мультиплексированный ATP-сеанс на множество локальных TCP-соединений.
- **Мультиплексированный node** (`crates/atp-node/src/node.rs`): `OPEN_TCP` / `OPEN_OK` / `OPEN_ERR` / `CLOSE` control-кадры, потоки с независимыми `StreamSender`/`StreamReceiver`, отложенный `CLOSE` после `sender.is_drained()` (без обрезания ответов).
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

Полировка M3 (сделано):
- **Медиа-шейпинг** `--media-profile plain|voice|video` (на сервере и клиенте, для media-носителя): интерактивные ATP-кадры (DataDgram, FEC-шарды, Ping/Pong, Ctrl) дополняются RTP header extension (RFC 5285, профиль `0xBEDE`, X-бит) до типичных медиа-размеров: `voice` → 140–220 байт, `video` → 900–1200 байт (RTP-пакет целиком, с округлением extension до 32-битных слов). Расширение входит в RTP-заголовок и аутентифицируется SRTP; приёмник снимает его прозрачно (`rtp_payload`). Bulk `DATA_STREAM` и ACK не паддятся, чтобы не раздувать пропускную способность.
- В `echo`/`ping` поверх `voice`/`video` подтверждена работа SRTP с RTP-расширением; bench с `voice` ≈ 38 MiB/s (bulk не затронут).

Ограничения M3-PoC:
- Нет полноценного ICE (только STUN-ответ), RTCP, renegotiation, DTLS 1.3; клиент не проверяет DTLS-сертификат (`insecure_skip_verify`, как в WebRTC — аутентификация идёт через Ed25519-подпись в OSH).
- Шейпинг пока статический (padding по профилю, без 20-мс каденции, пейсинга и фонового «комфортного шума»); профиль не меняется на лету в зависимости от сети.
- Не реализована поддержка реальных браузерных/WebRTC-пиров (ICE/SDP/DTLS role negotiation) — это наш собственный клиент с WebRTC-совместимым wire image.

### M5 (частично): L3/TUN — полный туннель для IPv4

Сделано:
- **L3-план в `Node`**: сырые IPv4-пакеты передаются как ATP-датаграммы на `flow_id = 0` (`L3_FLOW_ID`); `NodeConfig::client_l3` / `server_l3`, `NodeHandle::send_ip`; на exit-узле пакеты клиента пишутся в TUN, а пакеты из TUN маршрутизируются в сессию по изученному source IP клиента (хаб `ExitL3`).
- **`atp tun`** (клиент, требует root):
  - macOS: `utun` через `SYSPROTO_CONTROL` (`com.apple.net.utun_control`), 4-байтовый AF-заголовок снимается/добавляется; интерфейс настраивается `ifconfig`, маршруты — `route`, best-effort host-route для сервера, чтобы не зациклить транспорт.
  - Linux: `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`), настройка через `ip addr`/`ip link`/`ip route`.
  - Windows: Wintun (`wintun.dll` 0.14.1), PowerShell-настройка адреса/маршрутов/DNS и перехват IPv6; в составе Windows-клиента служба `AllotropeHelper` (`atp helper --service --socket \\.\pipe\allotrope-helper`).
  - По умолчанию добавляет `0.0.0.0/1` и `128.0.0.0/1` (полный туннель), можно `--routes ...` или `--routes none`; `--no-config` — только устройство.
- **Exit-узел**: `atp server --carrier tls|media ... --tun-address 10.7.0.1 [--tun-peer 10.7.0.2] [--tun-netmask 255.255.255.0] [--tun-mtu 1280]` создаёт TUN на сервере и подключает L3 к каждой сессии; proxy/ping/bench продолжают работать на том же узле.
- **FEC для L3-датаграмм** (полировка): `--l3-fec K+R[@flush_ms]` (по умолчанию `4+1`, `flush_ms=2`; `none` отключает) на `atp tun` и exit-сервере. `Node` батчит исходящие IP-пакеты в блоки K и шлёт R шардов чётности (`Session::seal_fec_block`), неполный блок сбрасывается таймером (одиночный пакет дублируется паритетом r=1); приёмная сторона восстанавливает потерянные шарды через Reed-Solomon. Тест с симуляцией потери первого шарда подтверждает доставку всех пакетов.
- **Регрессия**: SOCKS5/ping/echo/bench без `--tun-address` работают как раньше.

Клиенты (готовы в `clients/`):
- **macOS** (`clients/macos`): минимальное menu-bar приложение (универсальный бинарник Apple Silicon + Intel, macOS 11+, установочный `Allotrope-macOS.dmg` с фоном; сборка и DMG автоматически в GitHub Actions). Ввод ключа `ATP1-…` или ссылки подписки один раз, дальше — иконка в строке меню, поповер с переключателем, статусом и пингом по нажатию, названием сервера из панели, строкой метаданных подписки (пользователь/расход/лимит/срок), кнопкой «Обновить подписку», настройками (интервал 15 минут / 1 час / 3 часа) и выходом. Привилегированный helper (`atp helper --socket …`, launchd-демон) ставится один раз через запрос пароля администратора, поднимает `utun`, bypass-маршрут до сервера, маршруты `0.0.0.0/1`+`128.0.0.0/1`, переключает DNS на 1.1.1.1 и IPv6 off с восстановлением при отключении. Поддерживает TLS и Media.
- **Android** (`clients/android`): один экран с большим анимированным переключателем, статусом и пингом по нажатию; ввод ключа или ссылки подписки на отдельном экране (вставка из буфера или сканирование QR-кода камерой через Camera2 + ZXing, без Play Services), автообновление подписки 15 минут / 1 час / 3 часа и ручное «Обновить» в панели выбора серверов. В настройках — переключатели кастомизации главного экрана: имя пользователя, трафик (реальный расход/лимит для подписки или лимит из ключа) и срок действия (минималистичная строка под статусом). Названия серверов и метаданные берутся из панели, устройство отображается в панели по стабильному имени. `VpnService` + Rust JNI (`crates/atp-android`), TUN `10.7.0.2/24` или `10.8.0.2/24`, DNS 1.1.1.1, `0.0.0.0/0` + `::/0` (IPv6 дропается в native, без утечки), свой процесс исключён из VPN. Плюс **виджет 1×1** на домашний экран: белая карточка с логотипом (серый — выключено, цветной — подключено), тап включает/выключает VPN без открытия приложения. Проверено на эмуляторе Android 15 (API 35): TLS и Media — ping ~48–50 мс, DNS/HTTP через туннель, `ifconfig.me` → IP сервера, виджет и первое согласие VPN.
- **Windows** (`clients/windows`): нативное Tauri 2-приложение с интерфейсом в стиле Android-клиента (одно окно с большим переключателем, шторка серверов с пингом, настройки с протоколом и интервалом подписки, трей с «Подключить / Отключить» и «Выход»). Wintun-адаптер, маршруты `0.0.0.0/1`+`128.0.0.0/1`, bypass `/32` до сервера, DNS 1.1.1.1 и перехват IPv6; пинг по нажатию; служба `AllotropeHelper` ставится через UAC при первом подключении (`clients/windows/README.md`). В релизе — `Allotrope-Windows-x64-setup.exe` (NSIS), `.sha256` и portable ZIP; сборка автоматически в GitHub Actions на `windows-latest`.
- **`atp profile-key`**: генерация компактного ключа подписки; формат и клиенты описаны в `clients/README.md`.

Ограничения M5-части:
- **Kill switch на уровне брандмауэра** и **подпись/нотаризация** релизов пока не реализованы; Windows-клиент ставит службу-помощник через UAC, маршруты/DNS/IPv6-перехват поднимает через Wintun (`clients/windows/README.md`).
- Только IPv4 (IPv6-трафик отбрасывается/блокируется, чтобы не утекал мимо туннеля; dual-stack — позже).
- Forwarding/NAT на exit-хосте включаются вручную (см. ниже); маршруты, добавленные `atp tun`/helper'ом, удаляются при выходе.
- FEC L3 работает только для `DATA_DGRAM`-потока; доп. дублирование критичных игровых пакетов (dual-path/dup) и адаптивный выбор K+R по потерям — позже.
- L3-плоскость проверена в Linux-netns на сервере и на Android-эмуляторе (TLS + Media); на реальном macOS-устройстве с root — при первом запуске приложения.

### Полировка ядра: надёжность и производительность

Сделано:
- **Flow control (ACK v2):** в ACK добавлено окно приёма (`recv_window u32`, свободный байт в reassembly-буфере, по умолчанию 32 МиБ); `StreamSender` ограничивает in-flight минимумом из `cwnd` и окна peer'а. Защищает от переполнения памяти на приёмнике и refusals под медленного потребителя.
- **SACK-based fast recovery:** sender отслеживает `sack_high` и `recovery_high`; если после дыры SACK'нут достаточный объём данных (≥ max(3×MSS, 3×DEFAULT_MSS)), потерянный сегмент ретранслируется сразу, без ожидания RTO; cwnd режется один раз на эпизод, выход из recovery по кумулятивному ACK. Тест: потеря сегмента 0 восстанавливается за < 100 мс виртуального времени (RTO min = 200 мс).
- **Pacing:** token bucket со скоростью `cwnd / srtt` и burst до 4×MSS (включается после первого RTT-замера); на loopback пропускная способность не страдает, на реальном RTT отправка сглаживается.
- **Keepalive:** `Node` шлёт зашифрованный PING после 15 с исходящей тишины (настраивается `NodeConfig::with_keepalive_ms`, `0` — выкл.); сервер отвечает PONG; NAT-маппинги и liveness поддерживаются без прикладного трафика.
- **Тесты:** 72 (45 core + 14 carriers + 13 CLI); новые: `flow_control_respects_peer_window`, `sack_fast_retransmit_beats_rto`, `pacing_smooths_bursts_after_rtt_sample`, keepalive участвует в L3/FEC in-memory тесте.

### 0-RTT resumption, KEY_UPDATE и reconnect/ATTACH

Сделано:
- **Session tickets:** сервер выдаёт зашифрованный AEAD-тикет (57 Б: версия + nonce + `ticket_id/session_id/issued_at/expires_at` + тег), ключ тикета выводится из seed'а Ed25519-идентичности (переживает рестарт сервера с тем же `--seed`). Тикет едет хвостом `OshResp` (`[len u16][ticket]`), срок жизни 24 ч (настраивается в тестах), одноразовый (replay-кэш на сервере).
- **0-RTT resume в ядре:** `OshResumeClient::start(ticket, session_id, exporter)` сразу выводит ключи из `(ticket, client_random)`; `established_0rtt()` позволяет слать early data до ответа сервера. `OshServer::resume` валидирует тикет/срок/одноразовость, выводит те же ключи, отвечает confirm-тегом (HMAC-подобный SHA-256 от secret+hello+server_random) и свежим тикетом. Отдельные сообщения `KIND_OSH_RESUME=4`, `KIND_OSH_RESUME_ACK=5`, `KIND_OSH_RESUME_FAIL=6`. Тесты: ранние данные до ack, ротация тикета, replay/expiry/tamper.
- **KEY_UPDATE:** новый тип кадра `KeyUpdate=9`; бит 0 `flags` — key phase. `Session::initiate_key_update()` переключает phase, выводит следующий directional-ключ через HKDF-цепочку и шлёт KeyUpdate; приёмник переключает epoch на первом валидном кадре с новым phase (или на самом KeyUpdate), хранит `prev_recv_key` и принимает опоздавшие кадры старой эпохи. `Node` ротирует ключи автоматически раз в час (`NodeConfig::with_rekey_secs`).
- **Reconnect / migration (ATTACH):**
  - `Node` теперь хранит `Option<Box<dyn Carrier>>`, умеет переживать потерю носителя (событие `NodeEvent::CarrierLost`), держать состояние streams/L3 в grace-окне 60 с и принимать `NodeCmd::ReplaceTransport { carrier, session }` — подмена транспорта и resumed-сессии без потери потоков/IP-маршрутов. L3-пакеты, пришедшие во время обрыва, буферизуются (до 64) и досылаются после ATTACH; для UDP-носителей liveness-таймаут (4×keepalive) объявляет carrier потерянным.
  - Сервер держит in-memory `NodeRegistry` по `session_id`; новое TLS/WS или DTLS/SRTP-соединение с валидным resume-тикетом ATTACHится к живому `Node` (state continuity), а при отсутствии узла (рестарт сервера) создаёт новый `Node` с теми же resumed-ключами.
  - Клиент: `socks` и `tun` запускают reconnect-supervisor — при `CarrierLost` переподключают носитель, делают ticket-resume (fallback на полный handshake, если тикет отклонён), с экспоненциальным backoff 200 мс…5 с и `ReplaceTransport` в живой `Node`.
  - Тесты: `replace_transport_restores_connectivity_and_flushes_offline_l3`, `proxy_stream_survives_transport_replacement` (активный TCP-прокси-поток продолжает работать после смены транспорта и сессии).
- **E2E reconnect:** SOCKS через TLS/WS → сервер убит → перезапущен с тем же seed → клиент сам переподключился: `resumed session 766ed65e ... in 0.15 ms`, session_id сохранён, новый запрос через SOCKS — HTTP 200.

Что осталось из «идеала»: адаптивный FEC/dup по потерям, 20-мс каденция/комфорт-шум медиа-профиля, IPv6/dual-stack и авто-DNS, CLI-интеграция 0-RTT early data (сейчас early data есть в ядре, а reconnect в CLI ждёт resume-ack перед ATTACH), миграция по инициативе клиента без потери носителя (сейчас триггер — потеря/таймаут), персистентность replay-кэша тикетов между рестартами, реальные DPI/ML-замеры.

## Деплой на реальный сервер

Пошаговый чеклист (Debian 13 VPS, Let's Encrypt, NAT/TUN, проверка с Mac по этапам): **[docs/DEPLOY.md](docs/DEPLOY.md)**.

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
# Клиент (шейпинг voice; по умолчанию plain)
$BIN ping  --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --media-profile voice --count 20
$BIN echo  --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --media-profile voice --message "hello media"
$BIN bench --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --size-mb 64

# Сервер с voice-шейпингом:
# $BIN server --carrier media --bind 0.0.0.0:4433 --seed "$SEED" --media-profile voice

# SOCKS5 поверх DTLS-SRTP
$BIN socks --server 127.0.0.1:4433 --pubkey "$PUB" --carrier media --listen 127.0.0.1:1080
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

> В продакшене оба носителя (`tls` на TCP/443 и `media` на UDP/443 или 3478) можно поднять двумя процессами `atp server` с одним и тем же `--seed`/`pubkey` и разными `--bind` (или развернуть за одним хостом). В v1 это self-hosted direct.

### M5-режим: полный L3-туннель (TUN, IPv4, требует root)

```bash
# --- Exit-узел (VPS / Linux; для проверки подойдёт и macOS с utun) ---
# 1) Включить IPv4 forwarding и NAT для туннельной подсети (пример для Linux)
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o eth0 -j MASQUERADE
# (на macOS: sudo sysctl -w net.inet.ip.forwarding=1 и правила pf для 10.7.0.0/24)

# 2) Запустить узел с exit-TUN (carrier tls или media) и FEC 4+1 для L3
sudo $BIN server --carrier media --bind 0.0.0.0:4433 --seed "$SEED" \
  --tun-address 10.7.0.1 --tun-peer 10.7.0.2 --tun-netmask 255.255.255.0 --tun-mtu 1280 \
  --l3-fec 4+1 --media-profile voice

# --- Клиент (macOS utun / Linux TUN; root) ---
sudo $BIN tun --server <ip>:4433 --pubkey "$PUB" --carrier media \
  --address 10.7.0.2 --peer 10.7.0.1 --media-profile voice \
  --routes 0.0.0.0/1,128.0.0.0/1 --mtu 1280 --l3-fec 4+1
# --l3-fec none отключает FEC; формат K+R[@flush_ms], K=1..16, R=1..8

# Проверка: весь IPv4-трафик (curl, ping, игры) идёт через туннель
curl https://example.com/
```

Для TLS-носителя: `--carrier tls --sni <домен> [--tls-ca certs/ca.pem]`; на сервере — `--cert/--key`. Можно совмещать: один узел с `--tun-address` обслуживает и TCP/TLS, и UDP/media сессии (если запустить два процесса с разными `--bind` и одинаковым `--seed`).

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

- `cargo test --workspace`: **72 теста** (45 core + 14 carriers + 13 CLI: proxy/SOCKS, tun, L3 Node, FEC, shaping, flow control, fast recovery, pacing, tickets/resume, KEY_UPDATE, reconnect/ATTACH), все зелёные; `cargo clippy` без замечаний.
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
  atp-profile/    # ключи ATP1-… v3 (v1/v2 совместимость), профили, CarrierArgs
  atp-node/       # мультиплексированный Node, proxy_proto, tun/ExitL3
  atp-client/     # ping/socks/tun-клиент, reconnect/failover, helper, статус
  atp-server/     # серверный рантайм UDP / TLS-WS / DTLS-SRTP
  atp-cli/        # тонкий бинарь `atp`: keygen, certgen, server, ping, echo, bench, socks, tun, profile-key/merge, update, helper
docs/
  DESIGN.md       # дизайн-док v0.8
```

## Дальше

- **Полировка (следующее):** адаптивный FEC/dup по потерям, 20-мс каденция и комфорт-шум медиа-профиля, IPv6/dual-stack, авто-DNS, CLI-интеграция 0-RTT early data, персистентный anti-replay тикетов.
- **M5b:** Windows kill switch, адаптивный FEC.
- **M4:** пул серверов, карта сети, dual-path/multi-carrier migration (автовыбор и failover уже работают).
