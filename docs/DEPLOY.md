# Деплой Allotrope: Debian 13 VPS + macOS-клиент

Практический чеклист для первой проверки в реальных условиях блокировок.
Цель первого прогона — не «идеальная невидимость», а рабочий канал и замеры:
что проходит через твой провайдер/мобильную сеть, а что режется.

## 0. Что выбрать

| Параметр | Рекомендация |
|---|---|
| ОС | **Debian 13 (Trixie) minimal** (Ubuntu 24.04 LTS — если провайдер даёт только её) |
| Виртуализация | **KVM** (обязательно: `/dev/net/tun` и `CAP_NET_ADMIN`; OpenVZ/LXC часто без TUN) |
| CPU/RAM | 1 vCPU / **2 ГБ RAM** (на 1 ГБ — добавить 2 ГБ swap перед сборкой) |
| Диск | 10–20 ГБ |
| Сеть | IPv4 + желательно IPv6; открытые **TCP/443** и **UDP/443** (ещё TCP/80 на время выпуска сертификата) |
| Локация | EU (Нидерланды/Финляндия/Германия) — ближе к РФ и хороший аплинк; провайдер без блокировки своих же IP |
| Домен | Крайне желателен для TLS/WS-носителя (Let's Encrypt). Для media-носителя домен не нужен |

> Не бери OpenVZ/LXC-«дешёвки»: `atp server --tun-address` и `atp tun` требуют TUN.

## 1. Подготовка сервера

```bash
# на сервере под root
apt update
apt install -y build-essential pkg-config curl git ca-certificates iptables iproute2

# Rust (если собираем на сервере)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"

# Проверить TUN
ls -l /dev/net/tun       # должен существовать (misc-устройство 10,200)

# Если RAM 1 ГБ — swap перед сборкой
# fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
```

### Копирование кода и сборка

С Mac (из каталога проекта):

```bash
rsync -av --exclude target --exclude .git --exclude certs ./ root@<IP>:/opt/allotrope/
```

На сервере:

```bash
cd /opt/allotrope
cargo build --release -j 2
# бинарник: /opt/allotrope/target/release/atp
```

> Сборка занимает несколько минут и заметно грузит CPU/RAM — это нормально.
> Альтернатива сборке на сервере: собрать `x86_64-unknown-linux-gnu` кросс-компиляцией
> (`cargo zigbuild`) и скопировать один бинарник.

## 2. Идентичность сервера

```bash
mkdir -p /etc/allotrope && chmod 700 /etc/allotrope
/opt/allotrope/target/release/atp keygen | tee /etc/allotrope/key.txt
chmod 600 /etc/allotrope/key.txt
SEED=$(grep '^seed=' /etc/allotrope/key.txt | cut -d= -f2)
PUB=$(grep '^pubkey=' /etc/allotrope/key.txt | cut -d= -f2)
echo "PUB=$PUB"   # PUB передать на Mac (не seed!)
```

**Seed — секрет.** На Mac нужен только `pubkey`.

## 3. TLS-сертификат для TLS/WS-носителя

### Вариант А (рекомендуется для реального теста): свой домен + Let's Encrypt

1. A-запись домена (например, `status.example.com`) → IP сервера.
2. Выпуск сертификата (TCP/80 должен быть временно открыт):

```bash
apt install -y certbot
certbot certonly --standalone -d status.example.com --agree-tos -m you@example.com --non-interactive
# сертификаты: /etc/letsencrypt/live/status.example.com/fullchain.pem и privkey.pem
```

3. Автопродление и перезапуск сервера при обновлении (позже, когда появится systemd-юнит):
   `systemctl restart atp-tls` в deploy-hook certbot.

### Вариант Б (быстрый smoke-тест без домена): dev-сертификаты

```bash
/opt/allotrope/target/release/atp certgen --domains localhost,decoy.allotrope.test --out-dir /etc/allotrope/certs
# на клиенте: --sni localhost --tls-ca <ca.pem>
```

> Для реального DPI-теста нужен настоящий домен и валидный сертификат: тогда клиент
> проверяет сертификат по WebPKI-корням без `--tls-ca`, а decoy-сайт выглядит как обычный HTTPS-сервис.

## 4. NAT / forwarding для полного TUN-туннеля (IPv4)

На сервере (под root; `WAN` — внешний интерфейс, обычно `eth0`/`ens3`/`enp1s0`):

```bash
WAN=$(ip route show default | awk '{print $5; exit}')
echo "WAN=$WAN"

sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o "$WAN" -j MASQUERADE
iptables -A FORWARD -s 10.7.0.0/24 -j ACCEPT
iptables -A FORWARD -d 10.7.0.0/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Сохранить forwarding после перезагрузки:
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-atp.conf
sysctl -p /etc/sysctl.d/99-atp.conf
```

Правила iptables переживут перезагрузку только с `iptables-persistent`/`netfilter-persistent`
или отдельным скриптом. Для первого теста достаточно выполнить их вручную.

Если планируешь вторую TUN-подсеть (например, 10.8.0.0/24 для второго носителя) —
добавь аналогичные правила и для неё.

## 5. Запуск сервера

### Вариант 1: media (DTLS-SRTP, UDP/443) — быстрее всего проверить, домен не нужен

```bash
/opt/allotrope/target/release/atp server \
  --carrier media --bind 0.0.0.0:443 --seed "$SEED" \
  --tun-address 10.7.0.1 --tun-peer 10.7.0.2 --tun-mtu 1280 \
  --l3-fec 4+1 --media-profile voice
```

На проводе: DTLS 1.2 + SRTP, STUN-ответы на probe. Нет домена/сертификата — нормально для media.

> **Важно:** не запускай боевые `atp-tls`/`atp-media` с `--verbose` постоянно.
> На 1 vCPU per-packet логи (`SendIp`/`l3 rx` на каждый пакет) пишутся в journald
> и под нагрузкой браузера/видео вызывают фризы на несколько секунд. Включай
> `--verbose` только коротко для отладки и потом перезапускай без него.

### Вариант 2: TLS/WS (TCP/443 + decoy-сайт)

```bash
/opt/allotrope/target/release/atp server \
  --carrier tls --bind 0.0.0.0:443 --seed "$SEED" \
  --cert /etc/letsencrypt/live/status.example.com/fullchain.pem \
  --key  /etc/letsencrypt/live/status.example.com/privkey.pem \
  --ws-path /api/events
```

Проверка с Mac или сервера:

```bash
curl -sS --resolve status.example.com:443:<IP> https://status.example.com/ | grep -o '<title>[^<]*</title>'
# → <title>Kestrel Metrics — Status</title>
# /admin → 404, /healthz → {"status":"ok",...}
```

> Для TUN через TLS-носитель добавь к команде
> `--tun-address 10.7.0.1 --tun-peer 10.7.0.2 --l3-fec 4+1`.
> Одновременно два TUN-процесса с одной и той же подсетью запускать нельзя:
> либо один носитель с TUN, либо для второго задай другую подсеть (10.8.0.0/24) и NAT.

### systemd (по желанию, после первого ручного успеха)

```ini
# /etc/systemd/system/atp-media.service
[Unit]
Description=Allotrope media exit
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/allotrope/media.env
ExecStart=/opt/allotrope/target/release/atp server --carrier media --bind 0.0.0.0:443 --seed ${SEED} --tun-address 10.7.0.1 --tun-peer 10.7.0.2 --l3-fec 4+1 --media-profile voice
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
```

`/etc/allotrope/media.env` (chmod 600): `SEED=<seed>`. Аналогично `atp-tls.service`.
Перед systemd убедись, что ручной запуск работает, и что порт не занят.

## 6. Проверка с Mac (по этапам)

Сборка на Mac (уже должна работать):

```bash
cd /path/to/UTBP
cargo build --release
BIN=./target/release/atp
```

### Этап 1: связность

```bash
# media (UDP)
$BIN ping  --server <IP>:443 --pubkey "$PUB" --carrier media --count 10
$BIN echo  --server <IP>:443 --pubkey "$PUB" --carrier media --message "hello media"

# TLS/WS (нужен домен + валидный сертификат; --sni = домен, --tls-ca не нужен)
$BIN ping  --server <IP>:443 --pubkey "$PUB" --carrier tls --sni status.example.com --count 10
```

Если ping не проходит: проверь firewall/security-group провайдера (TCP/UDP 443), логи сервера
(`--verbose`), и что клиентский интернет не режет порт.

### Этап 2: SOCKS5 через exit (без root, без TUN)

```bash
$BIN socks --server <IP>:443 --pubkey "$PUB" \
  --carrier tls --sni status.example.com --listen 127.0.0.1:1080 --verbose
```

В другом терминале:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/ -I
curl --socks5-hostname 127.0.0.1:1080 -s https://ifconfig.me; echo   # должен быть IP сервера
# Проверь ресурс, который у тебя блокируется напрямую:
curl --socks5-hostname 127.0.0.1:1080 -I https://<заблокированный-ресурс>/
```

Для media-носителя: те же команды с `--carrier media` (без `--sni`).
Если в окружении задан `NO_PROXY` с localhost — curl пойдёт мимо SOCKS; для локальных проверок
используй `--noproxy ''`.

### Этап 3: полный TUN-VPN (нужен root)

На Mac:

```bash
# ВАЖНО: отключи Mihomo/Clash/AmneziaVPN и другие TUN-VPN: они перехватывают трафик
# к серверу (в тесте из-за Mihomo SSH/клиент не доходили до VPS).
# ВАЖНО: наш TUN только IPv4. Выключи IPv6 на активном интерфейсе:
networksetup -listallnetworkservices
sudo networksetup -setv6off Wi-Fi        # потом вернуть: -setv6automatic

# ВАЖНО: системный DNS (роутер 192.168.x.1) через exit недоступен — поставь публичный DNS:
sudo networksetup -setdnsservers Wi-Fi 1.1.1.1
# потом вернуть: sudo networksetup -setdnsservers Wi-Fi Empty

sudo $BIN tun --server 144.31.28.240:443 --pubkey "$PUB" \
  --carrier tls --sni localhost --tls-ca certs/atp-ca.pem \
  --address 10.7.0.2 --peer 10.7.0.1 --mtu 1280 --l3-fec 4+1
# для media: --carrier media --address 10.8.0.2 --peer 10.8.0.1 --media-profile voice
```

`atp tun` теперь сам:
- подключается к серверу до настройки TUN/маршрутов (ошибка `os error 49` при смене сети больше не возникает);
- ставит и проверяет bypass-маршрут к серверу через физический default gateway (если активен другой TUN-VPN — откажется запускаться с понятным сообщением);
- удаляет добавленные маршруты при выходе по Ctrl-C.

Проверка:

```bash
curl --ipv4 -s https://ifconfig.me; echo     # IP сервера
curl --ipv4 -I https://example.com/
ping -c 3 1.1.1.1
# игры/голос: запускай и смотри задержку/потери
```

Остановка — `Ctrl-C`. Маршруты, добавленные `atp tun`, автоматически не удаляются; на macOS:

```bash
sudo route -n delete -net 0.0.0.0 -netmask 128.0.0.0 2>/dev/null || true
sudo route -n delete -net 128.0.0.0 -netmask 128.0.0.0 2>/dev/null || true
# вернуть IPv6 и DNS:
sudo networksetup -setv6automatic Wi-Fi
sudo networksetup -setdnsservers Wi-Fi Empty
```

Если `atp tun` не запускается / падает на конфигурации utun — пришли вывод с `--verbose` и
`ifconfig`/`netstat -rn | grep utun`; поправим по месту.

## 7. Что ожидать от реальных блокировок

- **TLS/WS на 443 с настоящим доменом** — первый кандидат, чтобы пройти SNI-фильтры и
  выглядеть как обычный HTTPS-сайт. Если IP сервера ещё не заблокирован и TCP/443 не режут —
  SOCKS/TUN должны заработать сразу.
- **Media/DTLS-SRTP на UDP/443** — работает быстро (игры/пинг), но UDP в РФ часто троттлят
  или режут; тогда клиент переключаешь на TLS-носитель вручную (auto-select появится позже).
- **Чего пока нет:** браузерного TLS-отпечатка (у нас rustls), HTTP/2/CDN-фронтинга,
  полноценного ICE, IPv6 в TUN, авто-DNS. Если реальный ТСПУ-профиль заблокирует наш
  TLS-отпечаток или IP — это следующий этап тюнинга (CDN-фронт, ClientHello-маскировка,
  смена портов/доменов). Для этого и нужен реальный замер с твоей сети.

## 8. Что прислать для помощи

Не присылай seed/пароль/приватный ключ. Достаточно:
- вывод `atp ping/echo` с `--verbose` на клиенте и сервере;
- `curl -v` через SOCKS с ошибкой;
- для TUN — `sudo $BIN tun ... --verbose` и `ifconfig utun*` / `netstat -rn`;
- регион/тип сети (домашний провайдер, мобильный оператор, Wi-Fi/кафе).
