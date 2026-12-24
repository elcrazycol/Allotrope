# Клиенты Allotrope

- [`macos/`](macos/) — минималистичный menu-bar клиент (SwiftUI/AppKit) + привилегированный helper.
- [`android/`](android/) — минималистичный VpnService-клиент (Java + Rust JNI-ядро).

Оба клиента используют один и тот же **ключ подписки** формата `ATP1-…`
(base64url JSON внутри): адрес сервера, Ed25519 pubkey, параметры TLS/WS и
media-носителей, адреса L3-туннеля, MTU и FEC. Ключ генерируется CLI:

```bash
cargo build --release -p atp-cli
./target/release/atp profile-key \
  --host status.wtfchan.lol \
  --pubkey <PUBKEY> \
  --name Allotrope
```

Ключ для текущего сервера лежит в `certs/subscription.txt` (каталог `certs/`
не коммитится). В настройках клиента можно переопределить протокол
(`TLS` / `Media`) без пересоздания ключа.

Оба клиента:
- подключаются к серверу до поднятия маршрутов и шлют carrier-трафик мимо туннеля;
- показывают статус (`Отключено` / `Подключение…` / `Переподключение…` / `Подключено` / `Ошибка`) и живой пинг через зашифрованные ATP PING/PONG;
- автоматически переподключаются с 0-RTT resume при обрыве;
- настраивают DNS `1.1.1.1`; IPv6 не утекает мимо туннеля (Android заворачивает `::/0` в VPN и дропает IPv6-пакеты, macOS-helper временно выключает IPv6 и возвращает настройки при отключении).

## Логотип

Единый набор ассетов: `assets/logo/` (`allotrope-logo.png`, `allotrope-logo.svg`,
размеры 16–1024 px, `allotrope-app-icon-1024.png`, `allotrope-app-icon-white-1024.png`).
macOS использует `AppIcon.icns`, template-иконку в menu bar (`menubar.png`) и
маленький логотип в поповере; Android — белые адаптивные и legacy-иконки
`mipmap-*` с небольшим логотипом по центру и белый сплэш с маленьким логотипом.
