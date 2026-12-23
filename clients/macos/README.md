# Allotrope для macOS

Минимальный menu-bar клиент: при первом запуске — окно с полем «Ключ подписки»
(`ATP1-…`), дальше приложение живёт только в строке меню (иконка щита).
Клик по иконке — поповер: переключатель, статус/пинг, «Настройки…», «Выйти».

## Как устроено

- `Allotrope.app` — SwiftUI/AppKit-приложение без сторонних зависимостей.
- Внутри бандла лежит бинарник `atp` (Rust-ядро).
- При первом подключении приложение через `osascript ... with administrator
  privileges` устанавливает привилегированный helper:
  `/Library/PrivilegedHelperTools/wtfchan.allotrope.helper` + launchd-демон
  `wtfchan.allotrope.helper.plist` (сокет в
  `~/Library/Application Support/Allotrope/helper.sock`, доступен только
  владельцу каталога).
- Helper поднимает `utun`, ставит bypass-маршрут до сервера, маршруты
  `0.0.0.0/1` + `128.0.0.0/1`, на время подключения переводит DNS на `1.1.1.1`
  и выключает IPv6 (восстанавливает при отключении), а также отдаёт статус,
  handshake и живой пинг через ATP PING/PONG.
- Повторные подключения/отключения происходят без запроса пароля.

## Сборка и запуск

```bash
./build.sh
open build/Allotrope.app
```

Ключ подписки: `certs/subscription.txt` (в корне репозитория, генерируется
`atp profile-key`). Приложение ad-hoc подписано; для распространения нужен
Developer ID + notarization, но локально работает и так.

## Логи helper

```bash
tail -f /var/log/allotrope-helper.log
```
