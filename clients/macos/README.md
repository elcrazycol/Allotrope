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

## Сборка и упаковка

```bash
./build.sh
open build/Allotrope.app
```

Скрипт собирает универсальное приложение (`arm64 + x86_64`) с `LSMinimumSystemVersion=11.0`
(macOS 11 Big Sur и новее), встраивает универсальный `atp`, подписывает ad-hoc и автоматически создаёт:

- `dist/Allotrope-macOS.dmg` — установочный образ с фоном `Resources/dmg-background.jpeg`, иконкой приложения в левой зоне и ярлыком Applications справа;
- `dist/Allotrope-macOS.dmg.sha256` — контрольная сумма;
- `dist/Allotrope-macOS.zip` — резервный архив на случай проблем с DMG.

DMG-скрипт: `./make-dmg.sh build/Allotrope.app Resources/dmg-background.jpeg dist/Allotrope-macOS.dmg`.
Те же шаги автоматически выполняются в GitHub Actions на каждый тег `v*` на self-hosted Mac-раннере (метка `allotrope-dmg`) и загружаются в релиз вместе с Android APK и Linux-бинарником.

Ключ подписки: `certs/subscription.txt` (в корне репозитория, генерируется
`atp profile-key`). Приложение ad-hoc подписано; для распространения нужен
Developer ID + notarization, но локально работает и так.

## Логи helper

```bash
tail -f /var/log/allotrope-helper.log
```

## Мульти-серверы

В поповере под статусом появляется строка выбранного сервера. Для ключа с несколькими серверами это меню: «Пропинговать все», «Авто» и сервера с пингом; выбор запоминается в `UserDefaults`, «Авто» выбирает лучший сервер при подключении, смена сервера перезапускает сессию. Старые одиночные ключи работают.
