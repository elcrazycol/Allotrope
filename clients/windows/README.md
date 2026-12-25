# Allotrope для Windows

Нативный клиент для Windows 10/11 (x64) на **Tauri 2 + Rust**:

- тёмный минималистичный интерфейс в стиле Android-клиента (тёмная тема, большой переключатель, шторка выбора серверов, экран настроек);
- поддержка ключей `ATP1-…` и живых ссылок подписки `https://…/sub/…`;
- мультисервер, режим «Авто», переключение протокола `Авто / TLS / Media`;
- системный трей и сворачивание окна (VPN продолжает работать);
- туннель через **Wintun** (`wintun.dll` 0.14.1), маршруты, DNS (`1.1.1.1`) и перехват IPv6 для защиты от утечек;
- привилегированный помощник `AllotropeHelper` (Windows-служба от LocalSystem) общается с приложением по именованному каналу `\\.\pipe\allotrope-helper`; при первом подключении приложение предлагает установить его через UAC.

## Сборка

Требования: Windows 10/11, Rust stable (MSVC), Node.js и `@tauri-apps/cli` (или `cargo-tauri`).

```powershell
npm install -g @tauri-apps/cli@2
.\clients\windows\build.ps1
```

Скрипт сам скачивает Wintun 0.14.1, собирает `atp.exe`, приложение и NSIS-установщик и кладёт в `clients/windows/dist/`:

- `Allotrope-Windows-x64-setup.exe` (+ `.sha256`) — установщик;
- `Allotrope-Windows-x64-portable.zip` — портативная сборка (`Allotrope.exe`, `atp.exe`, `wintun.dll`, `install-helper.ps1`).

В GitHub Actions сборка выполняется job'ом `windows-x86_64` на `windows-latest` и автоматически попадает в релиз по тегу `v*`.

## Как это работает

1. `Allotrope.exe` — UI (WebView2) и мост к помощнику через Tauri-команды.
2. `atp.exe helper --service --socket \\.\pipe\allotrope-helper` — служба `AllotropeHelper`: Wintun-адаптер `Allotrope`, адрес `/24` из профиля, маршруты `0.0.0.0/1` + `128.0.0.0/1` (и `::/0` в Wintun для перехвата IPv6), bypass-маршрут `/32` до сервера через физический шлюз, DNS `1.1.1.1` на туннельном интерфейсе.
3. Помощник ставится в `%ProgramFiles%\Allotrope` при сохранении ссылки подписки или первом подключении (один запрос UAC); при обновлении приложения версия помощника обновляется автоматически.
4. Для отладки без установки службы можно запустить `atp.exe helper --socket \\.\pipe\allotrope-helper` вручную от администратора.

Wintun © WireGuard LLC, распространяется по отдельной лицензии `wintun-LICENSE.txt`; DLL скачивается с `wintun.net` при сборке и кладётся рядом с `atp.exe`.
