# Allotrope для Android

Минимальный VPN-клиент: один переключатель, статус и пинг. Ничего лишнего.

- **UI (`MainActivity.java`)**: тёмный экран, большой анимированный переключатель,
  статус (`Отключено` / `Подключение…` / `Переподключение…` / `Подключено` /
  `Ошибка`) и кнопка «Настройки». Пинг **по нажатию** на подпись (`Пинг — нажми`
  → `Пинг…` → `Пинг 48 мс`), в фоне ничего не стучит. Экран настроек/первого
  запуска минималистичный: ключ подписки в одну строку с кнопкой вставки из
  буфера, сегментированный выбор протокола (`Как в ключе` / `TLS` / `Media`),
  кнопки «Отмена» и «Сохранить» внизу экрана. Ключ и протокол хранятся в
  `SharedPreferences`; иконки приложения — из `assets/logo/` (адаптивная + legacy,
  белый фон, логотип небольшой по центру). Сплэш — белый экран с небольшим
  логотипом по центру (`drawable-nodpi/splash_logo.png`, `windowSplashScreen*`).
- **`AtpVpnService`**: `VpnService` с TUN `10.7.0.2/24` (TLS) или `10.8.0.2/24`
  (media), MTU из профиля, DNS `1.1.1.1`, маршруты `0.0.0.0/0` и `::/0`
  (IPv6 перехватывается и отбрасывается, чтобы не было утечки); свой процесс
  исключён из VPN (`addDisallowedApplication`), поэтому сокеты носителя идут
  напрямую. Foreground notification, корректная остановка при `onRevoke`.
- **Виджет 1×1 (`AtpWidgetProvider`)**: белая квадратная карточка с логотипом
  по центру. Выключено — логотип серый (`widget_logo_off.png`), подключено —
  цветной (`widget_logo.png`). Нажатие на виджет включает/выключает VPN **без
  открытия приложения**: `PendingIntent.getForegroundService` шлёт
  `AtpVpnService.ACTION_TOGGLE` прямо в сервис (никаких Activity/задач/анимаций
  запуска). Только если ключ ещё не сохранён или системе ещё не выдано согласие
  VPN, тап открывает `MainActivity` (однократный fallback). Сервис обновляет все
  виджеты при каждой смене состояния.
- **Rust-ядро (`crates/atp-android`)**: JNI-обёртка над общим L3-клиентом
  Allotrope (`run_l3`): OSH-рукопожатие, reconnect/0-RTT resume, L3 FEC 4+1,
  живые замеры RTT через зашифрованные PING/PONG, статус для UI.

## Сборка

Нужны: Android SDK (platform 35, build-tools 36.1.0), NDK r27c, Rust-таргет
`aarch64-linux-android`, JDK 17+.

```bash
rustup target add aarch64-linux-android
./build.sh
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Скрипт сам собирает `libatp_android.so` через NDK и запускает Gradle wrapper
(Gradle 9.6.0, AGP 9.5.3). Если NDK лежит не в `~/Library/Android/sdk/ndk/r27c`,
задай `ANDROID_NDK_HOME`.

## Проверка на эмуляторе

```bash
# AVD на образе android-35;aosp_atd;arm64-v8a (создан заранее)
$ANDROID_HOME/emulator/emulator -avd atp_test -no-window -no-audio -gpu swiftshader_indirect &
adb wait-for-device
adb install -r app/build/outputs/apk/debug/app-debug.apk
# выдать appops для VPN (чтобы не нажимать диалог согласия вручную)
adb shell appops set wtfchan.allotrope.android ACTIVATE_VPN allow
# ключ подписки и протокол можно положить в prefs (или вставить в UI)
adb shell am start -n wtfchan.allotrope.android/.MainActivity
```

## Мульти-серверы в одном ключе

- Над переключателем показывается текущий сервер (`Авто`, `Авто · <сервер>` или имя выбранного сервера).
- Тап по названию открывает нижний лист: **Авто** сверху, ниже — все сервера из ключа с пингом; кнопка **«Пропинговать все»** запускает параллельный шифрованный PING/PONG до каждого сервера.
- Выбор сохраняется в `SharedPreferences` (`server`, по умолчанию `__auto__`). В режиме «Авто» при подключении клиент пробует все серверы и выбирает минимальный RTT; при явном выборе подключается к выбранному.
- Смена сервера во время активного VPN перезапускает туннель на новом сервере. Старые одиночные ключи `v1` поддерживаются.
