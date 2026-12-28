<div align="center">

<img src="docs/radon.svg" width="100%" alt="Radon · WARP для Android и macOS">

[![Скачать APK](https://img.shields.io/badge/Скачать_APK-Android_8%2B_·_arm64-8BE69B?style=for-the-badge&logo=android&logoColor=101913)](https://github.com/m3sm3rist/Radon/releases/latest/download/Radon-Android-arm64-release.apk)
[![Сборка](https://github.com/m3sm3rist/Radon/actions/workflows/android.yml/badge.svg)](https://github.com/m3sm3rist/Radon/actions/workflows/android.yml)

[Релизы](https://github.com/m3sm3rist/Radon/releases) · [Руководство](docs/guide.md) · [Сборка](#сборка) · [Сообщить о проблеме](https://github.com/m3sm3rist/Radon/issues)

</div>

Radon подбирает доступный сервер Cloudflare WARP, подключает устройство и показывает качество соединения. На Android можно выбрать маршрут для каждого приложения и добавить свой прокси поверх WARP.

<table>
<tr>
<td width="33%"><img src="docs/home.png" alt="Главная с выбором транспорта и поиском WARP"></td>
<td width="33%"><img src="docs/diagnostics.png" alt="Журнал подключения и проверка сети"></td>
<td width="33%"><img src="docs/settings.png" alt="Профили, DNS и быстрый запуск"></td>
</tr>
<tr><th>Подключение</th><th>Диагностика</th><th>Настройки</th></tr>
</table>

## Первый запуск

1. Скачайте [подписанный APK](https://github.com/m3sm3rist/Radon/releases/latest/download/Radon-Android-arm64-release.apk) на телефон с Android 8 или новее и процессором ARM64. Установите файл и откройте Radon.
2. Выберите **WireGuard**, **AmneziaWG** или **MASQUE**. При первом поиске Radon зарегистрирует профиль WARP. Свой профиль можно загрузить через **Настройки → Импорт JSON**.
3. Нажмите кнопку питания и разрешите создание VPN. Для ручного выбора откройте **Сканировать эндпоинты** и сравните задержку.
4. Если сайты не открываются, выберите **Диагностика → Проверить сеть**. Перед публикацией отчёта проверьте его на наличие личных данных.

## Обновления Android

Начиная с 0.11.0 Radon проверяет последний стабильный релиз на GitHub при открытии приложения раз в сутки. Внизу **Настроек** можно отключить автопроверку или нажать **Проверить обновления**. Запрос к публичному API GitHub выполняется без авторизации.

Загрузка начинается после нажатия **Скачать**. Radon сверяет SHA-256, имя пакета, версию и сертификат подписи с установленным приложением. При первой установке разрешите установку из Radon в системных настройках и подтвердите обновление в Android. Для перехода с 0.10.9 скачайте APK из Releases вручную.

## Возможности на Android

| Задача | Как помогает Radon |
| --- | --- |
| Найти стабильное подключение | Сравнивает задержку эндпоинтов и успешность подключений с разными пресетами AmneziaWG. |
| Пережить смену сети | Adaptive Engine 2.0 учитывает время ответа HTTPS, потери и джиттер DNS-проб при выборе адреса и резервного пресета. Для WireGuard и AmneziaWG он корректирует Keepalive, а при включённом Adaptive MTU уточняет размер пакетов к следующему подключению. |
| Разделить трафик | Для отдельных приложений доступны прямой маршрут, WARP и Multi-Hop через собственный прокси. |
| Проверить соединение | Показывает пинг, джиттер, потери, график трафика и выходной IP. |
| Подключить другие устройства | Раздаёт WARP через SOCKS5 по Wi-Fi. Для Telegram есть локальный MTProto-прокси. |

**Multi-Hop** использует цепочку «устройство → WARP → ваш прокси». Страну выхода определяет прокси. Поддерживаются SOCKS5, Shadowsocks и совместимые конфигурации VLESS.

## Сборка

Склонируйте весь репозиторий. Приложения используют общее ядро из каталога `core/`.

### Android

Потребуются JDK 17, Go 1.26.3 или новее, Android SDK Platform 35 и Build Tools 35.0.0. Задайте `ANDROID_HOME` или укажите `sdk.dir` в `android/local.properties`.

```sh
git clone https://github.com/m3sm3rist/Radon.git
cd Radon
go -C core test ./...
./android/gradlew -p android :app:assembleDebug
```

Готовый файл находится в `android/app/build/outputs/apk/debug/app-debug.apk`. В Android Studio откройте папку `android/`. Gradle сам собирает Go-ядро для arm64-v8a.

[GitHub Actions](https://github.com/m3sm3rist/Radon/actions/workflows/android.yml) запускает тесты и собирает debug-APK. В успешном запуске откройте **Artifacts → Radon-debug-arm64**. Для обновления установленного релиза используйте APK из **Releases** с той же подписью.

### macOS

На Mac с Go и Xcode Command Line Tools выполните из корня проекта:

```sh
./macos/scripts/build-radon-mac.sh
```

Сборка создаёт `dist/Radon.app` и ZIP для архитектуры текущего Mac. Для системного туннеля WireGuard или AmneziaWG установите помощник в настройках. MASQUE и второй маршрут работают через локальный SOCKS5, который нужно указать в приложении.

[Сборка и подпись релиза](docs/release.md) · [Особенности платформ](README-RU.md) · [Изменения и ограничения 0.10.9](SECURITY-0.10.9-RU.md)

## Данные и зависимости

Экспортированные профили содержат приватные ключи. Храните их отдельно от публичных отчётов и исходников. Radon — независимый клиент для Cloudflare WARP.

[Уведомления о лицензиях](licenses) · [Лицензии компонентов Android](android/app/src/main/assets)
