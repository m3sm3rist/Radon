# Выпуск Android

Для локальной сборки установите Android Command-line Tools и зависимости из [README](../README.md). Добавьте в окружение абсолютный путь к хранилищу `RADON_ANDROID_STORE_FILE`, пароли `RADON_ANDROID_STORE_PASSWORD` и `RADON_ANDROID_KEY_PASSWORD`, имя ключа `RADON_ANDROID_KEY_ALIAS` и отпечаток доверенного сертификата `RADON_ANDROID_CERT_SHA256`.

```sh
bash android/tools/publish-release.sh
```

Скрипт проверяет подпись и флаг debuggable, затем сохраняет APK в `dist/Radon-Android-arm64-release.apk`. Для установки обновлений нужен исходный ключ подписи.

## GitHub Actions

При push в main, создании pull request и ручном запуске workflow Android выполняет тесты Go и сохраняет debug-APK на 14 дней. Для публикации подписанных версий по тегу владелец репозитория один раз настраивает **Settings → Secrets and variables → Actions**.

1. В **Secrets** создайте `RADON_ANDROID_KEYSTORE_BASE64` с содержимым хранилища в Base64 и три секрета для имени ключа и паролей с теми же именами, что при локальной сборке.
2. В **Variables** задайте `RADON_ANDROID_CERT_SHA256` по выводу `apksigner verify --print-certs` для доверенного APK. Защитите создание тегов `v*` правилами репозитория. Затем установите `RADON_RELEASE_ENABLED` в `true`.
3. Обновите versionName и увеличьте versionCode в android/app/build.gradle. Отправьте проверенный коммит в main, затем создайте тег с префиксом v. Например, для следующей версии:

```sh
git tag -a v0.11.0 -m 'Radon 0.11.0'
git push origin v0.11.0
```

Workflow сверяет версию APK с тегом, проверяет сертификат и публикует APK с файлом SHA256SUMS. Если ключ хранится только локально, оставьте автоматическую публикацию выключенной и загрузите проверенную сборку вручную через GitHub Releases.
