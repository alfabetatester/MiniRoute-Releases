<p align="center">
  <img src="docs/images/miniroute-spectra.svg" width="100%" alt="MiniRoute 2.0 · Spectra">
</p>

<h1 align="center">MiniRoute 2.0</h1>
<p align="center"><b>Одно приложение. Две платформы. Один стиль.</b></p>
<p align="center">Защищённое подключение, фильтрация рекламы и трекеров, автоматические обновления правил.</p>

<p align="center">
  <a href="https://github.com/alfabetatester/MiniRoute-Releases/releases/download/mr2-stable-v2.0.3/MiniRoute-Android-v2.0.3.apk"><b>⬇ Скачать для Android</b></a>
  &nbsp; • &nbsp;
  <a href="https://github.com/alfabetatester/MiniRoute-Releases/releases/download/mr2-stable-v2.0.3/MiniRoute-Windows-v2.0.3-x64.zip"><b>⬇ Скачать для Windows</b></a>
</p>
<p align="center">
  <a href="https://github.com/alfabetatester/MiniRoute-Releases/releases/tag/mr2-stable-v2.0.3">Релиз 2.0.3 и контрольные суммы</a>
  &nbsp; • &nbsp; <a href="https://t.me/alphabetatester">Telegram @alphabetatester</a>
</p>

---

## Возможности

- **Одно нажатие.** Подключение без ручной настройки профилей.
- **Адаптивное подключение (Android).** Запоминает успешный вариант соединения для текущей сети и предпочитает его при повторном подключении.
- **Защищённое соединение.** Шифрование трафика и проверка доступности защищённого канала.
- **Чистый интернет.** DNS-фильтрация рекламы, трекеров и известных нежелательных доменов.
- **Актуальные правила.** Автоматическая проверка обновлений при подключении; при сбое загрузки сохраняются проверенные правила.
- **Spectra.** Согласованные светлая и тёмная темы, анимация состояния и таймер активного подключения.

## Android

**Требования:** Android 8.0 и новее, ARM64 или x86-64.

<p align="center">
  <img src="docs/screenshots/android-dark.webp" width="260" alt="MiniRoute Android, тёмная тема: фрагмент главного экрана">
  &nbsp;
  <img src="docs/screenshots/android-light.webp" width="260" alt="MiniRoute Android, светлая тема: фрагмент главного экрана">
</p>

[**Скачать APK**](https://github.com/alfabetatester/MiniRoute-Releases/releases/download/mr2-stable-v2.0.3/MiniRoute-Android-v2.0.3.apk)

1. Скачайте APK и установите его. Если Android попросит разрешение на установку из выбранного источника, подтвердите его.
2. Откройте MiniRoute, нажмите «Подключить» и подтвердите запрос системы на VPN.
3. Правила применяются автоматически. Для поддерживаемых российских HTTPS-сервисов используется выборочная прямая маршрутизация.

При обновлении с предварительной версии MiniRoute 2 устанавливайте APK поверх приложения, без очистки данных. Если у вас MiniRoute 1.x, версия 2 устанавливается отдельно; сначала отключите VPN в старом клиенте.

## Windows

**Требования:** Windows 10 (2004 и новее) или Windows 11, x64.

<p align="center">
  <img src="docs/screenshots/windows-dark.webp" width="540" alt="MiniRoute Windows, тёмная тема">
</p>
<p align="center">
  <img src="docs/screenshots/windows-light.webp" width="540" alt="MiniRoute Windows, светлая тема">
</p>

[**Скачать ZIP**](https://github.com/alfabetatester/MiniRoute-Releases/releases/download/mr2-stable-v2.0.3/MiniRoute-Windows-v2.0.3-x64.zip)

1. Распакуйте весь архив в отдельную папку, не перемещая EXE отдельно от остальных файлов.
2. Запустите `miniroute-windows2.exe` и подтвердите системный запрос.
3. Нажмите «Подключить». При первой регистрации примите условия сервиса и подтвердите запрос Windows на разрешения.

Это первый выпуск Windows 2.0: поддерживается IPv4, прямая маршрутизация по списку пока недоступна. При завершении приложения или сбое обычный интернет может продолжить работу без VPN-защиты; постоянная системная блокировка не заявляется. EXE не имеет подписи Authenticode: перед запуском сверяйте SHA-256 архива с релизом и не отключайте защитные средства. Нативные проверки пройдены, работа в конкретной сети требует проверки на вашем ПК.

## Обновления и защита

MiniRoute 2 проверяет подписанные обновления. Перед установкой вручную сверяйте контрольную сумму из релиза. Доступность ресурсов зависит от сети; DNS-фильтрация не может удалить рекламу, которая загружается с того же домена, что и содержание сайта. Для дополнительной защиты Android предусмотрена системная настройка «Блокировать подключения без VPN».

> Актуальная стабильная версия MiniRoute 2 — **2.0.3**. Клиент проверяет подписанный канал обновлений независимо от метки GitHub Latest. Если переходите с 2.0.0 или 2.0.1, установите APK вручную поверх приложения: в старых версиях могла завершаться ошибкой загрузка обновления. Данные и настройки удалять не нужно.

---

<p align="center">
  <a href="https://github.com/alfabetatester/MiniRoute-Releases/releases/tag/mr2-stable-v2.0.3">Релиз MiniRoute 2.0.3</a> ·
  <a href="https://github.com/alfabetatester/MiniRoute-Releases/releases">История версий</a> ·
  <a href="https://github.com/alfabetatester/MiniRoute-Releases/releases/tag/v1.39">Архив 1.39</a> ·
  <a href="licenses/OISD-NOTICE.md">Лицензии и уведомления</a>
</p>
