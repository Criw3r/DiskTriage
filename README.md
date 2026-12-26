# DiskTriage

![Windows 10/11](https://img.shields.io/badge/Windows-10%20%2F%2011-0B0E0D?style=flat-square&logo=windows&logoColor=34B368)
![.NET Framework 4.8](https://img.shields.io/badge/.NET%20Framework-4.8-111614?style=flat-square&color=1F7A47)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-111614?style=flat-square&color=1F7A47)
![License](https://img.shields.io/badge/License-MIT%20%2F%20CC%20BY--SA%204.0-171D1B?style=flat-square)

> **English summary:** Portable single-file Windows 10/11 utility (C# / .NET Framework 4.8, zero external dependencies) for fast NTFS `$MFT` disk diagnostics & interactive Treemap, disk growth diff & cold storage analytics, transparent NTFS WOF (LZX) folder compression, safe cache cleanup with strict Red-Zone protection, exact duplicate finding (Recycle Bin or NTFS Hardlinks), deep security triage & quarantine with process cluster freezing, and standalone HTML reporting. Nothing is ever deleted automatically.

Портативная утилита для Windows 10/11 в одном исполняемом файле (`DiskTriage.exe`, без установки и без внешних библиотек): быстрое сканирование диска (включая прямой парсинг NTFS `$MFT` и интерактивную карту диска), аналитика роста папок и холодного хранилища, прозрачное NTFS WOF-сжатие папок, безопасная очистка кэшей с жёсткой защитой личных данных, поиск точных дубликатов (в Корзину или связывание NTFS Hardlinks), управление играми и программами, глубокая проверка и обратимое исправление угроз безопасности, а также автономный HTML-отчёт.

## Быстрый старт (3 шага)

1. Скачайте **`DiskTriage-Portable.zip`** из раздела [Releases](https://github.com/Criw3r/DiskTriage/releases/latest) и распакуйте в любую папку (или на флешку).
2. Запустите `DiskTriage.exe`. Для доступа к теневым копиям (VSS), DISM, кэшу Windows Update и настройкам Defender нажмите **«Права администратора»** в правом верхнем углу.
3. Нажмите **«Быстрый аудит»** (~30–40 сек) или **«Полный осмотр»** (5 этапов, включая дубликаты и проверку Defender). Программа **ничего не удаляет сама** — сначала показывает размеры, папки и примеры файлов, а очистка запускается только после ручного подтверждения слайдером.

## Скриншоты

| Очистка и живая телеметрия | Подтверждение слайдером | Безопасность и исправление |
|---|---|---|
| ![Очистка](docs/screenshots/cleanup.png) | ![Подтверждение](docs/screenshots/confirm.png) | ![Безопасность](docs/screenshots/security.png) |

## Возможности

- **Обзор диска и аналитика (v6.0):** прямой парсер NTFS `$MFT` (под Администратором, с прозрачным fallback на многопоточный `FindFirstFileExW`), интерактивная **«Карта диска»** (Squarified Treemap), Топ-25 тяжёлых папок и Топ-50 крупных файлов, диагностика системных зон (VSS, `hiberfil.sys`, `pagefile.sys`, `WinSxS`, `Windows.old`, `CompactOS`, Корзина), интерактивный менеджер **«Игры и ПО»** с прозрачным **NTFS WOF-сжатием папок (LZX / XPRESS16K)**, **«Хвосты»** удалённых программ и окно **«Аналитика / Diff…»** (сравнение снимков роста диска, матрица холодного хранилища >1–2 лет, распакованные архивы, инспектор `$UsnJrnl`, осиротевшие профили и сжатие VHDX-дисков WSL2/Docker).
- **Безопасная очистка и профили:** разделение на Зелёную зону (включая универсальный автопоиск кэшей Electron / CEF / WebView2 / Qt-приложений), Жёлтую зону (включая безопасную очистку устаревших дубликатов `DriverStore` без `/force` и сжатие `CompactOS`), режим «Только обзор» (заброшенные `node_modules`/`.venv`/`target`, VHDX-диски) и внешнюю базу правил **`Winapp2.ini`**. Есть профили выбора, предпросмотр `Dry-Run`, живая телеметрия, CSV-журнал, точка восстановления и разбор заблокированных файлов через Windows Restart Manager.
- **Точные дубликаты и Hardlink-дедупликация:** 3-ступенчатый поиск (размер → частичный SHA-256 → полный SHA-256) с пропуском жёстких ссылок, системных и облачных папок. Выбранные копии можно перенести **строго в Корзину** (последний оригинал в группе программно защищён) либо **связать жёсткими ссылками NTFS (Hardlink)** — файлы останутся по обоим путям, а занятое место освободится.
- **Глубокая безопасность, Карантин и репутация:** экспресс-триаж Microsoft Defender, исключений, автозагрузки, задач планировщика (`ComHandler`), `hosts`, WMI Event Subscriptions, IFEO / `SilentProcessExit`, Winlogon / `AppInit_DLLs`, COM Hijacking, PowerShell `$PROFILE`, Active Setup, Logon Script, UAC/Firewall/политик ОС, статических DNS, пользовательских корневых сертификатов, скрытых системных файлов, NTFS ADS и подозрительных внешних TCP-соединений. Доступны доверенные записи (`trusted.ini`), бэкап/восстановление исключений Defender, обратимый **Карантин** (DTQ1 + SHA-256 + заморозка кластера процессов + сброс вредоносных Deny ACL), **Разблокировка файлов** и окно **«Репутация / VT…»** (SHA-256, энтропия Шеннона, Authenticode-подпись и ссылка на VirusTotal по хешу без загрузки файла).
- **Два режима осмотра:** **«Быстрый аудит»** (~30 сек) и **«Полный осмотр»** (5 этапов: диск, предпросмотр кэшей, дубликаты, экспресс-триаж, Defender Quick Scan — с отменой в любой момент и без автоудаления).
- **Автономный HTML-отчёт:** чёрно-зелёный на экране, чистый белый при печати на A4, с SVG-диаграммой «Было / Стало», сводкой очистки, ссылкой на CSV-журнал и итогом проверки безопасности.

## Как запустить и собрать

### Готовый запуск
1. Скачайте портативный архив (или соберите `dist\DiskTriage.exe` из исходников).
2. Запустите `DiskTriage.exe` двойным кликом. Для доступа к VSS, DISM, службе Windows Update и настройкам Defender нажмите **«Права администратора»** в верхней панели.
3. При необходимости обновите базу правил кнопкой **«Обновить Winapp2.ini»** на вкладке «Очистка» или скачайте опциональные утилиты `WinDirStat` / `hollows_hunter` скриптом `tools\download-tools.ps1`.

### Сборка из исходников (только встроенный Windows .NET 4.8)
Никаких внешних SDK и NuGet-пакетов не требуется — используется системный `csc.exe`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

### Командная строка (CLI)
- `DiskTriage.exe --version` — показать версию.
- `DiskTriage.exe --self-test` — запустить изолированные автотесты в `%TEMP%\DiskTriage_TestSandbox`.
- `DiskTriage.exe --scan-only C:` — только сканирование диска.
- `DiskTriage.exe --dry-run C: --report report.html` — предпросмотр безопасных кэшей и генерация HTML-отчёта без удаления.

## Что программа НИКОГДА не удаляет (Red-Zone)

В движке `SafeDeleter` зашит жёсткий программный запрет, который невозможно обойти ни встроенными категориями, ни внешними правилами `Winapp2.ini`:

- **Системные каталоги:** `Windows\System32`, `SysWOW64`, `Boot`, `WinSxS` (только штатный DISM), `Windows\Installer`, `Windows\Fonts`, `ProgramData\Package Cache`, `Program Files`, `SoftwareDistribution\DataStore` и др.
- **Личные и облачные папки:** `Desktop`, `Documents`, `Pictures`, `Music`, `Videos`, `Saved Games`, `OneDrive`, `Dropbox`, `Google Drive`, `YandexDisk`, `Яндекс.Диск`, `Creative Cloud Files`, `iCloudDrive`, `Mega`, `Nextcloud`, `pCloud`, а также облачные кэши (`DriveFS`, `YandexDisk*`, `.dropbox.cache`).
- **Пароли, сессии, ключи и криптокошельки:** `Cookies`, `Login Data`, `Web Data`, `Bookmarks`, `History`, `Preferences`, `Local Storage`, `IndexedDB`, `Local/Sync Extension Settings`, корень Telegram `tdata`, `.ssh`, `.gnupg`, `*.kdbx`, `*.pem`, `*.key`, `*.pfx`, `*.p12`, `*.ovpn`, `*.1cd`, `*.dt`.
- **Проекты, автосохранения, шрифты и документы (защищены даже внутри `Temp`):** `.psd`, `.psb`, `.ai`, `.indd`, `.prproj`, `.aep`, `.fig`, `.cdr`, `.blend`, `.blend1`, `.c4d`, `.max`, `.dwg`, `.rvt`, `.skp`, `.lrcat`, `.sv$`, `.ac$`, `.abk`, `.bak`, `.ttf`, `.otf`, RAW-файлы камер, офисные документы (`.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.pdf`), а также `AutoRecover`, `InDesign Recovery`, `DataRecovery`, `Adobe Auto-Save`, `DesktopProfile`, `Resolve Disk Database`.
- **Ссылки и облачные файлы:** символические ссылки и junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) никогда не раскрываются и не удаляются; облачные заполнители OneDrive (`OFFLINE` / `RECALL_ON_DATA_ACCESS`) не скачиваются и не трогаются.
- **Свежие временные файлы:** файлы и папки в `Temp` младше выбранного порога (по умолчанию 24 ч по дате создания **и** дате изменения) защищены.
- **Автоудаление отключено:** любая реальная очистка, перенос дубликатов и исправление угроз требуют ручного выбора и подтверждения тактильным слайдером.

## Почему Windows SmartScreen может показать предупреждение

`DiskTriage.exe` — открытая утилита, собранная без платного коммерческого сертификата подписи кода (EV Code Signing). Поскольку программа работает с файловой системой, службами Windows Update и командлетами Microsoft Defender, Windows SmartScreen и отдельные антивирусы могут показывать стандартное предупреждение о неизвестном издателе.

Как убедиться в безопасности:
- Соберите `.exe` самостоятельно из исходников командой `.\build.ps1` (требуется только стандартная Windows 10/11).
- Сверьте контрольную сумму SHA-256 с публикацией в релизе.

## Благодарности и открытые проекты

DiskTriage опирается на идеи и форматы открытого сообщества:
- **[MoscaDotTo/Winapp2](https://github.com/MoscaDotTo/Winapp2)** — формат и открытая база правил очистки `Winapp2.ini` (CC BY-SA 4.0).
- **[WinDirStat](https://github.com/windirstat/windirstat)** — опциональный портативный анализатор NTFS (`v2.5+`, GPLv3).
- **[hollows_hunter](https://github.com/hasherezade/hollows_hunter)** — опциональный сканер процессов в памяти (BSD-2-Clause).
- **[BleachBit](https://github.com/bleachbit/bleachbit)**, **[Czkawka](https://github.com/qarmin/czkawka)** и **[Bulk Crap Uninstaller](https://github.com/Klocman/Bulk-Crap-Uninstaller)** — вдохновение для категорий очистки, 3-ступенчатого поиска дубликатов и аккуратного запуска штатных деинсталляторов.

## Лицензия

- Исходный код DiskTriage: **MIT License** (см. `LICENSE`).
- Базы правил в `dist/rules/`: **CC BY-SA 4.0** (см. `dist/rules/LICENSE-Winapp2.txt`).
