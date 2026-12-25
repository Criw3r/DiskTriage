Папка tools\ — опциональные портативные open-source утилиты для DiskTriage
===========================================================================

DiskTriage.exe работает на 100% автономно БЕЗ каких-либо файлов в этой папке.
Однако если положить сюда два проверенных портативных инструмента, в интерфейсе
DiskTriage автоматически активируются кнопки их быстрого запуска:

1. WinDirStat-portable.exe (версия 2.5+ с прямым NTFS $MFT сканером, GPLv3)
   - Зачем: мгновенная визуальная карта всего диска 1 ТБ за 5–15 секунд.
   - Официальный источник: https://github.com/windirstat/windirstat/releases
   - Нужный файл: распаковать архив WinDirStat (x64) и положить сюда как
     WinDirStat-portable.exe (или WinDirStat.exe).

2. hollows_hunter.exe (BSD-2-Clause, от hasherezade)
   - Зачем: 20-секундное сканирование памяти всех процессов на скрытые майнеры,
     process hollowing и инъекции шеллкода.
   - Официальный источник: https://github.com/hasherezade/hollows_hunter/releases
   - Нужный файл: положить hollows_hunter64.exe сюда и переименовать в
     hollows_hunter.exe.

Автоматическая загрузка (при наличии интернета):
   Запустите скрипт download-tools.ps1 в этой папке (ПКМ -> Выполнить с помощью PowerShell).
