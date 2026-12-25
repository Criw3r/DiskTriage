using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace DiskTriage
{
    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                SetupCliConsole();
                return RunCli(args);
            }

            try
            {
                NativeWin32.SetProcessDPIAware();
            }
            catch
            {
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        }

        private static void SetupCliConsole()
        {
            try
            {
                UTF8Encoding utf8NoBom = new UTF8Encoding(false);
                if (Console.IsOutputRedirected)
                {
                    Stream stdOut = Console.OpenStandardOutput();
                    StreamWriter swOut = new StreamWriter(stdOut, utf8NoBom);
                    swOut.AutoFlush = true;
                    Console.SetOut(swOut);
                }
                else if (NativeWin32.AttachConsole(NativeWin32.ATTACH_PARENT_PROCESS))
                {
                    Stream stdOut = Console.OpenStandardOutput();
                    StreamWriter swOut = new StreamWriter(stdOut, utf8NoBom);
                    swOut.AutoFlush = true;
                    Console.SetOut(swOut);
                }

                if (Console.IsErrorRedirected)
                {
                    Stream stdErr = Console.OpenStandardError();
                    StreamWriter swErr = new StreamWriter(stdErr, utf8NoBom);
                    swErr.AutoFlush = true;
                    Console.SetError(swErr);
                }
            }
            catch
            {
            }
        }

        private static int RunCli(string[] args)
        {
            bool runSelfTest = false;
            bool scanOnly = false;
            bool dryRun = false;
            string driveArg = null;
            string reportPath = null;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (string.Equals(a, "--self-test", StringComparison.OrdinalIgnoreCase))
                {
                    runSelfTest = true;
                }
                else if (string.Equals(a, "--scan-only", StringComparison.OrdinalIgnoreCase))
                {
                    scanOnly = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        driveArg = args[++i];
                    }
                }
                else if (string.Equals(a, "--dry-run", StringComparison.OrdinalIgnoreCase))
                {
                    dryRun = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        driveArg = args[++i];
                    }
                }
                else if (string.Equals(a, "--report", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 < args.Length)
                    {
                        reportPath = args[++i];
                    }
                }
                else if (string.Equals(a, "--version", StringComparison.OrdinalIgnoreCase) || a == "-v")
                {
                    Console.WriteLine("DiskTriage " + FormatHelper.AppVersion);
                    return 0;
                }
                else if (string.Equals(a, "--help", StringComparison.OrdinalIgnoreCase) || a == "-h" || a == "/?")
                {
                    PrintUsage();
                    return 0;
                }
            }

            if (runSelfTest)
            {
                return SelfTests.RunAll();
            }

            if (scanOnly || dryRun)
            {
                string driveRoot = FormatHelper.NormalizeDriveRoot(driveArg);
                bool driveReady = false;
                try
                {
                    if (Directory.Exists(driveRoot))
                    {
                        DriveInfo di = new DriveInfo(driveRoot);
                        driveReady = di.IsReady;
                    }
                }
                catch
                {
                    driveReady = false;
                }

                if (!driveReady)
                {
                    Console.Error.WriteLine("Ошибка: диск " + driveRoot + " не найден или не готов к чтению.");
                    return 2;
                }

                Console.WriteLine("DiskTriage CLI | Диск: " + driveRoot + " | Режим: " + (dryRun ? "Dry-Run (без удаления)" : "Только сканирование"));
                Console.WriteLine("Права Администратора: " + (FormatHelper.IsAdministrator() ? "Да" : "Нет"));

                FastScanner scanner = new FastScanner();
                ScanResult scan = scanner.ScanDrive(driveRoot, CancellationToken.None, null);

                Console.WriteLine(string.Format("Сканирование завершено за {0:N1} сек. Файлов: {1}, папок: {2}, пропущено ссылок: {3}, облачных: {4}, нет доступа: {5}",
                    scan.DurationSeconds, scan.TotalFilesScanned, scan.TotalDirsScanned, scan.SkippedReparsePoints, scan.SkippedCloudFiles, scan.AccessDeniedCount));
                Console.WriteLine(string.Format("Диск {0}: всего {1}, занято {2} ({3:N1}%), свободно {4}",
                    scan.DriveBefore.DriveRoot,
                    FormatHelper.FormatBytes(scan.DriveBefore.TotalBytes),
                    FormatHelper.FormatBytes(scan.DriveBefore.UsedBytes),
                    scan.DriveBefore.UsedPercent,
                    FormatHelper.FormatBytes(scan.DriveBefore.FreeBytes)));
                if (scan.UnaccountedSystemBytes > 5L * 1024 * 1024 * 1024)
                {
                    Console.WriteLine("Неучтённое системное место (VSS / System Volume Information / нет доступа): " +
                        FormatHelper.FormatBytes(scan.UnaccountedSystemBytes));
                }

                Console.WriteLine("Системные зоны: VSS=" + scan.SystemInfo.VssDetails +
                    " | hiberfil=" + FormatHelper.FormatBytes(scan.SystemInfo.HiberfilBytes) +
                    " | pagefile=" + FormatHelper.FormatBytes(scan.SystemInfo.PagefileBytes) +
                    " | WinSxS (с учётом hardlinks)=" + FormatHelper.FormatBytes(scan.SystemInfo.WinSxSBytes) +
                    " | Корзина=" + FormatHelper.FormatBytes(scan.SystemInfo.RecycleBinBytes));

                Console.WriteLine("\nТоп-10 тяжёлых папок:");
                for (int i = 0; i < Math.Min(10, scan.TopFolders.Count); i++)
                {
                    FolderEntry fe = scan.TopFolders[i];
                    Console.WriteLine(string.Format("  {0,2}. {1,-12} ({2,5:N1}%)  {3}", i + 1, FormatHelper.FormatBytes(fe.SizeBytes), fe.PercentOfUsed, fe.Path));
                }

                CleanSummary cleanSummary = null;
                if (dryRun)
                {
                    List<CleanupItem> greenDefaults = new List<CleanupItem>();
                    for (int i = 0; i < scan.CleanupItems.Count; i++)
                    {
                        if (scan.CleanupItems[i].Zone == RiskZone.Green && scan.CleanupItems[i].DefaultChecked)
                        {
                            greenDefaults.Add(scan.CleanupItems[i]);
                        }
                    }

                    cleanSummary = SafeDeleter.Execute(driveRoot, greenDefaults, true, CancellationToken.None, null);
                    Console.WriteLine(string.Format("\n[Dry-Run] Зелёная зона (безопасный предпросмотр): можно освободить {0} ({1} файлов, защищено свежих Temp: {2}, пропущено ссылок: {3})",
                        FormatHelper.FormatBytes(cleanSummary.TotalFreedBytes),
                        cleanSummary.TotalDeletedFiles,
                        cleanSummary.TotalSkippedRecent,
                        cleanSummary.TotalSkippedReparse));

                    for (int i = 0; i < cleanSummary.Items.Count; i++)
                    {
                        CleanItemResult r = cleanSummary.Items[i];
                        if (r.FreedBytes > 0 || r.DeletedFiles > 0)
                        {
                            Console.WriteLine(string.Format("  - {0}: {1} ({2} файлов)", r.ItemName, FormatHelper.FormatBytes(r.FreedBytes), r.DeletedFiles));
                        }
                    }
                }

                SecurityReport sec = SecurityTriage.RunExpressTriage(null);
                Console.WriteLine("\nБезопасность: " + sec.Verdict + " | " + sec.DefenderStatusText);
                Console.WriteLine(string.Format("Исключений Defender: {0}, записей hosts: {1}, подозрительных процессов: {2}, подозрительных задач: {3}",
                    sec.DefenderExclusions.Count, sec.HostsEntries.Count, sec.SuspiciousProcesses.Count, sec.SuspiciousTasks.Count));

                if (!string.IsNullOrEmpty(reportPath))
                {
                    string saved = HtmlReportGenerator.SaveReport(reportPath, scan, cleanSummary, sec);
                    Console.WriteLine("HTML-отчёт сохранён: " + saved);
                }
                return 0;
            }

            PrintUsage();
            return 1;
        }

        private static void PrintUsage()
        {
            Console.WriteLine("DiskTriage " + FormatHelper.AppVersion + " — диагностика и безопасная очистка дисков Windows");
            Console.WriteLine("Использование:");
            Console.WriteLine("  DiskTriage.exe                      Запуск графического интерфейса (WinForms)");
            Console.WriteLine("  DiskTriage.exe --version            Показать версию программы");
            Console.WriteLine("  DiskTriage.exe --self-test          Запуск изолированных автотестов в %TEMP%\\DiskTriage_TestSandbox");
            Console.WriteLine("  DiskTriage.exe --scan-only [C:]     Быстрое сканирование диска + экспресс-триаж безопасности");
            Console.WriteLine("  DiskTriage.exe --dry-run [C:]       Сканирование + предпросмотр Зелёной зоны (БЕЗ удаления)");
            Console.WriteLine("  DiskTriage.exe ... --report out.html Сохранить автономный HTML-отчёт");
        }
    }
}
