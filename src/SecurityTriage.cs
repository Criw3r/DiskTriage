using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security;
using System.Text;
using System.Threading;
using System.Xml;
using Microsoft.Win32;

namespace DiskTriage
{
    public static partial class SecurityTriage
    {
        public static SecurityReport RunExpressTriage(Action<string> progress)
        {
            return RunExpressTriage(progress, CancellationToken.None);
        }

        public static SecurityReport RunExpressTriage(Action<string> progress, CancellationToken ct)
        {
            SecurityReport report = new SecurityReport();
            report.CheckedAt = DateTime.Now;
            report.IsAdmin = FormatHelper.IsAdministrator();

            if (ct.IsCancellationRequested)
            {
                report.Verdict = "Отменено пользователем";
                return report;
            }

            if (progress != null) progress("Проверка статуса Microsoft Defender и исключений...");
            InspectDefender(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Проверка автозагрузки (Run / RunOnce / Startup)...");
            InspectStartup(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Проверка планировщика задач (Scheduled Tasks)...");
            InspectScheduledTasks(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Проверка файла hosts...");
            InspectHostsFile(report);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Проверка процессов в Temp/AppData/ProgramData и нагрузки CPU...");
            InspectProcesses(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Проверка WMI-подписок, IFEO, Winlogon и AppInit_DLLs...");
            InspectWmiSubscriptions(report, ct);
            InspectIfeoAndSilentExit(report, ct);
            InspectWinlogonAndAppInit(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Проверка служб Windows, политик браузеров и Users\\Public...");
            InspectSuspiciousServices(report, ct);
            InspectBrowserPoliciesAndProxy(report, ct);
            InspectPublicDropZone(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Глубокая проверка закрепления (COM Hijack, $PROFILE, Active Setup, LSA)...");
            InspectDeepPersistence(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Аудит защиты Windows (UAC/Firewall), DNS и корневых сертификатов...");
            InspectDefenseAndNetworkIntegrity(report, ct);
            if (ct.IsCancellationRequested)
            {
                TrustStore.ApplyToReport(report);
                ComputeVerdict(report);
                return report;
            }

            if (progress != null) progress("Поиск скрытых файлов (Hidden+System), потоков NTFS ADS и сетевых соединений...");
            InspectStealthFilesAndAds(report, ct);
            InspectNetworkTelemetry(report, ct);

            TrustStore.ApplyToReport(report);
            ComputeVerdict(report);
            if (progress != null) progress("Экспресс-проверка безопасности завершена.");
            return report;
        }

        private static void InspectDefender(SecurityReport report, CancellationToken ct)
        {
            string[] exclusionBasePaths = new string[]
            {
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"
            };
            string[] subKeys = new string[] { "Paths", "Processes", "Extensions", "IpAddresses" };

            HashSet<string> seenExcl = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int b = 0; b < exclusionBasePaths.Length; b++)
            {
                if (ct.IsCancellationRequested) return;
                for (int s = 0; s < subKeys.Length; s++)
                {
                    string fullSubKey = exclusionBasePaths[b] + "\\" + subKeys[s];
                    try
                    {
                        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(fullSubKey, false))
                        {
                            if (key == null) continue;
                            string[] names = key.GetValueNames();
                            for (int n = 0; n < names.Length; n++)
                            {
                                string entry = string.Format("[{0}] {1}", subKeys[s], names[n]);
                                if (seenExcl.Add(entry))
                                {
                                    report.DefenderExclusions.Add(entry);
                                }
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }

            if (ct.IsCancellationRequested) return;

            string psScript =
                "$ErrorActionPreference='SilentlyContinue'; " +
                "$s = Get-MpComputerStatus; " +
                "if ($s) { " +
                "Write-Output ('AV=' + $s.AntivirusEnabled); " +
                "Write-Output ('RTP=' + $s.RealTimeProtectionEnabled); " +
                "Write-Output ('AGE=' + $s.AntivirusSignatureAge); " +
                "Write-Output ('VER=' + $s.AntivirusSignatureVersion); " +
                "} " +
                "$p = Get-MpPreference; " +
                "if ($p) { " +
                "foreach ($x in $p.ExclusionPath) { if ($x) { Write-Output ('EX_PATH=' + $x) } }; " +
                "foreach ($x in $p.ExclusionProcess) { if ($x) { Write-Output ('EX_PROC=' + $x) } }; " +
                "foreach ($x in $p.ExclusionExtension) { if ($x) { Write-Output ('EX_EXT=' + $x) } }; " +
                "}";

            string psOut;
            int code = SystemInspectors.RunProcessCapture(
                "powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -Command \"" + psScript + "\"",
                12000,
                ct,
                out psOut);

            if (code == 0 && !string.IsNullOrEmpty(psOut))
            {
                string[] lines = psOut.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.StartsWith("AV=", StringComparison.OrdinalIgnoreCase))
                    {
                        report.DefenderKnown = true;
                        report.DefenderEnabled = line.Substring(3).Equals("True", StringComparison.OrdinalIgnoreCase);
                    }
                    else if (line.StartsWith("RTP=", StringComparison.OrdinalIgnoreCase))
                    {
                        report.RealTimeProtectionEnabled = line.Substring(4).Equals("True", StringComparison.OrdinalIgnoreCase);
                    }
                    else if (line.StartsWith("AGE=", StringComparison.OrdinalIgnoreCase))
                    {
                        int age;
                        if (int.TryParse(line.Substring(4), out age))
                        {
                            report.SignatureAgeDays = age;
                        }
                    }
                    else if (line.StartsWith("VER=", StringComparison.OrdinalIgnoreCase))
                    {
                        report.SignatureVersion = line.Substring(4);
                    }
                    else if (line.StartsWith("EX_PATH=", StringComparison.OrdinalIgnoreCase))
                    {
                        string entry = "[Paths] " + line.Substring(8);
                        if (seenExcl.Add(entry)) report.DefenderExclusions.Add(entry);
                    }
                    else if (line.StartsWith("EX_PROC=", StringComparison.OrdinalIgnoreCase))
                    {
                        string entry = "[Processes] " + line.Substring(8);
                        if (seenExcl.Add(entry)) report.DefenderExclusions.Add(entry);
                    }
                    else if (line.StartsWith("EX_EXT=", StringComparison.OrdinalIgnoreCase))
                    {
                        string entry = "[Extensions] " + line.Substring(7);
                        if (seenExcl.Add(entry)) report.DefenderExclusions.Add(entry);
                    }
                }
            }

            if (report.DefenderKnown)
            {
                report.DefenderStatusText = string.Format(
                    "Антивирус: {0}, защита в реальном времени: {1}, базы: {2} (возраст: {3} дн.)",
                    report.DefenderEnabled ? "Вкл" : "ВЫКЛ",
                    report.RealTimeProtectionEnabled ? "Вкл" : "ВЫКЛ",
                    report.SignatureVersion,
                    report.SignatureAgeDays >= 0 ? report.SignatureAgeDays.ToString() : "?");

                if (!report.DefenderEnabled || !report.RealTimeProtectionEnabled)
                {
                    AddFinding(report, "WARN", "Defender", "Защита Microsoft Defender отключена",
                        "Проверьте, установлен ли сторонний антивирус или защиту отключило вредоносное ПО.", "");
                }
                else if (report.SignatureAgeDays > 7)
                {
                    AddFinding(report, "WARN", "Defender", "Устаревшие базы антивируса",
                        string.Format("Возраст сигнатур: {0} дн. Рекомендуется обновить базы Defender.", report.SignatureAgeDays), "");
                }
                else
                {
                    AddFinding(report, "OK", "Defender", "Microsoft Defender активен", report.DefenderStatusText, "");
                }
            }
            else
            {
                report.DefenderStatusText = "Не удалось прочитать статус (возможно, установлен сторонний антивирус или не хватает прав Админа)";
                AddFinding(report, "INFO", "Defender", "Статус Defender недоступен", report.DefenderStatusText, "");
            }

            if (report.DefenderExclusions.Count > 0)
            {
                for (int i = 0; i < report.DefenderExclusions.Count; i++)
                {
                    string excl = report.DefenderExclusions[i];
                    int bracketIdx = excl.IndexOf("] ", StringComparison.Ordinal);
                    string kindTag = bracketIdx > 0 ? excl.Substring(0, bracketIdx + 1) : "";
                    string rawVal = bracketIdx >= 0 ? excl.Substring(bracketIdx + 2).Trim() : excl.Trim();
                    string trimmedVal = rawVal.TrimEnd('\\');

                    SecurityRemediationKind remKind = SecurityRemediationKind.None;
                    if (!string.IsNullOrEmpty(rawVal))
                    {
                        if (string.Equals(kindTag, "[Paths]", StringComparison.OrdinalIgnoreCase))
                        {
                            remKind = SecurityRemediationKind.RemoveDefenderExclusionPath;
                        }
                        else if (string.Equals(kindTag, "[Processes]", StringComparison.OrdinalIgnoreCase))
                        {
                            remKind = SecurityRemediationKind.RemoveDefenderExclusionProcess;
                        }
                        else if (string.Equals(kindTag, "[Extensions]", StringComparison.OrdinalIgnoreCase))
                        {
                            remKind = SecurityRemediationKind.RemoveDefenderExclusionExtension;
                        }
                    }

                    bool isDriveRoot = trimmedVal.Length <= 3 && trimmedVal.IndexOf(':') == 1;
                    bool highRisk = isDriveRoot ||
                                    rawVal.IndexOf("\\Temp", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf("\\AppData", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf("\\Downloads", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf("\\Users\\Public", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf("\\ProgramData", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    trimmedVal.EndsWith(":\\Users", StringComparison.OrdinalIgnoreCase) ||
                                    rawVal.IndexOf(".exe", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf(".ps1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf(".bat", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    rawVal.IndexOf(".cmd", StringComparison.OrdinalIgnoreCase) >= 0;

                    SecurityFinding f = new SecurityFinding();
                    f.Severity = highRisk ? "ALERT" : "WARN";
                    f.Category = "Исключения Defender";
                    f.Title = "Найдено исключение антивируса: " + excl;
                    f.Detail = "Частый след майнеров и стилеров — проверить, добавлено ли это исключение осознанно.";
                    f.Path = rawVal;
                    f.RemediationKind = remKind;
                    f.RemediationTarget = rawVal;
                    f.RemediationLabel = remKind != SecurityRemediationKind.None ? "Удалить исключение Defender" : "";
                    f.RequiresAdmin = remKind != SecurityRemediationKind.None;
                    lock (report.SyncRoot)
                    {
                        report.Findings.Add(f);
                    }
                }
            }
            else
            {
                AddFinding(report, "OK", "Исключения Defender",
                    report.IsAdmin ? "Подозрительных исключений Defender не найдено" : "Исключения не обнаружены (для полного чтения нужны права Админа)",
                    "", "");
            }
        }

        private static void InspectStartup(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            CheckRunKey(report, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run");
            CheckRunKey(report, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce");
            CheckRunKey(report, Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM\\WOW64\\Run");
            CheckRunKey(report, Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run");
            CheckRunKey(report, Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce");

            if (ct.IsCancellationRequested) return;
            string userStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            CheckStartupFolder(report, userStartup, "Папка автозагрузки пользователя", false);
            CheckStartupFolder(report, commonStartup, "Общая папка автозагрузки", true);
        }

        private static void CheckRunKey(SecurityReport report, RegistryKey hive, string subKey, string label)
        {
            bool isHklm = (hive == Registry.LocalMachine);
            string rootPrefix = isHklm ? "HKLM\\" : "HKCU\\";
            try
            {
                using (RegistryKey key = hive.OpenSubKey(subKey, false))
                {
                    if (key == null) return;
                    string[] names = key.GetValueNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        string name = names[i];
                        object valObj = key.GetValue(name);
                        string val = valObj != null ? valObj.ToString() : "";
                        bool suspicious = IsSuspiciousCommandLine(val);

                        SecurityFinding f = new SecurityFinding();
                        f.Severity = suspicious ? "ALERT" : "INFO";
                        f.Category = "Автозагрузка";
                        f.Title = string.Format("[{0}] {1}", label, name);
                        f.Detail = val;
                        f.Path = ExtractExecutablePath(val);
                        f.PayloadFilePath = ResolveExistingPayloadPath(f.Path);
                        if (!string.IsNullOrEmpty(name))
                        {
                            f.RemediationKind = SecurityRemediationKind.RemoveStartupRunValue;
                            f.RemediationTarget = rootPrefix + subKey;
                            f.RemediationSubTarget = name;
                            f.RemediationLabel = "Удалить запись из реестра Run";
                            f.RequiresAdmin = isHklm;
                        }
                        lock (report.SyncRoot)
                        {
                            report.StartupItems.Add(f);
                            if (suspicious)
                            {
                                report.Findings.Add(f);
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void CheckStartupFolder(SecurityReport report, string folder, string label, bool isCommonStartup)
        {
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder))
            {
                return;
            }
            try
            {
                string[] files = Directory.GetFiles(folder);
                for (int i = 0; i < files.Length; i++)
                {
                    string file = files[i];
                    string name = Path.GetFileName(file);
                    if (string.Equals(name, "desktop.ini", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    string ext = Path.GetExtension(name).ToLowerInvariant();
                    bool suspicious = (ext == ".vbs" || ext == ".js" || ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".hta" || ext == ".scr");
                    string detailText = file;
                    string payloadFile = file;

                    if (ext == ".lnk")
                    {
                        string lnkCmd = ResolveShortcutCommandLine(file);
                        if (!string.IsNullOrEmpty(lnkCmd))
                        {
                            detailText = file + " -> " + lnkCmd;
                            string lnkExe = ResolveExistingPayloadPath(ExtractExecutablePath(lnkCmd));
                            if (!string.IsNullOrEmpty(lnkExe))
                            {
                                payloadFile = lnkExe;
                            }
                            if (IsSuspiciousCommandLine(lnkCmd))
                            {
                                suspicious = true;
                            }
                        }
                    }

                    SecurityFinding f = new SecurityFinding();
                    f.Severity = suspicious ? "WARN" : "INFO";
                    f.Category = "Автозагрузка";
                    f.Title = string.Format("[{0}] {1}", label, name);
                    f.Detail = detailText;
                    f.Path = file;
                    f.PayloadFilePath = payloadFile;
                    f.RemediationKind = SecurityRemediationKind.RecycleStartupShortcut;
                    f.RemediationTarget = file;
                    f.RemediationLabel = "Переместить файл в Корзину";
                    f.RequiresAdmin = isCommonStartup;
                    lock (report.SyncRoot)
                    {
                        report.StartupItems.Add(f);
                        if (suspicious)
                        {
                            report.Findings.Add(f);
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectScheduledTasks(SecurityReport report, CancellationToken ct)
        {
            string tasksRoot = Path.Combine(Environment.SystemDirectory, "Tasks");
            if (!Directory.Exists(tasksRoot))
            {
                return;
            }

            Stack<string> dirs = new Stack<string>();
            dirs.Push(tasksRoot);
            int inspected = 0;

            while (dirs.Count > 0 && inspected < 1500 && !ct.IsCancellationRequested)
            {
                string dir = dirs.Pop();
                bool insideMicrosoftWindows = dir.IndexOf("\\Tasks\\Microsoft\\Windows", StringComparison.OrdinalIgnoreCase) >= 0;

                try
                {
                    string[] subDirs = Directory.GetDirectories(dir);
                    for (int i = 0; i < subDirs.Length; i++)
                    {
                        dirs.Push(subDirs[i]);
                    }

                    string[] files = Directory.GetFiles(dir);
                    for (int i = 0; i < files.Length; i++)
                    {
                        if (ct.IsCancellationRequested) break;
                        inspected++;
                        InspectTaskXml(files[i], tasksRoot, insideMicrosoftWindows, report);
                    }
                }
                catch
                {
                }
            }
        }

        private static void InspectTaskXml(string filePath, string tasksRoot, bool insideMicrosoftWindows, SecurityReport report)
        {
            try
            {
                XmlDocument doc = new XmlDocument();
                doc.XmlResolver = null;
                doc.Load(filePath);

                // Пропускаем уже отключённые задачи (<Settings><Enabled>false</Enabled></Settings>)
                XmlNodeList enabledNodes = doc.GetElementsByTagName("Enabled");
                for (int e = 0; e < enabledNodes.Count; e++)
                {
                    XmlNode en = enabledNodes[e];
                    if (en.ParentNode != null &&
                        string.Equals(en.ParentNode.LocalName, "Settings", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals((en.InnerText ?? "").Trim(), "false", StringComparison.OrdinalIgnoreCase))
                    {
                        return;
                    }
                }

                XmlNodeList execNodes = doc.GetElementsByTagName("Exec");
                for (int i = 0; i < execNodes.Count; i++)
                {
                    string cmd = "";
                    string args = "";
                    XmlNode node = execNodes[i];
                    for (int c = 0; c < node.ChildNodes.Count; c++)
                    {
                        XmlNode ch = node.ChildNodes[c];
                        if (string.Equals(ch.LocalName, "Command", StringComparison.OrdinalIgnoreCase))
                        {
                            cmd = ch.InnerText ?? "";
                        }
                        else if (string.Equals(ch.LocalName, "Arguments", StringComparison.OrdinalIgnoreCase))
                        {
                            args = ch.InnerText ?? "";
                        }
                    }

                    string fullCmd = (cmd + " " + args).Trim();
                    if (IsSuspiciousCommandLine(fullCmd))
                    {
                        string relName = filePath.Length > tasksRoot.Length ? filePath.Substring(tasksRoot.Length) : Path.GetFileName(filePath);
                        string taskPath = relName.StartsWith("\\", StringComparison.Ordinal) ? relName : ("\\" + relName);
                        SecurityFinding f = new SecurityFinding();
                        f.Severity = insideMicrosoftWindows ? "ALERT" : "WARN";
                        f.Category = "Планировщик задач";
                        f.Title = insideMicrosoftWindows
                            ? ("Подозрительная задача под маской Windows: " + relName)
                            : ("Подозрительная задача: " + relName);
                        f.Detail = fullCmd;
                        f.Path = filePath;
                        f.PayloadFilePath = ResolveExistingPayloadPath(ExtractExecutablePath(fullCmd));
                        f.RemediationKind = SecurityRemediationKind.DisableScheduledTask;
                        f.RemediationTarget = taskPath;
                        f.RemediationLabel = "Отключить задачу планировщика";
                        f.RequiresAdmin = true;
                        lock (report.SyncRoot)
                        {
                            report.SuspiciousTasks.Add(f);
                            report.Findings.Add(f);
                        }
                    }
                }

                // Проверка ComHandler вне Microsoft\Windows (COM-hijack persistence)
                if (!insideMicrosoftWindows)
                {
                    XmlNodeList comNodes = doc.GetElementsByTagName("ComHandler");
                    for (int i = 0; i < comNodes.Count; i++)
                    {
                        string clsid = "";
                        XmlNode node = comNodes[i];
                        for (int c = 0; c < node.ChildNodes.Count; c++)
                        {
                            if (string.Equals(node.ChildNodes[c].LocalName, "ClassId", StringComparison.OrdinalIgnoreCase))
                            {
                                clsid = (node.ChildNodes[c].InnerText ?? "").Trim();
                            }
                        }
                        if (!string.IsNullOrEmpty(clsid))
                        {
                            string relName = filePath.Length > tasksRoot.Length ? filePath.Substring(tasksRoot.Length) : Path.GetFileName(filePath);
                            string taskPath = relName.StartsWith("\\", StringComparison.Ordinal) ? relName : ("\\" + relName);
                            SecurityFinding f = new SecurityFinding();
                            f.Severity = "WARN";
                            f.Category = "Планировщик задач";
                            f.Title = "Задача ComHandler: " + relName;
                            f.Detail = "CLSID: " + clsid;
                            f.Path = filePath;
                            f.RemediationKind = SecurityRemediationKind.DisableScheduledTask;
                            f.RemediationTarget = taskPath;
                            f.RemediationLabel = "Отключить задачу планировщика";
                            f.RequiresAdmin = true;
                            lock (report.SyncRoot)
                            {
                                report.SuspiciousTasks.Add(f);
                                report.Findings.Add(f);
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectHostsFile(SecurityReport report)
        {
            string hostsPath = Path.Combine(Environment.SystemDirectory, "drivers\\etc\\hosts");
            if (!File.Exists(hostsPath))
            {
                return;
            }
            try
            {
                string[] lines = File.ReadAllLines(hostsPath);
                for (int i = 0; i < lines.Length; i++)
                {
                    string rawTrimmed = lines[i].Trim();
                    if (string.IsNullOrEmpty(rawTrimmed) || rawTrimmed.StartsWith("#", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    string line = rawTrimmed;
                    int hashIdx = line.IndexOf('#');
                    if (hashIdx >= 0)
                    {
                        line = line.Substring(0, hashIdx).Trim();
                    }
                    if (string.IsNullOrEmpty(line)) continue;

                    string lower = line.ToLowerInvariant();
                    if (lower.EndsWith("localhost", StringComparison.Ordinal) &&
                        (lower.StartsWith("127.0.0.1", StringComparison.Ordinal) || lower.StartsWith("::1", StringComparison.Ordinal)))
                    {
                        continue;
                    }

                    report.HostsEntries.Add(line);

                    bool blocksSecurity =
                        lower.Contains("microsoft") || lower.Contains("kaspersky") || lower.Contains("drweb") ||
                        lower.Contains("malwarebytes") || lower.Contains("virustotal") || lower.Contains("eset") ||
                        lower.Contains("avast") || lower.Contains("defender") || lower.Contains("windowsupdate");

                    SecurityFinding hf = new SecurityFinding();
                    hf.Severity = blocksSecurity ? "ALERT" : "WARN";
                    hf.Category = "Файл hosts";
                    hf.Title = "Запись в hosts: " + line;
                    hf.Detail = hostsPath;
                    hf.Path = hostsPath;
                    hf.RemediationKind = SecurityRemediationKind.CommentHostsEntry;
                    hf.RemediationTarget = rawTrimmed;
                    hf.RemediationLabel = "Закомментировать запись в hosts";
                    hf.RequiresAdmin = true;
                    lock (report.SyncRoot)
                    {
                        report.Findings.Add(hf);
                    }
                }

                if (report.HostsEntries.Count == 0)
                {
                    AddFinding(report, "OK", "Файл hosts", "Файл hosts чистый (сторонних перенаправлений нет)", "", hostsPath);
                }
            }
            catch
            {
            }
        }

        private static void InspectProcesses(SecurityReport report, CancellationToken ct)
        {
            Process[] procs = Process.GetProcesses();
            try
            {
                // 1. Сначала выполняем потенциально медленные проверки MainModule + WinVerifyTrust
                for (int i = 0; i < procs.Length; i++)
                {
                    if (ct.IsCancellationRequested) return;
                    Process p = procs[i];
                    string path = "";
                    try
                    {
                        if (p.MainModule != null)
                        {
                            path = p.MainModule.FileName ?? "";
                        }
                    }
                    catch
                    {
                    }

                    if (!string.IsNullOrEmpty(path))
                    {
                        bool inTempOrAppData =
                            path.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            path.IndexOf("\\AppData\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            path.IndexOf("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            path.IndexOf("\\ProgramData\\", StringComparison.OrdinalIgnoreCase) >= 0;

                        if (inTempOrAppData)
                        {
                            string publisher;
                            bool signed = NativeWin32.HasValidAuthenticodeSignature(path, out publisher);
                            if (!signed)
                            {
                                SecurityFinding f = new SecurityFinding();
                                f.Severity = path.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ? "ALERT" : "WARN";
                                f.Category = "Процессы";
                                f.Title = string.Format("Неподписанный процесс из Temp/AppData/ProgramData: {0} (PID {1})", p.ProcessName, p.Id);
                                f.Detail = path;
                                f.Path = path;
                                f.PayloadFilePath = path;
                                f.RemediationKind = SecurityRemediationKind.TerminateProcess;
                                f.RemediationTarget = p.Id.ToString(CultureInfo.InvariantCulture);
                                f.RemediationSubTarget = p.ProcessName ?? "";
                                f.RemediationLabel = "Завершить процесс";
                                f.RequiresAdmin = false;
                                lock (report.SyncRoot)
                                {
                                    report.SuspiciousProcesses.Add(f);
                                    report.Findings.Add(f);
                                }
                            }
                        }
                    }
                }

                if (ct.IsCancellationRequested) return;

                // 2. Снимаем t0 и стартовое CPU-время строго ПОСЛЕ WinVerifyTrust прямо перед 400мс замером!
                Dictionary<int, TimeSpan> cpuStart = new Dictionary<int, TimeSpan>();
                for (int i = 0; i < procs.Length; i++)
                {
                    Process p = procs[i];
                    try
                    {
                        cpuStart[p.Id] = p.TotalProcessorTime;
                    }
                    catch
                    {
                    }
                }
                DateTime t0 = DateTime.UtcNow;

                if (ct.CanBeCanceled)
                {
                    ct.WaitHandle.WaitOne(400);
                    if (ct.IsCancellationRequested) return;
                }
                else
                {
                    Thread.Sleep(400);
                }

                double elapsedMs = Math.Max(1.0, (DateTime.UtcNow - t0).TotalMilliseconds);
                int cores = Math.Max(1, Environment.ProcessorCount);

                List<Tuple<string, double>> cpuUsage = new List<Tuple<string, double>>();
                for (int i = 0; i < procs.Length; i++)
                {
                    Process p = procs[i];
                    try
                    {
                        TimeSpan startCpu;
                        if (cpuStart.TryGetValue(p.Id, out startCpu))
                        {
                            double deltaMs = (p.TotalProcessorTime - startCpu).TotalMilliseconds;
                            double pct = (deltaMs / (elapsedMs * cores)) * 100.0;
                            if (pct >= 0.5 && p.Id != 0 && p.Id != 4)
                            {
                                cpuUsage.Add(Tuple.Create(string.Format("{0} (PID {1})", p.ProcessName, p.Id), pct));
                            }
                        }
                    }
                    catch
                    {
                    }
                }

                cpuUsage.Sort(delegate(Tuple<string, double> a, Tuple<string, double> b)
                {
                    return b.Item2.CompareTo(a.Item2);
                });

                lock (report.SyncRoot)
                {
                    for (int i = 0; i < Math.Min(5, cpuUsage.Count); i++)
                    {
                        report.TopCpuProcesses.Add(string.Format("{0}: {1:N1}% CPU", cpuUsage[i].Item1, cpuUsage[i].Item2));
                    }
                }
            }
            finally
            {
                for (int i = 0; i < procs.Length; i++)
                {
                    try { procs[i].Dispose(); } catch { }
                }
            }
        }

        public static string FindMpCmdRunPath()
        {
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string platformDir = Path.Combine(progData, "Microsoft\\Windows Defender\\Platform");
            if (Directory.Exists(platformDir))
            {
                try
                {
                    string[] dirs = Directory.GetDirectories(platformDir);
                    Array.Sort(dirs, delegate(string a, string b)
                    {
                        Version va = ParsePlatformVersion(Path.GetFileName(a));
                        Version vb = ParsePlatformVersion(Path.GetFileName(b));
                        if (va != null && vb != null)
                        {
                            int cmp = vb.CompareTo(va);
                            if (cmp != 0) return cmp;
                        }
                        else if (va != null) return -1;
                        else if (vb != null) return 1;

                        DateTime ta = DateTime.MinValue;
                        DateTime tb = DateTime.MinValue;
                        try { ta = Directory.GetLastWriteTimeUtc(a); } catch { }
                        try { tb = Directory.GetLastWriteTimeUtc(b); } catch { }
                        return tb.CompareTo(ta);
                    });

                    for (int i = 0; i < dirs.Length; i++)
                    {
                        string candidate = Path.Combine(dirs[i], "MpCmdRun.exe");
                        if (File.Exists(candidate))
                        {
                            return candidate;
                        }
                    }
                }
                catch
                {
                }
            }

            string progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string fallback = Path.Combine(progFiles, "Windows Defender\\MpCmdRun.exe");
            if (File.Exists(fallback))
            {
                return fallback;
            }
            return null;
        }

        public static void RunDefenderQuickScan(SecurityReport report, Action<string> progress)
        {
            RunDefenderQuickScan(report, progress, CancellationToken.None);
        }

        public static void RunDefenderQuickScan(SecurityReport report, Action<string> progress, CancellationToken ct)
        {
            string mpPath = FindMpCmdRunPath();
            if (string.IsNullOrEmpty(mpPath))
            {
                report.QuickScanRun = false;
                report.QuickScanSummary = "MpCmdRun.exe не найден на этом ПК.";
                return;
            }

            if (progress != null) progress("Запуск Microsoft Defender Quick Scan (" + mpPath + ")...");
            string output;
            int code = SystemInspectors.RunProcessCapture(mpPath, "-Scan -ScanType 1", 600000, ct, out output);
            report.QuickScanRun = true;
            report.QuickScanExitCode = code;

            if (code == -3 || ct.IsCancellationRequested)
            {
                report.QuickScanSummary = "Quick Scan отменён пользователем.";
            }
            else if (code == 0)
            {
                report.QuickScanSummary = "Quick Scan завершён: угроз не обнаружено (код 0).";
                AddFinding(report, "OK", "Defender Quick Scan", "Быстрое сканирование Defender чистое", report.QuickScanSummary, mpPath);
            }
            else if (code == 2)
            {
                report.QuickScanSummary = "ВНИМАНИЕ! Defender обнаружил угрозы (код 2)! Проверьте журнал Безопасности Windows.";
                AddFinding(report, "ALERT", "Defender Quick Scan", "ОБНАРУЖЕНЫ УГРОЗЫ при Quick Scan!", output, mpPath);
            }
            else
            {
                report.QuickScanSummary = string.Format("Quick Scan завершился с кодом {0}: {1}", code, TrimText(output, 220));
                AddFinding(report, "WARN", "Defender Quick Scan", "Quick Scan завершился с предупреждением", report.QuickScanSummary, mpPath);
            }

            ComputeVerdict(report);
        }

        public static string FindHollowsHunterPath()
        {
            string candidate = Path.Combine(FormatHelper.GetToolsDirectory(), "hollows_hunter.exe");
            return File.Exists(candidate) ? candidate : null;
        }

        public static string FindWinDirStatPath()
        {
            string toolsDir = FormatHelper.GetToolsDirectory();
            string[] names = new string[] { "WinDirStat-portable.exe", "WinDirStat.exe", "windirstat.exe" };
            for (int i = 0; i < names.Length; i++)
            {
                string p = Path.Combine(toolsDir, names[i]);
                if (File.Exists(p))
                {
                    return p;
                }
            }
            return null;
        }

        public static void RunHollowsHunter(SecurityReport report, Action<string> progress)
        {
            RunHollowsHunter(report, progress, CancellationToken.None);
        }

        public static void RunHollowsHunter(SecurityReport report, Action<string> progress, CancellationToken ct)
        {
            string hhPath = FindHollowsHunterPath();
            if (string.IsNullOrEmpty(hhPath))
            {
                report.HollowsHunterRun = false;
                report.HollowsHunterSummary = "Файл tools\\hollows_hunter.exe не найден.";
                return;
            }

            string outDir = Path.Combine(Path.GetTempPath(), "DiskTriage_HollowsHunter_" + DateTime.Now.ToString("yyyyMMdd_HHmmss"));
            try { Directory.CreateDirectory(outDir); } catch { }

            if (progress != null) progress("Запуск hollows_hunter.exe (проверка памяти процессов)...");
            string output;
            int code = SystemInspectors.RunProcessCapture(hhPath, "/quiet /dir \"" + outDir + "\"", 180000, ct, out output);
            report.HollowsHunterRun = true;
            report.HollowsHunterSummary = string.Format("Код {0}. Отчёт: {1}. {2}", code, outDir, TrimText(output, 200));

            if (code == -3 || ct.IsCancellationRequested)
            {
                report.HollowsHunterSummary = "Проверка hollows_hunter отменена пользователем.";
            }
            else if (code == 0)
            {
                AddFinding(report, "OK", "Hollows Hunter", "Проверка памяти процессов завершена без подозрительных инжектов", report.HollowsHunterSummary, outDir);
            }
            else if (code < 0)
            {
                AddFinding(report, "WARN", "Hollows Hunter", "Ошибка запуска или таймаут hollows_hunter (код " + code + ")", report.HollowsHunterSummary, outDir);
            }
            else
            {
                AddFinding(report, "WARN", "Hollows Hunter", "Обнаружены подозрительные модификации в памяти (код " + code + ")", report.HollowsHunterSummary, outDir);
            }
            ComputeVerdict(report);
        }

        // =========================================================================
        // Safe & Reversible Security Remediation
        // =========================================================================

        public static string BuildDefenderRemovalCommand(SecurityRemediationKind kind)
        {
            switch (kind)
            {
                case SecurityRemediationKind.RemoveDefenderExclusionPath:
                    return "$ErrorActionPreference='Stop'; Remove-MpPreference -ExclusionPath $env:DT_EXCL_VALUE";
                case SecurityRemediationKind.RemoveDefenderExclusionProcess:
                    return "$ErrorActionPreference='Stop'; Remove-MpPreference -ExclusionProcess $env:DT_EXCL_VALUE";
                case SecurityRemediationKind.RemoveDefenderExclusionExtension:
                    return "$ErrorActionPreference='Stop'; Remove-MpPreference -ExclusionExtension $env:DT_EXCL_VALUE";
                default:
                    return "";
            }
        }

        public static string BuildDefenderAddCommand(SecurityRemediationKind kind)
        {
            switch (kind)
            {
                case SecurityRemediationKind.RemoveDefenderExclusionPath:
                    return "$ErrorActionPreference='Stop'; Add-MpPreference -ExclusionPath $env:DT_EXCL_VALUE";
                case SecurityRemediationKind.RemoveDefenderExclusionProcess:
                    return "$ErrorActionPreference='Stop'; Add-MpPreference -ExclusionProcess $env:DT_EXCL_VALUE";
                case SecurityRemediationKind.RemoveDefenderExclusionExtension:
                    return "$ErrorActionPreference='Stop'; Add-MpPreference -ExclusionExtension $env:DT_EXCL_VALUE";
                default:
                    return "";
            }
        }

        public static string GetDefenderExclusionTypeTag(SecurityRemediationKind kind)
        {
            switch (kind)
            {
                case SecurityRemediationKind.RemoveDefenderExclusionPath:
                    return "Paths";
                case SecurityRemediationKind.RemoveDefenderExclusionProcess:
                    return "Processes";
                case SecurityRemediationKind.RemoveDefenderExclusionExtension:
                    return "Extensions";
                default:
                    return "";
            }
        }

        private static bool IsDefenderExclusionRemediation(SecurityRemediationKind kind)
        {
            return kind == SecurityRemediationKind.RemoveDefenderExclusionPath ||
                   kind == SecurityRemediationKind.RemoveDefenderExclusionProcess ||
                   kind == SecurityRemediationKind.RemoveDefenderExclusionExtension;
        }

        public static List<DefenderExclusionBackupEntry> CollectCurrentDefenderExclusions(CancellationToken ct)
        {
            List<DefenderExclusionBackupEntry> entries = new List<DefenderExclusionBackupEntry>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            string[] exclusionBasePaths = new string[]
            {
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions",
                @"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"
            };

            KeyValuePair<string, SecurityRemediationKind>[] subKeyMap = new KeyValuePair<string, SecurityRemediationKind>[]
            {
                new KeyValuePair<string, SecurityRemediationKind>("Paths", SecurityRemediationKind.RemoveDefenderExclusionPath),
                new KeyValuePair<string, SecurityRemediationKind>("Processes", SecurityRemediationKind.RemoveDefenderExclusionProcess),
                new KeyValuePair<string, SecurityRemediationKind>("Extensions", SecurityRemediationKind.RemoveDefenderExclusionExtension)
            };

            for (int b = 0; b < exclusionBasePaths.Length; b++)
            {
                if (ct.IsCancellationRequested) return entries;
                for (int s = 0; s < subKeyMap.Length; s++)
                {
                    string fullSubKey = exclusionBasePaths[b] + "\\" + subKeyMap[s].Key;
                    try
                    {
                        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(fullSubKey, false))
                        {
                            if (key == null) continue;
                            string[] names = key.GetValueNames();
                            for (int n = 0; n < names.Length; n++)
                            {
                                string val = (names[n] ?? "").Trim();
                                if (string.IsNullOrEmpty(val)) continue;
                                string uniq = subKeyMap[s].Key + "|" + val;
                                if (seen.Add(uniq))
                                {
                                    entries.Add(new DefenderExclusionBackupEntry(subKeyMap[s].Value, val));
                                }
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }

            if (ct.IsCancellationRequested) return entries;

            string psScript =
                "$ErrorActionPreference='SilentlyContinue'; " +
                "$p = Get-MpPreference; " +
                "if ($p) { " +
                "foreach ($x in $p.ExclusionPath) { if ($x) { Write-Output ('EX_PATH=' + $x) } }; " +
                "foreach ($x in $p.ExclusionProcess) { if ($x) { Write-Output ('EX_PROC=' + $x) } }; " +
                "foreach ($x in $p.ExclusionExtension) { if ($x) { Write-Output ('EX_EXT=' + $x) } }; " +
                "}";

            string psOut;
            int code = SystemInspectors.RunProcessCapture(
                "powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -Command \"" + psScript + "\"",
                12000,
                ct,
                out psOut);

            if (code == 0 && !string.IsNullOrEmpty(psOut))
            {
                string[] lines = psOut.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    SecurityRemediationKind kind = SecurityRemediationKind.None;
                    string tag = "";
                    string val = "";

                    if (line.StartsWith("EX_PATH=", StringComparison.OrdinalIgnoreCase))
                    {
                        kind = SecurityRemediationKind.RemoveDefenderExclusionPath;
                        tag = "Paths";
                        val = line.Substring(8).Trim();
                    }
                    else if (line.StartsWith("EX_PROC=", StringComparison.OrdinalIgnoreCase))
                    {
                        kind = SecurityRemediationKind.RemoveDefenderExclusionProcess;
                        tag = "Processes";
                        val = line.Substring(8).Trim();
                    }
                    else if (line.StartsWith("EX_EXT=", StringComparison.OrdinalIgnoreCase))
                    {
                        kind = SecurityRemediationKind.RemoveDefenderExclusionExtension;
                        tag = "Extensions";
                        val = line.Substring(7).Trim();
                    }

                    if (kind != SecurityRemediationKind.None && !string.IsNullOrEmpty(val))
                    {
                        string uniq = tag + "|" + val;
                        if (seen.Add(uniq))
                        {
                            entries.Add(new DefenderExclusionBackupEntry(kind, val));
                        }
                    }
                }
            }

            return entries;
        }

        public static string SaveDefenderExclusionsBackup(string backupPath, List<DefenderExclusionBackupEntry> entries)
        {
            if (string.IsNullOrEmpty(backupPath)) return "";

            string dir = Path.GetDirectoryName(backupPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            List<string> lines = new List<string>();
            lines.Add("# DiskTriage Microsoft Defender Exclusions Backup");
            lines.Add("# Created: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
            lines.Add("# Format: Type|Value (Paths, Processes, Extensions)");

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (entries != null)
            {
                for (int i = 0; i < entries.Count; i++)
                {
                    DefenderExclusionBackupEntry entry = entries[i];
                    if (entry == null) continue;
                    string tag = GetDefenderExclusionTypeTag(entry.Kind);
                    string val = (entry.Value ?? "").Replace('\r', ' ').Replace('\n', ' ').Trim();
                    if (string.IsNullOrEmpty(tag) || string.IsNullOrEmpty(val)) continue;
                    string row = tag + "|" + val;
                    if (seen.Add(row))
                    {
                        lines.Add(row);
                    }
                }
            }

            File.WriteAllLines(backupPath, lines.ToArray(), new UTF8Encoding(false));
            return backupPath;
        }

        public static List<DefenderExclusionBackupEntry> ParseDefenderExclusionsBackup(string backupPath)
        {
            List<DefenderExclusionBackupEntry> result = new List<DefenderExclusionBackupEntry>();
            if (string.IsNullOrEmpty(backupPath) || !File.Exists(backupPath))
            {
                return result;
            }

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] lines = File.ReadAllLines(backupPath, Encoding.UTF8);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = (lines[i] ?? "").Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith("#", StringComparison.Ordinal))
                {
                    continue;
                }

                int sep = line.IndexOf('|');
                if (sep <= 0 || sep >= line.Length - 1)
                {
                    continue;
                }

                string typePart = line.Substring(0, sep).Trim();
                string valPart = line.Substring(sep + 1).Trim();
                if (string.IsNullOrEmpty(valPart)) continue;

                SecurityRemediationKind kind = SecurityRemediationKind.None;
                if (string.Equals(typePart, "Paths", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(typePart, "Path", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(typePart, "RemoveDefenderExclusionPath", StringComparison.OrdinalIgnoreCase))
                {
                    kind = SecurityRemediationKind.RemoveDefenderExclusionPath;
                }
                else if (string.Equals(typePart, "Processes", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(typePart, "Process", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(typePart, "RemoveDefenderExclusionProcess", StringComparison.OrdinalIgnoreCase))
                {
                    kind = SecurityRemediationKind.RemoveDefenderExclusionProcess;
                }
                else if (string.Equals(typePart, "Extensions", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(typePart, "Extension", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(typePart, "RemoveDefenderExclusionExtension", StringComparison.OrdinalIgnoreCase))
                {
                    kind = SecurityRemediationKind.RemoveDefenderExclusionExtension;
                }

                if (kind != SecurityRemediationKind.None)
                {
                    string uniq = GetDefenderExclusionTypeTag(kind) + "|" + valPart;
                    if (seen.Add(uniq))
                    {
                        result.Add(new DefenderExclusionBackupEntry(kind, valPart));
                    }
                }
            }

            return result;
        }

        public static SecurityRemediationSummary RestoreDefenderExclusions(List<DefenderExclusionBackupEntry> entries, CancellationToken ct)
        {
            return RestoreDefenderExclusions(entries, ct, null);
        }

        public static SecurityRemediationSummary RestoreDefenderExclusions(List<DefenderExclusionBackupEntry> entries, CancellationToken ct, Action<string, int> progress)
        {
            SecurityRemediationSummary summary = new SecurityRemediationSummary();
            summary.ExecutedAt = DateTime.Now;
            if (entries == null || entries.Count == 0)
            {
                return summary;
            }

            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    summary.Cancelled = true;
                    break;
                }

                DefenderExclusionBackupEntry entry = entries[i];
                if (entry == null) continue;

                int pct = (int)((i * 75.0) / Math.Max(1, entries.Count));
                string tag = GetDefenderExclusionTypeTag(entry.Kind);
                string exclValue = (entry.Value ?? "").Trim();

                if (progress != null)
                {
                    progress(string.Format("Восстановление ({0}/{1}): [{2}] {3}...", i + 1, entries.Count, tag, TrimText(exclValue, 70)), pct);
                }

                SecurityRemediationItemResult res = new SecurityRemediationItemResult();
                res.Kind = entry.Kind;
                res.Title = string.Format("[{0}] {1}", string.IsNullOrEmpty(tag) ? "?" : tag, exclValue);
                res.Target = exclValue;

                string psCmd = BuildDefenderAddCommand(entry.Kind);
                if (string.IsNullOrEmpty(psCmd) || string.IsNullOrEmpty(exclValue))
                {
                    res.Success = false;
                    res.Message = "Некорректная запись исключения Defender.";
                }
                else
                {
                    Dictionary<string, string> env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    env["DT_EXCL_VALUE"] = exclValue;

                    string output;
                    int code = RunProcessCaptureWithEnv(
                        "powershell.exe",
                        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + psCmd + "\"",
                        env,
                        20000,
                        ct,
                        out output);

                    if (code == 0)
                    {
                        res.Success = true;
                        res.Message = "Исключение Microsoft Defender восстановлено.";
                    }
                    else
                    {
                        string lower = (output ?? "").ToLowerInvariant();
                        if (code == -3 || ct.IsCancellationRequested)
                        {
                            res.Success = false;
                            res.Message = "Отменено пользователем.";
                        }
                        else if (lower.Contains("tamper") || lower.Contains("0x80070005") || lower.Contains("access is denied") ||
                                 lower.Contains("permission") || lower.Contains("not authorized") || lower.Contains("отказано в доступе"))
                        {
                            res.Success = false;
                            res.Message = "Отказано в доступе: требуются права Администратора либо активна защита от подделки (Tamper Protection) / групповая политика Defender.";
                        }
                        else
                        {
                            res.Success = false;
                            res.Message = string.Format("Не удалось восстановить исключение (код {0}): {1}", code, TrimText(output, 180));
                        }
                    }
                }

                summary.TotalAttempted++;
                if (res.Success) summary.Succeeded++;
                else summary.Failed++;
                summary.Items.Add(res);
            }

            return summary;
        }

        public static bool IsAllowedStartupRunKey(string fullKeyPath, out RegistryHive hive, out string subKeyPath)
        {
            hive = RegistryHive.CurrentUser;
            subKeyPath = "";
            if (string.IsNullOrEmpty(fullKeyPath)) return false;

            string norm = fullKeyPath.Trim().Replace('/', '\\').TrimEnd('\\');
            if (norm.IndexOf("..", StringComparison.Ordinal) >= 0) return false;

            if (string.Equals(norm, @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.LocalMachine;
                subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
                return true;
            }
            if (string.Equals(norm, @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.LocalMachine;
                subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
                return true;
            }
            if (string.Equals(norm, @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.LocalMachine;
                subKeyPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
                return true;
            }
            if (string.Equals(norm, @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.CurrentUser;
                subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
                return true;
            }
            if (string.Equals(norm, @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.CurrentUser;
                subKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
                return true;
            }
            return false;
        }

        public static bool CommentHostsLineInFile(string hostsPath, string targetLine, out string message)
        {
            message = "";
            if (string.IsNullOrEmpty(hostsPath) || !File.Exists(hostsPath))
            {
                message = "Файл hosts не найден.";
                return false;
            }

            string targetTrim = (targetLine ?? "").Trim();
            if (string.IsNullOrEmpty(targetTrim) || targetTrim.StartsWith("#", StringComparison.Ordinal))
            {
                message = "Некорректная целевая строка hosts.";
                return false;
            }

            try
            {
                string[] lines = File.ReadAllLines(hostsPath);
                int matchedCount = 0;
                for (int i = 0; i < lines.Length; i++)
                {
                    string lineTrim = lines[i].Trim();
                    if (string.IsNullOrEmpty(lineTrim) || lineTrim.StartsWith("#", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (string.Equals(lines[i], targetLine, StringComparison.Ordinal) ||
                        string.Equals(lineTrim, targetTrim, StringComparison.Ordinal))
                    {
                        lines[i] = "# [DiskTriage disabled] " + lines[i];
                        matchedCount++;
                    }
                }

                if (matchedCount == 0)
                {
                    message = "Строка не найдена в hosts (возможно, уже закомментирована).";
                    return false;
                }

                string backupPath = hostsPath + ".disktriage.bak";
                if (!File.Exists(backupPath))
                {
                    File.Copy(hostsPath, backupPath, false);
                }

                File.WriteAllLines(hostsPath, lines, new UTF8Encoding(false));
                message = string.Format("Запись закомментирована (бэкап: {0}).", Path.GetFileName(backupPath));
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                message = "Нет прав записи в файл hosts (требуются права Администратора или файл защищён антивирусом).";
                return false;
            }
            catch (IOException ex)
            {
                message = "Ошибка записи hosts: " + ex.Message;
                return false;
            }
            catch (Exception ex)
            {
                message = "Ошибка обработки hosts: " + ex.Message;
                return false;
            }
        }

        public static SecurityRemediationSummary ApplyRemediations(List<SecurityFinding> selected, CancellationToken ct)
        {
            return ApplyRemediations(selected, ct, null);
        }

        public static SecurityRemediationSummary ApplyRemediations(List<SecurityFinding> selected, CancellationToken ct, Action<string, int> progress)
        {
            SecurityRemediationSummary summary = new SecurityRemediationSummary();
            summary.ExecutedAt = DateTime.Now;
            if (selected == null || selected.Count == 0)
            {
                return summary;
            }

            List<SecurityFinding> actionable = new List<SecurityFinding>();
            bool hasDefenderExclusionRemoval = false;
            for (int i = 0; i < selected.Count; i++)
            {
                if (selected[i] != null && selected[i].CanRemediate)
                {
                    actionable.Add(selected[i]);
                    if (IsDefenderExclusionRemediation(selected[i].RemediationKind))
                    {
                        hasDefenderExclusionRemoval = true;
                    }
                }
            }

            if (hasDefenderExclusionRemoval && !ct.IsCancellationRequested)
            {
                if (progress != null)
                {
                    progress("Сохранение резервного снимка исключений Microsoft Defender...", 5);
                }
                try
                {
                    List<DefenderExclusionBackupEntry> snapshot = CollectCurrentDefenderExclusions(ct);
                    for (int i = 0; i < actionable.Count; i++)
                    {
                        SecurityFinding af = actionable[i];
                        if (IsDefenderExclusionRemediation(af.RemediationKind) && !string.IsNullOrEmpty(af.RemediationTarget))
                        {
                            snapshot.Add(new DefenderExclusionBackupEntry(af.RemediationKind, af.RemediationTarget.Trim()));
                        }
                    }
                    string backupFile = Path.Combine(
                        FormatHelper.GetBackupsDirectory(),
                        "defender-exclusions-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".txt");
                    summary.DefenderBackupPath = SaveDefenderExclusionsBackup(backupFile, snapshot);
                }
                catch
                {
                }
            }

            for (int i = 0; i < actionable.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    summary.Cancelled = true;
                    break;
                }

                SecurityFinding f = actionable[i];
                int pct = (int)((i * 75.0) / Math.Max(1, actionable.Count));
                if (progress != null)
                {
                    progress(string.Format("Исправление ({0}/{1}): {2}...", i + 1, actionable.Count, TrimText(f.Title, 80)), pct);
                }

                SecurityRemediationItemResult itemRes = ApplySingleRemediation(f, ct);
                summary.TotalAttempted++;
                if (itemRes.Success) summary.Succeeded++;
                else summary.Failed++;
                summary.Items.Add(itemRes);
            }

            return summary;
        }

        private static SecurityRemediationItemResult ApplySingleRemediation(SecurityFinding finding, CancellationToken ct)
        {
            SecurityRemediationItemResult res = new SecurityRemediationItemResult();
            res.Kind = finding.RemediationKind;
            res.Title = finding.Title;
            res.Target = finding.RemediationTarget;

            switch (finding.RemediationKind)
            {
                case SecurityRemediationKind.RemoveDefenderExclusionPath:
                case SecurityRemediationKind.RemoveDefenderExclusionProcess:
                case SecurityRemediationKind.RemoveDefenderExclusionExtension:
                    RemediateDefenderExclusion(finding, res, ct);
                    break;

                case SecurityRemediationKind.RemoveStartupRunValue:
                    RemediateStartupRunValue(finding, res);
                    break;

                case SecurityRemediationKind.RecycleStartupShortcut:
                    RemediateRecycleStartupShortcut(finding, res);
                    break;

                case SecurityRemediationKind.DisableScheduledTask:
                    RemediateDisableScheduledTask(finding, res, ct);
                    break;

                case SecurityRemediationKind.CommentHostsEntry:
                    RemediateCommentHostsEntry(finding, res);
                    break;

                case SecurityRemediationKind.TerminateProcess:
                    RemediateTerminateProcess(finding, res);
                    break;

                case SecurityRemediationKind.RemoveWmiSubscription:
                    RemediateWmiSubscription(finding, res);
                    break;

                case SecurityRemediationKind.RemoveIfeoHijack:
                    RemediateIfeoHijack(finding, res);
                    break;

                case SecurityRemediationKind.RestoreWinlogonValue:
                    RemediateWinlogonValue(finding, res);
                    break;

                case SecurityRemediationKind.ClearAppInitDlls:
                    RemediateAppInitDlls(finding, res);
                    break;

                case SecurityRemediationKind.DisableSuspiciousService:
                    RemediateDisableService(finding, res, ct);
                    break;

                case SecurityRemediationKind.RemoveBrowserForceExtension:
                    RemediateBrowserForceExtension(finding, res);
                    break;

                case SecurityRemediationKind.DisableSystemProxy:
                    RemediateDisableSystemProxy(finding, res);
                    break;

                case SecurityRemediationKind.QuarantineFile:
                case SecurityRemediationKind.ResetFileAclAndQuarantine:
                    RemediateQuarantineFile(finding, res, ct);
                    break;

                case SecurityRemediationKind.RemoveComHijack:
                    RemediateRemoveComHijack(finding, res);
                    break;

                case SecurityRemediationKind.DisablePowerShellProfile:
                    RemediateDisablePowerShellProfile(finding, res);
                    break;

                case SecurityRemediationKind.RemoveActiveSetup:
                    RemediateRemoveActiveSetup(finding, res);
                    break;

                case SecurityRemediationKind.RemoveLogonScript:
                    RemediateRemoveLogonScript(finding, res);
                    break;

                case SecurityRemediationKind.RestoreDefenseSetting:
                    RemediateRestoreDefenseSetting(finding, res);
                    break;

                case SecurityRemediationKind.ResetDnsToDhcp:
                    RemediateResetDnsToDhcp(finding, res);
                    break;

                case SecurityRemediationKind.RemoveUserRootCert:
                    RemediateRemoveUserRootCert(finding, res);
                    break;

                case SecurityRemediationKind.DeleteAdsStream:
                    RemediateDeleteAdsStream(finding, res);
                    break;

                default:
                    res.Success = false;
                    res.Message = "Для этой находки не предусмотрено автоматическое исправление.";
                    break;
            }

            return res;
        }

        private static void RemediateDefenderExclusion(SecurityFinding finding, SecurityRemediationItemResult res, CancellationToken ct)
        {
            string exclValue = (finding.RemediationTarget ?? "").Trim();
            if (string.IsNullOrEmpty(exclValue))
            {
                res.Success = false;
                res.Message = "Пустое значение исключения Defender.";
                return;
            }

            string psCmd = BuildDefenderRemovalCommand(finding.RemediationKind);
            if (string.IsNullOrEmpty(psCmd))
            {
                res.Success = false;
                res.Message = "Неизвестный тип исключения Defender.";
                return;
            }

            Dictionary<string, string> env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            env["DT_EXCL_VALUE"] = exclValue;

            string output;
            int code = RunProcessCaptureWithEnv(
                "powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + psCmd + "\"",
                env,
                20000,
                ct,
                out output);

            if (code == 0)
            {
                res.Success = true;
                res.Message = "Исключение Microsoft Defender удалено.";
                return;
            }

            string lower = (output ?? "").ToLowerInvariant();
            if (code == -3 || ct.IsCancellationRequested)
            {
                res.Success = false;
                res.Message = "Отменено пользователем.";
            }
            else if (lower.Contains("tamper") || lower.Contains("0x80070005") || lower.Contains("access is denied") ||
                     lower.Contains("permission") || lower.Contains("not authorized") || lower.Contains("отказано в доступе"))
            {
                res.Success = false;
                res.Message = "Отказано в доступе: требуются права Администратора либо активна защита от подделки (Tamper Protection) / групповая политика Defender.";
            }
            else
            {
                res.Success = false;
                res.Message = string.Format("Не удалось удалить исключение (код {0}): {1}", code, TrimText(output, 180));
            }
        }

        private static void RemediateStartupRunValue(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            RegistryHive hive;
            string subKey;
            if (!IsAllowedStartupRunKey(finding.RemediationTarget, out hive, out subKey))
            {
                res.Success = false;
                res.Message = "Заблокировано: ветка реестра не входит в белый список автозагрузки Run/RunOnce.";
                return;
            }

            string valueName = finding.RemediationSubTarget ?? "";
            if (string.IsNullOrEmpty(valueName))
            {
                res.Success = false;
                res.Message = "Не указано имя параметра автозагрузки.";
                return;
            }

            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(subKey, true))
                {
                    if (key == null)
                    {
                        res.Success = false;
                        res.Message = "Ветка реестра не найдена.";
                        return;
                    }
                    if (key.GetValue(valueName) == null)
                    {
                        res.Success = false;
                        res.Message = "Запись уже отсутствует в реестре.";
                        return;
                    }
                    key.DeleteValue(valueName, false);
                    res.Success = true;
                    res.Message = "Запись удалена из ветки автозагрузки.";
                }
            }
            catch (UnauthorizedAccessException)
            {
                res.Success = false;
                res.Message = "Нет прав записи в реестр (для HKLM требуются права Администратора).";
            }
            catch (SecurityException)
            {
                res.Success = false;
                res.Message = "Доступ к ветке реестра запрещён (требуются права Администратора).";
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления параметра реестра: " + ex.Message;
            }
        }

        private static void RemediateRecycleStartupShortcut(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string rawPath = (finding.RemediationTarget ?? "").Trim();
            if (string.IsNullOrEmpty(rawPath))
            {
                res.Success = false;
                res.Message = "Не указан путь к файлу автозагрузки.";
                return;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(rawPath);
            }
            catch
            {
                res.Success = false;
                res.Message = "Некорректный путь к файлу автозагрузки.";
                return;
            }

            if (!IsPathInsideStartupFolder(fullPath))
            {
                res.Success = false;
                res.Message = "Заблокировано: файл находится вне папок автозагрузки Startup.";
                return;
            }

            if (string.Equals(Path.GetFileName(fullPath), "desktop.ini", StringComparison.OrdinalIgnoreCase))
            {
                res.Success = false;
                res.Message = "Системный файл desktop.ini не изменяется.";
                return;
            }

            if (NativeWin32.HasReparsePointInPath(fullPath))
            {
                res.Success = false;
                res.Message = "Заблокировано: в пути обнаружена символическая ссылка (ReparsePoint).";
                return;
            }

            int win32Err;
            if (NativeWin32.SendFileToRecycleBin(fullPath, out win32Err))
            {
                res.Success = true;
                res.Message = "Файл перемещён в Корзину Windows (можно восстановить).";
            }
            else
            {
                res.Success = false;
                res.Message = string.Format("Не удалось переместить файл в Корзину (код {0}). Возможно, требуются права Администратора.", win32Err);
            }
        }

        private static bool IsPathInsideStartupFolder(string fullPath)
        {
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
            };

            for (int i = 0; i < roots.Length; i++)
            {
                if (string.IsNullOrEmpty(roots[i])) continue;
                try
                {
                    string normRoot = Path.GetFullPath(roots[i]).TrimEnd('\\') + "\\";
                    if (fullPath.StartsWith(normRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                catch
                {
                }
            }
            return false;
        }

        private static void RemediateDisableScheduledTask(SecurityFinding finding, SecurityRemediationItemResult res, CancellationToken ct)
        {
            string taskPath = (finding.RemediationTarget ?? "").Trim();
            if (string.IsNullOrEmpty(taskPath) ||
                taskPath.IndexOf('"') >= 0 ||
                taskPath.IndexOf('\r') >= 0 ||
                taskPath.IndexOf('\n') >= 0 ||
                taskPath.IndexOf('\0') >= 0)
            {
                res.Success = false;
                res.Message = "Некорректное имя задачи планировщика.";
                return;
            }

            if (!taskPath.StartsWith("\\", StringComparison.Ordinal))
            {
                taskPath = "\\" + taskPath;
            }

            string output;
            int code = SystemInspectors.RunProcessCapture(
                "schtasks.exe",
                "/Change /TN \"" + taskPath + "\" /DISABLE",
                15000,
                ct,
                out output);

            if (code == 0)
            {
                res.Success = true;
                res.Message = "Задача планировщика отключена (не удалена, можно включить обратно).";
            }
            else if (code == -3 || ct.IsCancellationRequested)
            {
                res.Success = false;
                res.Message = "Отменено пользователем.";
            }
            else
            {
                res.Success = false;
                res.Message = string.Format("Не удалось отключить задачу (код {0}, проверьте права Администратора): {1}", code, TrimText(output, 160));
            }
        }

        private static void RemediateCommentHostsEntry(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string hostsPath = Path.Combine(Environment.SystemDirectory, "drivers\\etc\\hosts");
            string msg;
            res.Success = CommentHostsLineInFile(hostsPath, finding.RemediationTarget, out msg);
            res.Message = msg;
        }

        private static void RemediateTerminateProcess(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            int pid;
            if (!int.TryParse(finding.RemediationTarget, NumberStyles.Integer, CultureInfo.InvariantCulture, out pid) || pid <= 4)
            {
                res.Success = false;
                res.Message = "Заблокировано: некорректный или системный PID процесса.";
                return;
            }

            if (pid == Process.GetCurrentProcess().Id)
            {
                res.Success = false;
                res.Message = "Заблокировано: нельзя завершать собственный процесс DiskTriage.";
                return;
            }

            string expectedName = (finding.RemediationSubTarget ?? "").Trim();
            if (string.IsNullOrEmpty(expectedName))
            {
                res.Success = false;
                res.Message = "Не указано ожидаемое имя процесса (защита от переиспользования PID).";
                return;
            }

            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (!string.Equals(p.ProcessName, expectedName, StringComparison.OrdinalIgnoreCase))
                    {
                        res.Success = false;
                        res.Message = string.Format("Отменено: PID {0} теперь принадлежит процессу «{1}» вместо «{2}».", pid, p.ProcessName, expectedName);
                        return;
                    }

                    p.Kill();
                    try { p.WaitForExit(3000); } catch { }
                    res.Success = true;
                    res.Message = string.Format("Процесс {0} (PID {1}) завершён.", expectedName, pid);
                }
            }
            catch (ArgumentException)
            {
                res.Success = true;
                res.Message = string.Format("Процесс {0} (PID {1}) уже завершён.", expectedName, pid);
            }
            catch (Win32Exception ex)
            {
                res.Success = false;
                res.Message = "Не удалось завершить процесс (возможно, требуются права Администратора): " + ex.Message;
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка завершения процесса: " + ex.Message;
            }
        }

        private static int RunProcessCaptureWithEnv(
            string fileName,
            string arguments,
            IDictionary<string, string> envVars,
            int timeoutMs,
            CancellationToken ct,
            out string combinedOutput)
        {
            combinedOutput = "";
            if (ct.IsCancellationRequested)
            {
                combinedOutput = "[Отменено пользователем]";
                return -3;
            }

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = fileName;
                psi.Arguments = arguments;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;
                if (envVars != null)
                {
                    foreach (KeyValuePair<string, string> kv in envVars)
                    {
                        psi.EnvironmentVariables[kv.Key] = kv.Value ?? "";
                    }
                }
                try
                {
                    psi.StandardOutputEncoding = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
                    psi.StandardErrorEncoding = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
                }
                catch
                {
                }

                using (Process proc = new Process())
                {
                    proc.StartInfo = psi;
                    StringBuilder outSb = new StringBuilder();
                    StringBuilder errSb = new StringBuilder();
                    object sync = new object();

                    proc.OutputDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (sync) { outSb.AppendLine(e.Data); }
                        }
                    };
                    proc.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (sync) { errSb.AppendLine(e.Data); }
                        }
                    };

                    if (!proc.Start()) return -1;
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();

                    Stopwatch sw = Stopwatch.StartNew();
                    bool exited = false;
                    while (sw.ElapsedMilliseconds < timeoutMs)
                    {
                        if (proc.WaitForExit(200))
                        {
                            exited = true;
                            break;
                        }
                        if (ct.IsCancellationRequested)
                        {
                            try { proc.Kill(); } catch { }
                            try { proc.WaitForExit(2000); } catch { }
                            lock (sync) { combinedOutput = outSb.ToString() + errSb.ToString() + "\r\n[Отменено пользователем]"; }
                            return -3;
                        }
                    }

                    if (!exited)
                    {
                        try { proc.Kill(); } catch { }
                        try { proc.WaitForExit(2000); } catch { }
                        lock (sync) { combinedOutput = outSb.ToString() + errSb.ToString() + "\r\n[Таймаут выполнения]"; }
                        return -2;
                    }

                    proc.WaitForExit();
                    lock (sync)
                    {
                        string stdOut = outSb.ToString();
                        string stdErr = errSb.ToString();
                        if (string.IsNullOrEmpty(stdErr)) combinedOutput = stdOut;
                        else if (string.IsNullOrEmpty(stdOut)) combinedOutput = stdErr;
                        else combinedOutput = stdOut + "\r\n" + stdErr;
                    }
                    return proc.ExitCode;
                }
            }
            catch (Exception ex)
            {
                combinedOutput = ex.Message;
                return -1;
            }
        }

        public static int SeverityRank(string severity)
        {
            if (string.Equals(severity, "ALERT", StringComparison.OrdinalIgnoreCase)) return 0;
            if (string.Equals(severity, "WARN", StringComparison.OrdinalIgnoreCase)) return 1;
            if (string.Equals(severity, "INFO", StringComparison.OrdinalIgnoreCase)) return 2;
            if (string.Equals(severity, "OK", StringComparison.OrdinalIgnoreCase)) return 3;
            return 4;
        }

        private static Version ParsePlatformVersion(string dirName)
        {
            if (string.IsNullOrEmpty(dirName)) return null;
            int dash = dirName.IndexOf('-');
            string verPart = dash > 0 ? dirName.Substring(0, dash) : dirName;
            Version v;
            return Version.TryParse(verPart, out v) ? v : null;
        }

        private static string ExtractExecutablePath(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return "";
            string trimmed = commandLine.Trim();
            if (trimmed.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = trimmed.IndexOf('"', 1);
                if (end > 1) return trimmed.Substring(1, end - 1);
            }
            int sp = trimmed.IndexOf(' ');
            return sp > 0 ? trimmed.Substring(0, sp) : trimmed;
        }

        private static void AddFinding(SecurityReport report, string severity, string category, string title, string detail, string path)
        {
            SecurityFinding f = new SecurityFinding();
            f.Severity = severity;
            f.Category = category;
            f.Title = title;
            f.Detail = detail;
            f.Path = path;
            lock (report.SyncRoot)
            {
                report.Findings.Add(f);
            }
        }

        public static void ComputeVerdict(SecurityReport report)
        {
            if (report == null) return;
            bool hasAlert = false;
            bool hasWarn = false;
            lock (report.SyncRoot)
            {
                for (int i = 0; i < report.Findings.Count; i++)
                {
                    SecurityFinding f = report.Findings[i];
                    if (f == null || f.IsTrusted) continue;
                    string sev = f.Severity;
                    if (sev == "ALERT") hasAlert = true;
                    else if (sev == "WARN") hasWarn = true;
                }
            }

            if (hasAlert) report.Verdict = "Обнаружены риски (требуется ручная проверка)";
            else if (hasWarn) report.Verdict = "Требует внимания";
            else report.Verdict = "Чисто";
        }

        private static string TrimText(string s, int maxLen)
        {
            if (string.IsNullOrEmpty(s)) return "";
            string oneLine = s.Replace('\r', ' ').Replace('\n', ' ').Trim();
            return oneLine.Length > maxLen ? oneLine.Substring(0, maxLen) + "..." : oneLine;
        }
    }
}
