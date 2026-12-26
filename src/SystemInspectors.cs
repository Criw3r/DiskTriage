using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Management;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public static class SystemInspectors
    {
        public static SystemSpaceInfo Inspect(string driveRoot, CancellationToken ct, Action<string> progress)
        {
            SystemSpaceInfo info = new SystemSpaceInfo();
            info.IsAdmin = FormatHelper.IsAdministrator();
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            string driveLetter = root.Substring(0, 2); // e.g. "C:"

            if (progress != null) progress("Проверка hiberfil.sys и pagefile.sys...");
            info.HiberfilBytes = GetSingleSystemFileSize(root, "hiberfil.sys");
            info.PagefileBytes = GetSingleSystemFileSize(root, "pagefile.sys") + GetSingleSystemFileSize(root, "swapfile.sys");

            if (progress != null) progress("Проверка Корзины ($Recycle.Bin)...");
            long rbSize;
            long rbItems;
            if (NativeWin32.QueryRecycleBin(root, out rbSize, out rbItems))
            {
                info.RecycleBinBytes = rbSize;
                info.RecycleBinItems = rbItems;
            }

            if (ct.IsCancellationRequested)
            {
                return info;
            }

            // Windows.old / WinSxS заполняются из общего прохода FastScanner, чтобы не сканировать их дважды-трижды.
            if (progress != null) progress("Проверка теневых копий (VSS)...");
            InspectVss(driveLetter, info, ct);

            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            if (string.Equals(root, osRoot, StringComparison.OrdinalIgnoreCase) && !ct.IsCancellationRequested)
            {
                if (progress != null) progress("Проверка статуса сжатия CompactOS...");
                string compactStatus;
                DriverStoreCleaner.QueryCompactOsStatus(ct, out compactStatus);
                info.CompactOsStatus = compactStatus ?? "";
            }

            return info;
        }

        private static long GetSingleSystemFileSize(string root, string fileName)
        {
            int err;
            List<Win32FindEntry> list = NativeWin32.EnumerateDirectory(root, fileName, out err);
            for (int i = 0; i < list.Count; i++)
            {
                if (!list[i].IsDirectory)
                {
                    return list[i].SizeBytes;
                }
            }
            return 0;
        }

        private static void InspectVss(string driveLetter, SystemSpaceInfo info, CancellationToken ct)
        {
            bool wmiQueryWorked;
            bool gotStorage = TryInspectVssViaWmi(driveLetter, info, out wmiQueryWorked);

            bool vssAdminQueryWorked = false;
            bool vssAdminSaidEmpty = false;
            if (!gotStorage && !ct.IsCancellationRequested)
            {
                gotStorage = TryInspectVssViaVssAdmin(driveLetter, info, ct, out vssAdminQueryWorked, out vssAdminSaidEmpty);
            }

            if (gotStorage)
            {
                info.VssQuerySucceeded = true;
                info.VssDetails = string.Format(
                    "Занято: {0} / Выделено: {1} / Лимит: {2} (копий: {3})",
                    FormatHelper.FormatBytes(info.VssUsedBytes),
                    FormatHelper.FormatBytes(info.VssAllocatedBytes),
                    info.VssMaxBytes > 0 ? FormatHelper.FormatBytes(info.VssMaxBytes) : "без лимита",
                    info.VssShadowCount);
            }
            else if (!info.IsAdmin)
            {
                info.VssQuerySucceeded = false;
                info.VssDetails = "Нужны права Администратора для чтения VSS";
                info.Notes.Add("VSS (теневые копии): для точного чтения и очистки перезапустите от Администратора.");
            }
            else if (wmiQueryWorked || vssAdminSaidEmpty)
            {
                info.VssQuerySucceeded = true;
                info.VssDetails = "Теневые копии на " + driveLetter + " не обнаружены (0 Б)";
            }
            else
            {
                info.VssQuerySucceeded = false;
                info.VssDetails = "Ошибка чтения VSS (служба VSS недоступна или повреждена)";
                info.Notes.Add("Не удалось прочитать теневые копии (WMI и vssadmin вернули ошибку). Проверьте службу Volume Shadow Copy (VSS).");
            }
        }

        private static bool TryInspectVssViaWmi(string driveLetter, SystemSpaceInfo info, out bool wmiQueryWorked)
        {
            wmiQueryWorked = false;
            try
            {
                string targetDeviceId = null;
                using (ManagementObjectSearcher volSearcher = new ManagementObjectSearcher("SELECT DeviceID, DriveLetter FROM Win32_Volume"))
                {
                    foreach (ManagementObject vol in volSearcher.Get())
                    {
                        object dlObj = vol["DriveLetter"];
                        if (dlObj != null && string.Equals(dlObj.ToString(), driveLetter, StringComparison.OrdinalIgnoreCase))
                        {
                            object devObj = vol["DeviceID"];
                            if (devObj != null)
                            {
                                targetDeviceId = devObj.ToString();
                                break;
                            }
                        }
                    }
                }

                if (string.IsNullOrEmpty(targetDeviceId))
                {
                    return false;
                }

                bool found = false;
                using (ManagementObjectSearcher storageSearcher = new ManagementObjectSearcher("SELECT Volume, UsedSpace, AllocatedSpace, MaxSpace FROM Win32_ShadowStorage"))
                {
                    ManagementObjectCollection col = storageSearcher.Get();
                    wmiQueryWorked = true;
                    foreach (ManagementObject obj in col)
                    {
                        string volRef = obj["Volume"] != null ? obj["Volume"].ToString() : "";
                        if (volRef.IndexOf(targetDeviceId.Replace("\\", "\\\\"), StringComparison.OrdinalIgnoreCase) >= 0 ||
                            volRef.IndexOf(targetDeviceId, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            info.VssUsedBytes += ParseUInt64AsLong(obj["UsedSpace"]);
                            info.VssAllocatedBytes += ParseUInt64AsLong(obj["AllocatedSpace"]);
                            info.VssMaxBytes += ParseUInt64AsLong(obj["MaxSpace"]);
                            found = true;
                        }
                    }
                }

                try
                {
                    int shadowCount = 0;
                    using (ManagementObjectSearcher shadowSearcher = new ManagementObjectSearcher("SELECT VolumeName FROM Win32_ShadowCopy"))
                    {
                        foreach (ManagementObject sc in shadowSearcher.Get())
                        {
                            string vn = sc["VolumeName"] != null ? sc["VolumeName"].ToString() : "";
                            if (string.Equals(vn, targetDeviceId, StringComparison.OrdinalIgnoreCase))
                            {
                                shadowCount++;
                            }
                        }
                    }
                    info.VssShadowCount = shadowCount;
                }
                catch
                {
                }

                return found;
            }
            catch
            {
                return false;
            }
        }

        private static bool TryInspectVssViaVssAdmin(string driveLetter, SystemSpaceInfo info, CancellationToken ct, out bool queryWorked, out bool saidEmpty)
        {
            queryWorked = false;
            saidEmpty = false;
            string output;
            int exitCode = RunProcessCapture("vssadmin.exe", "list shadowstorage /for=" + driveLetter, 15000, ct, out output);
            if (exitCode != 0 || string.IsNullOrEmpty(output))
            {
                return false;
            }
            queryWorked = true;

            if (output.IndexOf("No items found", StringComparison.OrdinalIgnoreCase) >= 0 ||
                output.IndexOf("не найдены", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                saidEmpty = true;
                return false;
            }

            bool matched = false;
            string[] lines = output.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                long parsed;
                if (IsVssUsedLine(line) && TryParseLocalizedSize(line, out parsed))
                {
                    info.VssUsedBytes = parsed;
                    matched = true;
                }
                else if (IsVssAllocatedLine(line) && TryParseLocalizedSize(line, out parsed))
                {
                    info.VssAllocatedBytes = parsed;
                    matched = true;
                }
                else if (IsVssMaxLine(line) && TryParseLocalizedSize(line, out parsed))
                {
                    info.VssMaxBytes = parsed;
                    matched = true;
                }
            }

            if (matched && !ct.IsCancellationRequested)
            {
                string shadowsOut;
                int sCode = RunProcessCapture("vssadmin.exe", "list shadows /for=" + driveLetter, 15000, ct, out shadowsOut);
                if (sCode == 0 && !string.IsNullOrEmpty(shadowsOut))
                {
                    MatchCollection mc = Regex.Matches(shadowsOut, @"(Shadow Copy ID:|Код теневой копии:|Идентификатор теневой копии:)", RegexOptions.IgnoreCase);
                    info.VssShadowCount = mc.Count;
                }
            }

            return matched;
        }

        private static bool IsVssUsedLine(string line)
        {
            return line.IndexOf("Used Shadow Copy Storage", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Использовано теневого копирования", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Используемое пространство", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsVssAllocatedLine(string line)
        {
            return line.IndexOf("Allocated Shadow Copy Storage", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Выделено для теневого копирования", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Выделенное пространство", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsVssMaxLine(string line)
        {
            return line.IndexOf("Maximum Shadow Copy Storage", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Максимальный объем", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Максимальное пространство", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool TryParseLocalizedSize(string line, out long bytes)
        {
            bytes = 0;
            if (string.IsNullOrEmpty(line))
            {
                return false;
            }
            int colon = line.IndexOf(':');
            string valPart = colon >= 0 ? line.Substring(colon + 1) : line;

            // Поддерживает разделители тысяч (пробел, NBSP \u00A0, узкий NBSP \u202F), напр. "1 024,5 МБ"
            Match m = Regex.Match(valPart, @"(\d+(?:[\s\u00A0\u202F]\d{3})*(?:[.,]\d+)?)\s*(ТБ|TB|ГБ|GB|МБ|MB|КБ|KB|Б|B)(?![А-Яа-яA-Za-z])", RegexOptions.IgnoreCase);
            if (!m.Success)
            {
                return false;
            }

            string numStr = m.Groups[1].Value
                .Replace(" ", "")
                .Replace("\u00A0", "")
                .Replace("\u202F", "")
                .Replace(',', '.');
            double num;
            if (!double.TryParse(numStr, NumberStyles.Float, CultureInfo.InvariantCulture, out num))
            {
                return false;
            }

            string unit = m.Groups[2].Value.ToUpperInvariant();
            double mult = 1.0;
            if (unit == "KB" || unit == "КБ") mult = 1024.0;
            else if (unit == "MB" || unit == "МБ") mult = 1024.0 * 1024.0;
            else if (unit == "GB" || unit == "ГБ") mult = 1024.0 * 1024.0 * 1024.0;
            else if (unit == "TB" || unit == "ТБ") mult = 1024.0 * 1024.0 * 1024.0 * 1024.0;

            bytes = (long)(num * mult);
            return true;
        }

        /// <summary>
        /// Полный сбор установленных программ из реестра Uninstall (HKLM x64, HKLM x86, HKCU)
        /// с пометкой нескольких версий одного семейства, UninstallString и датой установки.
        /// topCount <= 0 возвращает весь список (программы без EstimatedSize — в конце по алфавиту).
        /// </summary>
        public static List<InstalledProgramEntry> CollectInstalledPrograms(int topCount)
        {
            Dictionary<string, InstalledProgramEntry> dedup = new Dictionary<string, InstalledProgramEntry>(StringComparer.OrdinalIgnoreCase);

            ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM x64", dedup);
            ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM x86", dedup);
            ReadUninstallHive(RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU", dedup);

            // Подсчёт нескольких версий одного семейства продуктов
            Dictionary<string, int> familyCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (InstalledProgramEntry entry in dedup.Values)
            {
                if (!string.IsNullOrEmpty(entry.FamilyKey))
                {
                    int cnt;
                    if (!familyCounts.TryGetValue(entry.FamilyKey, out cnt)) cnt = 0;
                    familyCounts[entry.FamilyKey] = cnt + 1;
                }
            }

            List<InstalledProgramEntry> list = new List<InstalledProgramEntry>();
            foreach (InstalledProgramEntry entry in dedup.Values)
            {
                int cnt;
                if (!string.IsNullOrEmpty(entry.FamilyKey) && familyCounts.TryGetValue(entry.FamilyKey, out cnt) && cnt > 1)
                {
                    entry.HasMultipleVersions = true;
                }
                list.Add(entry);
            }

            list.Sort(delegate(InstalledProgramEntry a, InstalledProgramEntry b)
            {
                int cmpSize = b.EstimatedSizeBytes.CompareTo(a.EstimatedSizeBytes);
                if (cmpSize != 0) return cmpSize;
                return string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
            });

            if (topCount > 0 && list.Count > topCount)
            {
                list.RemoveRange(topCount, list.Count - topCount);
            }
            return list;
        }

        private static void ReadUninstallHive(
            RegistryHive hive,
            RegistryView view,
            string subKeyPath,
            string hiveLabel,
            Dictionary<string, InstalledProgramEntry> dedup)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey rootKey = baseKey.OpenSubKey(subKeyPath, false))
                {
                    if (rootKey == null) return;
                    string[] subNames = rootKey.GetSubKeyNames();
                    for (int i = 0; i < subNames.Length; i++)
                    {
                        try
                        {
                            using (RegistryKey appKey = rootKey.OpenSubKey(subNames[i], false))
                            {
                                if (appKey == null) continue;
                                object sysComp = appKey.GetValue("SystemComponent");
                                if (sysComp is int && (int)sysComp == 1) continue;

                                string parentKey = appKey.GetValue("ParentKeyName") as string;
                                if (!string.IsNullOrEmpty(parentKey)) continue;

                                string relType = (appKey.GetValue("ReleaseType") as string ?? "").Trim();
                                if (string.Equals(relType, "Update", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(relType, "Hotfix", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(relType, "Security Update", StringComparison.OrdinalIgnoreCase))
                                {
                                    continue;
                                }

                                string name = appKey.GetValue("DisplayName") as string;
                                if (string.IsNullOrEmpty(name)) continue;
                                name = name.Trim();

                                string ver = (appKey.GetValue("DisplayVersion") as string ?? "").Trim();
                                string pub = (appKey.GetValue("Publisher") as string ?? "").Trim();
                                string loc = (appKey.GetValue("InstallLocation") as string ?? "").Trim().Trim('"');
                                string uninstall = (appKey.GetValue("UninstallString") as string ?? "").Trim();
                                string quietUninstall = (appKey.GetValue("QuietUninstallString") as string ?? "").Trim();
                                string installDateRaw = (appKey.GetValue("InstallDate") as string ?? "").Trim();
                                string displayIcon = (appKey.GetValue("DisplayIcon") as string ?? "").Trim();
                                object winInst = appKey.GetValue("WindowsInstaller");
                                bool isMsi = (winInst is int && (int)winInst == 1) ||
                                             uninstall.IndexOf("msiexec", StringComparison.OrdinalIgnoreCase) >= 0;

                                if (string.IsNullOrEmpty(loc))
                                {
                                    loc = TryInferInstallLocation(displayIcon);
                                }

                                long sizeBytes = 0;
                                object sizeObj = appKey.GetValue("EstimatedSize");
                                if (sizeObj != null)
                                {
                                    long kb = ParseUInt64AsLong(sizeObj);
                                    if (kb > 0) sizeBytes = kb * 1024L;
                                }

                                string key = name + "|" + ver;
                                InstalledProgramEntry existing;
                                if (dedup.TryGetValue(key, out existing))
                                {
                                    if (sizeBytes > existing.EstimatedSizeBytes)
                                    {
                                        existing.EstimatedSizeBytes = sizeBytes;
                                    }
                                    if (string.IsNullOrEmpty(existing.InstallLocation) && !string.IsNullOrEmpty(loc))
                                    {
                                        existing.InstallLocation = loc;
                                    }
                                    if (string.IsNullOrEmpty(existing.UninstallString) && !string.IsNullOrEmpty(uninstall))
                                    {
                                        existing.UninstallString = uninstall;
                                    }
                                    if (string.IsNullOrEmpty(existing.QuietUninstallString) && !string.IsNullOrEmpty(quietUninstall))
                                    {
                                        existing.QuietUninstallString = quietUninstall;
                                    }
                                    if (string.IsNullOrEmpty(existing.InstallDateRaw) && !string.IsNullOrEmpty(installDateRaw))
                                    {
                                        existing.InstallDateRaw = installDateRaw;
                                        existing.InstallDateDisplay = FormatInstallDate(installDateRaw);
                                    }
                                }
                                else
                                {
                                    InstalledProgramEntry entry = new InstalledProgramEntry();
                                    entry.DisplayName = name;
                                    entry.DisplayVersion = ver;
                                    entry.Publisher = pub;
                                    entry.EstimatedSizeBytes = sizeBytes;
                                    entry.InstallLocation = loc;
                                    entry.UninstallString = uninstall;
                                    entry.QuietUninstallString = quietUninstall;
                                    entry.InstallDateRaw = installDateRaw;
                                    entry.InstallDateDisplay = FormatInstallDate(installDateRaw);
                                    entry.IsMsi = isMsi;
                                    entry.SourceHive = hiveLabel;
                                    entry.RegistryKeyPath = hiveLabel + "\\" + subKeyPath + "\\" + subNames[i];
                                    entry.FamilyKey = ComputeProgramFamilyKey(name);
                                    dedup[key] = entry;
                                }
                            }
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static string FormatInstallDate(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string digits = raw.Trim();
            if (digits.Length == 8)
            {
                int y, m, d;
                if (int.TryParse(digits.Substring(0, 4), out y) &&
                    int.TryParse(digits.Substring(4, 2), out m) &&
                    int.TryParse(digits.Substring(6, 2), out d) &&
                    y >= 1990 && y <= 2100 && m >= 1 && m <= 12 && d >= 1 && d <= 31)
                {
                    return string.Format(CultureInfo.InvariantCulture, "{0:00}.{1:00}.{2:0000}", d, m, y);
                }
            }
            return digits;
        }

        private static string TryInferInstallLocation(string displayIcon)
        {
            if (string.IsNullOrEmpty(displayIcon)) return "";
            try
            {
                string cleaned = displayIcon.Trim();
                int comma = cleaned.LastIndexOf(',');
                if (comma > 2)
                {
                    cleaned = cleaned.Substring(0, comma);
                }
                cleaned = cleaned.Trim().Trim('"');
                if (cleaned.Length < 4 || cleaned[1] != ':') return "";
                string dir = Path.GetDirectoryName(cleaned);
                if (string.IsNullOrEmpty(dir)) return "";
                string lower = dir.ToLowerInvariant();
                if (lower.IndexOf("\\windows\\system32", StringComparison.Ordinal) >= 0 ||
                    lower.IndexOf("\\windows\\syswow64", StringComparison.Ordinal) >= 0 ||
                    lower.IndexOf("\\windows\\installer", StringComparison.Ordinal) >= 0)
                {
                    return "";
                }
                if (NativeWin32.IsDirectorySafe(dir))
                {
                    return dir;
                }
            }
            catch
            {
            }
            return "";
        }

        private static string ComputeProgramFamilyKey(string displayName)
        {
            if (string.IsNullOrEmpty(displayName)) return "";
            // Убираем годы (2018-2030), номера версий (v1.2, 24.1, CC 2024, (64-bit), x64) для группировки дублей одного ПО
            string cleaned = Regex.Replace(displayName, @"\b(CC\s*)?(20\d{2}|19\d{2})\b", "", RegexOptions.IgnoreCase);
            cleaned = Regex.Replace(cleaned, @"\bv?\d+(\.\d+)+\b", "", RegexOptions.IgnoreCase);
            cleaned = Regex.Replace(cleaned, @"\((64-bit|32-bit|x64|x86)\)", "", RegexOptions.IgnoreCase);
            cleaned = Regex.Replace(cleaned, @"\s+", " ").Trim();
            return cleaned.Length >= 4 ? cleaned.ToLowerInvariant() : "";
        }

        private static long ParseUInt64AsLong(object obj)
        {
            if (obj == null) return 0;
            try
            {
                ulong v = Convert.ToUInt64(obj, CultureInfo.InvariantCulture);
                return (long)Math.Min(v, (ulong)long.MaxValue);
            }
            catch
            {
                return 0;
            }
        }

        public static int RunProcessCapture(string fileName, string arguments, int timeoutMs, out string combinedOutput)
        {
            return RunProcessCapture(fileName, arguments, timeoutMs, CancellationToken.None, out combinedOutput);
        }

        public static int RunProcessCapture(string fileName, string arguments, int timeoutMs, CancellationToken ct, out string combinedOutput)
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
                            lock (sync)
                            {
                                outSb.AppendLine(e.Data);
                            }
                        }
                    };

                    proc.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (sync)
                            {
                                errSb.AppendLine(e.Data);
                            }
                        }
                    };

                    if (!proc.Start())
                    {
                        return -1;
                    }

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
                            lock (sync)
                            {
                                combinedOutput = outSb.ToString() + errSb.ToString() + "\r\n[Отменено пользователем]";
                            }
                            return -3;
                        }
                    }

                    if (!exited)
                    {
                        try { proc.Kill(); } catch { }
                        try { proc.WaitForExit(2000); } catch { }
                        lock (sync)
                        {
                            combinedOutput = outSb.ToString() + errSb.ToString() + "\r\n[Таймаут выполнения]";
                        }
                        return -2;
                    }

                    // Гарантированный сброс асинхронных буферов stdout/stderr
                    proc.WaitForExit();

                    lock (sync)
                    {
                        string stdOut = outSb.ToString();
                        string stdErr = errSb.ToString();
                        if (string.IsNullOrEmpty(stdErr))
                        {
                            combinedOutput = stdOut;
                        }
                        else if (string.IsNullOrEmpty(stdOut))
                        {
                            combinedOutput = stdErr;
                        }
                        else
                        {
                            combinedOutput = stdOut + "\r\n" + stdErr;
                        }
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

        public static string BuildRestorePointCommand(string description)
        {
            string safeDesc = SanitizeRestorePointDescription(description);
            return string.Format(
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Checkpoint-Computer -Description '{0}' -RestorePointType MODIFY_SETTINGS\"",
                safeDesc);
        }

        private static string SanitizeRestorePointDescription(string raw)
        {
            if (string.IsNullOrEmpty(raw))
            {
                return "DiskTriage";
            }

            StringBuilder sb = new StringBuilder(raw.Length);
            bool prevSpace = false;
            for (int i = 0; i < raw.Length; i++)
            {
                char ch = raw[i];
                bool allowed = char.IsLetterOrDigit(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '(' || ch == ')';
                if (allowed)
                {
                    sb.Append(ch);
                    prevSpace = false;
                }
                else if (char.IsWhiteSpace(ch))
                {
                    if (!prevSpace && sb.Length > 0)
                    {
                        sb.Append(' ');
                        prevSpace = true;
                    }
                }
            }

            string cleaned = sb.ToString().Trim();
            if (cleaned.Length > 64)
            {
                cleaned = cleaned.Substring(0, 64).Trim();
            }
            return string.IsNullOrEmpty(cleaned) ? "DiskTriage" : cleaned;
        }

        public static bool TryCreateRestorePoint(string description, CancellationToken ct, out string message)
        {
            if (ct.IsCancellationRequested)
            {
                message = "Создание точки восстановления отменено пользователем.";
                return false;
            }

            if (!FormatHelper.IsAdministrator())
            {
                message = "Точка восстановления не создана: требуются права администратора.";
                return false;
            }

            string args = BuildRestorePointCommand(description);
            string output;
            int exitCode = RunProcessCapture("powershell.exe", args, 90000, ct, out output);

            if (exitCode == -3 || ct.IsCancellationRequested)
            {
                message = "Создание точки восстановления отменено пользователем.";
                return false;
            }
            if (exitCode == -2)
            {
                message = "Не удалось создать точку восстановления: превышен таймаут ожидания (90 с).";
                return false;
            }
            if (exitCode == 0)
            {
                message = "Точка восстановления Windows успешно создана.";
                return true;
            }

            string trimmedOut = string.IsNullOrEmpty(output)
                ? ""
                : output.Replace('\r', ' ').Replace('\n', ' ').Trim();
            if (trimmedOut.Length > 200)
            {
                trimmedOut = trimmedOut.Substring(0, 200) + "...";
            }

            if (trimmedOut.IndexOf("1440", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmedOut.IndexOf("frequency", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmedOut.IndexOf("already been created", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                message = "Точка восстановления не создана: действует системное ограничение Windows (не чаще 1 раза в 24 часа).";
                return false;
            }

            if (trimmedOut.IndexOf("disabled", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmedOut.IndexOf("1058", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmedOut.IndexOf("отключ", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                message = "Точка восстановления не создана: Защита системы (System Restore) отключена в Windows.";
                return false;
            }

            message = string.IsNullOrEmpty(trimmedOut)
                ? string.Format("Не удалось создать точку восстановления (код {0}).", exitCode)
                : string.Format("Не удалось создать точку восстановления (код {0}): {1}", exitCode, trimmedOut);
            return false;
        }
    }
}
