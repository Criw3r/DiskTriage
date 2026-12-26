using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public enum CompactOsState
    {
        Unknown,
        Compact,
        NotCompact,
        NotBeneficial
    }

    /// <summary>
    /// Безопасная диагностика и очистка устаревших неактивных дубликатов драйверов в DriverStore (через pnputil
    /// без /force + сверка активных InfName через WMI Win32_PnPSignedDriver), а также диагностика/включение CompactOS.
    /// </summary>
    public static class DriverStoreCleaner
    {
        // BIOS/UEFI firmware capsules — никогда не удаляем
        private const string FirmwareClassGuid = "{f2e7dd72-6468-4e36-b6f1-6488f42c1b52}";

        private static readonly Regex OemInfRegex = new Regex(@"^oem\d+\.inf$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        private static readonly Regex GuidRegex = new Regex(@"^\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$", RegexOptions.CultureInvariant);
        private static readonly Regex DateVersionRegex = new Regex(@"^(\d{1,2}[./-]\d{1,2}[./-]\d{4})\s+(\d+\.\d+\.\d+\.\d+)$", RegexOptions.CultureInvariant);

        public static List<DriverPackageEntry> EnumerateDrivers(CancellationToken ct, out string error)
        {
            error = "";
            string output;
            int code = SystemInspectors.RunProcessCapture("pnputil.exe", "/enum-drivers", 30000, ct, out output);
            if (code == -3 || ct.IsCancellationRequested)
            {
                error = "Отменено пользователем.";
                return new List<DriverPackageEntry>();
            }
            if (code != 0 || string.IsNullOrEmpty(output))
            {
                error = string.Format("pnputil /enum-drivers вернул код {0}.", code);
                return new List<DriverPackageEntry>();
            }

            List<DriverPackageEntry> all = ParsePnpUtilOutput(output);
            HashSet<string> activeInfs = QueryActiveInfNames();
            SelectSafeOldDuplicates(all, activeInfs);

            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            string fileRepoRoot = Path.Combine(osRoot, "Windows\\System32\\DriverStore\\FileRepository");

            for (int i = 0; i < all.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                if (all[i].CanSafelyDelete)
                {
                    all[i].EstimatedBytes = ResolvePackageSizeBytes(all[i].PublishedName, all[i].OriginalName, fileRepoRoot, ct);
                }
            }

            return all;
        }

        /// <summary>
        /// Локале-независимый парсер вывода `pnputil /enum-drivers` (поддерживает RU, EN и любые MUI-локали Windows).
        /// </summary>
        public static List<DriverPackageEntry> ParsePnpUtilOutput(string output)
        {
            List<DriverPackageEntry> list = new List<DriverPackageEntry>();
            if (string.IsNullOrEmpty(output)) return list;

            string[] lines = output.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
            DriverPackageEntry current = null;

            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (string.IsNullOrEmpty(line))
                {
                    if (current != null && !string.IsNullOrEmpty(current.PublishedName))
                    {
                        list.Add(current);
                    }
                    current = null;
                    continue;
                }

                int colon = line.IndexOf(':');
                if (colon <= 0 || colon >= line.Length - 1) continue;

                string key = line.Substring(0, colon).Trim();
                string val = line.Substring(colon + 1).Trim();
                if (string.IsNullOrEmpty(val)) continue;

                if (OemInfRegex.IsMatch(val))
                {
                    if (current != null && !string.IsNullOrEmpty(current.PublishedName))
                    {
                        list.Add(current);
                    }
                    current = new DriverPackageEntry();
                    current.PublishedName = val.ToLowerInvariant();
                    continue;
                }

                if (current == null) continue;

                if (GuidRegex.IsMatch(val))
                {
                    current.ClassGuid = val.ToLowerInvariant();
                    continue;
                }

                Match dv = DateVersionRegex.Match(val);
                if (dv.Success)
                {
                    current.Date = dv.Groups[1].Value;
                    current.Version = dv.Groups[2].Value;
                    continue;
                }

                if (val.EndsWith(".inf", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(current.OriginalName))
                {
                    current.OriginalName = val.ToLowerInvariant();
                    continue;
                }

                if (IsProviderKey(key))
                {
                    current.ProviderName = val;
                }
                else if (IsClassNameKey(key))
                {
                    current.ClassName = val;
                }
                else if (string.IsNullOrEmpty(current.ProviderName) && !string.IsNullOrEmpty(current.OriginalName) && string.IsNullOrEmpty(current.ClassGuid))
                {
                    // Позиционный фоллбек для неизвестных локалей: сразу после OriginalName идёт ProviderName
                    current.ProviderName = val;
                }
                else if (string.IsNullOrEmpty(current.ClassName) && !string.IsNullOrEmpty(current.ProviderName) && string.IsNullOrEmpty(current.ClassGuid))
                {
                    current.ClassName = val;
                }
            }

            if (current != null && !string.IsNullOrEmpty(current.PublishedName))
            {
                list.Add(current);
            }

            return list;
        }

        private static bool IsProviderKey(string key)
        {
            return key.IndexOf("Provider", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   key.IndexOf("Поставщик", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsClassNameKey(string key)
        {
            return (key.IndexOf("Class Name", StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (key.IndexOf("Имя класса", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        /// <summary>
        /// Помечает IsActive и CanSafelyDelete.
        /// Правило безопасности: в каждой группе (OriginalName, ClassGuid) ВСЕГДА сохраняем все активные пакеты
        /// и самую новую версию (даже если устройство сейчас отключено). FIRMWARE-капсулы никогда не удаляются.
        /// </summary>
        public static List<DriverPackageEntry> SelectSafeOldDuplicates(
            List<DriverPackageEntry> allPackages,
            HashSet<string> activeInfNames)
        {
            List<DriverPackageEntry> safeToDelete = new List<DriverPackageEntry>();
            if (allPackages == null || allPackages.Count == 0) return safeToDelete;

            Dictionary<string, List<DriverPackageEntry>> groups = new Dictionary<string, List<DriverPackageEntry>>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < allPackages.Count; i++)
            {
                DriverPackageEntry p = allPackages[i];
                if (p == null) continue;
                p.IsActive = activeInfNames != null && !string.IsNullOrEmpty(p.PublishedName) && activeInfNames.Contains(p.PublishedName);
                p.CanSafelyDelete = false;

                if (string.IsNullOrEmpty(p.OriginalName) || string.IsNullOrEmpty(p.ClassGuid)) continue;
                if (string.Equals(p.ClassGuid, FirmwareClassGuid, StringComparison.OrdinalIgnoreCase)) continue;

                string groupKey = p.OriginalName.ToLowerInvariant() + "|" + p.ClassGuid.ToLowerInvariant();
                List<DriverPackageEntry> grp;
                if (!groups.TryGetValue(groupKey, out grp))
                {
                    grp = new List<DriverPackageEntry>();
                    groups[groupKey] = grp;
                }
                grp.Add(p);
            }

            foreach (KeyValuePair<string, List<DriverPackageEntry>> kv in groups)
            {
                List<DriverPackageEntry> grp = kv.Value;
                if (grp.Count < 2) continue; // Одиночный драйвер никогда не трогаем (может быть отключённым USB/принтером)

                grp.Sort(CompareDriverNewerFirst);

                // Индекс 0 — самая новая версия в группе; сохраняем её + все активные
                for (int i = 1; i < grp.Count; i++)
                {
                    DriverPackageEntry cand = grp[i];
                    if (cand.IsActive) continue;
                    // Убеждаемся, что версия строго старше самой новой (не удаляем равнозначные версии с одинаковым номером и датой)
                    if (CompareDriverNewerFirst(grp[0], cand) < 0)
                    {
                        cand.CanSafelyDelete = true;
                        safeToDelete.Add(cand);
                    }
                }
            }

            return safeToDelete;
        }

        private static int CompareDriverNewerFirst(DriverPackageEntry a, DriverPackageEntry b)
        {
            Version va = ParseVersionSafe(a.Version);
            Version vb = ParseVersionSafe(b.Version);
            int cmpVer = vb.CompareTo(va);
            if (cmpVer != 0) return cmpVer;

            DateTime da = ParseDateSafe(a.Date);
            DateTime db = ParseDateSafe(b.Date);
            int cmpDate = db.CompareTo(da);
            if (cmpDate != 0) return cmpDate;

            return string.Compare(b.PublishedName, a.PublishedName, StringComparison.OrdinalIgnoreCase);
        }

        private static Version ParseVersionSafe(string v)
        {
            if (string.IsNullOrEmpty(v)) return new Version(0, 0, 0, 0);
            try
            {
                return new Version(v.Trim());
            }
            catch
            {
                return new Version(0, 0, 0, 0);
            }
        }

        private static DateTime ParseDateSafe(string d)
        {
            if (string.IsNullOrEmpty(d)) return DateTime.MinValue;
            DateTime parsed;
            string[] formats = new string[] { "MM/dd/yyyy", "dd.MM.yyyy", "M/d/yyyy", "d.M.yyyy", "yyyy-MM-dd" };
            if (DateTime.TryParseExact(d.Trim(), formats, CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed))
            {
                return parsed;
            }
            return DateTime.MinValue;
        }

        public static HashSet<string> QueryActiveInfNames()
        {
            HashSet<string> active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher("SELECT InfName FROM Win32_PnPSignedDriver WHERE InfName IS NOT NULL"))
                {
                    foreach (ManagementObject obj in searcher.Get())
                    {
                        try
                        {
                            object val = obj["InfName"];
                            if (val != null)
                            {
                                string s = val.ToString().Trim();
                                if (!string.IsNullOrEmpty(s))
                                {
                                    active.Add(s);
                                }
                            }
                        }
                        finally
                        {
                            obj.Dispose();
                        }
                    }
                }
            }
            catch
            {
            }
            return active;
        }

        public static long ResolvePackageSizeBytes(string publishedName, string originalName, string fileRepoRoot, CancellationToken ct)
        {
            if (string.IsNullOrEmpty(publishedName) || string.IsNullOrEmpty(fileRepoRoot)) return 0;

            string repoSubdir = null;
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\DriverDatabase\DriverInfFiles\" + publishedName, false))
                {
                    if (key != null)
                    {
                        string activeVal = key.GetValue("Active") as string;
                        if (!string.IsNullOrEmpty(activeVal))
                        {
                            repoSubdir = activeVal.Trim();
                        }
                        else
                        {
                            string defVal = key.GetValue("") as string;
                            if (!string.IsNullOrEmpty(defVal))
                            {
                                repoSubdir = defVal.Trim().Trim('{', '}');
                            }
                        }
                    }
                }
            }
            catch
            {
            }

            if (string.IsNullOrEmpty(repoSubdir))
            {
                return 0;
            }

            string fullDir = Path.Combine(fileRepoRoot, repoSubdir);
            if (!NativeWin32.IsDirectorySafe(fullDir) || NativeWin32.IsReparsePointPath(fullDir))
            {
                return 0;
            }

            long bytes, files, sr, srz, srp;
            FastScanner.MeasureDirectorySafe(fullDir, "*", true, 0, DateTime.MaxValue, false, null, 0, ct, out bytes, out files, out sr, out srz, out srp);
            return bytes;
        }

        /// <summary>
        /// Безопасно удаляет один неактивный пакет драйвера СТРОГО без /force.
        /// </summary>
        public static bool DeleteDriverPackageSafe(string publishedName, CancellationToken ct, out string message)
        {
            message = "";
            if (string.IsNullOrEmpty(publishedName) || !OemInfRegex.IsMatch(publishedName.Trim()))
            {
                message = "Некорректное имя пакета драйвера.";
                return false;
            }
            if (!FormatHelper.IsAdministrator())
            {
                message = "Требуются права Администратора для удаления пакетов DriverStore.";
                return false;
            }

            string cleanName = publishedName.Trim().ToLowerInvariant();
            string output;
            int code = SystemInspectors.RunProcessCapture("pnputil.exe", "/delete-driver " + cleanName, 30000, ct, out output);
            if (code == -3 || ct.IsCancellationRequested)
            {
                message = "Отменено пользователем.";
                return false;
            }
            if (code == 0)
            {
                message = "Удалён пакет " + cleanName;
                return true;
            }

            string trimmed = string.IsNullOrEmpty(output) ? "" : output.Replace('\r', ' ').Replace('\n', ' ').Trim();
            if (trimmed.Length > 140) trimmed = trimmed.Substring(0, 140) + "...";
            message = string.Format("Пакет {0} пропущен (код {1}): {2}", cleanName, code, trimmed);
            return false;
        }

        public static CompactOsState ParseCompactOsQueryOutput(string output, out string humanStatus)
        {
            humanStatus = "Неизвестно";
            if (string.IsNullOrEmpty(output))
            {
                return CompactOsState.Unknown;
            }

            string lower = output.ToLowerInvariant();

            if (lower.IndexOf("not beneficial", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("нецелесообраз", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("не дает преимуществ", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("не даёт преимуществ", StringComparison.Ordinal) >= 0)
            {
                humanStatus = "Не сжата (Windows не рекомендует сжатие для этого ПК)";
                return CompactOsState.NotBeneficial;
            }

            if (lower.IndexOf("not in the compact state", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("не находится в сжатом состоянии", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("не в сжатом состоянии", StringComparison.Ordinal) >= 0)
            {
                humanStatus = "Не сжата (CompactOS отключён — можно освободить ~2–4 ГБ)";
                return CompactOsState.NotCompact;
            }

            if (lower.IndexOf("in the compact state", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("находится в сжатом состоянии", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("в сжатом состоянии", StringComparison.Ordinal) >= 0)
            {
                humanStatus = "Включено (система уже сжата CompactOS)";
                return CompactOsState.Compact;
            }

            return CompactOsState.Unknown;
        }

        public static CompactOsState QueryCompactOsStatus(CancellationToken ct, out string humanStatus)
        {
            humanStatus = "Нет данных";
            string output;
            int code = SystemInspectors.RunProcessCapture("compact.exe", "/CompactOS:query", 15000, ct, out output);
            if (code == 0 && !string.IsNullOrEmpty(output))
            {
                CompactOsState parsed = ParseCompactOsQueryOutput(output, out humanStatus);
                if (parsed != CompactOsState.Unknown)
                {
                    return parsed;
                }
            }

            // Фоллбек через реестр Wof\CompactOs
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Wof", false))
                {
                    if (key != null)
                    {
                        object val = key.GetValue("CompactOs");
                        if (val is int)
                        {
                            if ((int)val == 1)
                            {
                                humanStatus = "Включено (система сжата CompactOS)";
                                return CompactOsState.Compact;
                            }
                            humanStatus = "Не сжата (CompactOS отключён — можно освободить ~2–4 ГБ)";
                            return CompactOsState.NotCompact;
                        }
                    }
                }
            }
            catch
            {
            }

            return CompactOsState.Unknown;
        }

        public static bool EnableCompactOs(CancellationToken ct, out string message)
        {
            if (!FormatHelper.IsAdministrator())
            {
                message = "Требуются права Администратора для включения CompactOS.";
                return false;
            }

            string output;
            int code = SystemInspectors.RunProcessCapture("compact.exe", "/CompactOS:always", 600000, ct, out output);
            if (code == -3 || ct.IsCancellationRequested)
            {
                message = "CompactOS отменён пользователем.";
                return false;
            }
            if (code == 0)
            {
                message = "CompactOS успешно включён.";
                return true;
            }

            string trimmed = string.IsNullOrEmpty(output) ? "" : output.Replace('\r', ' ').Replace('\n', ' ').Trim();
            if (trimmed.Length > 160) trimmed = trimmed.Substring(0, 160) + "...";
            message = string.Format("compact.exe завершился с кодом {0}: {1}", code, trimmed);
            return false;
        }
    }
}
