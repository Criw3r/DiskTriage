using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public class Winapp2DatabaseInfo
    {
        public string FilePath { get; set; }
        public bool Exists { get; set; }
        public bool IsCommunityFallback { get; set; }
        public DateTime LastWriteTime { get; set; }
        public long FileSizeBytes { get; set; }
        public int TotalSections { get; set; }
        public int DetectedRulesCount { get; set; }

        public Winapp2DatabaseInfo()
        {
            FilePath = "";
        }
    }

    public static class Winapp2Parser
    {
        public const string DefaultGitHubRawUrl = "https://raw.githubusercontent.com/MoscaDotTo/Winapp2/master/Winapp2.ini";
        public const string Winapp2CategoryName = "Правила Winapp2.ini (внешняя база GitHub)";
        public const int MaxDownloadBytes = 25 * 1024 * 1024;
        private const int MaxWildcardExpansionPerFileKey = 128;

        private class RawSection
        {
            public string Name;
            public string SectionLabel;
            public string LangSecRef;
            public string Warning;
            public string DetectOS;
            public List<string> Detects;
            public List<string> DetectFiles;
            public List<string> SpecialDetects;
            public List<string> FileKeys;
            public List<string> ExcludeKeys;

            public RawSection(string name)
            {
                Name = name;
                SectionLabel = "";
                LangSecRef = "";
                Warning = "";
                DetectOS = "";
                Detects = new List<string>();
                DetectFiles = new List<string>();
                SpecialDetects = new List<string>();
                FileKeys = new List<string>();
                ExcludeKeys = new List<string>();
            }
        }

        public static string ResolveActiveRulesFile(out bool isCommunityFallback)
        {
            isCommunityFallback = false;
            string writableRulesDir = FormatHelper.GetWritableRulesDirectory();
            string writablePrimary = Path.Combine(writableRulesDir, "Winapp2.ini");
            if (File.Exists(writablePrimary))
            {
                return writablePrimary;
            }

            string rulesDir = FormatHelper.GetRulesDirectory();
            string primary = Path.Combine(rulesDir, "Winapp2.ini");
            if (!string.Equals(primary, writablePrimary, StringComparison.OrdinalIgnoreCase) && File.Exists(primary))
            {
                return primary;
            }

            string community = Path.Combine(rulesDir, "Winapp2-Community.ini");
            if (File.Exists(community))
            {
                isCommunityFallback = true;
                return community;
            }
            return writablePrimary;
        }

        public static Winapp2DatabaseInfo GetDatabaseInfo()
        {
            bool isFallback;
            string path = ResolveActiveRulesFile(out isFallback);
            Winapp2DatabaseInfo info = new Winapp2DatabaseInfo();
            info.FilePath = path;
            info.IsCommunityFallback = isFallback;
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                try
                {
                    FileInfo fi = new FileInfo(path);
                    info.Exists = true;
                    info.LastWriteTime = fi.LastWriteTime;
                    info.FileSizeBytes = fi.Length;
                }
                catch
                {
                }
            }
            return info;
        }

        public static bool UpdateFromGitHub(out string statusMessage, CancellationToken ct)
        {
            string rulesDir = FormatHelper.GetWritableRulesDirectory();
            string targetFile = Path.Combine(rulesDir, "Winapp2.ini");
            return UpdateFromGitHub(DefaultGitHubRawUrl, targetFile, out statusMessage, ct);
        }

        public static bool UpdateFromGitHub(string rawUrl, string targetFilePath, out string statusMessage, CancellationToken ct)
        {
            statusMessage = "";
            if (string.IsNullOrEmpty(rawUrl) || string.IsNullOrEmpty(targetFilePath))
            {
                statusMessage = "Не указан URL или путь для сохранения Winapp2.ini.";
                return false;
            }
            if (!rawUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                statusMessage = "Разрешена загрузка Winapp2.ini только по защищённому протоколу HTTPS.";
                return false;
            }
            string cleanTarget = targetFilePath.Trim();
            if (!IsSafeLocalIniPath(cleanTarget))
            {
                statusMessage = "Небезопасный целевой путь для сохранения Winapp2.ini (требуется локальный путь *.ini без '..').";
                return false;
            }

            string tempFile = cleanTarget + ".tmp";
            bool committed = false;
            try
            {
                ConfigureTls();

                string dir = Path.GetDirectoryName(cleanTarget);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                if (File.Exists(tempFile))
                {
                    File.Delete(tempFile);
                }

                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(rawUrl);
                req.Method = "GET";
                req.Timeout = 25000;
                req.ReadWriteTimeout = 25000;
                req.UserAgent = "DiskTriage/3.0";
                req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;

                long totalBytes = 0;
                bool hasSectionHeader = false;
                bool hasRuleKey = false;
                bool hasNullByte = false;

                using (CancellationTokenRegistration ctr = ct.Register(delegate { try { req.Abort(); } catch { } }))
                {
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    {
                        if (resp.StatusCode != HttpStatusCode.OK)
                        {
                            statusMessage = "Сервер вернул код " + ((int)resp.StatusCode).ToString(CultureInfo.InvariantCulture);
                            return false;
                        }
                        if (resp.ResponseUri == null || !string.Equals(resp.ResponseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                        {
                            statusMessage = "Загрузка отклонена: перенаправление на незащищённый протокол (не HTTPS).";
                            return false;
                        }

                        if (resp.ContentLength > MaxDownloadBytes)
                        {
                            statusMessage = "Размер Winapp2.ini превышает безопасный лимит 25 МБ.";
                            return false;
                        }

                        using (Stream respStream = resp.GetResponseStream())
                        using (FileStream fs = new FileStream(tempFile, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            byte[] buffer = new byte[32768];
                            int read;
                            while ((read = respStream.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                if (ct.IsCancellationRequested)
                                {
                                    statusMessage = "Загрузка отменена пользователем.";
                                    return false;
                                }
                                totalBytes += read;
                                if (totalBytes > MaxDownloadBytes)
                                {
                                    statusMessage = "Превышен лимит размера Winapp2.ini (25 МБ).";
                                    return false;
                                }
                                for (int b = 0; b < read; b++)
                                {
                                    if (buffer[b] == 0)
                                    {
                                        hasNullByte = true;
                                        break;
                                    }
                                }
                                if (hasNullByte)
                                {
                                    statusMessage = "Скачанный файл содержит бинарные нулевые байты и отклонён.";
                                    return false;
                                }
                                fs.Write(buffer, 0, read);
                            }
                        }
                    }
                }

                if (totalBytes <= 0)
                {
                    statusMessage = "Сервер вернул пустой файл Winapp2.ini.";
                    return false;
                }

                // Базовая валидация содержимого (отсекаем HTML-страницы ошибок)
                int checkedLines = 0;
                using (StreamReader sr = new StreamReader(tempFile, Encoding.UTF8, true))
                {
                    string line;
                    while ((line = sr.ReadLine()) != null && checkedLines < 400)
                    {
                        checkedLines++;
                        string tr = line.Trim();
                        if (tr.StartsWith("[", StringComparison.Ordinal) && tr.EndsWith("]", StringComparison.Ordinal) && tr.Length > 2)
                        {
                            hasSectionHeader = true;
                        }
                        if (tr.StartsWith("FileKey", StringComparison.OrdinalIgnoreCase) ||
                            tr.StartsWith("Detect", StringComparison.OrdinalIgnoreCase) ||
                            tr.StartsWith("Section=", StringComparison.OrdinalIgnoreCase) ||
                            tr.StartsWith("LangSecRef=", StringComparison.OrdinalIgnoreCase))
                        {
                            hasRuleKey = true;
                        }
                        if (hasSectionHeader && hasRuleKey)
                        {
                            break;
                        }
                    }
                }

                if (!hasSectionHeader || !hasRuleKey)
                {
                    statusMessage = "Скачанный файл не похож на корректную базу Winapp2.ini.";
                    return false;
                }

                if (File.Exists(cleanTarget))
                {
                    File.Delete(cleanTarget);
                }
                File.Move(tempFile, cleanTarget);
                committed = true;

                statusMessage = string.Format("База Winapp2.ini обновлена ({0}).", FormatHelper.FormatBytes(totalBytes));
                return true;
            }
            catch (WebException wex)
            {
                if (ct.IsCancellationRequested)
                {
                    statusMessage = "Загрузка отменена пользователем.";
                }
                else
                {
                    statusMessage = "Не удалось скачать Winapp2.ini: " + wex.Message;
                }
                return false;
            }
            catch (Exception ex)
            {
                statusMessage = "Ошибка обновления Winapp2.ini: " + ex.Message;
                return false;
            }
            finally
            {
                if (!committed)
                {
                    TryDeleteTempFile(tempFile);
                }
            }
        }

        private static bool IsSafeLocalIniPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (path.StartsWith("\\\\", StringComparison.Ordinal) || path.StartsWith("\\??\\", StringComparison.Ordinal))
            {
                return false;
            }
            if (!IsAbsoluteDrivePath(path) || HasDotDotSegment(path))
            {
                return false;
            }
            return path.EndsWith(".ini", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsAbsoluteDrivePath(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 3) return false;
            return char.IsLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
        }

        private static void ConfigureTls()
        {
            try
            {
                // TLS 1.2 (3072) + TLS 1.3 (12288)
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            }
            catch
            {
                try
                {
                    ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                }
                catch
                {
                }
            }
        }

        private static void TryDeleteTempFile(string tempFile)
        {
            try
            {
                if (File.Exists(tempFile)) File.Delete(tempFile);
            }
            catch
            {
            }
        }

        public static List<CleanupItem> LoadDetectedRules(string driveRoot, List<string> userProfiles, out Winapp2DatabaseInfo dbInfo)
        {
            dbInfo = GetDatabaseInfo();
            if (!dbInfo.Exists)
            {
                return new List<CleanupItem>();
            }
            int totalSections;
            List<CleanupItem> items = ParseFromFileInternal(dbInfo.FilePath, driveRoot, userProfiles, true, out totalSections);
            dbInfo.TotalSections = totalSections;
            dbInfo.DetectedRulesCount = items.Count;
            return items;
        }

        public static List<CleanupItem> ParseFromFile(string iniFilePath, string driveRoot, List<string> userProfiles, bool requireDetection)
        {
            int totalSections;
            return ParseFromFileInternal(iniFilePath, driveRoot, userProfiles, requireDetection, out totalSections);
        }

        private static List<CleanupItem> ParseFromFileInternal(
            string iniFilePath,
            string driveRoot,
            List<string> userProfiles,
            bool requireDetection,
            out int totalSections)
        {
            totalSections = 0;
            if (string.IsNullOrEmpty(iniFilePath) || !File.Exists(iniFilePath))
            {
                return new List<CleanupItem>();
            }
            try
            {
                string text = File.ReadAllText(iniFilePath, Encoding.UTF8);
                return ParseFromTextInternal(text, driveRoot, userProfiles, requireDetection, out totalSections);
            }
            catch
            {
                return new List<CleanupItem>();
            }
        }

        public static List<CleanupItem> ParseFromText(string iniText, string driveRoot, List<string> userProfiles, bool requireDetection)
        {
            int totalSections;
            return ParseFromTextInternal(iniText, driveRoot, userProfiles, requireDetection, out totalSections);
        }

        private static List<CleanupItem> ParseFromTextInternal(
            string iniText,
            string driveRoot,
            List<string> userProfiles,
            bool requireDetection,
            out int totalSections)
        {
            totalSections = 0;
            List<CleanupItem> results = new List<CleanupItem>();
            if (string.IsNullOrEmpty(iniText))
            {
                return results;
            }

            string normRoot = FormatHelper.NormalizeDriveRoot(driveRoot);
            List<string> profiles = userProfiles != null ? userProfiles : new List<string>();
            Version osVer = GetRealWindowsVersion();

            List<RawSection> sections = ParseRawSections(iniText);
            totalSections = sections.Count;

            HashSet<string> usedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < sections.Count; i++)
            {
                RawSection sec = sections[i];
                if (sec.FileKeys.Count == 0)
                {
                    // Секции только с RegKey/SpecialKey полностью отбрасываются
                    continue;
                }

                if (!string.IsNullOrEmpty(sec.DetectOS) && !MatchesDetectOS(sec.DetectOS, osVer))
                {
                    continue;
                }

                if (requireDetection && !IsSectionDetected(sec, profiles))
                {
                    continue;
                }

                List<string> expandedExcludes = ExpandExcludeKeys(sec.ExcludeKeys, profiles);

                CleanupItem item = new CleanupItem();
                string cleanName = CleanSectionName(sec.Name);
                string subCat = ResolveSubCategory(sec.SectionLabel, sec.LangSecRef);

                string baseId = "winapp2_" + SanitizeId(cleanName);
                string finalId = baseId;
                int suffix = 2;
                while (!usedIds.Add(finalId))
                {
                    finalId = baseId + "_" + suffix.ToString(CultureInfo.InvariantCulture);
                    suffix++;
                }

                item.Id = finalId;
                item.Name = cleanName;
                item.Category = Winapp2CategoryName;
                item.SubCategory = subCat;
                item.Source = CleanupSource.Winapp2;
                item.Zone = RiskZone.Yellow;
                item.ActionType = CleanupActionType.DeleteFilesByPattern;
                item.DefaultChecked = false;
                item.IsChecked = false;
                item.Description = string.Format(
                    "[Winapp2 / {0}] Внешнее правило сообщества GitHub. Реестр отключён, пути проверены Red-Zone.",
                    subCat);
                item.Warning = !string.IsNullOrEmpty(sec.Warning)
                    ? sec.Warning
                    : "Внешнее правило Winapp2.ini. Проверьте файлы категории перед очисткой.";

                for (int f = 0; f < sec.FileKeys.Count; f++)
                {
                    AddFileKeyTargets(item, sec.FileKeys[f], normRoot, profiles, expandedExcludes);
                }

                if (item.Targets.Count > 0)
                {
                    results.Add(item);
                }
            }

            return results;
        }

        private static List<RawSection> ParseRawSections(string iniText)
        {
            List<RawSection> sections = new List<RawSection>();
            RawSection current = null;

            using (StringReader sr = new StringReader(iniText))
            {
                string rawLine;
                while ((rawLine = sr.ReadLine()) != null)
                {
                    string line = rawLine.Trim();
                    if (line.Length == 0 || line[0] == ';' || line[0] == '#')
                    {
                        continue;
                    }

                    if (line[0] == '[' && line[line.Length - 1] == ']' && line.Length > 2)
                    {
                        string secName = line.Substring(1, line.Length - 2).Trim();
                        if (secName.Length > 0)
                        {
                            current = new RawSection(secName);
                            sections.Add(current);
                        }
                        continue;
                    }

                    if (current == null)
                    {
                        continue;
                    }

                    int eq = line.IndexOf('=');
                    if (eq <= 0)
                    {
                        continue;
                    }

                    string key = line.Substring(0, eq).Trim();
                    string val = line.Substring(eq + 1).Trim();
                    if (val.Length == 0)
                    {
                        continue;
                    }

                    // Строго игнорируем любые правила реестра, SpecialKey и Default=True
                    if (key.StartsWith("RegKey", StringComparison.OrdinalIgnoreCase) ||
                        key.StartsWith("SpecialKey", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(key, "Default", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (string.Equals(key, "Section", StringComparison.OrdinalIgnoreCase))
                    {
                        current.SectionLabel = val;
                    }
                    else if (string.Equals(key, "LangSecRef", StringComparison.OrdinalIgnoreCase))
                    {
                        current.LangSecRef = val;
                    }
                    else if (string.Equals(key, "Warning", StringComparison.OrdinalIgnoreCase))
                    {
                        current.Warning = val;
                    }
                    else if (string.Equals(key, "DetectOS", StringComparison.OrdinalIgnoreCase))
                    {
                        current.DetectOS = val;
                    }
                    else if (string.Equals(key, "SpecialDetect", StringComparison.OrdinalIgnoreCase))
                    {
                        current.SpecialDetects.Add(val);
                    }
                    else if (key.StartsWith("DetectFile", StringComparison.OrdinalIgnoreCase))
                    {
                        current.DetectFiles.Add(val);
                    }
                    else if (key.StartsWith("Detect", StringComparison.OrdinalIgnoreCase))
                    {
                        current.Detects.Add(val);
                    }
                    else if (key.StartsWith("FileKey", StringComparison.OrdinalIgnoreCase))
                    {
                        current.FileKeys.Add(val);
                    }
                    else if (key.StartsWith("ExcludeKey", StringComparison.OrdinalIgnoreCase))
                    {
                        current.ExcludeKeys.Add(val);
                    }
                }
            }

            return sections;
        }

        private static bool IsSectionDetected(RawSection sec, List<string> profiles)
        {
            if (sec.Detects.Count == 0 && sec.DetectFiles.Count == 0 && sec.SpecialDetects.Count == 0)
            {
                return false;
            }

            for (int i = 0; i < sec.SpecialDetects.Count; i++)
            {
                if (EvaluateSpecialDetect(sec.SpecialDetects[i], profiles))
                {
                    return true;
                }
            }

            for (int i = 0; i < sec.DetectFiles.Count; i++)
            {
                if (EvaluateDetectFile(sec.DetectFiles[i], profiles))
                {
                    return true;
                }
            }

            for (int i = 0; i < sec.Detects.Count; i++)
            {
                if (EvaluateRegistryDetect(sec.Detects[i]))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool EvaluateSpecialDetect(string code, List<string> profiles)
        {
            if (string.IsNullOrEmpty(code)) return false;
            string upper = code.Trim().ToUpperInvariant();

            string[] relPaths;
            if (upper == "DET_CHROME")
            {
                relPaths = new string[] { @"AppData\Local\Google\Chrome\User Data" };
            }
            else if (upper == "DET_EDGE")
            {
                relPaths = new string[] { @"AppData\Local\Microsoft\Edge\User Data" };
            }
            else if (upper == "DET_FIREFOX" || upper == "DET_MOZILLA")
            {
                relPaths = new string[] { @"AppData\Roaming\Mozilla\Firefox", @"AppData\Local\Mozilla\Firefox" };
            }
            else if (upper == "DET_OPERA")
            {
                relPaths = new string[] { @"AppData\Roaming\Opera Software", @"AppData\Local\Opera Software" };
            }
            else if (upper == "DET_THUNDERBIRD")
            {
                relPaths = new string[] { @"AppData\Roaming\Thunderbird", @"AppData\Local\Thunderbird" };
            }
            else if (upper == "DET_WINSTORE")
            {
                relPaths = new string[] { @"AppData\Local\Packages" };
            }
            else if (upper == "DET_IE")
            {
                return true;
            }
            else
            {
                return false;
            }

            for (int p = 0; p < profiles.Count; p++)
            {
                for (int r = 0; r < relPaths.Length; r++)
                {
                    if (NativeWin32.IsDirectorySafe(Path.Combine(profiles[p], relPaths[r])))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static bool EvaluateDetectFile(string rawPath, List<string> profiles)
        {
            List<string> expanded = ExpandPathVariables(rawPath, profiles);
            for (int i = 0; i < expanded.Count; i++)
            {
                string candidate = expanded[i];
                if (candidate.IndexOf('*') >= 0 || candidate.IndexOf('?') >= 0)
                {
                    List<string> matched = ExpandWildcardPath(candidate, 1, true);
                    if (matched.Count > 0)
                    {
                        return true;
                    }
                }
                else
                {
                    if (NativeWin32.ExistsSafe(candidate))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static bool EvaluateRegistryDetect(string rawDetect)
        {
            if (string.IsNullOrEmpty(rawDetect)) return false;

            string keyPath = rawDetect.Trim();
            string valueName = null;
            int pipeIdx = keyPath.IndexOf('|');
            if (pipeIdx >= 0)
            {
                valueName = keyPath.Substring(pipeIdx + 1).Trim();
                keyPath = keyPath.Substring(0, pipeIdx).Trim();
            }

            int slashIdx = keyPath.IndexOf('\\');
            if (slashIdx <= 0)
            {
                return false;
            }

            string hiveToken = keyPath.Substring(0, slashIdx).Trim().ToUpperInvariant();
            string subKey = keyPath.Substring(slashIdx + 1).TrimStart('\\');
            if (string.IsNullOrEmpty(subKey))
            {
                return false;
            }

            RegistryHive hive;
            if (hiveToken == "HKLM" || hiveToken == "HKEY_LOCAL_MACHINE")
            {
                hive = RegistryHive.LocalMachine;
            }
            else if (hiveToken == "HKCU" || hiveToken == "HKEY_CURRENT_USER")
            {
                hive = RegistryHive.CurrentUser;
            }
            else if (hiveToken == "HKCR" || hiveToken == "HKEY_CLASSES_ROOT")
            {
                hive = RegistryHive.ClassesRoot;
            }
            else if (hiveToken == "HKU" || hiveToken == "HKEY_USERS")
            {
                hive = RegistryHive.Users;
            }
            else
            {
                return false;
            }

            if (CheckRegistryKey(hive, RegistryView.Registry64, subKey, valueName))
            {
                return true;
            }
            if (hive == RegistryHive.LocalMachine && CheckRegistryKey(hive, RegistryView.Registry32, subKey, valueName))
            {
                return true;
            }
            return false;
        }

        private static bool CheckRegistryKey(RegistryHive hive, RegistryView view, string subKey, string valueName)
        {
            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
                using (RegistryKey k = baseKey.OpenSubKey(subKey, false))
                {
                    if (k == null) return false;
                    if (string.IsNullOrEmpty(valueName)) return true;
                    return k.GetValue(valueName) != null;
                }
            }
            catch
            {
                return false;
            }
        }

        private static List<string> ExpandExcludeKeys(List<string> rawExcludes, List<string> profiles)
        {
            List<string> result = new List<string>();
            if (rawExcludes == null || rawExcludes.Count == 0)
            {
                return result;
            }

            for (int i = 0; i < rawExcludes.Count; i++)
            {
                string raw = rawExcludes[i];
                if (string.IsNullOrEmpty(raw)) continue;

                string[] parts = raw.Split('|');
                if (parts.Length < 2) continue;

                string kind = parts[0].Trim().ToUpperInvariant();
                if (kind != "FILE" && kind != "PATH")
                {
                    // REG|... игнорируем
                    continue;
                }

                string rawDir = parts[1].Trim();
                string mask = parts.Length >= 3 ? parts[2].Trim() : "*";
                if (string.IsNullOrEmpty(mask)) mask = "*";

                List<string> expandedDirs = ExpandPathVariables(rawDir, profiles);
                for (int d = 0; d < expandedDirs.Count; d++)
                {
                    string candDir = expandedDirs[d];
                    if (string.IsNullOrEmpty(candDir) || HasDotDotSegment(candDir) || !IsAbsoluteDrivePath(candDir))
                    {
                        continue;
                    }

                    // Сохраняем wildcard-шаблон целиком (SafeDeleter.IsExcludedByPatterns поддерживает * и ? в сегментах пути)
                    // и при наличии wildcards также раскрываем существующие директории.
                    List<string> excludeDirs = new List<string>();
                    string cleanedWildcard = candDir.Replace('/', '\\').TrimEnd('\\');
                    if (cleanedWildcard.IndexOf('*') >= 0 || cleanedWildcard.IndexOf('?') >= 0)
                    {
                        excludeDirs.Add(cleanedWildcard);
                        List<string> concrete = ExpandWildcardPath(cleanedWildcard, MaxWildcardExpansionPerFileKey, false);
                        for (int c = 0; c < concrete.Count; c++)
                        {
                            excludeDirs.Add(concrete[c].TrimEnd('\\'));
                        }
                    }
                    else
                    {
                        try
                        {
                            excludeDirs.Add(Path.GetFullPath(cleanedWildcard).TrimEnd('\\'));
                        }
                        catch
                        {
                            excludeDirs.Add(cleanedWildcard);
                        }
                    }

                    string[] subMasks = mask.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int ed = 0; ed < excludeDirs.Count; ed++)
                    {
                        string normDir = excludeDirs[ed];
                        if (subMasks.Length == 0)
                        {
                            result.Add(kind + "|" + normDir + "|*");
                        }
                        else
                        {
                            for (int m = 0; m < subMasks.Length; m++)
                            {
                                string sm = subMasks[m].Trim();
                                if (sm.Length > 0)
                                {
                                    result.Add(kind + "|" + normDir + "|" + sm);
                                }
                            }
                        }
                    }
                }
            }

            return result;
        }

        private static void AddFileKeyTargets(
            CleanupItem item,
            string rawFileKey,
            string driveRoot,
            List<string> profiles,
            List<string> expandedExcludes)
        {
            if (string.IsNullOrEmpty(rawFileKey)) return;

            string[] parts = rawFileKey.Split('|');
            if (parts.Length < 2) return;

            string rawDir = parts[0].Trim();
            string rawMasks = parts[1].Trim();
            string flag = parts.Length >= 3 ? parts[2].Trim().ToUpperInvariant() : "";

            bool recursive = (flag == "RECURSE" || flag == "REMOVESELF");
            bool removeSelf = (flag == "REMOVESELF");

            string[] masks = string.IsNullOrEmpty(rawMasks)
                ? new string[] { "*" }
                : rawMasks.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            if (masks.Length == 0)
            {
                masks = new string[] { "*" };
            }

            List<string> expandedVarPaths = ExpandPathVariables(rawDir, profiles);
            List<string> concreteDirs = new List<string>();
            HashSet<string> seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < expandedVarPaths.Count; i++)
            {
                string cand = expandedVarPaths[i];
                if (string.IsNullOrEmpty(cand) ||
                    cand.StartsWith("\\\\", StringComparison.Ordinal) ||
                    cand.StartsWith("\\??\\", StringComparison.Ordinal) ||
                    !IsAbsoluteDrivePath(cand) ||
                    HasDotDotSegment(cand))
                {
                    continue;
                }
                if (cand.IndexOf('*') >= 0 || cand.IndexOf('?') >= 0)
                {
                    List<string> matched = ExpandWildcardPath(cand, MaxWildcardExpansionPerFileKey, false);
                    for (int m = 0; m < matched.Count; m++)
                    {
                        if (seenDirs.Add(matched[m]))
                        {
                            concreteDirs.Add(matched[m]);
                        }
                    }
                }
                else
                {
                    string norm;
                    try
                    {
                        norm = Path.GetFullPath(cand).TrimEnd('\\');
                    }
                    catch
                    {
                        continue;
                    }
                    if (seenDirs.Add(norm))
                    {
                        concreteDirs.Add(norm);
                    }
                }
            }

            for (int d = 0; d < concreteDirs.Count; d++)
            {
                string dir = concreteDirs[d];
                if (!dir.StartsWith(driveRoot, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (!NativeWin32.IsDirectorySafe(dir) || NativeWin32.HasReparsePointInPath(dir))
                {
                    continue;
                }

                // ОБЯЗАТЕЛЬНАЯ проверка каждого раскрытого пути через SafeDeleter.IsRedZonePath + запрет общих системных/пользовательских корней
                string redReason;
                if (SafeDeleter.IsRedZonePath(dir, out redReason) || IsBlockedWinapp2BroadContainer(dir))
                {
                    continue;
                }

                for (int m = 0; m < masks.Length; m++)
                {
                    string mask = masks[m].Trim();
                    if (string.IsNullOrEmpty(mask) || mask == "*.*")
                    {
                        mask = "*";
                    }
                    // Запрет path traversal и разделителей пути в маске
                    if (mask.IndexOf('\\') >= 0 || mask.IndexOf('/') >= 0 || mask.IndexOf(':') >= 0 || mask.IndexOf("..", StringComparison.Ordinal) >= 0)
                    {
                        continue;
                    }

                    // Если маска указывает на конкретный файл без wildcards — проверяем его тоже через Red-Zone
                    if (mask.IndexOf('*') < 0 && mask.IndexOf('?') < 0)
                    {
                        string exactFile = Path.Combine(dir, mask);
                        if (SafeDeleter.IsRedZonePath(exactFile, out redReason))
                        {
                            continue;
                        }
                    }

                    CleanupTarget target = new CleanupTarget();
                    target.Path = dir;
                    target.SearchPattern = mask;
                    target.Recursive = recursive;
                    target.IsFile = false;
                    target.DeleteRootFolder = removeSelf;
                    if (expandedExcludes != null && expandedExcludes.Count > 0)
                    {
                        target.ExcludePatterns.AddRange(expandedExcludes);
                    }

                    item.Targets.Add(target);
                    if (!ContainsIgnoreCase(item.AllowedRoots, dir))
                    {
                        item.AllowedRoots.Add(dir);
                    }
                }
            }
        }

        /// <summary>
        /// Блокирует опасные широкие системные/пользовательские контейнеры для внешних правил Winapp2.ini,
        /// чтобы FileKey с REMOVESELF или без фильтра свежести не мог снести Temp, AppData\Local\Microsoft,
        /// AppData\Local\Packages, ProgramData\Microsoft или папку Загрузки пользователя.
        /// </summary>
        public static bool IsBlockedWinapp2BroadContainer(string normalizedDir)
        {
            if (string.IsNullOrEmpty(normalizedDir)) return true;
            string norm = normalizedDir.Replace('/', '\\').TrimEnd('\\');
            if (!IsAbsoluteDrivePath(norm)) return true;

            string lower = norm.ToLowerInvariant();
            string driveRel = lower.Substring(1); // ":\..."

            if (string.Equals(driveRel, ":\\windows\\temp", StringComparison.Ordinal) ||
                string.Equals(driveRel, ":\\programdata\\microsoft", StringComparison.Ordinal) ||
                string.Equals(driveRel, ":\\programdata\\microsoft\\windows", StringComparison.Ordinal) ||
                string.Equals(driveRel, ":\\users\\public", StringComparison.Ordinal))
            {
                return true;
            }

            string[] segs = lower.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length >= 4 && string.Equals(segs[1], "users", StringComparison.Ordinal))
            {
                // Users\<u\>\Downloads (сам корень и подпапки — внешним правилам Winapp2 запрещены)
                if (string.Equals(segs[3], "downloads", StringComparison.Ordinal))
                {
                    return true;
                }
                // Users\<u\>\AppData\<Local|Roaming|LocalLow>\<Temp|Microsoft|Packages> (точные корни контейнеров)
                if (segs.Length == 6 && string.Equals(segs[3], "appdata", StringComparison.Ordinal))
                {
                    string scope = segs[4];
                    string leaf = segs[5];
                    if ((scope == "local" && (leaf == "temp" || leaf == "microsoft" || leaf == "packages")) ||
                        (scope == "roaming" && leaf == "microsoft") ||
                        (scope == "locallow" && leaf == "microsoft"))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static bool HasDotDotSegment(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string[] parts = path.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i].Trim() == "..") return true;
            }
            return false;
        }

        private static bool ContainsIgnoreCase(List<string> list, string val)
        {
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], val, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool HasProfileVariable(string rawPath)
        {
            string[] profileVars = new string[]
            {
                "%LocalAppData%", "%AppData%", "%LocalLowAppData%", "%UserProfile%",
                "%Documents%", "%Pictures%", "%Music%", "%Video%", "%Videos%"
            };
            for (int i = 0; i < profileVars.Length; i++)
            {
                if (rawPath.IndexOf(profileVars[i], StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    return true;
                }
            }
            return false;
        }

        private static List<string> ExpandPathVariables(string rawPath, List<string> profiles)
        {
            List<string> output = new List<string>();
            if (string.IsNullOrEmpty(rawPath)) return output;

            string cleaned = rawPath.Replace('/', '\\').Trim();
            if (HasProfileVariable(cleaned))
            {
                List<string> activeProfiles = new List<string>();
                if (profiles != null && profiles.Count > 0)
                {
                    activeProfiles.AddRange(profiles);
                }
                else
                {
                    string curProf = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                    if (!string.IsNullOrEmpty(curProf)) activeProfiles.Add(curProf);
                }

                for (int i = 0; i < activeProfiles.Count; i++)
                {
                    string expanded = ReplaceProfileVariables(cleaned, activeProfiles[i]);
                    expanded = ReplaceSystemVariables(expanded);
                    if (!string.IsNullOrEmpty(expanded) && expanded.IndexOf('%') < 0)
                    {
                        output.Add(expanded.TrimEnd('\\'));
                    }
                }
            }
            else
            {
                string expanded = ReplaceSystemVariables(cleaned);
                if (!string.IsNullOrEmpty(expanded) && expanded.IndexOf('%') < 0)
                {
                    output.Add(expanded.TrimEnd('\\'));
                }
            }
            return output;
        }

        private static string ReplaceProfileVariables(string path, string userProfileDir)
        {
            string u = userProfileDir.TrimEnd('\\');
            string p = ReplaceCI(path, "%LocalAppData%", Path.Combine(u, @"AppData\Local"));
            p = ReplaceCI(p, "%AppData%", Path.Combine(u, @"AppData\Roaming"));
            p = ReplaceCI(p, "%LocalLowAppData%", Path.Combine(u, @"AppData\LocalLow"));
            p = ReplaceCI(p, "%UserProfile%", u);
            p = ReplaceCI(p, "%Documents%", Path.Combine(u, "Documents"));
            p = ReplaceCI(p, "%Pictures%", Path.Combine(u, "Pictures"));
            p = ReplaceCI(p, "%Music%", Path.Combine(u, "Music"));
            p = ReplaceCI(p, "%Videos%", Path.Combine(u, "Videos"));
            p = ReplaceCI(p, "%Video%", Path.Combine(u, "Videos"));
            return p;
        }

        private static string ReplaceSystemVariables(string path)
        {
            string sysDrive = Environment.GetEnvironmentVariable("SystemDrive");
            if (string.IsNullOrEmpty(sysDrive)) sysDrive = "C:";
            sysDrive = sysDrive.TrimEnd('\\');

            string winDir = Environment.GetEnvironmentVariable("WinDir");
            if (string.IsNullOrEmpty(winDir)) winDir = sysDrive + "\\Windows";

            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrEmpty(progData)) progData = sysDrive + "\\ProgramData";

            string pubDir = Environment.GetEnvironmentVariable("PUBLIC");
            if (string.IsNullOrEmpty(pubDir)) pubDir = sysDrive + "\\Users\\Public";

            string pf64 = Environment.GetEnvironmentVariable("ProgramW6432");
            if (string.IsNullOrEmpty(pf64)) pf64 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

            string pf86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)");
            if (string.IsNullOrEmpty(pf86)) pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

            string cpf64 = Environment.GetEnvironmentVariable("CommonProgramW6432");
            if (string.IsNullOrEmpty(cpf64)) cpf64 = Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles);

            string cpf86 = Environment.GetEnvironmentVariable("CommonProgramFiles(x86)");
            if (string.IsNullOrEmpty(cpf86)) cpf86 = Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86);

            string tempDir = Path.GetTempPath().TrimEnd('\\');

            string p = path;
            p = ReplaceCI(p, "%CommonAppData%", progData);
            p = ReplaceCI(p, "%ProgramData%", progData);
            p = ReplaceCI(p, "%Public%", pubDir);
            p = ReplaceCI(p, "%WinDir%", winDir);
            p = ReplaceCI(p, "%SystemRoot%", winDir);
            p = ReplaceCI(p, "%SystemDrive%", sysDrive);
            p = ReplaceCI(p, "%ProgramFiles(x86)%", pf86 ?? "");
            p = ReplaceCI(p, "%ProgramFiles%", pf64 ?? "");
            p = ReplaceCI(p, "%CommonProgramFiles(x86)%", cpf86 ?? "");
            p = ReplaceCI(p, "%CommonProgramFiles%", cpf64 ?? "");
            p = ReplaceCI(p, "%Temp%", tempDir);
            p = ReplaceCI(p, "%Tmp%", tempDir);
            return p;
        }

        private static string ReplaceCI(string input, string token, string replacement)
        {
            if (string.IsNullOrEmpty(input) || string.IsNullOrEmpty(token)) return input;
            int idx = input.IndexOf(token, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) return input;

            StringBuilder sb = new StringBuilder(input.Length + 32);
            int start = 0;
            while (idx >= 0)
            {
                sb.Append(input, start, idx - start);
                sb.Append(replacement ?? "");
                start = idx + token.Length;
                idx = input.IndexOf(token, start, StringComparison.OrdinalIgnoreCase);
            }
            sb.Append(input, start, input.Length - start);
            return sb.ToString();
        }

        private static List<string> ExpandWildcardPath(string patternPath, int maxResults, bool allowFiles)
        {
            List<string> results = new List<string>();
            if (string.IsNullOrEmpty(patternPath) || maxResults <= 0) return results;

            string clean = patternPath.Replace('/', '\\').TrimEnd('\\');
            if (clean.Length < 3 || clean[1] != ':') return results;

            string root = clean.Substring(0, 2); // e.g. "C:"
            string rest = clean.Substring(2).TrimStart('\\');
            string[] segments = rest.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0) return results;

            List<string> currentDirs = new List<string>();
            currentDirs.Add(root);

            for (int s = 0; s < segments.Length; s++)
            {
                string seg = segments[s];
                if (seg == "." || seg == "..") return new List<string>();
                bool isLast = (s == segments.Length - 1);
                bool hasWildcard = seg.IndexOf('*') >= 0 || seg.IndexOf('?') >= 0;
                List<string> nextDirs = new List<string>();

                for (int c = 0; c < currentDirs.Count; c++)
                {
                    if (nextDirs.Count >= maxResults) break;
                    string baseDir = currentDirs[c];
                    string dirCheck = baseDir.Length == 2 ? (baseDir + "\\") : baseDir;
                    if (!NativeWin32.IsDirectorySafe(dirCheck)) continue;
                    if (baseDir.Length > 3 && NativeWin32.IsReparsePointPath(baseDir)) continue;

                    if (!hasWildcard)
                    {
                        string combined = baseDir + "\\" + seg;
                        if (isLast && allowFiles)
                        {
                            if (NativeWin32.ExistsSafe(combined) && !NativeWin32.IsReparsePointPath(combined))
                            {
                                nextDirs.Add(combined);
                            }
                        }
                        else if (NativeWin32.IsDirectorySafe(combined) && !NativeWin32.IsReparsePointPath(combined))
                        {
                            nextDirs.Add(combined);
                        }
                    }
                    else
                    {
                        int err;
                        List<Win32FindEntry> matches = NativeWin32.EnumerateDirectory(dirCheck, seg, out err);
                        for (int m = 0; m < matches.Count; m++)
                        {
                            if (nextDirs.Count >= maxResults) break;
                            Win32FindEntry e = matches[m];
                            if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                            if (!e.IsDirectory && !(isLast && allowFiles)) continue;
                            nextDirs.Add(baseDir + "\\" + e.Name);
                        }
                    }
                }

                currentDirs = nextDirs;
                if (currentDirs.Count == 0) break;
            }

            return currentDirs;
        }

        private static Version GetRealWindowsVersion()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false))
                {
                    if (k != null)
                    {
                        object maj = k.GetValue("CurrentMajorVersionNumber");
                        object min = k.GetValue("CurrentMinorVersionNumber");
                        if (maj is int && min is int)
                        {
                            return new Version((int)maj, (int)min);
                        }
                    }
                }
            }
            catch
            {
            }
            return Environment.OSVersion.Version;
        }

        public static bool MatchesDetectOS(string detectOsValue, Version currentVersion)
        {
            if (string.IsNullOrEmpty(detectOsValue) || currentVersion == null) return true;

            string raw = detectOsValue.Trim();
            double cur = currentVersion.Major + (currentVersion.Minor / 10.0);

            int pipe = raw.IndexOf('|');
            if (pipe >= 0)
            {
                string minStr = raw.Substring(0, pipe).Trim();
                string maxStr = raw.Substring(pipe + 1).Trim();

                if (minStr.Length > 0)
                {
                    double minVal;
                    if (TryParseOsNumber(minStr, out minVal) && cur < minVal)
                    {
                        return false;
                    }
                }
                if (maxStr.Length > 0)
                {
                    double maxVal;
                    if (TryParseOsNumber(maxStr, out maxVal) && cur > maxVal)
                    {
                        return false;
                    }
                }
                return true;
            }

            double exact;
            if (TryParseOsNumber(raw, out exact))
            {
                return Math.Abs(cur - exact) < 0.01;
            }
            return true;
        }

        private static bool TryParseOsNumber(string s, out double value)
        {
            return double.TryParse(s.Replace(',', '.'), NumberStyles.Float, CultureInfo.InvariantCulture, out value);
        }

        private static string CleanSectionName(string rawName)
        {
            if (string.IsNullOrEmpty(rawName)) return "Правило Winapp2";
            string s = rawName.Trim();
            while (s.EndsWith("*", StringComparison.Ordinal))
            {
                s = s.Substring(0, s.Length - 1).TrimEnd();
            }
            return s.Length > 0 ? s : rawName.Trim();
        }

        private static string ResolveSubCategory(string sectionLabel, string langSecRef)
        {
            if (!string.IsNullOrEmpty(sectionLabel))
            {
                return sectionLabel.Trim();
            }
            switch ((langSecRef ?? "").Trim())
            {
                case "3021": return "Приложения";
                case "3022": return "Интернет";
                case "3023": return "Мультимедиа";
                case "3024": return "Утилиты";
                case "3025": return "Windows";
                case "3026": return "Firefox / Mozilla";
                case "3027": return "Opera";
                case "3028": return "Safari";
                case "3029": return "Google Chrome";
                case "3030": return "Thunderbird";
                case "3031": return "Windows Store";
                default: return "Приложения";
            }
        }

        private static string SanitizeId(string name)
        {
            StringBuilder sb = new StringBuilder(name.Length);
            for (int i = 0; i < name.Length; i++)
            {
                char ch = char.ToLowerInvariant(name[i]);
                if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))
                {
                    sb.Append(ch);
                }
                else if (sb.Length > 0 && sb[sb.Length - 1] != '_')
                {
                    sb.Append('_');
                }
            }
            string res = sb.ToString().Trim('_');
            if (res.Length > 48) res = res.Substring(0, 48);
            return res.Length > 0 ? res : "rule";
        }
    }
}
