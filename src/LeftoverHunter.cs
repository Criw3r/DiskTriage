using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    /// <summary>
    /// Охотник за «осиротевшими хвостами» удалённых программ/игр в AppData\Local, AppData\Roaming,
    /// AppData\LocalLow и ProgramData. Работает строго в режиме обзора / ручного выбора с переносом ТОЛЬКО в Корзину.
    /// </summary>
    public static class LeftoverHunter
    {
        public const long DefaultMinSizeBytes = 50L * 1024L * 1024L; // 50 МБ
        public const int DefaultMinStaleDays = 30;
        public const int HighConfidenceStaleDays = 90;
        private const int MaxMeasureFiles = 25000;
        private const int MaxMeasureDepth = 10;

        // Жёсткий белый список системных, вендорских, облачных и инфраструктурных папок (никогда не считаются хвостами)
        private static readonly HashSet<string> WhitelistedFolders = new HashSet<string>(new string[]
        {
            // Windows / Microsoft
            "Microsoft", "Windows", "WindowsApps", "Packages", "Temp", "D3DSCache",
            "Package Cache", "SquirrelTemp", "VirtualStore", "ConnectedDevicesPlatform",
            "Comms", "Diagnostics", "ElevatedDiagnostics", "FontCache", "History",
            "INetCache", "INetCookies", "Low", "PeerDistRepub", "PlaceholderTileLogoFolder",
            "Publishers", "Speech", "Templates", "ToastNotificationManagerCompat",
            "WinSAT", "assembly", "USOPrivate", "USOShared", "ssh", "OpenSSH",
            "Programs", "CrashDumps", "CrashReportClient", "Desktop", "Documents",
            "Downloads", "Pictures", "Music", "Videos", "Saved Games", "Application Data",
            // Железо и периферия
            "NVIDIA", "NVIDIA Corporation", "AMD", "ATI", "Intel", "Realtek", "Dolby",
            "Nahimic", "Creative", "Logitech", "LGHUB", "Razer", "Corsair", "SteelSeries",
            "ASUS", "MSI", "Gigabyte", "Dell", "HP", "Lenovo", "Acer", "Apple",
            "Apple Computer", "Samsung", "Synaptics", "Elantech", "Bluetooth", "Broadcom", "Qualcomm",
            // Экосистемы, облака, рантаймы, крупные платформы
            "Google", "Mozilla", "Adobe", "JetBrains", "Oracle", "Java", "Sun",
            "Python", "pip", "uv", "npm-cache", "pnpm", "Yarn", "NuGet", "dotnet",
            "Docker", "DockerDesktop", "WSL", "OneDrive", "Dropbox", "Yandex", "YandexDisk",
            "iCloud", "iCloudDrive", "Mega", "Nextcloud", "pCloud", "Creative Cloud",
            "Steam", "Valve", "Epic", "EpicGamesLauncher", "GOG.com", "Battle.net",
            "Blizzard Entertainment", "EA", "Electronic Arts", "Ubisoft", "Riot Games",
            "Unity", "UnityHub", "UnrealEngine", "DiskTriage",
            // Безопасность / AV / VPN
            "Kaspersky Lab", "DrWeb", "ESET", "Avast", "AVG", "Bitdefender", "Malwarebytes",
            "WireGuard", "OpenVPN", "AmneziaVPN", "Tailscale", "ZeroTier", "Cloudflare"
        }, StringComparer.OrdinalIgnoreCase);

        // Известные соответствия имени папки AppData -> ключевых слов установленного ПО
        private static readonly Dictionary<string, string[]> KnownFolderAliases = BuildAliases();

        private static readonly HashSet<string> SaveFolderHints = new HashSet<string>(new string[]
        {
            "saves", "save", "savegames", "savedata", "saved", "profiles", "profile", "worlds", "backups"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> AppArtifactFolderHints = new HashSet<string>(new string[]
        {
            "cache", "gpucache", "code cache", "logs", "log", "crashpad", "user data", "dawncache"
        }, StringComparer.OrdinalIgnoreCase);

        private static Dictionary<string, string[]> BuildAliases()
        {
            Dictionary<string, string[]> map = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            map["code"] = new string[] { "visual studio code", "vscode" };
            map["obs-studio"] = new string[] { "obs studio", "obs" };
            map["bravesoftware"] = new string[] { "brave" };
            map["blackmagic design"] = new string[] { "davinci resolve", "blackmagic" };
            map["blender foundation"] = new string[] { "blender" };
            map["rarlab"] = new string[] { "winrar" };
            map["telegram desktop"] = new string[] { "telegram" };
            map["ayugram desktop"] = new string[] { "ayugram" };
            map["viberpc"] = new string[] { "viber" };
            map["qbittorrent"] = new string[] { "qbittorrent" };
            map["utorrent"] = new string[] { "utorrent" };
            map["discord"] = new string[] { "discord" };
            map["discordptb"] = new string[] { "discord" };
            map["discordcanary"] = new string[] { "discord" };
            map["spotify"] = new string[] { "spotify" };
            map["figma"] = new string[] { "figma" };
            map["notion"] = new string[] { "notion" };
            map["obsidian"] = new string[] { "obsidian" };
            map["cursor"] = new string[] { "cursor" };
            map["windsurf"] = new string[] { "windsurf" };
            map["postman"] = new string[] { "postman" };
            map["anydesk"] = new string[] { "anydesk" };
            map["rustdesk"] = new string[] { "rustdesk" };
            map["wargaming.net"] = new string[] { "world of tanks", "wargaming", "game center" };
            map["lesta"] = new string[] { "mir tankov", "lesta", "game center" };
            map["battlestate games"] = new string[] { "escape from tarkov", "bsglauncher", "battlestate" };
            map[".minecraft"] = new string[] { "minecraft", "tlauncher", "prism", "modrinth", "curseforge" };
            return map;
        }

        public static bool IsWhitelistedFolderName(string folderName)
        {
            if (string.IsNullOrEmpty(folderName)) return true;
            string trimmed = folderName.Trim();
            if (trimmed.Length <= 1) return true;
            if (WhitelistedFolders.Contains(trimmed)) return true;
            if (trimmed.StartsWith("regid.", StringComparison.OrdinalIgnoreCase)) return true;
            if (trimmed.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase)) return true;
            if (trimmed.StartsWith("Windows.", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static List<LeftoverEntry> Scan(
            string driveRoot,
            List<InstalledProgramEntry> installedPrograms,
            List<DetectedAppEntry> detectedApps,
            CancellationToken ct,
            Action<string> progress = null)
        {
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            bool isOsDrive = string.Equals(root, osRoot, StringComparison.OrdinalIgnoreCase);

            if (progress != null) progress("Сбор индекса установленных и активных программ...");
            HashSet<string> aliveTokens = BuildAliveTokensIndex(installedPrograms, detectedApps, root, osRoot);
            if (ct.IsCancellationRequested) return new List<LeftoverEntry>();

            List<string> containers = new List<string>();
            if (isOsDrive)
            {
                string pd = Path.Combine(root, "ProgramData");
                if (NativeWin32.IsDirectorySafe(pd)) containers.Add(pd);
            }

            List<string> profiles = DiscoverUserProfiles(root);
            for (int i = 0; i < profiles.Count; i++)
            {
                string u = profiles[i];
                AddIfSafeDir(containers, Path.Combine(u, "AppData\\Local"));
                AddIfSafeDir(containers, Path.Combine(u, "AppData\\Roaming"));
                AddIfSafeDir(containers, Path.Combine(u, "AppData\\LocalLow"));
            }

            if (progress != null) progress("Анализ папок AppData и ProgramData на осиротевшие хвосты...");
            return ScanDirectoriesCore(containers, aliveTokens, DefaultMinSizeBytes, DefaultMinStaleDays, DateTime.UtcNow, ct);
        }

        /// <summary>
        /// Изолированная точка входа для юнит-тестов (работает на папках песочницы с заданным набором живых токенов).
        /// </summary>
        public static List<LeftoverEntry> ScanDirectoriesForTest(
            List<string> containerDirs,
            HashSet<string> aliveTokens,
            long minSizeBytes,
            int minStaleDays,
            CancellationToken ct)
        {
            HashSet<string> normTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (aliveTokens != null)
            {
                foreach (string t in aliveTokens)
                {
                    AddNormalizedToken(normTokens, t);
                }
            }
            return ScanDirectoriesCore(containerDirs, normTokens, minSizeBytes, minStaleDays, DateTime.UtcNow, ct);
        }

        private static List<LeftoverEntry> ScanDirectoriesCore(
            List<string> containerDirs,
            HashSet<string> aliveTokens,
            long minSizeBytes,
            int minStaleDays,
            DateTime nowUtc,
            CancellationToken ct)
        {
            List<LeftoverEntry> results = new List<LeftoverEntry>();
            if (containerDirs == null || containerDirs.Count == 0) return results;

            DateTime staleCutoffUtc = minStaleDays > 0 ? nowUtc.AddDays(-minStaleDays) : DateTime.MaxValue;
            DateTime highConfCutoffUtc = nowUtc.AddDays(-HighConfidenceStaleDays);

            for (int c = 0; c < containerDirs.Count; c++)
            {
                if (ct.IsCancellationRequested) break;
                string container = containerDirs[c];
                if (string.IsNullOrEmpty(container) || !NativeWin32.IsDirectorySafe(container) || NativeWin32.HasReparsePointInPath(container))
                {
                    continue;
                }

                bool isLocalLow = container.EndsWith("\\LocalLow", StringComparison.OrdinalIgnoreCase);

                int err;
                List<Win32FindEntry> children = NativeWin32.EnumerateDirectory(container, "*", out err);
                for (int i = 0; i < children.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    Win32FindEntry ch = children[i];
                    if (!ch.IsDirectory || ch.IsReparsePoint || ch.IsCloudPlaceholder) continue;
                    if (IsWhitelistedFolderName(ch.Name)) continue;
                    if (MatchesAliveTokens(ch.Name, aliveTokens)) continue;

                    string fullPath = Path.Combine(container, ch.Name);
                    string redReason;
                    if (SafeDeleter.IsRedZonePath(fullPath, out redReason)) continue;

                    long sizeBytes;
                    long fileCount;
                    DateTime newestWriteUtc;
                    bool hasSavesHint;
                    bool hasArtifactHint;
                    InspectCandidateFolder(fullPath, ct, out sizeBytes, out fileCount, out newestWriteUtc, out hasSavesHint, out hasArtifactHint);

                    if (sizeBytes < minSizeBytes) continue;

                    // Если папка активно изменялась в последние N дней — считаем живой
                    if (newestWriteUtc != DateTime.MinValue && newestWriteUtc > staleCutoffUtc)
                    {
                        continue;
                    }

                    bool isHigh = (newestWriteUtc != DateTime.MinValue && newestWriteUtc <= highConfCutoffUtc) && hasArtifactHint;
                    bool savesWarn = isLocalLow || hasSavesHint;

                    LeftoverEntry entry = new LeftoverEntry();
                    entry.FolderName = ch.Name;
                    entry.FullPath = fullPath;
                    entry.SizeBytes = sizeBytes;
                    entry.FileCount = fileCount;
                    entry.LastModifiedUtc = newestWriteUtc == DateTime.MinValue ? ch.LastWriteTimeUtc : newestWriteUtc;
                    entry.Confidence = isHigh ? "High" : "Medium";
                    entry.HasSavesWarning = savesWarn;

                    if (savesWarn)
                    {
                        entry.Note = "Могут быть сохранения или настройки — проверьте папку перед удалением.";
                    }
                    else if (isHigh)
                    {
                        entry.Note = "Нет совпадений среди установленного ПО и процессов, не менялась > 90 дней.";
                    }
                    else
                    {
                        entry.Note = "Нет совпадений среди установленного ПО; проверьте перед переносом в Корзину.";
                    }

                    results.Add(entry);
                }
            }

            results.Sort(delegate(LeftoverEntry a, LeftoverEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });
            return results;
        }

        /// <summary>
        /// Переносит выбранные осиротевшие папки СТРОГО в Корзину (FOF_ALLOWUNDO, без постоянного удаления)
        /// и записывает операции в CSV-журнал.
        /// </summary>
        public static bool MoveToRecycleBin(
            List<LeftoverEntry> selected,
            CancellationToken ct,
            out long freedBytes,
            out int movedCount,
            out List<string> errors,
            out string journalPath)
        {
            freedBytes = 0;
            movedCount = 0;
            errors = new List<string>();
            journalPath = "";

            if (selected == null || selected.Count == 0)
            {
                return true;
            }

            CleanJournalWriter journal = new CleanJournalWriter(null);
            try
            {
                for (int i = 0; i < selected.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    LeftoverEntry entry = selected[i];
                    if (entry == null || string.IsNullOrEmpty(entry.FullPath)) continue;

                    string folderName = Path.GetFileName(entry.FullPath.TrimEnd('\\'));
                    if (IsWhitelistedFolderName(folderName))
                    {
                        errors.Add(entry.FullPath + ": папка в системном белом списке.");
                        continue;
                    }

                    string redReason;
                    if (SafeDeleter.IsRedZonePath(entry.FullPath, out redReason))
                    {
                        errors.Add(entry.FullPath + ": защищено Red-Zone (" + redReason + ").");
                        continue;
                    }

                    if (NativeWin32.HasReparsePointInPath(entry.FullPath))
                    {
                        errors.Add(entry.FullPath + ": содержит символическую ссылку / junction.");
                        continue;
                    }

                    int errCode;
                    if (NativeWin32.SendFileToRecycleBin(entry.FullPath, out errCode))
                    {
                        movedCount++;
                        freedBytes += entry.SizeBytes;
                        journal.WriteEntry("Хвосты программ", entry.FullPath, entry.SizeBytes, "В Корзину");
                    }
                    else
                    {
                        string msg = string.Format("{0}: не удалось перенести в Корзину (код {1}).", entry.FullPath, errCode);
                        errors.Add(msg);
                        journal.WriteEntry("Хвосты программ", entry.FullPath, 0, "Ошибка (код " + errCode + ")");
                    }
                }

                if (journal.IsActive)
                {
                    journalPath = journal.FilePath;
                }
            }
            finally
            {
                journal.Dispose();
            }

            return errors.Count == 0;
        }

        private static void InspectCandidateFolder(
            string rootDir,
            CancellationToken ct,
            out long totalBytes,
            out long totalFiles,
            out DateTime newestWriteUtc,
            out bool hasSavesHint,
            out bool hasArtifactHint)
        {
            totalBytes = 0;
            totalFiles = 0;
            newestWriteUtc = DateTime.MinValue;
            hasSavesHint = false;
            hasArtifactHint = false;

            Stack<Tuple<string, int>> stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(rootDir, 0));

            while (stack.Count > 0 && !ct.IsCancellationRequested && totalFiles < MaxMeasureFiles)
            {
                Tuple<string, int> cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                if (depth > MaxMeasureDepth) continue;

                int err;
                List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                for (int i = 0; i < entries.Count; i++)
                {
                    if (ct.IsCancellationRequested || totalFiles >= MaxMeasureFiles) break;
                    Win32FindEntry e = entries[i];
                    if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;

                    if (e.IsDirectory)
                    {
                        if (depth <= 2)
                        {
                            if (SaveFolderHints.Contains(e.Name)) hasSavesHint = true;
                            if (AppArtifactFolderHints.Contains(e.Name)) hasArtifactHint = true;
                        }
                        if (depth < MaxMeasureDepth)
                        {
                            stack.Push(Tuple.Create(Path.Combine(dir, e.Name), depth + 1));
                        }
                    }
                    else
                    {
                        totalBytes += e.SizeBytes;
                        totalFiles++;
                        if (e.LastWriteTimeUtc > newestWriteUtc)
                        {
                            newestWriteUtc = e.LastWriteTimeUtc;
                        }

                        if (!hasSavesHint || !hasArtifactHint)
                        {
                            string ext = "";
                            try { ext = Path.GetExtension(e.Name) ?? ""; } catch { }
                            if (!hasSavesHint &&
                                (string.Equals(ext, ".sav", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ext, ".world", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ext, ".sqlite", StringComparison.OrdinalIgnoreCase)))
                            {
                                hasSavesHint = true;
                            }
                            if (!hasArtifactHint &&
                                (string.Equals(ext, ".log", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ext, ".pak", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ext, ".asar", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase)))
                            {
                                hasArtifactHint = true;
                            }
                        }
                    }
                }
            }
        }

        private static HashSet<string> BuildAliveTokensIndex(
            List<InstalledProgramEntry> installedPrograms,
            List<DetectedAppEntry> detectedApps,
            string driveRoot,
            string osRoot)
        {
            HashSet<string> tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // Источник 1: Реестр Uninstall
            List<InstalledProgramEntry> progs = installedPrograms;
            if (progs == null || progs.Count == 0)
            {
                progs = SystemInspectors.CollectInstalledPrograms(0);
            }
            if (progs != null)
            {
                for (int i = 0; i < progs.Count; i++)
                {
                    InstalledProgramEntry p = progs[i];
                    if (p == null) continue;
                    AddNormalizedToken(tokens, p.DisplayName);
                    AddNormalizedToken(tokens, p.Publisher);
                    AddPathFolderTokens(tokens, p.InstallLocation);
                }
            }

            // Источник 2: Обнаруженные игры и программы (Steam/Epic/GOG/Xbox/Standalone/ярлыки)
            if (detectedApps != null)
            {
                for (int i = 0; i < detectedApps.Count; i++)
                {
                    DetectedAppEntry a = detectedApps[i];
                    if (a == null) continue;
                    AddNormalizedToken(tokens, a.Name);
                    AddNormalizedToken(tokens, a.Publisher);
                    AddPathFolderTokens(tokens, a.InstallPath);
                    if (!string.IsNullOrEmpty(a.MainExecutable))
                    {
                        try { AddNormalizedToken(tokens, Path.GetFileNameWithoutExtension(a.MainExecutable)); } catch { }
                    }
                }
            }

            // Источник 3: Существующие папки в Program Files / Program Files (x86) / AppData\Local\Programs
            List<string> installContainers = new List<string>();
            installContainers.Add(Path.Combine(osRoot, "Program Files"));
            installContainers.Add(Path.Combine(osRoot, "Program Files (x86)"));
            if (!string.Equals(driveRoot, osRoot, StringComparison.OrdinalIgnoreCase))
            {
                installContainers.Add(Path.Combine(driveRoot, "Program Files"));
                installContainers.Add(Path.Combine(driveRoot, "Program Files (x86)"));
            }
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) ?? "";
            if (!string.IsNullOrEmpty(userProfile))
            {
                installContainers.Add(Path.Combine(userProfile, "AppData\\Local\\Programs"));
            }
            for (int i = 0; i < installContainers.Count; i++)
            {
                CollectExistingDirTokens(installContainers[i], tokens, 2);
            }

            // Источник 4: Запущенные процессы и установленные службы Windows
            try
            {
                Process[] procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    try
                    {
                        AddNormalizedToken(tokens, procs[i].ProcessName);
                    }
                    catch { }
                    finally
                    {
                        try { procs[i].Dispose(); } catch { }
                    }
                }
            }
            catch { }

            try
            {
                using (RegistryKey svcRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false))
                {
                    if (svcRoot != null)
                    {
                        string[] names = svcRoot.GetSubKeyNames();
                        for (int i = 0; i < names.Length; i++)
                        {
                            AddNormalizedToken(tokens, names[i]);
                            try
                            {
                                using (RegistryKey sk = svcRoot.OpenSubKey(names[i], false))
                                {
                                    if (sk == null) continue;
                                    string img = sk.GetValue("ImagePath") as string;
                                    if (!string.IsNullOrEmpty(img))
                                    {
                                        AddPathFolderTokens(tokens, Environment.ExpandEnvironmentVariables(img.Trim().Trim('"')));
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            // Источник 5: Установленные UWP / MSIX пакеты
            try
            {
                string localPackages = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) ?? "", "Packages");
                CollectExistingDirTokens(localPackages, tokens, 1);
            }
            catch { }

            return tokens;
        }

        private static void CollectExistingDirTokens(string container, HashSet<string> tokens, int depth)
        {
            if (depth <= 0 || string.IsNullOrEmpty(container) || !NativeWin32.IsDirectorySafe(container)) return;
            int err;
            List<Win32FindEntry> dirs = NativeWin32.EnumerateDirectory(container, "*", out err);
            for (int i = 0; i < dirs.Count; i++)
            {
                if (!dirs[i].IsDirectory || dirs[i].IsReparsePoint) continue;
                AddNormalizedToken(tokens, dirs[i].Name);
                if (depth > 1)
                {
                    CollectExistingDirTokens(Path.Combine(container, dirs[i].Name), tokens, depth - 1);
                }
            }
        }

        private static void AddPathFolderTokens(HashSet<string> tokens, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            string cleaned = path.Trim().Trim('"');
            int exeIdx = cleaned.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0)
            {
                cleaned = cleaned.Substring(0, exeIdx + 4);
                try { cleaned = Path.GetDirectoryName(cleaned); } catch { }
            }
            if (string.IsNullOrEmpty(cleaned)) return;

            string[] parts = cleaned.Replace('/', '\\').Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = Math.Max(1, parts.Length - 2); i < parts.Length; i++)
            {
                AddNormalizedToken(tokens, parts[i]);
            }
        }

        private static void AddNormalizedToken(HashSet<string> tokens, string raw)
        {
            if (string.IsNullOrEmpty(raw)) return;
            string compact = NormalizeCompact(raw);
            if (compact.Length >= 3)
            {
                tokens.Add(compact);
            }
            // Добавляем также первое значимое слово (например "JetBrains" из "JetBrains s.r.o.")
            string[] words = raw.Split(new char[] { ' ', '-', '_', '.', '(', ')', ',' }, StringSplitOptions.RemoveEmptyEntries);
            if (words.Length > 0)
            {
                string first = NormalizeCompact(words[0]);
                if (first.Length >= 4)
                {
                    tokens.Add(first);
                }
            }
        }

        private static bool MatchesAliveTokens(string folderName, HashSet<string> aliveTokens)
        {
            if (aliveTokens == null || aliveTokens.Count == 0) return false;
            string compact = NormalizeCompact(folderName);
            if (compact.Length < 2) return true;

            if (aliveTokens.Contains(compact)) return true;

            // Источник 6: Словарь алиасов для известных несовпадений
            string[] aliases;
            if (KnownFolderAliases.TryGetValue(folderName, out aliases))
            {
                for (int i = 0; i < aliases.Length; i++)
                {
                    string aNorm = NormalizeCompact(aliases[i]);
                    if (aliveTokens.Contains(aNorm)) return true;
                }
            }

            // Проверка вхождения для длинных имён (минимум 5 символов, чтобы избежать случайных совпадений)
            if (compact.Length >= 5)
            {
                foreach (string tok in aliveTokens)
                {
                    if (tok.Length >= 5 && (tok.IndexOf(compact, StringComparison.Ordinal) >= 0 || compact.IndexOf(tok, StringComparison.Ordinal) >= 0))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static string NormalizeCompact(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            StringBuilder sb = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (char.IsLetterOrDigit(ch))
                {
                    sb.Append(char.ToLowerInvariant(ch));
                }
            }
            return sb.ToString();
        }

        private static void AddIfSafeDir(List<string> list, string dir)
        {
            if (!string.IsNullOrEmpty(dir) && NativeWin32.IsDirectorySafe(dir) && !NativeWin32.HasReparsePointInPath(dir))
            {
                list.Add(dir);
            }
        }

        private static List<string> DiscoverUserProfiles(string driveRoot)
        {
            List<string> profiles = new List<string>();
            string usersDir = Path.Combine(driveRoot, "Users");
            if (!NativeWin32.IsDirectorySafe(usersDir) || NativeWin32.IsReparsePointPath(usersDir))
            {
                return profiles;
            }
            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(usersDir, "*", out err);
            for (int i = 0; i < entries.Count; i++)
            {
                Win32FindEntry e = entries[i];
                if (!e.IsDirectory || e.IsReparsePoint) continue;
                string n = e.Name;
                if (string.Equals(n, "Public", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n, "Default", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n, "Default User", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n, "All Users", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                profiles.Add(Path.Combine(usersDir, n));
            }
            return profiles;
        }
    }
}
