using System;
using System.Collections.Generic;
using System.IO;

namespace DiskTriage
{
    /// <summary>
    /// Универсальный эвристический поиск кэшей неизвестных приложений (Electron, CEF, WebView2, Qt, VS Code forks)
    /// в AppData\Local, AppData\Roaming, AppData\LocalLow и AppData\Local\Packages\*\LocalCache.
    /// Строго дедуплицируется со всеми встроенными категориями (включая InspectOnly) и фильтруется через Red-Zone.
    /// </summary>
    public static class AutoCacheHunter
    {
        private const int MaxDepthAppData = 5;
        private const int MaxDepthLocalLow = 4;

        // Однозначные движковые кэш-папки (Уровень A) — безопасны везде под AppData вне Red-Zone и стоп-листа
        private static readonly HashSet<string> TierACacheFolderNames = new HashSet<string>(new string[]
        {
            "GPUCache",
            "Code Cache",
            "CodeCache",
            "DawnCache",
            "DawnWebGPUCache",
            "DawnGraphiteCache",
            "GrShaderCache",
            "ShaderCache",
            "GraphiteDawnCache",
            "CefCache",
            "htmlcache",
            "webcache",
            "QMLCache",
            "CachedData",
            "CachedExtensions",
            "CachedExtensionVSIXs",
            "CachedProfilesData"
        }, StringComparer.OrdinalIgnoreCase);

        // Папки, требующие контекстного подтверждения (Уровень B)
        private static readonly HashSet<string> TierBGenericCacheNames = new HashSet<string>(new string[]
        {
            "Cache",
            "Caches"
        }, StringComparer.OrdinalIgnoreCase);

        // Сигналы Electron / Chromium / WebView2 среди соседних папок/файлов того же родителя
        private static readonly HashSet<string> ChromiumSiblingMarkers = new HashSet<string>(new string[]
        {
            "GPUCache",
            "Code Cache",
            "CodeCache",
            "DawnCache",
            "DawnWebGPUCache",
            "GrShaderCache",
            "ShaderCache",
            "Local Storage",
            "Session Storage",
            "IndexedDB",
            "Preferences",
            "Cookies",
            "Network",
            "EBWebView",
            "Service Worker",
            "blob_storage"
        }, StringComparer.OrdinalIgnoreCase);

        // Внутренние маркеры Chromium blockfile/simple cache внутри самой папки Cache
        private static readonly HashSet<string> ChromiumCacheInternalMarkers = new HashSet<string>(new string[]
        {
            "Cache_Data",
            "index",
            "data_0",
            "data_1",
            "data_2",
            "data_3",
            "f_000001"
        }, StringComparer.OrdinalIgnoreCase);

        // Стоп-лист имён корневых папок внутри AppData\Local / Roaming / LocalLow, в которые эвристика не заходит
        private static readonly HashSet<string> SkippedAppDataTopDirs = new HashSet<string>(new string[]
        {
            "Temp",
            "Programs",
            "Comms",
            "ConnectedDevicesPlatform",
            "TileDataLayer",
            "Packages",
            "D3DSCache",
            "SquirrelTemp",
            "VirtualStore",
            "CrashDumps",
            "CrashReportClient"
        }, StringComparer.OrdinalIgnoreCase);

        // Сегменты, внутрь которых нельзя заходить вообще (дополнение к SafeDeleter.IsRedZonePath)
        private static readonly HashSet<string> NeverDescendFolderNames = new HashSet<string>(new string[]
        {
            "Local Storage",
            "Session Storage",
            "IndexedDB",
            "Cookies",
            "Network",
            "Extension State",
            "Local Extension Settings",
            "Sync Extension Settings",
            "DesktopProfile",
            "Credentials",
            "Protect",
            "Crypto",
            "SystemCertificates",
            "Vault",
            "tdata",
            ".ssh",
            ".gnupg"
        }, StringComparer.OrdinalIgnoreCase);

        public static List<CleanupTarget> Discover(List<string> userProfiles, List<CleanupItem> existingItems)
        {
            List<string> existingRoots = CollectExistingRoots(existingItems);
            List<CleanupTarget> found = new List<CleanupTarget>();
            if (userProfiles == null || userProfiles.Count == 0)
            {
                return found;
            }

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                if (string.IsNullOrEmpty(u)) continue;

                string local = Path.Combine(u, "AppData\\Local");
                string roaming = Path.Combine(u, "AppData\\Roaming");
                string localLow = Path.Combine(u, "AppData\\LocalLow");

                ScanAppDataRoot(local, MaxDepthAppData, existingRoots, seen, found);
                ScanAppDataRoot(roaming, MaxDepthAppData, existingRoots, seen, found);
                ScanAppDataRoot(localLow, MaxDepthLocalLow, existingRoots, seen, found);

                // MSIX / Store приложения: только LocalCache и TempState (никогда LocalState/Settings)
                ScanPackagesRoot(Path.Combine(local, "Packages"), existingRoots, seen, found);
            }

            return SafeDeleter.DeduplicateTargets(found);
        }

        /// <summary>
        /// Изолированная точка входа для юнит-тестов (сканирует переданные корни AppData).
        /// </summary>
        public static List<CleanupTarget> DiscoverInRoots(List<string> scanRoots, List<string> existingCoveredRoots)
        {
            List<string> normExisting = new List<string>();
            if (existingCoveredRoots != null)
            {
                for (int i = 0; i < existingCoveredRoots.Count; i++)
                {
                    string n = NormalizePath(existingCoveredRoots[i]);
                    if (!string.IsNullOrEmpty(n))
                    {
                        normExisting.Add(n);
                    }
                }
            }

            List<CleanupTarget> found = new List<CleanupTarget>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (scanRoots == null)
            {
                return found;
            }

            for (int i = 0; i < scanRoots.Count; i++)
            {
                ScanAppDataRoot(scanRoots[i], MaxDepthAppData, normExisting, seen, found);
            }
            return SafeDeleter.DeduplicateTargets(found);
        }

        private static List<string> CollectExistingRoots(List<CleanupItem> existingItems)
        {
            List<string> roots = new List<string>();
            if (existingItems == null)
            {
                return roots;
            }

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < existingItems.Count; i++)
            {
                CleanupItem item = existingItems[i];
                if (item == null || item.Targets == null) continue;
                for (int t = 0; t < item.Targets.Count; t++)
                {
                    CleanupTarget target = item.Targets[t];
                    if (target == null || string.IsNullOrEmpty(target.Path)) continue;
                    string norm = NormalizePath(target.Path);
                    if (!string.IsNullOrEmpty(norm) && seen.Add(norm))
                    {
                        roots.Add(norm);
                    }
                }
            }
            return roots;
        }

        private static void ScanAppDataRoot(
            string rootDir,
            int maxDepth,
            List<string> existingRoots,
            HashSet<string> seen,
            List<CleanupTarget> found)
        {
            if (string.IsNullOrEmpty(rootDir) || !NativeWin32.IsDirectorySafe(rootDir) || NativeWin32.HasReparsePointInPath(rootDir))
            {
                return;
            }

            int err;
            List<Win32FindEntry> topEntries = NativeWin32.EnumerateDirectory(rootDir, "*", out err);
            for (int i = 0; i < topEntries.Count; i++)
            {
                Win32FindEntry e = topEntries[i];
                if (!e.IsDirectory || e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                if (SkippedAppDataTopDirs.Contains(e.Name)) continue;
                if (NeverDescendFolderNames.Contains(e.Name)) continue;

                string appDir = Path.Combine(rootDir, e.Name);
                string redReason;
                if (SafeDeleter.IsRedZonePath(appDir, out redReason))
                {
                    continue;
                }

                // Microsoft\Windows системные каталоги (Explorer, WebCache, INetCache, Notifications) пропускаем целиком
                if (string.Equals(e.Name, "Microsoft", StringComparison.OrdinalIgnoreCase))
                {
                    ScanMicrosoftSubtree(appDir, maxDepth - 1, existingRoots, seen, found);
                    continue;
                }

                WalkAppSubtree(appDir, 1, maxDepth, existingRoots, seen, found);
            }
        }

        private static void ScanMicrosoftSubtree(
            string msDir,
            int remainingDepth,
            List<string> existingRoots,
            HashSet<string> seen,
            List<CleanupTarget> found)
        {
            if (remainingDepth <= 0 || !NativeWin32.IsDirectorySafe(msDir)) return;
            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(msDir, "*", out err);
            for (int i = 0; i < entries.Count; i++)
            {
                Win32FindEntry e = entries[i];
                if (!e.IsDirectory || e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                if (string.Equals(e.Name, "Windows", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Credentials", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Protect", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Crypto", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Vault", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "SystemCertificates", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "OneDrive", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Outlook", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string sub = Path.Combine(msDir, e.Name);
                string redReason;
                if (SafeDeleter.IsRedZonePath(sub, out redReason)) continue;
                WalkAppSubtree(sub, 1, remainingDepth, existingRoots, seen, found);
            }
        }

        private static void ScanPackagesRoot(
            string packagesDir,
            List<string> existingRoots,
            HashSet<string> seen,
            List<CleanupTarget> found)
        {
            if (string.IsNullOrEmpty(packagesDir) || !NativeWin32.IsDirectorySafe(packagesDir) || NativeWin32.HasReparsePointInPath(packagesDir))
            {
                return;
            }

            int err;
            List<Win32FindEntry> pkgs = NativeWin32.EnumerateDirectory(packagesDir, "*", out err);
            for (int i = 0; i < pkgs.Count; i++)
            {
                Win32FindEntry p = pkgs[i];
                if (!p.IsDirectory || p.IsReparsePoint || p.IsCloudPlaceholder) continue;

                string pkgDir = Path.Combine(packagesDir, p.Name);
                string localCache = Path.Combine(pkgDir, "LocalCache");
                if (NativeWin32.IsDirectorySafe(localCache) && !NativeWin32.IsReparsePointPath(localCache))
                {
                    string redReason;
                    if (!SafeDeleter.IsRedZonePath(localCache, out redReason))
                    {
                        WalkAppSubtree(localCache, 1, MaxDepthAppData, existingRoots, seen, found);
                    }
                }
            }
        }

        private static void WalkAppSubtree(
            string currentDir,
            int depth,
            int maxDepth,
            List<string> existingRoots,
            HashSet<string> seen,
            List<CleanupTarget> found)
        {
            if (depth > maxDepth)
            {
                return;
            }

            string normCurrent = NormalizePath(currentDir);
            if (IsCoveredByOrParentOfExisting(normCurrent, existingRoots, false))
            {
                // Текущая папка уже полностью покрыта существующей категорией (включая InspectOnly) — не спускаемся
                return;
            }

            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(currentDir, "*", out err);
            if (entries.Count == 0)
            {
                return;
            }

            // Проверяем наличие Chromium/Electron-маркеров среди соседей на этом уровне
            bool parentHasChromiumSiblings = false;
            for (int i = 0; i < entries.Count; i++)
            {
                if (ChromiumSiblingMarkers.Contains(entries[i].Name))
                {
                    parentHasChromiumSiblings = true;
                    break;
                }
            }

            for (int i = 0; i < entries.Count; i++)
            {
                Win32FindEntry e = entries[i];
                if (!e.IsDirectory || e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                if (NeverDescendFolderNames.Contains(e.Name)) continue;

                string childPath = Path.Combine(currentDir, e.Name);
                string redReason;
                if (SafeDeleter.IsRedZonePath(childPath, out redReason))
                {
                    continue;
                }

                // 1. Уровень A: однозначные движковые кэш-папки
                if (TierACacheFolderNames.Contains(e.Name))
                {
                    TryAddCandidate(childPath, existingRoots, seen, found);
                    continue;
                }

                // 2. Двухсегментные движковые кэши: Service Worker\{CacheStorage, ScriptCache}
                if (string.Equals(e.Name, "Service Worker", StringComparison.OrdinalIgnoreCase))
                {
                    TryAddSubIfExists(childPath, "CacheStorage", existingRoots, seen, found);
                    TryAddSubIfExists(childPath, "ScriptCache", existingRoots, seen, found);
                    continue;
                }

                // 3. Crashpad\{reports, completed}
                if (string.Equals(e.Name, "Crashpad", StringComparison.OrdinalIgnoreCase))
                {
                    TryAddSubIfExists(childPath, "reports", existingRoots, seen, found);
                    TryAddSubIfExists(childPath, "completed", existingRoots, seen, found);
                    continue;
                }

                // 4. QtWebEngine\Default\Cache
                if (string.Equals(e.Name, "QtWebEngine", StringComparison.OrdinalIgnoreCase))
                {
                    TryAddSubIfExists(childPath, "Default\\Cache", existingRoots, seen, found);
                    TryAddSubIfExists(childPath, "Default\\GPUCache", existingRoots, seen, found);
                    continue;
                }

                // 5. blob_storage — только внутри Chromium/Electron-профиля (есть соседние маркеры)
                if (string.Equals(e.Name, "blob_storage", StringComparison.OrdinalIgnoreCase))
                {
                    if (parentHasChromiumSiblings)
                    {
                        TryAddCandidate(childPath, existingRoots, seen, found);
                    }
                    continue;
                }

                // 6. Уровень B: общая папка Cache / Caches — только при подтверждении контекстом или структурой
                if (TierBGenericCacheNames.Contains(e.Name))
                {
                    string cacheDataSub = Path.Combine(childPath, "Cache_Data");
                    if (NativeWin32.IsDirectorySafe(cacheDataSub) && !NativeWin32.IsReparsePointPath(cacheDataSub))
                    {
                        TryAddCandidate(cacheDataSub, existingRoots, seen, found);
                        continue;
                    }

                    if (parentHasChromiumSiblings || HasChromiumCacheInternalMarkers(childPath))
                    {
                        TryAddCandidate(childPath, existingRoots, seen, found);
                    }
                    continue;
                }

                // 7. Продолжаем спуск (например, внутрь User Data, Default, Profile *, EBWebView, подпапок вендора)
                if (depth < maxDepth)
                {
                    WalkAppSubtree(childPath, depth + 1, maxDepth, existingRoots, seen, found);
                }
            }
        }

        private static bool HasChromiumCacheInternalMarkers(string cacheDir)
        {
            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(cacheDir, "*", out err);
            int limit = Math.Min(items.Count, 32);
            for (int i = 0; i < limit; i++)
            {
                if (ChromiumCacheInternalMarkers.Contains(items[i].Name))
                {
                    return true;
                }
            }
            return false;
        }

        private static void TryAddSubIfExists(
            string parentDir,
            string relSub,
            List<string> existingRoots,
            HashSet<string> seen,
            List<CleanupTarget> found)
        {
            string sub = Path.Combine(parentDir, relSub);
            if (!NativeWin32.IsDirectorySafe(sub) || NativeWin32.HasReparsePointInPath(sub))
            {
                return;
            }
            TryAddCandidate(sub, existingRoots, seen, found);
        }

        private static void TryAddCandidate(
            string candidatePath,
            List<string> existingRoots,
            HashSet<string> seen,
            List<CleanupTarget> found)
        {
            string norm = NormalizePath(candidatePath);
            if (string.IsNullOrEmpty(norm)) return;

            string redReason;
            if (SafeDeleter.IsRedZonePath(norm, out redReason))
            {
                return;
            }
            if (NativeWin32.HasReparsePointInPath(norm))
            {
                return;
            }
            if (IsCoveredByOrParentOfExisting(norm, existingRoots, true))
            {
                return;
            }
            if (!seen.Add(norm))
            {
                return;
            }

            CleanupTarget t = new CleanupTarget();
            t.Path = norm;
            t.SearchPattern = "*";
            t.Recursive = true;
            t.IsFile = false;
            t.DeleteRootFolder = false;
            found.Add(t);
        }

        private static bool IsCoveredByOrParentOfExisting(string normPath, List<string> existingRoots, bool rejectIfAncestor)
        {
            if (existingRoots == null || existingRoots.Count == 0 || string.IsNullOrEmpty(normPath))
            {
                return false;
            }

            for (int i = 0; i < existingRoots.Count; i++)
            {
                string ex = existingRoots[i];
                if (string.Equals(normPath, ex, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (normPath.StartsWith(ex + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (rejectIfAncestor && ex.StartsWith(normPath + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static string NormalizePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try
            {
                return Path.GetFullPath(FormatHelper.StripLongPath(path)).TrimEnd('\\');
            }
            catch
            {
                return path.TrimEnd('\\');
            }
        }
    }
}
