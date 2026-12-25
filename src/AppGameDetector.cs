using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public static class AppGameDetector
    {
        private const int MaxMeasureDepth = 12;
        private const int MaxMeasureItems = 40000;
        private const int MaxInspectDepth = 32;
        private const int MaxInspectItems = 100000;
        private const int MaxDeleteDepth = 128;
        private const long LargePakThresholdBytes = 100L * 1024L * 1024L;

        private static readonly string[] ProtectedDriveRoots = new string[]
        {
            "windows",
            "programdata",
            "system volume information",
            "$recycle.bin",
            "boot",
            "recovery",
            "program files",
            "program files (x86)"
        };

        private static readonly string[] ProtectedUserSubfolders = new string[]
        {
            "appdata",
            "desktop",
            "documents",
            "downloads",
            "pictures",
            "music",
            "videos",
            "saved games",
            "contacts",
            "favorites",
            "links",
            "searches"
        };

        private static readonly string[] CloudFolderNames = new string[]
        {
            "onedrive",
            "dropbox",
            "google drive",
            "yandexdisk",
            "яндекс.диск",
            "iclouddrive",
            "mega",
            "nextcloud",
            "pcloud",
            "creative cloud files"
        };

        private static readonly string[] ContainerFolderNames = new string[]
        {
            "games",
            "игры",
            "portable",
            "programs",
            "soft",
            "repacks",
            "gog games",
            "xboxgames"
        };

        private static readonly string[] IgnoredExePrefixes = new string[]
        {
            "unins",
            "uninstall",
            "uninst",
            "setup",
            "install",
            "vcredist",
            "dxsetup",
            "directx",
            "crashreporter",
            "crashpad",
            "crashhandler",
            "unitycrashhandler",
            "ue4prereq",
            "vc_redist",
            "redist",
            "updater",
            "update"
        };

        private static readonly string[] SubExeDirNames = new string[]
        {
            "bin",
            "x64",
            "x86",
            "binaries",
            "game",
            "app"
        };

        private static readonly Regex SteamPathRegex = new Regex(
            "\"path\"\\s+\"([^\"]+)\"",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex AcfPairRegex = new Regex(
            "\"([^\"]+)\"\\s+\"([^\"]*)\"",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex JsonStringRegex = new Regex(
            "\"([^\"]+)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        private static readonly Regex JsonNumberRegex = new Regex(
            "\"([^\"]+)\"\\s*:\\s*(\\d+)",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);

        // =====================================================================
        // 1. Основное обнаружение (Реестр + Лаунчеры + Автономные + Ярлыки)
        // =====================================================================
        public static List<DetectedAppEntry> DetectAll(string driveRoot, CancellationToken ct, Action<string> progress)
        {
            string normDrive = FormatHelper.NormalizeDriveRoot(driveRoot);
            List<DetectedAppEntry> raw = new List<DetectedAppEntry>();

            ReportProgress(progress, "Чтение списка программ из реестра Windows...");
            CollectFromRegistry(raw, ct);
            if (ct.IsCancellationRequested) return FinalizeEntries(raw, ct);

            ReportProgress(progress, "Поиск игр Steam, Epic Games, GOG и Xbox...");
            CollectFromSteam(normDrive, raw, ct);
            CollectFromEpic(raw, ct);
            CollectFromGog(normDrive, raw, ct);
            CollectFromXbox(normDrive, raw, ct);
            if (ct.IsCancellationRequested) return FinalizeEntries(raw, ct);

            ReportProgress(progress, "Поиск автономных игр и портативных программ на " + normDrive + "...");
            CollectStandaloneApps(normDrive, raw, ct);
            if (ct.IsCancellationRequested) return FinalizeEntries(raw, ct);

            ReportProgress(progress, "Анализ ярлыков Рабочего стола и меню Пуск...");
            List<ShortcutRef> shortcuts = CollectAllShortcuts(ct);
            CollectFromShortcuts(shortcuts, raw, ct);

            ReportProgress(progress, "Дедупликация и подсчёт размеров...");
            List<DetectedAppEntry> merged = DeduplicateAndMerge(raw);
            AttachShortcuts(merged, shortcuts);

            // Подсчёт реального размера для записей с известным InstallPath и нулевым размером
            for (int i = 0; i < merged.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                DetectedAppEntry entry = merged[i];
                if (entry.SizeBytes <= 0 && !string.IsNullOrEmpty(entry.InstallPath) && IsSafeToMeasureDir(entry.InstallPath))
                {
                    long bytes;
                    long files;
                    MeasureDirectoryFast(entry.InstallPath, ct, out bytes, out files);
                    if (bytes > 0)
                    {
                        entry.SizeBytes = bytes;
                        entry.FileCount = files;
                        entry.SizeMeasuredFromDisk = true;
                    }
                }
            }

            return FinalizeEntries(merged, ct);
        }

        private static List<DetectedAppEntry> FinalizeEntries(List<DetectedAppEntry> entries, CancellationToken ct)
        {
            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                DetectedAppEntry entry = entries[i];
                if (string.IsNullOrEmpty(entry.InstallPath))
                {
                    entry.CanSafeRemoveFolder = false;
                    entry.SafeRemoveBlockReason = "Папка установки не указана.";
                }
                else
                {
                    string reason;
                    entry.CanSafeRemoveFolder = CanSafeRemoveFolder(entry.InstallPath, out reason);
                    entry.SafeRemoveBlockReason = reason ?? "";
                }
            }

            entries.Sort(delegate(DetectedAppEntry a, DetectedAppEntry b)
            {
                int cmp = b.SizeBytes.CompareTo(a.SizeBytes);
                if (cmp != 0) return cmp;
                return string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
            });
            return entries;
        }

        private static void ReportProgress(Action<string> progress, string text)
        {
            if (progress != null)
            {
                try { progress(text); } catch { }
            }
        }

        // =====================================================================
        // Источник 1: Реестр Uninstall
        // =====================================================================
        private static void CollectFromRegistry(List<DetectedAppEntry> raw, CancellationToken ct)
        {
            List<InstalledProgramEntry> progs = SystemInspectors.CollectInstalledPrograms(0);
            if (progs == null) return;

            for (int i = 0; i < progs.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                InstalledProgramEntry p = progs[i];
                if (p == null || string.IsNullOrEmpty(p.DisplayName)) continue;

                DetectedAppEntry entry = new DetectedAppEntry();
                entry.Name = p.DisplayName.Trim();
                entry.Kind = AppKind.Program;
                entry.Source = AppDetectionSource.Registry;
                entry.LauncherName = "Реестр";
                entry.InstallPath = NormalizeExistingDir(p.InstallLocation);
                entry.SizeBytes = p.EstimatedSizeBytes > 0 ? p.EstimatedSizeBytes : 0L;
                entry.RegistryUninstallString = p.UninstallString ?? "";
                entry.RegistryQuietUninstallString = p.QuietUninstallString ?? "";
                entry.IsQuietOnly = ProgramUninstaller.IsQuietOnly(p);
                entry.IsMsi = p.IsMsi;
                entry.Publisher = p.Publisher ?? "";
                entry.Version = p.DisplayVersion ?? "";
                entry.InstallDate = p.InstallDateDisplay ?? "";
                entry.HasMultipleVersions = p.HasMultipleVersions;
                entry.FamilyKey = p.FamilyKey ?? "";
                entry.ConfidenceReason = "Реестр";

                if (!string.IsNullOrEmpty(entry.InstallPath) && IsSafeToMeasureDir(entry.InstallPath))
                {
                    string localUninst = FindLocalUninstaller(entry.InstallPath);
                    if (!string.IsNullOrEmpty(localUninst))
                    {
                        entry.LocalUninstallerPath = localUninst;
                    }

                    AppKind classified;
                    string mainExe;
                    string dummyUninst;
                    string reason;
                    if (ClassifyDirectory(entry.InstallPath, IsInsideGameContainerPath(entry.InstallPath), false, out classified, out mainExe, out dummyUninst, out reason))
                    {
                        if (classified == AppKind.Game)
                        {
                            entry.Kind = AppKind.Game;
                            entry.ConfidenceReason = reason;
                        }
                        if (!string.IsNullOrEmpty(mainExe))
                        {
                            entry.MainExecutable = mainExe;
                        }
                        if (string.IsNullOrEmpty(entry.LocalUninstallerPath) && !string.IsNullOrEmpty(dummyUninst))
                        {
                            entry.LocalUninstallerPath = dummyUninst;
                        }
                    }
                }

                raw.Add(entry);
            }
        }

        // =====================================================================
        // Источник 2: Лаунчеры (Steam, Epic, GOG, Xbox)
        // =====================================================================
        private static void CollectFromSteam(string driveRoot, List<DetectedAppEntry> raw, CancellationToken ct)
        {
            HashSet<string> steamRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            TryAddSteamRootFromRegistry(Registry.CurrentUser, @"Software\Valve\Steam", "SteamPath", steamRoots);
            TryAddSteamRootFromRegistry(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath", steamRoots);
            TryAddSteamRootFromRegistry(Registry.LocalMachine, @"SOFTWARE\Valve\Steam", "InstallPath", steamRoots);

            string pf86Steam = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Steam");
            if (NativeWin32.IsDirectorySafe(pf86Steam)) steamRoots.Add(NormalizePathKey(pf86Steam));

            string driveSteamLib = Path.Combine(driveRoot, "SteamLibrary");
            if (NativeWin32.IsDirectorySafe(driveSteamLib)) steamRoots.Add(NormalizePathKey(driveSteamLib));

            HashSet<string> libraryPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string sr in steamRoots)
            {
                if (ct.IsCancellationRequested) break;
                libraryPaths.Add(sr);

                string vdf = Path.Combine(sr, @"steamapps\libraryfolders.vdf");
                if (File.Exists(vdf))
                {
                    try
                    {
                        string content = File.ReadAllText(vdf, Encoding.UTF8);
                        List<string> parsed = ParseSteamLibraryFoldersVdf(content);
                        for (int i = 0; i < parsed.Count; i++)
                        {
                            if (NativeWin32.IsDirectorySafe(parsed[i]))
                            {
                                libraryPaths.Add(NormalizePathKey(parsed[i]));
                            }
                        }
                    }
                    catch { }
                }
            }

            foreach (string lib in libraryPaths)
            {
                if (ct.IsCancellationRequested) break;
                string steamapps = Path.Combine(lib, "steamapps");
                if (!NativeWin32.IsDirectorySafe(steamapps)) continue;

                string commonDir = Path.Combine(steamapps, "common");
                HashSet<string> manifestedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                int err;
                List<Win32FindEntry> acfFiles = NativeWin32.EnumerateDirectory(steamapps, "appmanifest_*.acf", out err);
                for (int i = 0; i < acfFiles.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    Win32FindEntry f = acfFiles[i];
                    if (f.IsDirectory) continue;

                    string acfPath = Path.Combine(steamapps, f.Name);
                    try
                    {
                        string content = File.ReadAllText(acfPath, Encoding.UTF8);
                        string appId;
                        string name;
                        string installDir;
                        long sizeOnDisk;
                        if (!ParseSteamAppManifestAcf(content, out appId, out name, out installDir, out sizeOnDisk))
                        {
                            continue;
                        }
                        if (string.IsNullOrEmpty(installDir)) continue;

                        string gameDir = Path.Combine(commonDir, installDir);
                        if (!NativeWin32.IsDirectorySafe(gameDir)) continue;
                        manifestedDirs.Add(NormalizePathKey(gameDir));

                        DetectedAppEntry entry = new DetectedAppEntry();
                        entry.Name = string.IsNullOrEmpty(name) ? installDir : name;
                        entry.Kind = AppKind.Game;
                        entry.Source = AppDetectionSource.Launcher;
                        entry.LauncherName = "Steam";
                        entry.InstallPath = gameDir;
                        entry.SizeBytes = sizeOnDisk > 0 ? sizeOnDisk : 0L;
                        entry.LocalUninstallerPath = FindLocalUninstaller(gameDir);
                        entry.ConfidenceReason = "Steam";
                        raw.Add(entry);
                    }
                    catch { }
                }

                // Непокрытые .acf подпапки в steamapps\common\*
                if (NativeWin32.IsDirectorySafe(commonDir))
                {
                    List<Win32FindEntry> commonSubs = NativeWin32.EnumerateDirectory(commonDir, "*", out err);
                    for (int i = 0; i < commonSubs.Count; i++)
                    {
                        if (ct.IsCancellationRequested) break;
                        Win32FindEntry sub = commonSubs[i];
                        if (!sub.IsDirectory || sub.IsReparsePoint) continue;

                        string subPath = Path.Combine(commonDir, sub.Name);
                        if (manifestedDirs.Contains(NormalizePathKey(subPath))) continue;
                        if (string.Equals(sub.Name, "Steamworks Shared", StringComparison.OrdinalIgnoreCase)) continue;

                        DetectedAppEntry entry = new DetectedAppEntry();
                        entry.Name = sub.Name;
                        entry.Kind = AppKind.Game;
                        entry.Source = AppDetectionSource.Launcher;
                        entry.LauncherName = "Steam";
                        entry.InstallPath = subPath;
                        entry.LocalUninstallerPath = FindLocalUninstaller(subPath);
                        entry.ConfidenceReason = "Steam (без манифеста)";
                        raw.Add(entry);
                    }
                }
            }
        }

        private static void TryAddSteamRootFromRegistry(RegistryKey root, string subKey, string valueName, HashSet<string> target)
        {
            try
            {
                using (RegistryKey key = root.OpenSubKey(subKey))
                {
                    if (key == null) return;
                    object val = key.GetValue(valueName);
                    if (val == null) return;
                    string s = val.ToString().Trim().Trim('"').Replace('/', '\\');
                    if (NativeWin32.IsDirectorySafe(s))
                    {
                        target.Add(NormalizePathKey(s));
                    }
                }
            }
            catch { }
        }

        private static void CollectFromEpic(List<DetectedAppEntry> raw, CancellationToken ct)
        {
            string progData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrEmpty(progData)) return;
            string manifestsDir = Path.Combine(progData, @"Epic\EpicGamesLauncher\Data\Manifests");
            if (!NativeWin32.IsDirectorySafe(manifestsDir)) return;

            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(manifestsDir, "*.item", out err);
            for (int i = 0; i < items.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                Win32FindEntry f = items[i];
                if (f.IsDirectory) continue;

                try
                {
                    string content = File.ReadAllText(Path.Combine(manifestsDir, f.Name), Encoding.UTF8);
                    string displayName;
                    string installLoc;
                    long installSize;
                    string launchExe;
                    if (!ParseEpicManifestJson(content, out displayName, out installLoc, out installSize, out launchExe))
                    {
                        continue;
                    }
                    if (string.IsNullOrEmpty(installLoc) || !NativeWin32.IsDirectorySafe(installLoc)) continue;

                    DetectedAppEntry entry = new DetectedAppEntry();
                    entry.Name = string.IsNullOrEmpty(displayName) ? Path.GetFileName(installLoc.TrimEnd('\\')) : displayName;
                    entry.Kind = AppKind.Game;
                    entry.Source = AppDetectionSource.Launcher;
                    entry.LauncherName = "Epic";
                    entry.InstallPath = installLoc;
                    entry.SizeBytes = installSize > 0 ? installSize : 0L;
                    entry.MainExecutable = !string.IsNullOrEmpty(launchExe) ? Path.Combine(installLoc, launchExe.Replace('/', '\\')) : "";
                    entry.LocalUninstallerPath = FindLocalUninstaller(installLoc);
                    entry.ConfidenceReason = "Epic";
                    raw.Add(entry);
                }
                catch { }
            }
        }

        private static void CollectFromGog(string driveRoot, List<DetectedAppEntry> raw, CancellationToken ct)
        {
            try
            {
                using (RegistryKey gogKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\GOG.com\Games"))
                {
                    if (gogKey != null)
                    {
                        string[] subNames = gogKey.GetSubKeyNames();
                        for (int i = 0; i < subNames.Length; i++)
                        {
                            if (ct.IsCancellationRequested) break;
                            try
                            {
                                using (RegistryKey gk = gogKey.OpenSubKey(subNames[i]))
                                {
                                    if (gk == null) continue;
                                    string pathVal = Convert.ToString(gk.GetValue("path") ?? "").Trim().Trim('"');
                                    if (string.IsNullOrEmpty(pathVal) || !NativeWin32.IsDirectorySafe(pathVal)) continue;

                                    string gameName = Convert.ToString(gk.GetValue("gameName") ?? "").Trim();
                                    string exeVal = Convert.ToString(gk.GetValue("exe") ?? "").Trim().Trim('"');

                                    DetectedAppEntry entry = new DetectedAppEntry();
                                    entry.Name = string.IsNullOrEmpty(gameName) ? Path.GetFileName(pathVal.TrimEnd('\\')) : gameName;
                                    entry.Kind = AppKind.Game;
                                    entry.Source = AppDetectionSource.Launcher;
                                    entry.LauncherName = "GOG";
                                    entry.InstallPath = pathVal;
                                    entry.MainExecutable = exeVal;
                                    entry.LocalUninstallerPath = FindLocalUninstaller(pathVal);
                                    entry.ConfidenceReason = "GOG";
                                    raw.Add(entry);
                                }
                            }
                            catch { }
                        }
                    }
                }
            }
            catch { }

            string gogFolder = Path.Combine(driveRoot, "GOG Games");
            ScanLauncherFolderChildren(gogFolder, "GOG", raw, ct);
        }

        private static void CollectFromXbox(string driveRoot, List<DetectedAppEntry> raw, CancellationToken ct)
        {
            string xboxFolder = Path.Combine(driveRoot, "XboxGames");
            ScanLauncherFolderChildren(xboxFolder, "Xbox", raw, ct);
        }

        private static void ScanLauncherFolderChildren(string containerDir, string launcherName, List<DetectedAppEntry> raw, CancellationToken ct)
        {
            if (!NativeWin32.IsDirectorySafe(containerDir) || NativeWin32.IsReparsePointPath(containerDir)) return;
            int err;
            List<Win32FindEntry> subs = NativeWin32.EnumerateDirectory(containerDir, "*", out err);
            for (int i = 0; i < subs.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                Win32FindEntry sub = subs[i];
                if (!sub.IsDirectory || sub.IsReparsePoint) continue;

                string subPath = Path.Combine(containerDir, sub.Name);
                DetectedAppEntry entry = new DetectedAppEntry();
                entry.Name = sub.Name;
                entry.Kind = AppKind.Game;
                entry.Source = AppDetectionSource.Launcher;
                entry.LauncherName = launcherName;
                entry.InstallPath = subPath;
                entry.LocalUninstallerPath = FindLocalUninstaller(subPath);
                entry.ConfidenceReason = launcherName;
                raw.Add(entry);
            }
        }

        // =====================================================================
        // Источник 3: Автономные игры и портативные программы
        // =====================================================================
        private static void CollectStandaloneApps(string driveRoot, List<DetectedAppEntry> raw, CancellationToken ct)
        {
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) ?? "";

            List<string> gameContainers = new List<string>();
            gameContainers.Add(Path.Combine(driveRoot, "Games"));
            gameContainers.Add(Path.Combine(driveRoot, "Игры"));
            gameContainers.Add(Path.Combine(driveRoot, "Repacks"));
            gameContainers.Add(Path.Combine(driveRoot, "GOG Games"));
            gameContainers.Add(Path.Combine(driveRoot, "XboxGames"));
            if (!string.IsNullOrEmpty(userProfile))
            {
                gameContainers.Add(Path.Combine(userProfile, "Games"));
            }

            List<string> programContainers = new List<string>();
            programContainers.Add(Path.Combine(driveRoot, "Portable"));
            programContainers.Add(Path.Combine(driveRoot, "Programs"));
            programContainers.Add(Path.Combine(driveRoot, "Soft"));
            programContainers.Add(Path.Combine(driveRoot, "Program Files"));
            programContainers.Add(Path.Combine(driveRoot, "Program Files (x86)"));
            if (!string.IsNullOrEmpty(userProfile))
            {
                programContainers.Add(Path.Combine(userProfile, @"AppData\Local\Programs"));
            }

            HashSet<string> visitedContainers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < gameContainers.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                ScanContainer(gameContainers[i], true, visitedContainers, raw, ct);
            }

            for (int i = 0; i < programContainers.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                ScanContainer(programContainers[i], false, visitedContainers, raw, ct);
            }
        }

        private static void ScanContainer(
            string containerPath,
            bool isGameContainer,
            HashSet<string> visited,
            List<DetectedAppEntry> raw,
            CancellationToken ct)
        {
            if (string.IsNullOrEmpty(containerPath)) return;
            if (!NativeWin32.IsDirectorySafe(containerPath) || NativeWin32.IsReparsePointPath(containerPath)) return;

            string key = NormalizePathKey(containerPath);
            if (!visited.Add(key)) return;

            int err;
            List<Win32FindEntry> children = NativeWin32.EnumerateDirectory(containerPath, "*", out err);
            for (int i = 0; i < children.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                Win32FindEntry ch = children[i];
                if (!ch.IsDirectory || ch.IsReparsePoint || ch.IsCloudPlaceholder) continue;
                if (IsIgnoredSystemSubdirName(ch.Name)) continue;

                string childPath = Path.Combine(containerPath, ch.Name);
                AppKind kind;
                string mainExe;
                string localUninst;
                string reason;

                if (ClassifyDirectory(childPath, isGameContainer, false, out kind, out mainExe, out localUninst, out reason))
                {
                    raw.Add(BuildStandaloneEntry(ch.Name, childPath, kind, mainExe, localUninst, reason));
                    continue;
                }

                // 2-й уровень (папка издателя, напр. D:\Games\Rockstar Games\GTA V):
                // если на 1-м уровне нет .exe, но есть 1..10 подпапок
                int subErr;
                List<Win32FindEntry> level2 = NativeWin32.EnumerateDirectory(childPath, "*", out subErr);
                bool hasRootExe = false;
                List<Win32FindEntry> subDirs = new List<Win32FindEntry>();
                for (int j = 0; j < level2.Count; j++)
                {
                    Win32FindEntry e2 = level2[j];
                    if (e2.IsReparsePoint || e2.IsCloudPlaceholder) continue;
                    if (e2.IsDirectory) subDirs.Add(e2);
                    else if (e2.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) hasRootExe = true;
                }

                if (!hasRootExe && subDirs.Count >= 1 && subDirs.Count <= 10)
                {
                    for (int j = 0; j < subDirs.Count; j++)
                    {
                        if (ct.IsCancellationRequested) break;
                        string nestedPath = Path.Combine(childPath, subDirs[j].Name);
                        if (ClassifyDirectory(nestedPath, isGameContainer, false, out kind, out mainExe, out localUninst, out reason))
                        {
                            raw.Add(BuildStandaloneEntry(subDirs[j].Name, nestedPath, kind, mainExe, localUninst, reason));
                        }
                    }
                }
            }
        }

        private static DetectedAppEntry BuildStandaloneEntry(
            string name,
            string dirPath,
            AppKind kind,
            string mainExe,
            string localUninst,
            string reason)
        {
            DetectedAppEntry entry = new DetectedAppEntry();
            entry.Name = name;
            entry.Kind = kind;
            entry.Source = AppDetectionSource.Standalone;
            entry.LauncherName = "Standalone";
            entry.InstallPath = dirPath;
            entry.MainExecutable = mainExe ?? "";
            entry.LocalUninstallerPath = localUninst ?? "";
            entry.ConfidenceReason = reason ?? "Standalone";
            return entry;
        }

        private static bool IsIgnoredSystemSubdirName(string name)
        {
            if (string.IsNullOrEmpty(name)) return true;
            return string.Equals(name, "Common Files", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "WindowsApps", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "Windows Defender", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "Windows NT", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "WindowsPowerShell", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "Reference Assemblies", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "Uninstall Information", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "ModifiableWindowsApps", StringComparison.OrdinalIgnoreCase);
        }

        // =====================================================================
        // Ярлыки (.lnk) — Рабочий стол и Меню Пуск
        // =====================================================================
        private sealed class ShortcutRef
        {
            public string LnkPath;
            public string TargetExe;
            public string TargetNorm;
        }

        private static List<ShortcutRef> CollectAllShortcuts(CancellationToken ct)
        {
            List<ShortcutRef> list = new List<ShortcutRef>();
            string[] roots = new string[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms)
            };

            HashSet<string> seenLnk = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < roots.Length; i++)
            {
                if (ct.IsCancellationRequested) break;
                if (string.IsNullOrEmpty(roots[i]) || !NativeWin32.IsDirectorySafe(roots[i])) continue;
                WalkShortcuts(roots[i], 0, seenLnk, list, ct);
            }
            return list;
        }

        private static void WalkShortcuts(string dir, int depth, HashSet<string> seenLnk, List<ShortcutRef> list, CancellationToken ct)
        {
            if (depth > 3 || ct.IsCancellationRequested) return;
            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(dir, "*", out err);
            for (int i = 0; i < items.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                Win32FindEntry item = items[i];
                if (item.IsReparsePoint || item.IsCloudPlaceholder) continue;

                string full = Path.Combine(dir, item.Name);
                if (item.IsDirectory)
                {
                    WalkShortcuts(full, depth + 1, seenLnk, list, ct);
                }
                else if (item.Name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    if (!seenLnk.Add(full)) continue;
                    string target = ResolveShortcutTarget(full);
                    if (string.IsNullOrEmpty(target)) continue;
                    if (!target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!NativeWin32.ExistsSafe(target)) continue;

                    ShortcutRef sr = new ShortcutRef();
                    sr.LnkPath = full;
                    sr.TargetExe = target;
                    sr.TargetNorm = NormalizePathKey(target);
                    list.Add(sr);
                }
            }
        }

        private static void CollectFromShortcuts(List<ShortcutRef> shortcuts, List<DetectedAppEntry> raw, CancellationToken ct)
        {
            HashSet<string> probedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < shortcuts.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                ShortcutRef sr = shortcuts[i];
                string appDir = LiftAppRootFromExe(sr.TargetExe);
                if (string.IsNullOrEmpty(appDir)) continue;
                if (!IsSafeToMeasureDir(appDir)) continue;
                if (IsUnderDownloadsOrTemp(appDir)) continue;
                if (!probedDirs.Add(NormalizePathKey(appDir))) continue;

                AppKind kind;
                string mainExe;
                string localUninst;
                string reason;
                if (ClassifyDirectory(appDir, IsInsideGameContainerPath(appDir), true, out kind, out mainExe, out localUninst, out reason))
                {
                    string folderName = Path.GetFileName(appDir.TrimEnd('\\'));
                    if (string.IsNullOrEmpty(folderName)) continue;
                    DetectedAppEntry entry = BuildStandaloneEntry(folderName, appDir, kind, mainExe, localUninst, reason);
                    raw.Add(entry);
                }
            }
        }

        private static string LiftAppRootFromExe(string exePath)
        {
            try
            {
                string dir = Path.GetDirectoryName(exePath);
                if (string.IsNullOrEmpty(dir)) return "";
                for (int step = 0; step < 3; step++)
                {
                    string name = Path.GetFileName(dir.TrimEnd('\\')) ?? "";
                    if (string.Equals(name, "win64", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "win32", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "binaries", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "bin", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "x64", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "x86", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(name, "game", StringComparison.OrdinalIgnoreCase))
                    {
                        string parent = Path.GetDirectoryName(dir);
                        if (string.IsNullOrEmpty(parent) || parent.Length <= 3) break;
                        dir = parent;
                    }
                    else
                    {
                        break;
                    }
                }
                return dir;
            }
            catch
            {
                return "";
            }
        }

        private static bool IsUnderDownloadsOrTemp(string dirPath)
        {
            string lower = dirPath.Replace('/', '\\').ToLowerInvariant();
            return lower.IndexOf("\\downloads\\", StringComparison.Ordinal) >= 0 ||
                   lower.EndsWith("\\downloads", StringComparison.Ordinal) ||
                   lower.IndexOf("\\appdata\\local\\temp\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\windows\\", StringComparison.Ordinal) >= 0;
        }

        private static void AttachShortcuts(List<DetectedAppEntry> entries, List<ShortcutRef> shortcuts)
        {
            if (shortcuts == null || shortcuts.Count == 0) return;

            for (int i = 0; i < entries.Count; i++)
            {
                DetectedAppEntry entry = entries[i];
                if (string.IsNullOrEmpty(entry.InstallPath)) continue;
                string prefix = NormalizePathKey(entry.InstallPath) + "\\";

                for (int j = 0; j < shortcuts.Count; j++)
                {
                    if (shortcuts[j].TargetNorm.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    {
                        AddUniqueString(entry.RelatedShortcuts, shortcuts[j].LnkPath);
                    }
                }
            }
        }

        public static string ResolveShortcutTarget(string lnkPath)
        {
            if (string.IsNullOrEmpty(lnkPath) || !File.Exists(lnkPath)) return "";

            object shell = null;
            object shortcut = null;
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return "";
                shell = Activator.CreateInstance(shellType);
                if (shell == null) return "";

                shortcut = shellType.InvokeMember(
                    "CreateShortcut",
                    BindingFlags.InvokeMethod,
                    null,
                    shell,
                    new object[] { lnkPath });
                if (shortcut == null) return "";

                object targetObj = shortcut.GetType().InvokeMember(
                    "TargetPath",
                    BindingFlags.GetProperty,
                    null,
                    shortcut,
                    null);
                string target = targetObj != null ? targetObj.ToString().Trim() : "";
                return target;
            }
            catch
            {
                return "";
            }
            finally
            {
                if (shortcut != null)
                {
                    try { Marshal.FinalReleaseComObject(shortcut); } catch { }
                }
                if (shell != null)
                {
                    try { Marshal.FinalReleaseComObject(shell); } catch { }
                }
            }
        }

        // =====================================================================
        // 2. Чистые тестируемые парсеры и эвристики классификации
        // =====================================================================
        public static List<string> ParseSteamLibraryFoldersVdf(string content)
        {
            List<string> result = new List<string>();
            if (string.IsNullOrEmpty(content)) return result;

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            MatchCollection matches = SteamPathRegex.Matches(content);
            for (int i = 0; i < matches.Count; i++)
            {
                string raw = matches[i].Groups[1].Value;
                if (string.IsNullOrEmpty(raw)) continue;
                string unescaped = raw.Replace("\\\\", "\\").Replace('/', '\\').Trim();
                if (!string.IsNullOrEmpty(unescaped) && seen.Add(unescaped))
                {
                    result.Add(unescaped);
                }
            }
            return result;
        }

        public static bool ParseSteamAppManifestAcf(
            string content,
            out string appId,
            out string name,
            out string installDir,
            out long sizeOnDisk)
        {
            appId = "";
            name = "";
            installDir = "";
            sizeOnDisk = 0;
            if (string.IsNullOrEmpty(content)) return false;

            MatchCollection matches = AcfPairRegex.Matches(content);
            for (int i = 0; i < matches.Count; i++)
            {
                string key = matches[i].Groups[1].Value;
                string val = matches[i].Groups[2].Value;
                if (string.Equals(key, "appid", StringComparison.OrdinalIgnoreCase))
                {
                    appId = val;
                }
                else if (string.Equals(key, "name", StringComparison.OrdinalIgnoreCase))
                {
                    name = val;
                }
                else if (string.Equals(key, "installdir", StringComparison.OrdinalIgnoreCase))
                {
                    installDir = val;
                }
                else if (string.Equals(key, "SizeOnDisk", StringComparison.OrdinalIgnoreCase))
                {
                    long parsed;
                    if (long.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed) && parsed > 0)
                    {
                        sizeOnDisk = parsed;
                    }
                }
            }

            return !string.IsNullOrEmpty(appId) && (!string.IsNullOrEmpty(name) || !string.IsNullOrEmpty(installDir));
        }

        public static bool ParseEpicManifestJson(
            string content,
            out string displayName,
            out string installLocation,
            out long installSize,
            out string launchExe)
        {
            displayName = "";
            installLocation = "";
            installSize = 0;
            launchExe = "";
            if (string.IsNullOrEmpty(content)) return false;

            MatchCollection strMatches = JsonStringRegex.Matches(content);
            for (int i = 0; i < strMatches.Count; i++)
            {
                string key = strMatches[i].Groups[1].Value;
                string val = UnescapeJsonString(strMatches[i].Groups[2].Value);
                if (string.Equals(key, "DisplayName", StringComparison.OrdinalIgnoreCase))
                {
                    displayName = val;
                }
                else if (string.Equals(key, "InstallLocation", StringComparison.OrdinalIgnoreCase))
                {
                    installLocation = val.Replace('/', '\\');
                }
                else if (string.Equals(key, "LaunchExecutable", StringComparison.OrdinalIgnoreCase))
                {
                    launchExe = val;
                }
            }

            MatchCollection numMatches = JsonNumberRegex.Matches(content);
            for (int i = 0; i < numMatches.Count; i++)
            {
                string key = numMatches[i].Groups[1].Value;
                if (string.Equals(key, "InstallSize", StringComparison.OrdinalIgnoreCase))
                {
                    long parsed;
                    if (long.TryParse(numMatches[i].Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed) && parsed > 0)
                    {
                        installSize = parsed;
                    }
                }
            }

            return !string.IsNullOrEmpty(displayName) && !string.IsNullOrEmpty(installLocation);
        }

        private static string UnescapeJsonString(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\\\", "\\").Replace("\\/", "/").Replace("\\\"", "\"");
        }

        public static bool ClassifyDirectory(
            string dirPath,
            bool isGameContainer,
            bool hasShortcutRef,
            out AppKind kind,
            out string mainExe,
            out string localUninstaller,
            out string reason)
        {
            kind = AppKind.Portable;
            mainExe = "";
            localUninstaller = "";
            reason = "";

            if (string.IsNullOrEmpty(dirPath) || !NativeWin32.IsDirectorySafe(dirPath)) return false;
            if (NativeWin32.IsReparsePointPath(dirPath)) return false;

            int err;
            List<Win32FindEntry> rootEntries = NativeWin32.EnumerateDirectory(dirPath, "*", out err);
            if (rootEntries.Count == 0) return false;

            bool hasUnityPlayer = false;
            bool hasGameAssembly = false;
            bool hasUnityDataDir = false;
            bool hasUnrealEngineDir = false;
            bool hasUnrealDll = false;
            bool hasLargePak = false;
            bool hasSteamApi = false;
            bool hasEpicSdk = false;
            bool hasGameEngineDll = false;
            bool hasSupportFiles = false;
            string bestExe = "";
            long bestExeSize = -1;
            string foundUninst = "";

            for (int i = 0; i < rootEntries.Count; i++)
            {
                Win32FindEntry e = rootEntries[i];
                if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                string lower = e.Name.ToLowerInvariant();
                string full = Path.Combine(dirPath, e.Name);

                if (e.IsDirectory)
                {
                    if (lower.EndsWith("_data", StringComparison.Ordinal))
                    {
                        hasUnityDataDir = true;
                    }
                    else if (lower == "engine")
                    {
                        if (NativeWin32.IsDirectorySafe(Path.Combine(full, "Binaries")))
                        {
                            hasUnrealEngineDir = true;
                        }
                    }
                    continue;
                }

                if (lower.EndsWith(".exe", StringComparison.Ordinal))
                {
                    if (IsLocalUninstallerName(lower))
                    {
                        if (string.IsNullOrEmpty(foundUninst)) foundUninst = full;
                    }
                    else if (!IsIgnoredExeName(lower))
                    {
                        if (e.SizeBytes > bestExeSize)
                        {
                            bestExeSize = e.SizeBytes;
                            bestExe = full;
                        }
                    }
                }
                else if (lower.EndsWith(".dll", StringComparison.Ordinal))
                {
                    hasSupportFiles = true;
                    CheckGameDllSignature(lower, ref hasUnityPlayer, ref hasGameAssembly, ref hasUnrealDll, ref hasSteamApi, ref hasEpicSdk, ref hasGameEngineDll);
                }
                else if (lower.EndsWith(".ini", StringComparison.Ordinal) ||
                         lower.EndsWith(".cfg", StringComparison.Ordinal) ||
                         lower.EndsWith(".json", StringComparison.Ordinal) ||
                         lower.EndsWith(".dat", StringComparison.Ordinal))
                {
                    hasSupportFiles = true;
                }
                else if (lower.EndsWith(".pak", StringComparison.Ordinal) && e.SizeBytes >= LargePakThresholdBytes)
                {
                    hasLargePak = true;
                }
            }

            // Проверяем 1–2 уровня подпапок bin/x64/Binaries/Engine\Binaries
            ProbeKnownSubdirs(
                dirPath,
                ref bestExe,
                ref bestExeSize,
                ref hasUnityPlayer,
                ref hasGameAssembly,
                ref hasUnrealDll,
                ref hasLargePak,
                ref hasSteamApi,
                ref hasEpicSdk,
                ref hasGameEngineDll,
                ref hasSupportFiles);

            // Обязателен хотя бы один рабочий .exe (не setup/installer/unins)
            if (string.IsNullOrEmpty(bestExe))
            {
                return false;
            }

            mainExe = bestExe;
            localUninstaller = foundUninst;

            // Игровые сигнатуры (приоритет)
            if (hasUnityPlayer || (hasUnityDataDir && hasGameAssembly))
            {
                kind = AppKind.Game;
                reason = "UnityEngine";
                return true;
            }
            if (hasUnrealEngineDir || hasUnrealDll || hasLargePak)
            {
                kind = AppKind.Game;
                reason = "UnrealEngine";
                return true;
            }
            if (hasSteamApi)
            {
                kind = AppKind.Game;
                reason = "SteamAPI";
                return true;
            }
            if (hasEpicSdk)
            {
                kind = AppKind.Game;
                reason = "EpicSDK";
                return true;
            }
            if (hasGameEngineDll)
            {
                kind = AppKind.Game;
                reason = "GameEngineDLL";
                return true;
            }
            if (isGameContainer && !string.IsNullOrEmpty(foundUninst))
            {
                kind = AppKind.Game;
                reason = "Игровая папка + деинсталлятор";
                return true;
            }

            // Портативная программа / автономная игра в игровом контейнере
            if (hasSupportFiles || !string.IsNullOrEmpty(foundUninst) || hasShortcutRef)
            {
                kind = isGameContainer ? AppKind.Game : AppKind.Portable;
                if (hasShortcutRef) reason = "Ярлык Рабочего стола";
                else if (!string.IsNullOrEmpty(foundUninst)) reason = Path.GetFileName(foundUninst);
                else reason = isGameContainer ? "Игровая папка" : "Портативное приложение";
                return true;
            }

            return false;
        }

        private static void ProbeKnownSubdirs(
            string rootDir,
            ref string bestExe,
            ref long bestExeSize,
            ref bool hasUnityPlayer,
            ref bool hasGameAssembly,
            ref bool hasUnrealDll,
            ref bool hasLargePak,
            ref bool hasSteamApi,
            ref bool hasEpicSdk,
            ref bool hasGameEngineDll,
            ref bool hasSupportFiles)
        {
            for (int i = 0; i < SubExeDirNames.Length; i++)
            {
                string sub = Path.Combine(rootDir, SubExeDirNames[i]);
                if (!NativeWin32.IsDirectorySafe(sub) || NativeWin32.IsReparsePointPath(sub)) continue;
                ScanSubdirForSignals(sub, 0, ref bestExe, ref bestExeSize, ref hasUnityPlayer, ref hasGameAssembly, ref hasUnrealDll, ref hasLargePak, ref hasSteamApi, ref hasEpicSdk, ref hasGameEngineDll, ref hasSupportFiles);
            }

            string engineBin = Path.Combine(rootDir, @"Engine\Binaries");
            if (NativeWin32.IsDirectorySafe(engineBin) && !NativeWin32.IsReparsePointPath(engineBin))
            {
                ScanSubdirForSignals(engineBin, 0, ref bestExe, ref bestExeSize, ref hasUnityPlayer, ref hasGameAssembly, ref hasUnrealDll, ref hasLargePak, ref hasSteamApi, ref hasEpicSdk, ref hasGameEngineDll, ref hasSupportFiles);
            }
        }

        private static void ScanSubdirForSignals(
            string dir,
            int depth,
            ref string bestExe,
            ref long bestExeSize,
            ref bool hasUnityPlayer,
            ref bool hasGameAssembly,
            ref bool hasUnrealDll,
            ref bool hasLargePak,
            ref bool hasSteamApi,
            ref bool hasEpicSdk,
            ref bool hasGameEngineDll,
            ref bool hasSupportFiles)
        {
            if (depth > 1) return;
            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(dir, "*", out err);
            for (int i = 0; i < items.Count; i++)
            {
                Win32FindEntry e = items[i];
                if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                string lower = e.Name.ToLowerInvariant();
                string full = Path.Combine(dir, e.Name);

                if (e.IsDirectory)
                {
                    if (depth == 0 && (lower == "win64" || lower == "win32" || lower == "x64" || lower == "x86" || lower == "paks"))
                    {
                        ScanSubdirForSignals(full, 1, ref bestExe, ref bestExeSize, ref hasUnityPlayer, ref hasGameAssembly, ref hasUnrealDll, ref hasLargePak, ref hasSteamApi, ref hasEpicSdk, ref hasGameEngineDll, ref hasSupportFiles);
                    }
                    continue;
                }

                if (lower.EndsWith(".exe", StringComparison.Ordinal))
                {
                    if (!IsLocalUninstallerName(lower) && !IsIgnoredExeName(lower) && e.SizeBytes > bestExeSize)
                    {
                        bestExeSize = e.SizeBytes;
                        bestExe = full;
                    }
                }
                else if (lower.EndsWith(".dll", StringComparison.Ordinal))
                {
                    hasSupportFiles = true;
                    CheckGameDllSignature(lower, ref hasUnityPlayer, ref hasGameAssembly, ref hasUnrealDll, ref hasSteamApi, ref hasEpicSdk, ref hasGameEngineDll);
                }
                else if (lower.EndsWith(".pak", StringComparison.Ordinal) && e.SizeBytes >= LargePakThresholdBytes)
                {
                    hasLargePak = true;
                }
            }
        }

        private static void CheckGameDllSignature(
            string lowerDll,
            ref bool hasUnityPlayer,
            ref bool hasGameAssembly,
            ref bool hasUnrealDll,
            ref bool hasSteamApi,
            ref bool hasEpicSdk,
            ref bool hasGameEngineDll)
        {
            if (lowerDll == "unityplayer.dll") hasUnityPlayer = true;
            else if (lowerDll == "gameassembly.dll") hasGameAssembly = true;
            else if (lowerDll.StartsWith("ue4", StringComparison.Ordinal) || lowerDll.StartsWith("unreal", StringComparison.Ordinal)) hasUnrealDll = true;
            else if (lowerDll == "steam_api.dll" || lowerDll == "steam_api64.dll" || lowerDll == "steamclient64.dll") hasSteamApi = true;
            else if (lowerDll.StartsWith("eossdk", StringComparison.Ordinal)) hasEpicSdk = true;
            else if (lowerDll == "bink2w64.dll" || lowerDll == "nvngx_dlss.dll" ||
                     lowerDll.StartsWith("physx", StringComparison.Ordinal) ||
                     lowerDll.StartsWith("fmod", StringComparison.Ordinal))
            {
                hasGameEngineDll = true;
            }
        }

        private static bool IsLocalUninstallerName(string lowerFileName)
        {
            if (!lowerFileName.EndsWith(".exe", StringComparison.Ordinal)) return false;
            return lowerFileName == "uninstall.exe" ||
                   lowerFileName == "uninst.exe" ||
                   lowerFileName == "uninstaller.exe" ||
                   lowerFileName.StartsWith("unins", StringComparison.Ordinal);
        }

        private static bool IsIgnoredExeName(string lowerFileName)
        {
            if (lowerFileName.IndexOf("installer", StringComparison.Ordinal) >= 0) return true;
            for (int i = 0; i < IgnoredExePrefixes.Length; i++)
            {
                if (lowerFileName.StartsWith(IgnoredExePrefixes[i], StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        }

        private static string FindLocalUninstaller(string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath) || !NativeWin32.IsDirectorySafe(dirPath)) return "";
            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(dirPath, "*.exe", out err);
            for (int i = 0; i < items.Count; i++)
            {
                if (items[i].IsDirectory || items[i].IsReparsePoint) continue;
                string lower = items[i].Name.ToLowerInvariant();
                if (IsLocalUninstallerName(lower))
                {
                    return Path.Combine(dirPath, items[i].Name);
                }
            }
            return "";
        }

        // =====================================================================
        // Дедупликация и слияние по каноническому InstallPath
        // =====================================================================
        public static List<DetectedAppEntry> DeduplicateAndMerge(List<DetectedAppEntry> rawEntries)
        {
            List<DetectedAppEntry> result = new List<DetectedAppEntry>();
            if (rawEntries == null || rawEntries.Count == 0) return result;

            Dictionary<string, DetectedAppEntry> byPath = new Dictionary<string, DetectedAppEntry>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < rawEntries.Count; i++)
            {
                DetectedAppEntry item = rawEntries[i];
                if (item == null) continue;

                if (string.IsNullOrEmpty(item.InstallPath))
                {
                    result.Add(item);
                    continue;
                }

                string key = NormalizePathKey(item.InstallPath);
                if (string.IsNullOrEmpty(key))
                {
                    result.Add(item);
                    continue;
                }

                DetectedAppEntry existing;
                if (!byPath.TryGetValue(key, out existing))
                {
                    byPath[key] = item;
                    result.Add(item);
                }
                else
                {
                    MergeEntryInto(existing, item);
                }
            }

            return result;
        }

        private static void MergeEntryInto(DetectedAppEntry target, DetectedAppEntry incoming)
        {
            bool hasRegistry = target.Source == AppDetectionSource.Registry ||
                               incoming.Source == AppDetectionSource.Registry ||
                               !string.IsNullOrEmpty(target.RegistryUninstallString) ||
                               !string.IsNullOrEmpty(incoming.RegistryUninstallString);

            // Приоритет Kind: Game > Portable > Program, но для зарегистрированных в реестре программ
            // эвристика Portable из Program Files НЕ должна перезаписывать Program на Portable.
            if (incoming.Kind == AppKind.Game)
            {
                target.Kind = AppKind.Game;
            }
            else if (target.Kind != AppKind.Game)
            {
                if (hasRegistry)
                {
                    target.Kind = AppKind.Program;
                }
                else if (KindPriority(incoming.Kind) > KindPriority(target.Kind))
                {
                    target.Kind = incoming.Kind;
                }
            }

            // Приоритет LauncherName: Steam/Epic/GOG/Xbox > Реестр > Standalone
            if (LauncherPriority(incoming.LauncherName) > LauncherPriority(target.LauncherName))
            {
                target.LauncherName = incoming.LauncherName;
                target.Source = incoming.Source;
                if (!string.IsNullOrEmpty(incoming.Name))
                {
                    target.Name = incoming.Name;
                }
                if (!string.IsNullOrEmpty(incoming.ConfidenceReason))
                {
                    target.ConfidenceReason = incoming.ConfidenceReason;
                }
            }
            else if (string.IsNullOrEmpty(target.ConfidenceReason) || target.ConfidenceReason == "Реестр")
            {
                if (!string.IsNullOrEmpty(incoming.ConfidenceReason))
                {
                    target.ConfidenceReason = incoming.ConfidenceReason;
                }
            }

            // Дополняем метаданные из реестра и с диска
            if (string.IsNullOrEmpty(target.Publisher) && !string.IsNullOrEmpty(incoming.Publisher)) target.Publisher = incoming.Publisher;
            if (string.IsNullOrEmpty(target.Version) && !string.IsNullOrEmpty(incoming.Version)) target.Version = incoming.Version;
            if (string.IsNullOrEmpty(target.InstallDate) && !string.IsNullOrEmpty(incoming.InstallDate)) target.InstallDate = incoming.InstallDate;
            if (string.IsNullOrEmpty(target.RegistryUninstallString) && !string.IsNullOrEmpty(incoming.RegistryUninstallString))
            {
                target.RegistryUninstallString = incoming.RegistryUninstallString;
                target.IsQuietOnly = incoming.IsQuietOnly;
            }
            if (string.IsNullOrEmpty(target.RegistryQuietUninstallString) && !string.IsNullOrEmpty(incoming.RegistryQuietUninstallString))
            {
                target.RegistryQuietUninstallString = incoming.RegistryQuietUninstallString;
                if (string.IsNullOrEmpty(target.RegistryUninstallString)) target.IsQuietOnly = true;
            }
            if (incoming.IsMsi) target.IsMsi = true;
            if (incoming.HasMultipleVersions) target.HasMultipleVersions = true;
            if (string.IsNullOrEmpty(target.FamilyKey) && !string.IsNullOrEmpty(incoming.FamilyKey)) target.FamilyKey = incoming.FamilyKey;
            if (string.IsNullOrEmpty(target.LocalUninstallerPath) && !string.IsNullOrEmpty(incoming.LocalUninstallerPath)) target.LocalUninstallerPath = incoming.LocalUninstallerPath;
            if (string.IsNullOrEmpty(target.MainExecutable) && !string.IsNullOrEmpty(incoming.MainExecutable)) target.MainExecutable = incoming.MainExecutable;

            if (incoming.SizeMeasuredFromDisk && !target.SizeMeasuredFromDisk && incoming.SizeBytes > 0)
            {
                target.SizeBytes = incoming.SizeBytes;
                target.FileCount = incoming.FileCount;
                target.SizeMeasuredFromDisk = true;
            }
            else if (incoming.SizeBytes > target.SizeBytes)
            {
                target.SizeBytes = incoming.SizeBytes;
                if (incoming.FileCount > target.FileCount) target.FileCount = incoming.FileCount;
            }

            if (incoming.RelatedShortcuts != null)
            {
                for (int i = 0; i < incoming.RelatedShortcuts.Count; i++)
                {
                    AddUniqueString(target.RelatedShortcuts, incoming.RelatedShortcuts[i]);
                }
            }
        }

        private static int KindPriority(AppKind kind)
        {
            if (kind == AppKind.Game) return 3;
            if (kind == AppKind.Portable) return 2;
            return 1;
        }

        private static int LauncherPriority(string launcher)
        {
            if (string.IsNullOrEmpty(launcher)) return 0;
            if (string.Equals(launcher, "Steam", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(launcher, "Epic", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(launcher, "GOG", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(launcher, "Xbox", StringComparison.OrdinalIgnoreCase))
            {
                return 3;
            }
            if (string.Equals(launcher, "Реестр", StringComparison.OrdinalIgnoreCase)) return 2;
            return 1;
        }

        // =====================================================================
        // 3. Инспекция папки и быстрый подсчёт размера
        // =====================================================================
        public static AppFolderInspection InspectAppFolder(string folderPath, int maxTopFiles, CancellationToken ct)
        {
            AppFolderInspection result = new AppFolderInspection();
            result.FolderPath = folderPath ?? "";
            int limitTop = maxTopFiles > 0 ? maxTopFiles : 30;

            if (string.IsNullOrEmpty(folderPath) || !NativeWin32.IsDirectorySafe(folderPath))
            {
                return result;
            }

            string cleanRoot = FormatHelper.StripLongPath(folderPath).TrimEnd('\\');
            List<LargeFileEntry> allTop = new List<LargeFileEntry>();
            int visited = 0;
            bool truncated = false;

            InspectRecursive(cleanRoot, 0, result, allTop, limitTop, ref visited, ref truncated, ct);
            allTop.Sort(delegate(LargeFileEntry a, LargeFileEntry b) { return b.SizeBytes.CompareTo(a.SizeBytes); });
            if (allTop.Count > limitTop)
            {
                allTop.RemoveRange(limitTop, allTop.Count - limitTop);
            }
            result.TopFiles = allTop;
            result.Truncated = truncated;
            return result;
        }

        private static void InspectRecursive(
            string dir,
            int depth,
            AppFolderInspection info,
            List<LargeFileEntry> topFiles,
            int maxTop,
            ref int visited,
            ref bool truncated,
            CancellationToken ct)
        {
            if (depth > MaxInspectDepth || ct.IsCancellationRequested)
            {
                truncated = true;
                return;
            }

            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(dir, "*", out err);
            for (int i = 0; i < items.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    truncated = true;
                    return;
                }
                if (visited >= MaxInspectItems)
                {
                    truncated = true;
                    return;
                }
                visited++;

                Win32FindEntry e = items[i];
                if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                string full = Path.Combine(dir, e.Name);

                if (e.IsDirectory)
                {
                    info.DirCount++;
                    if (depth == 0 && info.TopSubfolders.Count < 40)
                    {
                        info.TopSubfolders.Add(e.Name);
                    }
                    InspectRecursive(full, depth + 1, info, topFiles, maxTop, ref visited, ref truncated, ct);
                }
                else
                {
                    info.FileCount++;
                    info.TotalBytes += e.SizeBytes;
                    if (topFiles.Count < maxTop * 4)
                    {
                        LargeFileEntry lf = new LargeFileEntry();
                        lf.Path = full;
                        lf.SizeBytes = e.SizeBytes;
                        lf.LastWriteTime = e.LastWriteTimeUtc == DateTime.MinValue ? DateTime.MinValue : e.LastWriteTimeUtc.ToLocalTime();
                        lf.Extension = Path.GetExtension(e.Name) ?? "";
                        topFiles.Add(lf);
                    }
                    else
                    {
                        // Периодически подрезаем буфер, чтобы не копить десятки тысяч записей
                        topFiles.Sort(delegate(LargeFileEntry a, LargeFileEntry b) { return b.SizeBytes.CompareTo(a.SizeBytes); });
                        topFiles.RemoveRange(maxTop, topFiles.Count - maxTop);
                        if (e.SizeBytes > topFiles[maxTop - 1].SizeBytes)
                        {
                            LargeFileEntry lf = new LargeFileEntry();
                            lf.Path = full;
                            lf.SizeBytes = e.SizeBytes;
                            lf.LastWriteTime = e.LastWriteTimeUtc == DateTime.MinValue ? DateTime.MinValue : e.LastWriteTimeUtc.ToLocalTime();
                            lf.Extension = Path.GetExtension(e.Name) ?? "";
                            topFiles[maxTop - 1] = lf;
                        }
                    }
                }
            }
        }

        private static void MeasureDirectoryFast(string folderPath, CancellationToken ct, out long totalBytes, out long fileCount)
        {
            totalBytes = 0;
            fileCount = 0;
            int visited = 0;
            MeasureRecursive(folderPath, 0, ct, ref totalBytes, ref fileCount, ref visited);
        }

        private static void MeasureRecursive(string dir, int depth, CancellationToken ct, ref long bytes, ref long files, ref int visited)
        {
            if (depth > MaxMeasureDepth || ct.IsCancellationRequested || visited >= MaxMeasureItems) return;

            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(dir, "*", out err);
            for (int i = 0; i < items.Count; i++)
            {
                if (ct.IsCancellationRequested || visited >= MaxMeasureItems) return;
                visited++;
                Win32FindEntry e = items[i];
                if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;

                if (e.IsDirectory)
                {
                    MeasureRecursive(Path.Combine(dir, e.Name), depth + 1, ct, ref bytes, ref files, ref visited);
                }
                else
                {
                    files++;
                    bytes += e.SizeBytes;
                }
            }
        }

        // =====================================================================
        // 4. Жёсткая безопасность: CanSafeRemoveFolder и SafeRemoveAppFolder
        // =====================================================================
        public static bool CanSafeRemoveFolder(string path, out string blockReason)
        {
            return CanSafeRemoveFolderInternal(path, false, out blockReason);
        }

        public static bool CanSafeRemoveFolderInternal(string path, bool allowTempSandbox, out string blockReason)
        {
            blockReason = "";
            if (string.IsNullOrEmpty(path) || path.Trim().Length == 0)
            {
                blockReason = "Путь не задан.";
                return false;
            }

            string raw = path.Trim().Trim('"');
            if (raw.StartsWith("\\\\", StringComparison.Ordinal) || raw.StartsWith("\\??\\", StringComparison.Ordinal))
            {
                blockReason = "Сетевые (UNC) и системные device-пути запрещены к удалению.";
                return false;
            }
            if (raw.IndexOf("..", StringComparison.Ordinal) >= 0)
            {
                blockReason = "Относительные переходы (..) в пути запрещены.";
                return false;
            }

            string clean;
            try
            {
                clean = Path.GetFullPath(raw).Replace('/', '\\').TrimEnd('\\');
            }
            catch
            {
                blockReason = "Некорректный формат пути.";
                return false;
            }

            if (clean.Length <= 3 || clean[1] != ':' || clean.StartsWith("\\\\", StringComparison.Ordinal))
            {
                blockReason = "Корень диска запрещено удалять.";
                return false;
            }

            // Разбор сегментов после "X:\"
            string afterDrive = clean.Length > 3 ? clean.Substring(3) : "";
            string[] segs = afterDrive.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length == 0)
            {
                blockReason = "Корень диска запрещено удалять.";
                return false;
            }

            string seg0 = segs[0].ToLowerInvariant();

            // Проверка на тестовую песочницу (только при allowTempSandbox == true)
            bool isInsideTestSandbox = false;
            if (allowTempSandbox)
            {
                string sandboxRoot = NormalizePathKey(Path.Combine(Path.GetTempPath(), "DiskTriage_TestSandbox"));
                string cleanNorm = clean.ToLowerInvariant();
                if (cleanNorm == sandboxRoot)
                {
                    blockReason = "Запрещено удалять корень тестовой песочницы.";
                    return false;
                }
                if (cleanNorm.StartsWith(sandboxRoot + "\\", StringComparison.Ordinal))
                {
                    isInsideTestSandbox = true;
                    string rel = cleanNorm.Substring(sandboxRoot.Length + 1);
                    string[] relSegs = rel.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
                    if (relSegs.Length == 1 && IsContainerFolderName(relSegs[0]))
                    {
                        blockReason = "Запрещено удалять контейнерную папку целиком.";
                        return false;
                    }
                }
            }

            if (!isInsideTestSandbox)
            {
                // 1. Защищённые ветки в корне диска (Windows, Program Files, ProgramData и т.д.)
                for (int i = 0; i < ProtectedDriveRoots.Length; i++)
                {
                    if (seg0 == ProtectedDriveRoots[i])
                    {
                        if (seg0 == "program files" || seg0 == "program files (x86)")
                        {
                            blockReason = "Папки внутри Program Files удаляются только через «Удалить штатно».";
                        }
                        else
                        {
                            blockReason = "Системная папка Windows защищена от прямого удаления.";
                        }
                        return false;
                    }
                }

                // 2. Ветка Users
                if (seg0 == "users")
                {
                    if (segs.Length <= 2)
                    {
                        blockReason = "Папка профилей пользователей защищена от удаления.";
                        return false;
                    }

                    string seg2 = segs[2].ToLowerInvariant();
                    for (int i = 0; i < ProtectedUserSubfolders.Length; i++)
                    {
                        if (seg2 == ProtectedUserSubfolders[i])
                        {
                            blockReason = "Пользовательская папка (" + segs[2] + ") защищена от прямого удаления.";
                            return false;
                        }
                    }

                    if (IsCloudFolderSegment(seg2))
                    {
                        blockReason = "Облачная папка (" + segs[2] + ") защищена от прямого удаления.";
                        return false;
                    }

                    if (segs.Length == 3 && IsContainerFolderName(seg2))
                    {
                        blockReason = "Запрещено удалять общую контейнерную папку «" + segs[2] + "» целиком.";
                        return false;
                    }
                }

                // 3. Пользовательские и облачные папки в корне диска (напр. D:\Documents, D:\OneDrive)
                for (int i = 0; i < ProtectedUserSubfolders.Length; i++)
                {
                    if (seg0 == ProtectedUserSubfolders[i])
                    {
                        blockReason = "Папка личных данных (" + segs[0] + ") защищена от прямого удаления.";
                        return false;
                    }
                }
                if (IsCloudFolderSegment(seg0))
                {
                    blockReason = "Облачная папка (" + segs[0] + ") защищена от прямого удаления.";
                    return false;
                }

                // 4. Сами контейнерные папки в корне диска (D:\Games, D:\Игры, D:\Portable, D:\Soft...)
                if (segs.Length == 1 && IsContainerFolderName(seg0))
                {
                    blockReason = "Запрещено удалять общую папку-контейнер «" + segs[0] + "» целиком. Выберите конкретную игру или программу внутри.";
                    return false;
                }
            }

            // 5. Контейнеры Steam на любом уровне (<anything>\steamapps, <anything>\steamapps\common, <anything>\SteamLibrary)
            string lastSeg = segs[segs.Length - 1].ToLowerInvariant();
            if (lastSeg == "steamapps" || lastSeg == "steamlibrary")
            {
                blockReason = "Запрещено удалять корневую библиотеку Steam целиком.";
                return false;
            }
            if (segs.Length >= 2 && lastSeg == "common" && segs[segs.Length - 2].ToLowerInvariant() == "steamapps")
            {
                blockReason = "Запрещено удалять папку steamapps\\common целиком.";
                return false;
            }

            // 6. Реальное существование на диске и защита от ReparsePoint / junction / symlink
            if (!NativeWin32.IsDirectorySafe(clean))
            {
                blockReason = "Папка не найдена на диске.";
                return false;
            }

            if (NativeWin32.HasReparsePointInPath(clean))
            {
                blockReason = "Путь содержит символьную ссылку или junction (ReparsePoint) — удаление заблокировано.";
                return false;
            }

            return true;
        }

        private static bool IsContainerFolderName(string lowerSeg)
        {
            for (int i = 0; i < ContainerFolderNames.Length; i++)
            {
                if (lowerSeg == ContainerFolderNames[i]) return true;
            }
            return false;
        }

        private static bool IsCloudFolderSegment(string lowerSeg)
        {
            if (lowerSeg.StartsWith("onedrive", StringComparison.Ordinal)) return true;
            for (int i = 0; i < CloudFolderNames.Length; i++)
            {
                if (lowerSeg == CloudFolderNames[i]) return true;
            }
            return false;
        }

        private static bool IsSafeToMeasureDir(string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath) || !NativeWin32.IsDirectorySafe(dirPath)) return false;
            if (NativeWin32.HasReparsePointInPath(dirPath)) return false;
            string clean = FormatHelper.StripLongPath(dirPath).Replace('/', '\\').TrimEnd('\\');
            if (clean.Length <= 3) return false;
            string afterDrive = clean.Substring(3);
            string[] segs = afterDrive.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length == 0) return false;
            string seg0 = segs[0].ToLowerInvariant();
            if (seg0 == "windows" || seg0 == "system volume information" || seg0 == "$recycle.bin") return false;
            if (segs.Length == 1 && (seg0 == "users" || seg0 == "program files" || seg0 == "program files (x86)" || seg0 == "programdata")) return false;
            if (segs.Length == 2 && seg0 == "users") return false;
            if (segs.Length == 3 && seg0 == "users")
            {
                string seg2 = segs[2].ToLowerInvariant();
                for (int i = 0; i < ProtectedUserSubfolders.Length; i++)
                {
                    if (seg2 == ProtectedUserSubfolders[i]) return false;
                }
            }
            return true;
        }

        private static bool IsInsideGameContainerPath(string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath)) return false;
            string lower = dirPath.Replace('/', '\\').ToLowerInvariant();
            return lower.IndexOf("\\games\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\игры\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\repacks\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\steamapps\\common\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\gog games\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\xboxgames\\", StringComparison.Ordinal) >= 0;
        }

        public static AppRemoveResult SafeRemoveAppFolder(
            DetectedAppEntry entry,
            bool sendToRecycleBin,
            bool removeShortcuts,
            CancellationToken ct,
            CleanJournalWriter journal)
        {
            return SafeRemoveAppFolder(entry, sendToRecycleBin, removeShortcuts, false, ct, journal);
        }

        public static AppRemoveResult SafeRemoveAppFolder(
            DetectedAppEntry entry,
            bool sendToRecycleBin,
            bool removeShortcuts,
            bool allowTempSandbox,
            CancellationToken ct,
            CleanJournalWriter journal)
        {
            AppRemoveResult result = new AppRemoveResult();
            result.UsedRecycleBin = sendToRecycleBin;
            if (journal != null && journal.IsActive)
            {
                result.JournalPath = journal.FilePath ?? "";
            }

            if (entry == null || string.IsNullOrEmpty(entry.InstallPath))
            {
                result.Success = false;
                result.Message = "Не выбрана запись или не указан путь к папке.";
                return result;
            }

            string blockReason;
            if (!CanSafeRemoveFolderInternal(entry.InstallPath, allowTempSandbox, out blockReason))
            {
                result.Success = false;
                result.Message = "Удаление заблокировано защитой: " + blockReason;
                return result;
            }

            string cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(entry.InstallPath.Trim())).TrimEnd('\\');

            if (sendToRecycleBin)
            {
                int errCode;
                if (!NativeWin32.SendFileToRecycleBin(cleanPath, out errCode))
                {
                    result.Success = false;
                    string hint = errCode == 206
                        ? "Путь длиннее 260 символов — Корзина Windows не поддерживает такие пути."
                        : "Возможно, папка превышает лимит Корзины (> 4 ГБ) или один из файлов занят запущенным процессом.";
                    result.Message = string.Format(
                        "Не удалось переместить папку в Корзину (код {0}). {1} Закройте программу/игру или выберите режим «Удалить навсегда».",
                        errCode,
                        hint);
                    result.Errors.Add(result.Message);
                    return result;
                }

                result.Success = true;
                result.FreedBytes = entry.SizeBytes;
                result.DeletedDirs = 1;
                result.Message = "Папка перемещена в Корзину: " + cleanPath;
                if (journal != null)
                {
                    journal.WriteEntry("Игры и программы", cleanPath, entry.SizeBytes, "В Корзину");
                }
            }
            else
            {
                long delFiles = 0;
                long delDirs = 0;
                long freedBytes = 0;
                DeleteFolderRecursive(cleanPath, 0, ct, ref delFiles, ref delDirs, ref freedBytes, result.Errors);

                int rootErr;
                bool rootRemoved = NativeWin32.TryRemoveEmptyDirectory(cleanPath, out rootErr);
                if (rootRemoved)
                {
                    delDirs++;
                }
                else if (NativeWin32.ExistsSafe(cleanPath))
                {
                    result.Errors.Add("Не удалось удалить корневую папку (код " + rootErr + "): " + cleanPath);
                }

                result.DeletedFiles = delFiles;
                result.DeletedDirs = delDirs;
                result.FreedBytes = freedBytes;
                result.Success = rootRemoved && result.Errors.Count == 0;
                if (result.Success)
                {
                    result.Message = string.Format(
                        "Папка удалена навсегда: {0} ({1:N0} файлов, освобождено {2}).",
                        cleanPath, delFiles, FormatHelper.FormatBytes(freedBytes));
                }
                else
                {
                    result.Message = string.Format(
                        "Папка удалена частично: удалено {0:N0} файлов ({1}), пропущено/ошибок: {2}.",
                        delFiles, FormatHelper.FormatBytes(freedBytes), result.Errors.Count);
                }

                if (journal != null)
                {
                    journal.WriteEntry("Игры и программы", cleanPath, freedBytes, result.Success ? "Удалено навсегда" : "Удалено частично");
                }
            }

            if (removeShortcuts && entry.RelatedShortcuts != null && entry.RelatedShortcuts.Count > 0)
            {
                result.RecycledShortcuts = RemoveShortcutsToRecycleBin(entry.RelatedShortcuts, journal, result.Errors);
            }

            return result;
        }

        private static void DeleteFolderRecursive(
            string dir,
            int depth,
            CancellationToken ct,
            ref long deletedFiles,
            ref long deletedDirs,
            ref long freedBytes,
            List<string> errors)
        {
            if (depth > MaxDeleteDepth || ct.IsCancellationRequested) return;

            int err;
            List<Win32FindEntry> items = NativeWin32.EnumerateDirectory(dir, "*", out err);
            for (int i = 0; i < items.Count; i++)
            {
                if (ct.IsCancellationRequested) return;
                Win32FindEntry item = items[i];
                string full = Path.Combine(dir, item.Name);

                // НИКОГДА не заходить внутрь junction/symlink и облачных placeholder-ов
                if (item.IsReparsePoint)
                {
                    errors.Add("Пропущена ссылка/junction (ReparsePoint): " + full);
                    continue;
                }
                if (item.IsCloudPlaceholder)
                {
                    errors.Add("Пропущен облачный файл-заполнитель: " + full);
                    continue;
                }

                if (item.IsDirectory)
                {
                    DeleteFolderRecursive(full, depth + 1, ct, ref deletedFiles, ref deletedDirs, ref freedBytes, errors);
                    int dirErr;
                    if (NativeWin32.TryRemoveEmptyDirectory(full, out dirErr))
                    {
                        deletedDirs++;
                    }
                    else if (NativeWin32.ExistsSafe(full))
                    {
                        errors.Add("Не удалось удалить подпапку (код " + dirErr + "): " + full);
                    }
                }
                else
                {
                    int fileErr;
                    if (NativeWin32.TryDeleteFile(full, out fileErr))
                    {
                        deletedFiles++;
                        freedBytes += item.SizeBytes;
                    }
                    else
                    {
                        errors.Add("Не удалось удалить файл (код " + fileErr + "): " + full);
                    }
                }
            }
        }

        public static int RemoveShortcutsToRecycleBin(List<string> shortcutPaths, CleanJournalWriter journal, List<string> errors)
        {
            if (shortcutPaths == null || shortcutPaths.Count == 0) return 0;
            int moved = 0;
            for (int i = 0; i < shortcutPaths.Count; i++)
            {
                string lnk = shortcutPaths[i];
                if (string.IsNullOrEmpty(lnk) || !lnk.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) continue;
                if (!File.Exists(lnk)) continue;

                long size = 0;
                try { size = new FileInfo(lnk).Length; } catch { }

                int errCode;
                if (NativeWin32.SendFileToRecycleBin(lnk, out errCode))
                {
                    moved++;
                    if (journal != null)
                    {
                        journal.WriteEntry("Игры и программы (ярлык)", lnk, size, "В Корзину");
                    }
                }
                else if (errors != null)
                {
                    errors.Add("Не удалось переместить ярлык в Корзину (код " + errCode + "): " + lnk);
                }
            }
            return moved;
        }

        // =====================================================================
        // 5. Запуск штатного деинсталлятора (Реестр -> Локальный -> Тихий)
        // =====================================================================
        public static bool LaunchStandardUninstaller(DetectedAppEntry entry, bool allowQuiet, out string error)
        {
            error = "";
            if (entry == null)
            {
                error = "Приложение не выбрано.";
                return false;
            }

            // Приоритет 1: интерактивный RegistryUninstallString
            if (!string.IsNullOrEmpty(entry.RegistryUninstallString))
            {
                string fileName;
                string arguments;
                if (!ProgramUninstaller.ParseUninstallCommand(entry.RegistryUninstallString, out fileName, out arguments))
                {
                    error = "Не удалось разобрать команду деинсталляции: " + entry.RegistryUninstallString;
                    return false;
                }
                return StartProcessSafe(fileName, arguments, out error);
            }

            // Приоритет 2: локальный unins000.exe / uninstall.exe
            if (!string.IsNullOrEmpty(entry.LocalUninstallerPath) && File.Exists(entry.LocalUninstallerPath))
            {
                return StartProcessSafe(entry.LocalUninstallerPath, "", out error);
            }

            // Приоритет 3: RegistryQuietUninstallString (только с явного allowQuiet)
            if (!string.IsNullOrEmpty(entry.RegistryQuietUninstallString))
            {
                if (!allowQuiet)
                {
                    error = "У этой программы указан только тихий деинсталлятор (QuietUninstallString) без окна подтверждения.";
                    return false;
                }
                string fileName;
                string arguments;
                if (!ProgramUninstaller.ParseUninstallCommand(entry.RegistryQuietUninstallString, out fileName, out arguments))
                {
                    error = "Не удалось разобрать тихую команду деинсталляции: " + entry.RegistryQuietUninstallString;
                    return false;
                }
                return StartProcessSafe(fileName, arguments, out error);
            }

            error = "Штатный деинсталлятор не найден. Используйте «Удалить папку…» для автономного приложения.";
            return false;
        }

        private static bool StartProcessSafe(string fileName, string arguments, out string error)
        {
            error = "";
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = fileName;
                psi.Arguments = arguments ?? "";
                psi.UseShellExecute = true;
                Process.Start(psi);
                return true;
            }
            catch (Exception ex)
            {
                error = "Не удалось запустить деинсталлятор: " + ex.Message;
                return false;
            }
        }

        // =====================================================================
        // Вспомогательные функции путей
        // =====================================================================
        private static string NormalizeExistingDir(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "";
            string trimmed = raw.Trim().Trim('"');
            if (string.IsNullOrEmpty(trimmed)) return "";
            try
            {
                string full = Path.GetFullPath(trimmed).TrimEnd('\\');
                if (full.Length > 3 && NativeWin32.IsDirectorySafe(full))
                {
                    return full;
                }
            }
            catch { }
            return "";
        }

        private static string NormalizePathKey(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try
            {
                return Path.GetFullPath(FormatHelper.StripLongPath(path.Trim().Trim('"'))).Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();
            }
            catch
            {
                return path.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();
            }
        }

        private static void AddUniqueString(List<string> list, string value)
        {
            if (list == null || string.IsNullOrEmpty(value)) return;
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], value, StringComparison.OrdinalIgnoreCase)) return;
            }
            list.Add(value);
        }
    }
}
