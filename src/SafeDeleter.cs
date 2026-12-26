using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace DiskTriage
{
    public static class SafeDeleter
    {
        private const int MaxDeleteDepth = 128;
        private const int MaxLockedFilePaths = 200;

        private static readonly HashSet<string> BlockedSecretNames = new HashSet<string>(new string[]
        {
            // Браузеры: куки, пароли, сессии, криптокошельки расширений
            "Cookies",
            "Cookies-journal",
            "Login Data",
            "Login Data-journal",
            "Login Data For Account",
            "Web Data",
            "Bookmarks",
            "Bookmarks.bak",
            "History",
            "History-journal",
            "Preferences",
            "Secure Preferences",
            "IndexedDB",
            "Extension State",
            "Local Extension Settings",
            "Sync Extension Settings",
            "key4.db",
            "key3.db",
            "logins.json",
            "places.sqlite",
            "cert9.db",
            "Local Storage",
            "Session Storage",
            // Системные/пользовательские ключи, кусты реестра и секреты
            ".ssh",
            ".gnupg",
            "Protect",
            "Credentials",
            "Vault",
            "Crypto",
            "NTUSER.DAT",
            "UsrClass.dat",
            "id_rsa",
            "id_ed25519",
            "wallet.dat",
            "key_datas",
            // Figma, Adobe, DaVinci, 3D, CAD, Фото — восстановление, пресеты, базы, автосейвы
            "DesktopProfile",
            "AutoRecover",
            "DataRecovery",
            "InDesign Recovery",
            "Adobe After Effects Auto-Save",
            "Adobe Premiere Pro Auto-Save",
            "Adobe Audition Auto-Save",
            "Motion Graphics Template Media",
            "Creative Cloud Libraries",
            "Resolve Disk Database",
            "Resolve Project Library",
            "Resolve Project Backups",
            ".gallery",
            "autoback",
            "Catalog Backups",
            "quit.blend",
            ".dropbox.cache"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly string[] BlockedFileNamePrefixes = new string[]
        {
            "Backup_of_",
            "AutoBackup_of_"
        };

        private static readonly HashSet<string> BlockedCreativeAndDocumentExtensions = new HashSet<string>(new string[]
        {
            // Ключи, сертификаты, пароли, 1С и базы
            ".kdbx", ".1cd", ".dt", ".sqlite",
            ".pem", ".key", ".pfx", ".p12", ".ppk", ".ovpn", ".rdp", ".jks", ".keystore",
            // Adobe / Растр / Вектор / Вёрстка
            ".psd", ".psb", ".pdd", ".ai", ".ait", ".eps", ".indd", ".indt", ".idml", ".xd",
            ".afphoto", ".afdesign", ".afpub", ".cdr", ".cdt", ".cmx", ".cpt",
            ".fig", ".sketch", ".xcf", ".kra", ".clip", ".sai", ".sai2", ".procreate", ".tif", ".tiff",
            // Видео / Моушн / Аудио
            ".aep", ".aet", ".prproj", ".prel", ".mogrt", ".sesx", ".drp", ".dra", ".fcpxml", ".edl",
            ".veg", ".camproj", ".als", ".flp", ".cpr", ".rpp", ".ptx",
            // 3D / CAD / BIM / Движки
            ".blend", ".blend1", ".blend2", ".c4d", ".lib4d", ".max", ".mb", ".ma",
            ".dwg", ".dxf", ".dwt", ".rvt", ".rfa", ".rte", ".pln", ".pla", ".bpn",
            ".skp", ".skb", ".layout", ".3dm", ".stp", ".step", ".iges", ".igs", ".sldprt", ".sldasm",
            ".fbx", ".obj", ".glb", ".gltf", ".usd", ".usda", ".usdc", ".usdz", ".abc",
            ".ztl", ".zpr", ".hip", ".hiplc", ".hipnc", ".spp", ".sbs", ".sbsar",
            ".uproject", ".uasset", ".umap", ".unity", ".prefab", ".exr", ".hdr", ".hdri", ".vrmesh", ".ies", ".mat",
            // Автосейвы и каталоги
            ".sv$", ".ac$", ".abk", ".bak", ".lrcat", ".lrcat-data", ".lrcat-wal",
            ".cocatalogdb", ".cosessiondb", ".eip",
            // Кисти, экшены, LUT, шрифты, пресеты
            ".abr", ".atn", ".asl", ".aco", ".ase", ".grd", ".csh", ".pat", ".tpl", ".lrtemplate",
            ".xmp", ".cube", ".3dl", ".look",
            ".ttf", ".otf", ".woff", ".woff2", ".ttc",
            ".afbrushes", ".afstyles", ".afassets", ".afpalette", ".afmacros", ".style",
            // RAW-файлы камер
            ".raw", ".cr2", ".cr3", ".crw", ".nef", ".nrw", ".arw", ".srf", ".sr2", ".dng",
            ".orf", ".rw2", ".raf", ".pef", ".srw", ".iiq", ".3fr", ".fff", ".mrw", ".erf",
            // Офисные документы (БЕЗ .txt, чтобы не мешать очистке системных/приложенческих логов)
            ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".pdf", ".md", ".csv", ".epub"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly string[] BlockedSystemPrefixes = new string[]
        {
            ":\\windows\\system32",
            ":\\windows\\syswow64",
            ":\\windows\\winsxs",
            ":\\windows\\boot",
            ":\\boot",
            ":\\system volume information",
            ":\\windows\\installer",
            ":\\programdata\\package cache",
            ":\\windows\\servicing",
            ":\\windows\\assembly",
            ":\\windows\\microsoft.net",
            ":\\windows\\fonts",
            ":\\windows\\inf",
            ":\\windows\\catroot2",
            ":\\windows\\softwaredistribution\\datastore",
            ":\\programdata\\microsoft\\crypto",
            ":\\programdata\\microsoft\\search"
        };

        private static readonly string[] BlockedSubpathsExactBoundary = new string[]
        {
            "\\appdata\\local\\microsoft\\windows\\fonts",
            "\\appdata\\roaming\\adobe\\cameraraw",
            "\\appdata\\roaming\\blender foundation\\blender",
            "\\davinci resolve\\support\\lut",
            "\\appdata\\roaming\\corel",
            "\\appdata\\roaming\\maxon",
            "\\appdata\\roaming\\sketchup",
            "\\appdata\\roaming\\affinity",
            "\\.affinity",
            "\\appdata\\local\\captureone",
            "\\appdata\\roaming\\unity\\asset store-5.x",
            "\\figma\\desktop",
            "\\appdata\\local\\google\\drivefs",
            "\\appdata\\local\\microsoft\\onedrive",
            "\\appdata\\roaming\\mozilla\\firefox",
            "\\appdata\\roaming\\thunderbird",
            "\\appdata\\roaming\\obs-studio\\basic"
        };

        private static readonly string[] BlockedUserFolders = new string[]
        {
            "Desktop",
            "Documents",
            "Pictures",
            "Music",
            "Videos",
            "Saved Games",
            "OneDrive",
            "Dropbox",
            "Google Drive",
            "YandexDisk",
            "Яндекс.Диск",
            "Creative Cloud Files",
            "iCloudDrive",
            "Mega",
            "Nextcloud",
            "pCloud"
        };

        private static readonly string[] AllowedProgramFilesCacheSubpaths = new string[]
        {
            "\\Steam\\appcache\\httpcache",
            "\\Steam\\depotcache",
            "\\Steam\\logs",
            "\\Steam\\steamapps\\shadercache",
            "\\Ubisoft Game Launcher\\cache"
        };

        public static bool IsEntryRecent(Win32FindEntry entry, int minAgeHours, DateTime cutoffUtc)
        {
            if (minAgeHours <= 0)
            {
                return false;
            }
            if (entry.LastWriteTimeUtc > cutoffUtc)
            {
                return true;
            }
            if (entry.CreationTimeUtc > cutoffUtc)
            {
                return true;
            }
            return false;
        }

        /// <summary>
        /// Жёсткая проверка Red-Zone. Возвращает true, если путь КАТЕГОРИЧЕСКИ ЗАПРЕЩЕНО удалять.
        /// </summary>
        public static bool IsRedZonePath(string rawPath, out string reason)
        {
            reason = "";
            if (string.IsNullOrEmpty(rawPath))
            {
                reason = "Пустой путь";
                return true;
            }

            // 0. Запрет device-пространства имён, NT-путей, Volume/GLOBALROOT и UNC-путей (\\.\, \??\, \\?\UNC\, \\server\share)
            string trimmedRaw = rawPath.Trim();
            if (trimmedRaw.StartsWith("\\\\.\\", StringComparison.Ordinal) ||
                trimmedRaw.StartsWith("\\??\\", StringComparison.Ordinal) ||
                trimmedRaw.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase))
            {
                reason = "Запрещённый префикс устройства / NT / UNC";
                return true;
            }
            if (trimmedRaw.StartsWith("\\\\?\\", StringComparison.Ordinal))
            {
                if (trimmedRaw.Length < 7 || !char.IsLetter(trimmedRaw[4]) || trimmedRaw[5] != ':' || trimmedRaw[6] != '\\')
                {
                    reason = "Запрещённый нестандартный \\\\?\\ префикс (Volume/GLOBALROOT)";
                    return true;
                }
            }
            else if (trimmedRaw.StartsWith("\\\\", StringComparison.Ordinal))
            {
                reason = "Запрещённый UNC-путь";
                return true;
            }

            // 1. Запрет path traversal '..' в сыром пути
            string[] rawParts = rawPath.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < rawParts.Length; i++)
            {
                string rp = rawParts[i].Trim();
                if (rp == "..")
                {
                    reason = "Обнаружен сегмент обхода каталога (..)";
                    return true;
                }
            }

            string full;
            try
            {
                full = Path.GetFullPath(FormatHelper.StripLongPath(trimmedRaw)).TrimEnd('\\');
            }
            catch
            {
                reason = "Некорректный формат пути";
                return true;
            }

            if (full.StartsWith("\\\\", StringComparison.Ordinal))
            {
                reason = "Запрещённый сетевой UNC-путь";
                return true;
            }

            // Нельзя удалять корень диска
            if (full.Length <= 3)
            {
                reason = "Корень диска";
                return true;
            }

            // Нормализуем каждый сегмент (убираем хвостовые пробелы и точки, которые Windows игнорирует в Win32 API)
            string[] rawSegs = full.Replace('/', '\\').Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            string[] segments = new string[rawSegs.Length];
            for (int i = 0; i < rawSegs.Length; i++)
            {
                segments[i] = i == 0 ? rawSegs[i] : rawSegs[i].TrimEnd(' ', '.');
            }
            string normalized = string.Join("\\", segments);
            string lower = normalized.ToLowerInvariant();
            string fileName = segments.Length > 0 ? segments[segments.Length - 1] : "";
            string ext = "";
            try { ext = Path.GetExtension(fileName); } catch { }

            // 2. Запрет системных корней Windows и ProgramData
            for (int i = 0; i < BlockedSystemPrefixes.Length; i++)
            {
                string pref = BlockedSystemPrefixes[i];
                if (MatchesDrivePrefix(lower, pref))
                {
                    reason = "Системная защищённая папка (" + pref + ")";
                    return true;
                }
            }

            // Запрет удаления корня Windows, Users или ProgramData
            if (lower.EndsWith(":\\windows", StringComparison.Ordinal) ||
                lower.EndsWith(":\\users", StringComparison.Ordinal) ||
                lower.EndsWith(":\\programdata", StringComparison.Ordinal))
            {
                reason = "Системный корневой каталог";
                return true;
            }

            // 3. Program Files / Program Files (x86) — запрещено, кроме точного белого списка кэшей Steam/Ubisoft
            if (MatchesDrivePrefix(lower, ":\\program files") || MatchesDrivePrefix(lower, ":\\program files (x86)"))
            {
                if (!IsAllowedProgramFilesCachePath(normalized))
                {
                    reason = "Защищённый каталог Program Files";
                    return true;
                }
            }

            // 4. Защита корня профиля пользователя (C:\Users\<name>) и корней AppData
            bool isUnderUsersProfile = segments.Length >= 3 && string.Equals(segments[1], "Users", StringComparison.OrdinalIgnoreCase);
            if (isUnderUsersProfile)
            {
                if (segments.Length == 3)
                {
                    reason = "Защищённый корень профиля пользователя";
                    return true;
                }
                if (segments.Length == 4 && string.Equals(segments[3], "AppData", StringComparison.OrdinalIgnoreCase))
                {
                    reason = "Защищённый корень AppData";
                    return true;
                }
                if (segments.Length == 5 &&
                    string.Equals(segments[3], "AppData", StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(segments[4], "Local", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(segments[4], "Roaming", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(segments[4], "LocalLow", StringComparison.OrdinalIgnoreCase)))
                {
                    reason = "Защищённый корень AppData\\" + segments[4];
                    return true;
                }
            }

            // 5. Защита личных пользовательских и облачных папок СТРОГО на уровне C:\Users\<user>\<folder> (индекс 3)
            //    или в корне диска <drive>:\<folder> (индекс 1), а НЕ на имени пользователя (индекс 2)!
            if (isUnderUsersProfile && segments.Length >= 4)
            {
                if (IsBlockedUserFolderName(segments[3]))
                {
                    reason = "Личная / облачная папка пользователя (" + segments[3] + ")";
                    return true;
                }
            }
            if (segments.Length >= 2 && !string.Equals(segments[1], "Users", StringComparison.OrdinalIgnoreCase))
            {
                if (IsBlockedUserFolderName(segments[1]))
                {
                    reason = "Личная / облачная папка в корне диска (" + segments[1] + ")";
                    return true;
                }
            }

            // 6. Защита секретов, паролей, кук, автосейвов и баз (в любом сегменте пути!)
            for (int i = 1; i < segments.Length; i++)
            {
                string seg = segments[i];
                if (BlockedSecretNames.Contains(seg))
                {
                    reason = "Защищённые секреты/автосейвы/базы (" + seg + ")";
                    return true;
                }
                for (int p = 0; p < BlockedFileNamePrefixes.Length; p++)
                {
                    if (seg.StartsWith(BlockedFileNamePrefixes[p], StringComparison.OrdinalIgnoreCase))
                    {
                        reason = "Защищённый автосейв/бэкап (" + seg + ")";
                        return true;
                    }
                }
            }

            // 7. Защита подпутей творческого софта, шрифтов пользователя и облачных кэшей
            for (int i = 0; i < BlockedSubpathsExactBoundary.Length; i++)
            {
                if (ContainsSubpathBoundary(lower, BlockedSubpathsExactBoundary[i]))
                {
                    reason = "Защищённый подпуть софта/облака (" + BlockedSubpathsExactBoundary[i] + ")";
                    return true;
                }
            }
            if (lower.IndexOf("\\appdata\\local\\yandex\\yandexdisk", StringComparison.Ordinal) >= 0)
            {
                reason = "Защищённый облачный кэш Яндекс.Диск";
                return true;
            }
            if (lower.IndexOf("\\adobe photoshop", StringComparison.Ordinal) >= 0 &&
                (ContainsSubpathBoundary(lower, "\\presets") ||
                 ContainsSubpathBoundary(lower, "\\settings") ||
                 HasSegmentEndingWith(segments, " settings")))
            {
                reason = "Защищённые пресеты/настройки Adobe Photoshop";
                return true;
            }
            if (lower.IndexOf("\\lightroom\\", StringComparison.Ordinal) >= 0 &&
                ContainsSubpathBoundary(lower, "\\backups"))
            {
                reason = "Защищённые бэкапы каталогов Lightroom";
                return true;
            }
            if ((lower.IndexOf("\\sketchup\\", StringComparison.Ordinal) >= 0 ||
                 lower.IndexOf("\\affinity\\", StringComparison.Ordinal) >= 0) &&
                ContainsSubpathBoundary(lower, "\\autosave"))
            {
                reason = "Защищённые автосейвы SketchUp/Affinity";
                return true;
            }

            // 8. Проверка защищённых расширений (проекты, автосейвы, RAW, шрифты, документы, ключи)
            if (!string.IsNullOrEmpty(ext) && BlockedCreativeAndDocumentExtensions.Contains(ext))
            {
                reason = "Защищённый формат файла (" + ext + ")";
                return true;
            }

            // 9. Защита корня Telegram tdata (разрешены строго tdata\user_data[#N]\cache|media_cache, emoji, temp*)
            int tdataIdx = lower.IndexOf("\\tdata", StringComparison.Ordinal);
            if (tdataIdx >= 0)
            {
                bool isTdataSegment = (tdataIdx + 6 == lower.Length) || (lower[tdataIdx + 6] == '\\');
                if (isTdataSegment)
                {
                    if (!IsAllowedTelegramCachePath(normalized))
                    {
                        reason = "Защищённый корень сессии Telegram (tdata)";
                        return true;
                    }
                }
            }

            return false;
        }

        private static bool IsBlockedUserFolderName(string seg)
        {
            if (string.IsNullOrEmpty(seg))
            {
                return false;
            }
            for (int b = 0; b < BlockedUserFolders.Length; b++)
            {
                if (string.Equals(seg, BlockedUserFolders[b], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            // OneDrive - Personal / OneDrive - Company
            if (seg.StartsWith("OneDrive - ", StringComparison.OrdinalIgnoreCase) ||
                seg.StartsWith("OneDrive_", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        private static bool HasSegmentEndingWith(string[] segments, string suffix)
        {
            for (int i = 1; i < segments.Length; i++)
            {
                if (segments[i].EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool ContainsSubpathBoundary(string lowerPath, string lowerSubpath)
        {
            int idx = lowerPath.IndexOf(lowerSubpath, StringComparison.Ordinal);
            while (idx >= 0)
            {
                int end = idx + lowerSubpath.Length;
                if (end == lowerPath.Length || lowerPath[end] == '\\')
                {
                    return true;
                }
                idx = lowerPath.IndexOf(lowerSubpath, idx + 1, StringComparison.Ordinal);
            }
            return false;
        }

        private static bool MatchesDrivePrefix(string lowerPath, string driveRelativePrefix)
        {
            if (lowerPath.Length < 1 + driveRelativePrefix.Length)
            {
                return false;
            }
            string candidate = lowerPath.Substring(1); // strip drive letter, keep ":\..."
            if (string.Equals(candidate, driveRelativePrefix, StringComparison.Ordinal))
            {
                return true;
            }
            return candidate.StartsWith(driveRelativePrefix + "\\", StringComparison.Ordinal);
        }

        private static bool IsAllowedProgramFilesCachePath(string normalizedPath)
        {
            for (int i = 0; i < AllowedProgramFilesCacheSubpaths.Length; i++)
            {
                string allowed = AllowedProgramFilesCacheSubpaths[i];
                int idx = normalizedPath.IndexOf(allowed, StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    int end = idx + allowed.Length;
                    if (end == normalizedPath.Length || normalizedPath[end] == '\\')
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static bool IsAllowedTelegramCachePath(string normalizedPath)
        {
            int idx = normalizedPath.IndexOf("\\tdata\\", StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }
            string rest = normalizedPath.Substring(idx + 7);
            if (string.IsNullOrEmpty(rest))
            {
                return false;
            }

            string[] parts = rest.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                return false;
            }

            string first = parts[0];
            if (string.Equals(first, "emoji", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Разрешаем строго temp, temp_data, temp<цифры> (НЕ template / temp_session)
            if (string.Equals(first, "temp", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(first, "temp_data", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (first.Length > 4 && first.StartsWith("temp", StringComparison.OrdinalIgnoreCase) && IsAllDigits(first, 4))
            {
                return true;
            }

            // Разрешаем user_data или user_data#<цифры> ТОЛЬКО для подпапок cache и media_cache
            bool isUserData = string.Equals(first, "user_data", StringComparison.OrdinalIgnoreCase);
            if (!isUserData && first.Length > 10 && first.StartsWith("user_data#", StringComparison.OrdinalIgnoreCase))
            {
                isUserData = IsAllDigits(first, 10);
            }
            if (isUserData && parts.Length >= 2)
            {
                string second = parts[1];
                if (string.Equals(second, "cache", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(second, "media_cache", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsAllDigits(string s, int startIndex)
        {
            if (startIndex >= s.Length)
            {
                return false;
            }
            for (int i = startIndex; i < s.Length; i++)
            {
                if (!char.IsDigit(s[i]))
                {
                    return false;
                }
            }
            return true;
        }

        public static bool IsExcludedByPatterns(string fullPath, bool isDirectory, List<string> excludePatterns)
        {
            if (excludePatterns == null || excludePatterns.Count == 0 || string.IsNullOrEmpty(fullPath))
            {
                return false;
            }

            string normPath = NormalizeTargetPath(fullPath);
            string fileName = "";
            string parentDir = "";
            try
            {
                fileName = Path.GetFileName(normPath) ?? "";
                parentDir = (Path.GetDirectoryName(normPath) ?? "").TrimEnd('\\');
            }
            catch
            {
            }

            for (int i = 0; i < excludePatterns.Count; i++)
            {
                string raw = excludePatterns[i];
                if (string.IsNullOrEmpty(raw)) continue;

                string[] parts = raw.Split('|');
                if (parts.Length >= 2 &&
                    (string.Equals(parts[0], "FILE", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(parts[0], "PATH", StringComparison.OrdinalIgnoreCase)))
                {
                    bool isPathRule = string.Equals(parts[0], "PATH", StringComparison.OrdinalIgnoreCase);
                    string baseDir = NormalizeExcludeBaseDir(parts[1]);
                    string mask = parts.Length >= 3 ? parts[2].Trim() : "*";
                    if (string.IsNullOrEmpty(mask)) mask = "*";

                    if (isPathRule)
                    {
                        bool exactOrChild = MatchesPathPattern(normPath, baseDir, true);
                        if (!exactOrChild) continue;
                        if (mask == "*" || mask == "*.*")
                        {
                            return true;
                        }
                        if (!isDirectory && MatchesWildcard(fileName, mask))
                        {
                            return true;
                        }
                    }
                    else
                    {
                        if (isDirectory) continue;
                        if (MatchesPathPattern(parentDir, baseDir, false) &&
                            MatchesWildcard(fileName, mask))
                        {
                            return true;
                        }
                        if ((mask == "*" || mask == "*.*") && MatchesPathPattern(normPath, baseDir, false))
                        {
                            return true;
                        }
                    }
                }
                else
                {
                    // Простой шаблон: либо имя/маска файла, либо путь (с поддержкой wildcards)
                    string pat = raw.Trim();
                    if (pat.IndexOf('\\') >= 0 || pat.IndexOf('/') >= 0)
                    {
                        string normPat = NormalizeExcludeBaseDir(pat);
                        if (MatchesPathPattern(normPath, normPat, true))
                        {
                            return true;
                        }
                    }
                    else if (!isDirectory && MatchesWildcard(fileName, pat))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static string NormalizeExcludeBaseDir(string rawDir)
        {
            if (string.IsNullOrEmpty(rawDir)) return "";
            string cleaned = FormatHelper.StripLongPath(rawDir.Trim()).Replace('/', '\\').TrimEnd('\\');
            if (cleaned.IndexOf('*') >= 0 || cleaned.IndexOf('?') >= 0)
            {
                while (cleaned.IndexOf("\\\\", StringComparison.Ordinal) >= 0)
                {
                    cleaned = cleaned.Replace("\\\\", "\\");
                }
                return cleaned;
            }
            return NormalizeTargetPath(cleaned);
        }

        private static bool MatchesPathPattern(string targetPath, string patternPath, bool allowDescendant)
        {
            if (string.IsNullOrEmpty(targetPath) || string.IsNullOrEmpty(patternPath))
            {
                return false;
            }

            if (patternPath.IndexOf('*') < 0 && patternPath.IndexOf('?') < 0)
            {
                if (string.Equals(targetPath, patternPath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (allowDescendant && targetPath.StartsWith(patternPath + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                return false;
            }

            string[] tSegs = targetPath.Replace('/', '\\').Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            string[] pSegs = patternPath.Replace('/', '\\').Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (tSegs.Length == 0 || pSegs.Length == 0)
            {
                return false;
            }

            if (allowDescendant)
            {
                if (tSegs.Length < pSegs.Length) return false;
            }
            else
            {
                if (tSegs.Length != pSegs.Length) return false;
            }

            // Диск (сегмент 0) обязан совпадать буквально без wildcards
            if (!string.Equals(tSegs[0], pSegs[0], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            for (int i = 1; i < pSegs.Length; i++)
            {
                if (!MatchesWildcard(tSegs[i], pSegs[i]))
                {
                    return false;
                }
            }
            return true;
        }

        public static bool MatchesWildcard(string text, string pattern)
        {
            if (string.IsNullOrEmpty(pattern) || pattern == "*" || pattern == "*.*")
            {
                return true;
            }
            if (text == null)
            {
                return false;
            }

            int ti = 0;
            int pi = 0;
            int starIdx = -1;
            int matchIdx = 0;

            while (ti < text.Length)
            {
                if (pi < pattern.Length && (pattern[pi] == '?' || char.ToLowerInvariant(pattern[pi]) == char.ToLowerInvariant(text[ti])))
                {
                    ti++;
                    pi++;
                }
                else if (pi < pattern.Length && pattern[pi] == '*')
                {
                    starIdx = pi;
                    matchIdx = ti;
                    pi++;
                }
                else if (starIdx != -1)
                {
                    pi = starIdx + 1;
                    matchIdx++;
                    ti = matchIdx;
                }
                else
                {
                    return false;
                }
            }

            while (pi < pattern.Length && pattern[pi] == '*')
            {
                pi++;
            }
            return pi == pattern.Length;
        }

        public static bool IsWithinAllowedRoots(string fullPath, List<string> allowedRoots)
        {
            if (allowedRoots == null || allowedRoots.Count == 0)
            {
                return false;
            }
            string normPath;
            try
            {
                normPath = Path.GetFullPath(FormatHelper.StripLongPath(fullPath)).TrimEnd('\\');
            }
            catch
            {
                return false;
            }

            for (int i = 0; i < allowedRoots.Count; i++)
            {
                string root;
                try
                {
                    root = Path.GetFullPath(FormatHelper.StripLongPath(allowedRoots[i])).TrimEnd('\\');
                }
                catch
                {
                    continue;
                }
                if (string.Equals(normPath, root, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (normPath.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Дедуплицирует список целей ДО обхода (убирает дубли и вложенные подпапки рекурсивных целей),
        /// чтобы не держать HashSet из миллионов путей файлов в RAM.
        /// </summary>
        public static List<CleanupTarget> DeduplicateTargets(List<CleanupTarget> rawTargets)
        {
            List<CleanupTarget> result = new List<CleanupTarget>();
            if (rawTargets == null || rawTargets.Count == 0)
            {
                return result;
            }

            List<string> recursiveWildcardRoots = new List<string>();
            HashSet<string> exactKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // Сначала собираем все рекурсивные директории с маской "*" (от самых коротких корней к длинным)
            List<CleanupTarget> recDirs = new List<CleanupTarget>();
            List<CleanupTarget> others = new List<CleanupTarget>();

            for (int i = 0; i < rawTargets.Count; i++)
            {
                CleanupTarget t = rawTargets[i];
                if (t == null || string.IsNullOrEmpty(t.Path)) continue;
                bool hasExcludes = t.ExcludePatterns != null && t.ExcludePatterns.Count > 0;
                bool isWildcardAll = string.IsNullOrEmpty(t.SearchPattern) || t.SearchPattern == "*" || t.SearchPattern == "*.*";
                if (!t.IsFile && t.Recursive && isWildcardAll && !hasExcludes)
                {
                    recDirs.Add(t);
                }
                else
                {
                    others.Add(t);
                }
            }

            recDirs.Sort(delegate(CleanupTarget a, CleanupTarget b)
            {
                return a.Path.Length.CompareTo(b.Path.Length);
            });

            for (int i = 0; i < recDirs.Count; i++)
            {
                string norm = NormalizeTargetPath(recDirs[i].Path);
                if (IsCoveredByRecursiveRoot(norm, recursiveWildcardRoots))
                {
                    continue;
                }
                recursiveWildcardRoots.Add(norm);
                result.Add(recDirs[i]);
            }

            for (int i = 0; i < others.Count; i++)
            {
                CleanupTarget t = others[i];
                string norm = NormalizeTargetPath(t.Path);
                bool hasExcludes = t.ExcludePatterns != null && t.ExcludePatterns.Count > 0;
                if (!hasExcludes && IsCoveredByRecursiveRoot(norm, recursiveWildcardRoots))
                {
                    continue;
                }
                string excSig = hasExcludes ? string.Join(";", t.ExcludePatterns.ToArray()) : "";
                string key = (t.IsFile ? "F|" : "D|") + norm + "|" + (t.SearchPattern ?? "*") + "|" + (t.Recursive ? "1" : "0") + "|" + excSig;
                if (exactKeys.Add(key))
                {
                    result.Add(t);
                }
            }

            return result;
        }

        private static string NormalizeTargetPath(string path)
        {
            try
            {
                return Path.GetFullPath(FormatHelper.StripLongPath(path)).TrimEnd('\\');
            }
            catch
            {
                return (path ?? "").TrimEnd('\\');
            }
        }

        private static bool IsCoveredByRecursiveRoot(string normPath, List<string> roots)
        {
            for (int i = 0; i < roots.Count; i++)
            {
                string r = roots[i];
                if (string.Equals(normPath, r, StringComparison.OrdinalIgnoreCase) ||
                    normPath.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        public static bool IsProcessRunning(string processName)
        {
            try
            {
                Process[] procs = Process.GetProcessesByName(processName);
                bool running = procs != null && procs.Length > 0;
                if (procs != null)
                {
                    for (int i = 0; i < procs.Length; i++)
                    {
                        try { procs[i].Dispose(); } catch { }
                    }
                }
                return running;
            }
            catch
            {
                return false;
            }
        }

        private sealed class LiveProgressTracker
        {
            private const long ThrottleIntervalMs = 60;
            private readonly Stopwatch _sw;
            private readonly Action<CleanLiveProgress> _callback;
            private readonly bool _isDryRun;
            private readonly long _totalEstimatedBytes;
            private readonly long _totalEstimatedFiles;
            private readonly int _totalItems;

            private int _currentItemIndex;
            private string _currentCategory = "";
            private string _currentPath = "";
            private long _baseBytes;
            private long _baseFiles;
            private long _baseProtected;
            private long _lastEmitMs = -1000;

            public LiveProgressTracker(
                Stopwatch sw,
                Action<CleanLiveProgress> callback,
                bool isDryRun,
                long totalEstimatedBytes,
                long totalEstimatedFiles,
                int totalItems)
            {
                _sw = sw;
                _callback = callback;
                _isDryRun = isDryRun;
                _totalEstimatedBytes = Math.Max(0, totalEstimatedBytes);
                _totalEstimatedFiles = Math.Max(0, totalEstimatedFiles);
                _totalItems = Math.Max(1, totalItems);
            }

            public void BeginItem(int index, string category)
            {
                _currentItemIndex = index;
                _currentCategory = category ?? "";
                _currentPath = "";
                Emit(0, 0, 0, true, false);
            }

            public void CommitItem(CleanItemResult res)
            {
                if (res != null)
                {
                    _baseBytes += res.FreedBytes;
                    _baseFiles += res.DeletedFiles;
                    _baseProtected += res.SkippedRecent + res.BlockedRedZone + res.SkippedReparse;
                }
                _currentItemIndex++;
                Emit(0, 0, 0, true, false);
            }

            public void NotifyFile(CleanItemResult currentRes, string path)
            {
                if (_callback == null) return;
                _currentPath = path ?? "";
                long nowMs = _sw.ElapsedMilliseconds;
                if (nowMs - _lastEmitMs < ThrottleIntervalMs)
                {
                    return;
                }
                long curBytes = currentRes != null ? currentRes.FreedBytes : 0;
                long curFiles = currentRes != null ? currentRes.DeletedFiles : 0;
                long curProt = currentRes != null ? (currentRes.SkippedRecent + currentRes.BlockedRedZone + currentRes.SkippedReparse) : 0;
                Emit(curBytes, curFiles, curProt, true, false);
            }

            public void Complete()
            {
                Emit(0, 0, 0, true, true);
            }

            private void Emit(long itemBytes, long itemFiles, long itemProtected, bool force, bool isFinal)
            {
                if (_callback == null) return;
                long nowMs = _sw.ElapsedMilliseconds;
                if (!force && (nowMs - _lastEmitMs < ThrottleIntervalMs))
                {
                    return;
                }
                _lastEmitMs = nowMs;

                long totalBytes = _baseBytes + itemBytes;
                long totalFiles = _baseFiles + itemFiles;
                long totalProtected = _baseProtected + itemProtected;

                int pct;
                if (isFinal)
                {
                    pct = 100;
                }
                else
                {
                    int itemPct = (int)Math.Floor((double)_currentItemIndex * 100.0 / (double)_totalItems);
                    if (_totalEstimatedBytes > 0)
                    {
                        int bytePct = (int)Math.Round((double)totalBytes * 100.0 / (double)_totalEstimatedBytes);
                        pct = Math.Max(itemPct, Math.Min(99, bytePct));
                    }
                    else if (_totalEstimatedFiles > 0)
                    {
                        int filePct = (int)Math.Round((double)totalFiles * 100.0 / (double)_totalEstimatedFiles);
                        pct = Math.Max(itemPct, Math.Min(99, filePct));
                    }
                    else
                    {
                        pct = Math.Min(99, itemPct);
                    }
                    if (pct < 0) pct = 0;
                    if (pct > 99) pct = 99;
                }

                CleanLiveProgress snap = new CleanLiveProgress();
                snap.ProcessedBytes = totalBytes;
                snap.ProcessedFiles = totalFiles;
                snap.ProtectedCount = totalProtected;
                snap.CurrentCategory = _currentCategory;
                snap.CurrentPath = _currentPath;
                snap.Percent = pct;
                snap.IsDryRun = _isDryRun;
                snap.ElapsedSeconds = _sw.Elapsed.TotalSeconds;

                try
                {
                    _callback(snap);
                }
                catch
                {
                }
            }
        }

        public static CleanSummary Execute(
            string driveRoot,
            List<CleanupItem> selectedItems,
            bool dryRun,
            CancellationToken ct,
            Action<string, int> progressCallback)
        {
            return Execute(driveRoot, selectedItems, dryRun, ct, progressCallback, null, null);
        }

        public static CleanSummary Execute(
            string driveRoot,
            List<CleanupItem> selectedItems,
            bool dryRun,
            CancellationToken ct,
            Action<string, int> progressCallback,
            Action<CleanLiveProgress> liveProgress)
        {
            return Execute(driveRoot, selectedItems, dryRun, ct, progressCallback, liveProgress, null);
        }

        public static CleanSummary Execute(
            string driveRoot,
            List<CleanupItem> selectedItems,
            bool dryRun,
            CancellationToken ct,
            Action<string, int> progressCallback,
            Action<CleanLiveProgress> liveProgress,
            string explicitJournalPath)
        {
            Stopwatch sw = Stopwatch.StartNew();
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);

            CleanSummary summary = new CleanSummary();
            summary.DriveRoot = root;
            summary.DryRun = dryRun;
            summary.ExecutedAt = DateTime.Now;
            summary.DriveBefore = NativeWin32.GetDriveUsage(root);

            if (selectedItems == null || selectedItems.Count == 0)
            {
                summary.DriveAfter = summary.DriveBefore;
                return summary;
            }

            long totalEstBytes = 0;
            long totalEstFiles = 0;
            int actionableCount = 0;
            for (int i = 0; i < selectedItems.Count; i++)
            {
                if (!selectedItems[i].InspectOnly)
                {
                    actionableCount++;
                    if (selectedItems[i].EstimatedBytes > 0) totalEstBytes += selectedItems[i].EstimatedBytes;
                    if (selectedItems[i].EstimatedFiles > 0) totalEstFiles += selectedItems[i].EstimatedFiles;
                }
            }

            LiveProgressTracker tracker = liveProgress != null
                ? new LiveProgressTracker(sw, liveProgress, dryRun, totalEstBytes, totalEstFiles, Math.Max(1, actionableCount))
                : null;

            CleanJournalWriter journal = dryRun ? null : new CleanJournalWriter(explicitJournalPath);
            try
            {
                int total = selectedItems.Count;
                int actionableIndex = 0;
                for (int i = 0; i < total; i++)
                {
                    if (ct.IsCancellationRequested)
                    {
                        break;
                    }

                    CleanupItem item = selectedItems[i];
                    if (item.InspectOnly)
                    {
                        continue;
                    }

                    int pct = (int)((double)i * 100.0 / (double)total);
                    if (progressCallback != null)
                    {
                        progressCallback((dryRun ? "[Предпросмотр] " : "[Очистка] ") + item.Name, pct);
                    }
                    if (tracker != null)
                    {
                        tracker.BeginItem(actionableIndex, item.Name);
                    }

                    CleanItemResult res = ExecuteSingleItemCore(root, item, dryRun, ct, tracker, journal);
                    summary.Items.Add(res);
                    summary.TotalFreedBytes += res.FreedBytes;
                    summary.TotalDeletedFiles += res.DeletedFiles;
                    summary.TotalDeletedDirs += res.DeletedDirs;
                    summary.TotalSkippedLocked += res.SkippedLocked;
                    summary.TotalSkippedRecent += res.SkippedRecent;
                    summary.TotalBlockedRedZone += res.BlockedRedZone;
                    summary.TotalSkippedReparse += res.SkippedReparse;
                    if (res.LockedFilePaths != null && res.LockedFilePaths.Count > 0)
                    {
                        for (int lp = 0; lp < res.LockedFilePaths.Count; lp++)
                        {
                            AddLockedFilePath(summary.LockedFilePaths, res.LockedFilePaths[lp]);
                        }
                    }

                    if (tracker != null)
                    {
                        tracker.CommitItem(res);
                    }
                    actionableIndex++;
                }
            }
            finally
            {
                if (journal != null)
                {
                    if (journal.IsActive)
                    {
                        summary.JournalPath = journal.FilePath;
                        summary.JournalEntryCount = journal.EntryCount;
                    }
                    journal.Dispose();
                }
            }

            summary.DriveAfter = NativeWin32.GetDriveUsage(root);
            sw.Stop();
            summary.DurationSeconds = sw.Elapsed.TotalSeconds;
            if (tracker != null)
            {
                tracker.Complete();
            }
            if (progressCallback != null)
            {
                progressCallback(dryRun ? "Предпросмотр завершён." : "Очистка завершена.", 100);
            }
            return summary;
        }

        public static CleanItemResult ExecuteSingleItem(string driveRoot, CleanupItem item, bool dryRun, CancellationToken ct)
        {
            return ExecuteSingleItemCore(driveRoot, item, dryRun, ct, null, null);
        }

        private static CleanItemResult ExecuteSingleItemCore(
            string driveRoot,
            CleanupItem item,
            bool dryRun,
            CancellationToken ct,
            LiveProgressTracker tracker,
            CleanJournalWriter journal)
        {
            CleanItemResult res = new CleanItemResult();
            res.ItemId = item.Id;
            res.ItemName = item.Name;
            res.Source = item.Source;
            res.Zone = item.Zone;
            res.DryRun = dryRun;
            res.Success = true;

            if (item.InspectOnly)
            {
                res.Message = "Только обзор — автоудаление отключено.";
                return res;
            }

            if ((item.CheckPhotoshopClosed || string.Equals(item.Id, "green_ps_scratch", StringComparison.OrdinalIgnoreCase)) &&
                IsProcessRunning("Photoshop"))
            {
                if (!dryRun)
                {
                    res.Success = false;
                    res.Message = "Пропущено: сейчас запущен Adobe Photoshop. Закройте Photoshop перед удалением Scratch-файлов.";
                    return res;
                }
            }

            switch (item.ActionType)
            {
                case CleanupActionType.WindowsUpdateCache:
                    ExecuteWindowsUpdateCleanup(item, dryRun, ct, res, tracker, journal);
                    return res;

                case CleanupActionType.DeliveryOptimizationCache:
                    ExecuteDeliveryOptimizationCleanup(item, dryRun, ct, res, tracker, journal);
                    return res;

                case CleanupActionType.DismComponentCleanup:
                    ExecuteDismCleanup(dryRun, ct, res, journal);
                    return res;

                case CleanupActionType.EmptyRecycleBin:
                    ExecuteRecycleBinCleanup(driveRoot, dryRun, res, journal);
                    return res;

                case CleanupActionType.VssResize10Percent:
                    ExecuteVssCommand(driveRoot, false, dryRun, ct, res, journal);
                    return res;

                case CleanupActionType.VssDeleteAll:
                    ExecuteVssCommand(driveRoot, true, dryRun, ct, res, journal);
                    return res;

                case CleanupActionType.HibernationReduced:
                    ExecutePowerCfg(true, dryRun, item, ct, res, journal);
                    return res;

                case CleanupActionType.HibernationOff:
                    ExecutePowerCfg(false, dryRun, item, ct, res, journal);
                    return res;

                case CleanupActionType.DriverStoreClean:
                    ExecuteDriverStoreCleanup(dryRun, ct, res, journal);
                    return res;

                case CleanupActionType.CompactOsEnable:
                    ExecuteCompactOsEnable(dryRun, ct, res, journal);
                    return res;

                default:
                    ExecuteFileSystemTargets(item, dryRun, ct, res, tracker, journal);
                    if (dryRun && (item.CheckPhotoshopClosed || string.Equals(item.Id, "green_ps_scratch", StringComparison.OrdinalIgnoreCase)) && IsProcessRunning("Photoshop"))
                    {
                        res.Message += " [Внимание: Photoshop запущен — закройте перед реальной очисткой!]";
                    }
                    return res;
            }
        }

        private static void ExecuteFileSystemTargets(
            CleanupItem item,
            bool dryRun,
            CancellationToken ct,
            CleanItemResult res,
            LiveProgressTracker tracker,
            CleanJournalWriter journal)
        {
            DateTime cutoffUtc = item.MinAgeHours > 0
                ? DateTime.UtcNow.AddHours(-item.MinAgeHours)
                : DateTime.MaxValue;

            List<CleanupTarget> dedupTargets = DeduplicateTargets(item.Targets);

            for (int i = 0; i < dedupTargets.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }
                CleanupTarget target = dedupTargets[i];
                if (string.IsNullOrEmpty(target.Path))
                {
                    continue;
                }

                string redReason;
                if (IsRedZonePath(target.Path, out redReason))
                {
                    res.BlockedRedZone++;
                    res.Message = "Заблокировано Red-Zone: " + redReason;
                    if (tracker != null) tracker.NotifyFile(res, target.Path);
                    continue;
                }

                if (!IsWithinAllowedRoots(target.Path, item.AllowedRoots))
                {
                    res.BlockedRedZone++;
                    res.Message = "Путь вне AllowedRoots";
                    if (tracker != null) tracker.NotifyFile(res, target.Path);
                    continue;
                }

                if (NativeWin32.HasReparsePointInPath(target.Path))
                {
                    res.SkippedReparse++;
                    if (tracker != null) tracker.NotifyFile(res, target.Path);
                    continue;
                }

                if (target.IsFile)
                {
                    ProcessSingleFile(target.Path, item.Name, item.AllowedRoots, target.ExcludePatterns, item.MinAgeHours, cutoffUtc, dryRun, res, tracker, journal);
                }
                else if (NativeWin32.IsDirectorySafe(target.Path))
                {
                    ProcessDirectorySafe(
                        target.Path,
                        target.SearchPattern,
                        target.Recursive,
                        target.DeleteRootFolder,
                        item.Name,
                        item.AllowedRoots,
                        target.ExcludePatterns,
                        item.MinAgeHours,
                        cutoffUtc,
                        dryRun,
                        0,
                        ct,
                        res,
                        tracker,
                        journal);
                }
            }

            if (string.IsNullOrEmpty(res.Message))
            {
                res.Message = dryRun
                    ? string.Format("Будет освобождено {0} ({1} файлов)", FormatHelper.FormatBytes(res.FreedBytes), res.DeletedFiles)
                    : string.Format("Освобождено {0} ({1} файлов)", FormatHelper.FormatBytes(res.FreedBytes), res.DeletedFiles);
            }
        }

        private static void ProcessSingleFile(
            string filePath,
            string categoryName,
            List<string> allowedRoots,
            List<string> excludePatterns,
            int minAgeHours,
            DateTime cutoffUtc,
            bool dryRun,
            CleanItemResult res,
            LiveProgressTracker tracker,
            CleanJournalWriter journal)
        {
            string redReason;
            if (IsRedZonePath(filePath, out redReason))
            {
                res.BlockedRedZone++;
                if (tracker != null) tracker.NotifyFile(res, filePath);
                return;
            }
            if (!IsWithinAllowedRoots(filePath, allowedRoots))
            {
                res.BlockedRedZone++;
                if (tracker != null) tracker.NotifyFile(res, filePath);
                return;
            }
            if (IsExcludedByPatterns(filePath, false, excludePatterns))
            {
                return;
            }
            if (NativeWin32.HasReparsePointInPath(filePath))
            {
                res.SkippedReparse++;
                if (tracker != null) tracker.NotifyFile(res, filePath);
                return;
            }

            string dir = Path.GetDirectoryName(filePath);
            string name = Path.GetFileName(filePath);
            if (string.IsNullOrEmpty(dir) || string.IsNullOrEmpty(name))
            {
                return;
            }

            int err;
            List<Win32FindEntry> matches = NativeWin32.EnumerateDirectory(dir, name, out err);
            for (int i = 0; i < matches.Count; i++)
            {
                Win32FindEntry e = matches[i];
                if (e.IsDirectory) continue;
                string exactPath = Path.Combine(dir, e.Name);
                if (e.IsReparsePoint)
                {
                    res.SkippedReparse++;
                    if (tracker != null) tracker.NotifyFile(res, exactPath);
                    continue;
                }
                if (e.IsCloudPlaceholder)
                {
                    continue;
                }
                if (IsEntryRecent(e, minAgeHours, cutoffUtc))
                {
                    res.SkippedRecent++;
                    if (tracker != null) tracker.NotifyFile(res, exactPath);
                    continue;
                }

                if (IsExcludedByPatterns(exactPath, false, excludePatterns))
                {
                    continue;
                }
                if (dryRun)
                {
                    res.FreedBytes += e.SizeBytes;
                    res.DeletedFiles++;
                }
                else
                {
                    int delErr;
                    if (NativeWin32.TryDeleteFile(exactPath, out delErr))
                    {
                        res.FreedBytes += e.SizeBytes;
                        res.DeletedFiles++;
                        if (journal != null) journal.WriteEntry(categoryName, exactPath, e.SizeBytes, "Удалено");
                    }
                    else
                    {
                        res.SkippedLocked++;
                        AddLockedFilePath(res.LockedFilePaths, exactPath);
                        if (journal != null) journal.WriteEntry(categoryName, exactPath, e.SizeBytes, "Пропущено (занято)");
                    }
                }
                if (tracker != null) tracker.NotifyFile(res, exactPath);
            }
        }

        /// <summary>
        /// Возвращает true, если папка была полностью очищена от всех дочерних элементов и может быть удалена.
        /// </summary>
        private static bool ProcessDirectorySafe(
            string dirPath,
            string searchPattern,
            bool recursive,
            bool deleteThisDir,
            string categoryName,
            List<string> allowedRoots,
            List<string> excludePatterns,
            int minAgeHours,
            DateTime cutoffUtc,
            bool dryRun,
            int depth,
            CancellationToken ct,
            CleanItemResult res,
            LiveProgressTracker tracker,
            CleanJournalWriter journal)
        {
            if (ct.IsCancellationRequested || depth > MaxDeleteDepth)
            {
                return false;
            }

            string redReason;
            if (IsRedZonePath(dirPath, out redReason))
            {
                res.BlockedRedZone++;
                if (tracker != null) tracker.NotifyFile(res, dirPath);
                return false;
            }
            if (!IsWithinAllowedRoots(dirPath, allowedRoots))
            {
                res.BlockedRedZone++;
                if (tracker != null) tracker.NotifyFile(res, dirPath);
                return false;
            }
            if (IsExcludedByPatterns(dirPath, true, excludePatterns))
            {
                return false;
            }
            if (NativeWin32.IsReparsePointPath(dirPath))
            {
                res.SkippedReparse++;
                if (tracker != null) tracker.NotifyFile(res, dirPath);
                return false;
            }

            bool isWildcardAll = string.IsNullOrEmpty(searchPattern) || searchPattern == "*" || searchPattern == "*.*";
            int err;

            if (!isWildcardAll)
            {
                List<Win32FindEntry> matched = NativeWin32.EnumerateDirectory(dirPath, searchPattern, out err);
                for (int i = 0; i < matched.Count; i++)
                {
                    if (ct.IsCancellationRequested) return false;
                    Win32FindEntry e = matched[i];
                    if (e.IsDirectory) continue;
                    string fp = dirPath + "\\" + e.Name;
                    if (e.IsReparsePoint)
                    {
                        res.SkippedReparse++;
                        if (tracker != null) tracker.NotifyFile(res, fp);
                        continue;
                    }
                    if (e.IsCloudPlaceholder) continue;
                    if (IsEntryRecent(e, minAgeHours, cutoffUtc))
                    {
                        res.SkippedRecent++;
                        if (tracker != null) tracker.NotifyFile(res, fp);
                        continue;
                    }

                    if (IsExcludedByPatterns(fp, false, excludePatterns))
                    {
                        continue;
                    }
                    if (IsRedZonePath(fp, out redReason) || !IsWithinAllowedRoots(fp, allowedRoots))
                    {
                        res.BlockedRedZone++;
                        if (tracker != null) tracker.NotifyFile(res, fp);
                        continue;
                    }

                    if (dryRun)
                    {
                        res.FreedBytes += e.SizeBytes;
                        res.DeletedFiles++;
                    }
                    else
                    {
                        int delErr;
                        if (NativeWin32.TryDeleteFile(fp, out delErr))
                        {
                            res.FreedBytes += e.SizeBytes;
                            res.DeletedFiles++;
                            if (journal != null) journal.WriteEntry(categoryName, fp, e.SizeBytes, "Удалено");
                        }
                        else
                        {
                            res.SkippedLocked++;
                            AddLockedFilePath(res.LockedFilePaths, fp);
                            if (journal != null) journal.WriteEntry(categoryName, fp, e.SizeBytes, "Пропущено (занято)");
                        }
                    }
                    if (tracker != null) tracker.NotifyFile(res, fp);
                }

                if (recursive)
                {
                    List<Win32FindEntry> subEntries = NativeWin32.EnumerateDirectory(dirPath, "*", out err);
                    for (int i = 0; i < subEntries.Count; i++)
                    {
                        if (ct.IsCancellationRequested) return false;
                        Win32FindEntry e = subEntries[i];
                        if (e.IsReparsePoint)
                        {
                            res.SkippedReparse++;
                            continue;
                        }
                        if (e.IsDirectory && !e.IsCloudPlaceholder)
                        {
                            string subDir = dirPath + "\\" + e.Name;
                            if (!IsExcludedByPatterns(subDir, true, excludePatterns))
                            {
                                ProcessDirectorySafe(subDir, searchPattern, true, false, categoryName, allowedRoots, excludePatterns, minAgeHours, cutoffUtc, dryRun, depth + 1, ct, res, tracker, journal);
                            }
                        }
                    }
                }
                return false;
            }

            // Full directory contents traversal (post-order for clean empty dir removal)
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dirPath, "*", out err);
            if (err != 0 && entries.Count == 0)
            {
                return false;
            }

            bool allChildrenRemoved = true;

            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested) return false;
                Win32FindEntry e = entries[i];
                string childPath = dirPath + "\\" + e.Name;
                if (e.IsReparsePoint)
                {
                    // NEVER descend into junction/symlink and NEVER delete target!
                    res.SkippedReparse++;
                    allChildrenRemoved = false;
                    if (tracker != null) tracker.NotifyFile(res, childPath);
                    continue;
                }
                if (e.IsCloudPlaceholder)
                {
                    allChildrenRemoved = false;
                    continue;
                }

                if (IsExcludedByPatterns(childPath, e.IsDirectory, excludePatterns))
                {
                    allChildrenRemoved = false;
                    continue;
                }
                if (IsRedZonePath(childPath, out redReason) || !IsWithinAllowedRoots(childPath, allowedRoots))
                {
                    res.BlockedRedZone++;
                    allChildrenRemoved = false;
                    if (tracker != null) tracker.NotifyFile(res, childPath);
                    continue;
                }

                if (e.IsDirectory)
                {
                    if (recursive)
                    {
                        bool canRemoveSubDir = !IsEntryRecent(e, minAgeHours, cutoffUtc);
                        bool subRemoved = ProcessDirectorySafe(
                            childPath, "*", true, canRemoveSubDir, categoryName, allowedRoots, excludePatterns, minAgeHours, cutoffUtc, dryRun, depth + 1, ct, res, tracker, journal);
                        if (!subRemoved || !canRemoveSubDir)
                        {
                            allChildrenRemoved = false;
                        }
                    }
                    else
                    {
                        allChildrenRemoved = false;
                    }
                }
                else
                {
                    if (IsEntryRecent(e, minAgeHours, cutoffUtc))
                    {
                        res.SkippedRecent++;
                        allChildrenRemoved = false;
                        if (tracker != null) tracker.NotifyFile(res, childPath);
                        continue;
                    }

                    if (dryRun)
                    {
                        res.FreedBytes += e.SizeBytes;
                        res.DeletedFiles++;
                    }
                    else
                    {
                        int delErr;
                        if (NativeWin32.TryDeleteFile(childPath, out delErr))
                        {
                            res.FreedBytes += e.SizeBytes;
                            res.DeletedFiles++;
                            if (journal != null) journal.WriteEntry(categoryName, childPath, e.SizeBytes, "Удалено");
                        }
                        else
                        {
                            res.SkippedLocked++;
                            AddLockedFilePath(res.LockedFilePaths, childPath);
                            allChildrenRemoved = false;
                            if (journal != null) journal.WriteEntry(categoryName, childPath, e.SizeBytes, "Пропущено (занято)");
                        }
                    }
                    if (tracker != null) tracker.NotifyFile(res, childPath);
                }
            }

            if (deleteThisDir && allChildrenRemoved && !ct.IsCancellationRequested)
            {
                if (dryRun)
                {
                    res.DeletedDirs++;
                    return true;
                }
                else
                {
                    int rmErr;
                    if (NativeWin32.TryRemoveEmptyDirectory(dirPath, out rmErr))
                    {
                        res.DeletedDirs++;
                        if (journal != null) journal.WriteEntry(categoryName, dirPath, 0, "Папка удалена");
                        return true;
                    }
                    return false;
                }
            }

            return false;
        }

        private static void ExecuteWindowsUpdateCleanup(CleanupItem item, bool dryRun, CancellationToken ct, CleanItemResult res, LiveProgressTracker tracker, CleanJournalWriter journal)
        {
            if (dryRun)
            {
                ExecuteFileSystemTargets(item, true, ct, res, tracker, null);
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для остановки wuauserv/bits.";
                return;
            }

            bool wuWasRunning;
            bool wuStopped;
            string wuErr;
            StopServiceIfRunning("wuauserv", 15000, out wuWasRunning, out wuStopped, out wuErr);
            if (!wuStopped)
            {
                if (wuWasRunning) StartServiceSafe("wuauserv", 10000);
                res.Success = false;
                res.Message = "Не удалось остановить службу Windows Update (возможно, прямо сейчас идёт установка обновлений). Очистка безопасно прервана." +
                              (string.IsNullOrEmpty(wuErr) ? "" : " (" + wuErr + ")");
                return;
            }

            bool bitsWasRunning;
            bool bitsStopped;
            string bitsErr;
            StopServiceIfRunning("bits", 15000, out bitsWasRunning, out bitsStopped, out bitsErr);
            if (!bitsStopped)
            {
                if (bitsWasRunning) StartServiceSafe("bits", 10000);
                if (wuWasRunning) StartServiceSafe("wuauserv", 10000);
                res.Success = false;
                res.Message = "Не удалось остановить службу BITS. Очистка SoftwareDistribution безопасно прервана." +
                              (string.IsNullOrEmpty(bitsErr) ? "" : " (" + bitsErr + ")");
                return;
            }

            try
            {
                ExecuteFileSystemTargets(item, false, ct, res, tracker, journal);
            }
            finally
            {
                if (bitsWasRunning) StartServiceSafe("bits", 10000);
                if (wuWasRunning) StartServiceSafe("wuauserv", 10000);
            }
        }

        private static void ExecuteDeliveryOptimizationCleanup(CleanupItem item, bool dryRun, CancellationToken ct, CleanItemResult res, LiveProgressTracker tracker, CleanJournalWriter journal)
        {
            if (dryRun)
            {
                ExecuteFileSystemTargets(item, true, ct, res, tracker, null);
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для очистки Delivery Optimization.";
                return;
            }

            // Сначала измеряем текущий размер кэша Delivery Optimization, чтобы честно оценить штатную очистку
            long beforeCacheBytes = MeasureItemTargetsQuick(item, ct);

            // Штатный командлет PowerShell работает даже когда служба DoSvc защищена ACL
            string psOut;
            int psCode = SystemInspectors.RunProcessCapture(
                "powershell.exe",
                "-NoProfile -ExecutionPolicy Bypass -Command \"Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue\"",
                25000,
                ct,
                out psOut);

            if (ct.IsCancellationRequested)
            {
                res.Success = false;
                res.Message = "Отменено пользователем.";
                return;
            }

            long afterPsCacheBytes = MeasureItemTargetsQuick(item, ct);
            long psFreed = beforeCacheBytes > afterPsCacheBytes ? (beforeCacheBytes - afterPsCacheBytes) : 0;

            bool doWasRunning;
            bool doStopped;
            string doErr;
            StopServiceIfRunning("DoSvc", 10000, out doWasRunning, out doStopped, out doErr);
            try
            {
                if (doStopped)
                {
                    ExecuteFileSystemTargets(item, false, ct, res, tracker, journal);
                }
            }
            finally
            {
                if (doWasRunning) StartServiceSafe("DoSvc", 10000);
            }

            res.FreedBytes += psFreed;
            if (journal != null && psFreed > 0)
            {
                journal.WriteEntry(item.Name, "Delete-DeliveryOptimizationCache", psFreed, "Удалено");
            }
            res.Message = string.Format("Освобождено {0} (штатный DeliveryOptimizationCache{1})",
                FormatHelper.FormatBytes(res.FreedBytes),
                res.DeletedFiles > 0 ? (" + " + res.DeletedFiles + " файлов") : (psCode == 0 ? "" : ", DoSvc защищена ОС"));
        }

        private static long MeasureItemTargetsQuick(CleanupItem item, CancellationToken ct)
        {
            long total = 0;
            List<CleanupTarget> targets = DeduplicateTargets(item.Targets);
            for (int i = 0; i < targets.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                if (!targets[i].IsFile && NativeWin32.IsDirectorySafe(targets[i].Path))
                {
                    long b, f, sr, srz, srp;
                    FastScanner.MeasureDirectorySafe(targets[i].Path, "*", true, 0, DateTime.MaxValue, true, null, 0, ct, out b, out f, out sr, out srz, out srp);
                    total += b;
                }
            }
            return total;
        }

        private static void ExecuteDismCleanup(bool dryRun, CancellationToken ct, CleanItemResult res, CleanJournalWriter journal)
        {
            if (dryRun)
            {
                res.Message = "В боевом режиме выполнит: dism.exe /Online /Cleanup-Image /StartComponentCleanup";
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для DISM.";
                return;
            }

            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            DriveUsageInfo before = NativeWin32.GetDriveUsage(osRoot);
            string output;
            int code = SystemInspectors.RunProcessCapture("dism.exe", "/Online /Cleanup-Image /StartComponentCleanup", 600000, ct, out output);
            DriveUsageInfo after = NativeWin32.GetDriveUsage(osRoot);
            long delta = Math.Max(0, after.FreeBytes - before.FreeBytes);
            res.FreedBytes = delta;
            res.Success = (code == 0);
            if (code == -3 || ct.IsCancellationRequested)
            {
                res.Message = "DISM отменён пользователем.";
            }
            else
            {
                res.Message = code == 0
                    ? string.Format("DISM успешно очистил WinSxS. Освобождено по факту: {0}", FormatHelper.FormatBytes(delta))
                    : string.Format("DISM завершился с кодом {0}", code);
            }
            if (journal != null)
            {
                journal.WriteEntry(res.ItemName, "DISM StartComponentCleanup", delta, res.Success ? "Выполнено" : res.Message);
            }
        }

        private static void ExecuteRecycleBinCleanup(string driveRoot, bool dryRun, CleanItemResult res, CleanJournalWriter journal)
        {
            long rbSize;
            long rbCount;
            NativeWin32.QueryRecycleBin(driveRoot, out rbSize, out rbCount);

            if (dryRun)
            {
                res.FreedBytes = rbSize;
                res.DeletedFiles = rbCount;
                res.Message = string.Format("Будет очищена Корзина: {0} ({1} объектов)", FormatHelper.FormatBytes(rbSize), rbCount);
                return;
            }

            string err;
            if (NativeWin32.EmptyRecycleBin(driveRoot, out err))
            {
                res.FreedBytes = rbSize;
                res.DeletedFiles = rbCount;
                res.Message = string.Format("Корзина очищена: {0}", FormatHelper.FormatBytes(rbSize));
                if (journal != null)
                {
                    journal.WriteEntry(res.ItemName, driveRoot + "$Recycle.Bin", rbSize, "Очищено");
                }
            }
            else
            {
                res.Success = false;
                res.Message = "Ошибка очистки Корзины: " + err;
                if (journal != null)
                {
                    journal.WriteEntry(res.ItemName, driveRoot + "$Recycle.Bin", 0, res.Message);
                }
            }
        }

        private static void ExecuteVssCommand(string driveRoot, bool deleteAll, bool dryRun, CancellationToken ct, CleanItemResult res, CleanJournalWriter journal)
        {
            string driveLetter = driveRoot.Substring(0, 2);
            string args = deleteAll
                ? string.Format("delete shadows /for={0} /all /quiet", driveLetter)
                : string.Format("resize shadowstorage /for={0} /on={0} /maxsize=10%", driveLetter);

            if (dryRun)
            {
                res.Message = "В боевом режиме выполнит: vssadmin " + args;
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для управления VSS.";
                return;
            }

            DriveUsageInfo before = NativeWin32.GetDriveUsage(driveRoot);
            string output;
            int code = SystemInspectors.RunProcessCapture("vssadmin.exe", args, 120000, ct, out output);
            DriveUsageInfo after = NativeWin32.GetDriveUsage(driveRoot);

            long delta = after.FreeBytes - before.FreeBytes;
            if (delta > 0)
            {
                res.FreedBytes = delta;
            }
            res.Success = (code == 0);
            if (code == -3 || ct.IsCancellationRequested)
            {
                res.Message = "Команда VSS отменена пользователем.";
            }
            else
            {
                res.Message = code == 0
                    ? string.Format("VSS выполнен успешно. Освобождено по факту: {0}", FormatHelper.FormatBytes(Math.Max(0, delta)))
                    : string.Format("vssadmin вернул код {0}: {1}", code, TrimSingleLine(output));
            }
            if (journal != null)
            {
                journal.WriteEntry(res.ItemName, "vssadmin " + args, Math.Max(0, delta), res.Success ? "Выполнено" : res.Message);
            }
        }

        private static void ExecutePowerCfg(bool reduced, bool dryRun, CleanupItem item, CancellationToken ct, CleanItemResult res, CleanJournalWriter journal)
        {
            string args = reduced ? "/h /type reduced" : "/h off";
            if (dryRun)
            {
                res.FreedBytes = item.EstimatedBytes;
                res.Message = "В боевом режиме выполнит: powercfg " + args;
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для powercfg.";
                return;
            }

            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            DriveUsageInfo before = NativeWin32.GetDriveUsage(osRoot);
            string output;
            int code = SystemInspectors.RunProcessCapture("powercfg.exe", args, 30000, ct, out output);
            DriveUsageInfo after = NativeWin32.GetDriveUsage(osRoot);

            long delta = after.FreeBytes - before.FreeBytes;
            if (delta > 0)
            {
                res.FreedBytes = delta;
            }
            res.Success = (code == 0);
            if (code == -3 || ct.IsCancellationRequested)
            {
                res.Message = "Команда powercfg отменена пользователем.";
            }
            else
            {
                res.Message = code == 0
                    ? string.Format("powercfg {0} выполнен. Освобождено: {1}", args, FormatHelper.FormatBytes(Math.Max(0, delta)))
                    : string.Format("powercfg вернул код {0}: {1}", code, TrimSingleLine(output));
            }
            if (journal != null)
            {
                journal.WriteEntry(res.ItemName, "powercfg " + args, Math.Max(0, delta), res.Success ? "Выполнено" : res.Message);
            }
        }

        private static void AddLockedFilePath(List<string> list, string path)
        {
            if (list == null || string.IsNullOrEmpty(path) || list.Count >= MaxLockedFilePaths)
            {
                return;
            }
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], path, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
            list.Add(path);
        }

        private static void ExecuteDriverStoreCleanup(bool dryRun, CancellationToken ct, CleanItemResult res, CleanJournalWriter journal)
        {
            string drvErr;
            List<DriverPackageEntry> all = DriverStoreCleaner.EnumerateDrivers(ct, out drvErr);
            if (!string.IsNullOrEmpty(drvErr))
            {
                res.Success = false;
                res.Message = drvErr;
                return;
            }

            List<DriverPackageEntry> toDelete = new List<DriverPackageEntry>();
            long estBytes = 0;
            for (int i = 0; i < all.Count; i++)
            {
                if (all[i].CanSafelyDelete)
                {
                    toDelete.Add(all[i]);
                    estBytes += all[i].EstimatedBytes;
                }
            }

            if (toDelete.Count == 0)
            {
                res.Message = "Устаревшие неактивные дубликаты драйверов не найдены.";
                return;
            }

            if (dryRun)
            {
                res.FreedBytes = estBytes;
                res.DeletedFiles = toDelete.Count;
                res.Message = string.Format("Будет удалено {0} устаревших пакетов драйверов (~{1}) через pnputil (без /force)", toDelete.Count, FormatHelper.FormatBytes(estBytes));
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для очистки DriverStore.";
                return;
            }

            long deletedCount = 0;
            long skippedCount = 0;
            long freedBytes = 0;
            for (int i = 0; i < toDelete.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                DriverPackageEntry pkg = toDelete[i];
                string msg;
                if (DriverStoreCleaner.DeleteDriverPackageSafe(pkg.PublishedName, ct, out msg))
                {
                    deletedCount++;
                    freedBytes += pkg.EstimatedBytes;
                    if (journal != null) journal.WriteEntry(res.ItemName, pkg.PublishedName + " (" + pkg.OriginalName + ")", pkg.EstimatedBytes, "Удалено");
                }
                else
                {
                    skippedCount++;
                    if (journal != null) journal.WriteEntry(res.ItemName, pkg.PublishedName + " (" + pkg.OriginalName + ")", 0, msg);
                }
            }

            res.DeletedFiles = deletedCount;
            res.SkippedLocked = skippedCount;
            res.FreedBytes = freedBytes;
            res.Success = deletedCount > 0 || skippedCount == 0;
            res.Message = string.Format("Удалено пакетов драйверов: {0} (~{1}){2}",
                deletedCount,
                FormatHelper.FormatBytes(freedBytes),
                skippedCount > 0 ? string.Format(", пропущено занятых: {0}", skippedCount) : "");
        }

        private static void ExecuteCompactOsEnable(bool dryRun, CancellationToken ct, CleanItemResult res, CleanJournalWriter journal)
        {
            if (dryRun)
            {
                res.Message = "В боевом режиме выполнит: compact.exe /CompactOS:always (обратимо через /CompactOS:never)";
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                res.Success = false;
                res.Message = "Требуются права Администратора для включения CompactOS.";
                return;
            }

            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            DriveUsageInfo before = NativeWin32.GetDriveUsage(osRoot);
            string msg;
            bool ok = DriverStoreCleaner.EnableCompactOs(ct, out msg);
            DriveUsageInfo after = NativeWin32.GetDriveUsage(osRoot);
            long delta = after.FreeBytes > before.FreeBytes ? (after.FreeBytes - before.FreeBytes) : 0;

            res.Success = ok;
            res.FreedBytes = delta;
            res.Message = ok
                ? string.Format("{0} Освобождено по факту: {1}", msg, FormatHelper.FormatBytes(delta))
                : msg;
            if (journal != null)
            {
                journal.WriteEntry(res.ItemName, "compact /CompactOS:always", delta, res.Success ? "Выполнено" : res.Message);
            }
        }

        private static void StopServiceIfRunning(string serviceName, int timeoutMs, out bool wasRunning, out bool isNowStopped, out string error)
        {
            wasRunning = false;
            isNowStopped = false;
            error = "";
            try
            {
                using (ServiceController sc = new ServiceController(serviceName))
                {
                    ServiceControllerStatus st = sc.Status;
                    if (st == ServiceControllerStatus.Stopped)
                    {
                        isNowStopped = true;
                        return;
                    }
                    if (st == ServiceControllerStatus.Running || st == ServiceControllerStatus.StartPending)
                    {
                        wasRunning = true;
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(timeoutMs));
                        sc.Refresh();
                        isNowStopped = (sc.Status == ServiceControllerStatus.Stopped);
                        return;
                    }
                    if (st == ServiceControllerStatus.StopPending)
                    {
                        wasRunning = true;
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMilliseconds(timeoutMs));
                        sc.Refresh();
                        isNowStopped = (sc.Status == ServiceControllerStatus.Stopped);
                        return;
                    }
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                try
                {
                    using (ServiceController sc = new ServiceController(serviceName))
                    {
                        isNowStopped = (sc.Status == ServiceControllerStatus.Stopped);
                    }
                }
                catch
                {
                    isNowStopped = false;
                }
            }
        }

        private static void StartServiceSafe(string serviceName, int timeoutMs)
        {
            try
            {
                using (ServiceController sc = new ServiceController(serviceName))
                {
                    if (sc.Status == ServiceControllerStatus.Stopped || sc.Status == ServiceControllerStatus.StopPending)
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(timeoutMs));
                    }
                }
            }
            catch
            {
            }
        }

        private static string TrimSingleLine(string text)
        {
            if (string.IsNullOrEmpty(text)) return "";
            string s = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
            return s.Length > 180 ? s.Substring(0, 180) + "..." : s;
        }
    }
}
