using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace DiskTriage
{
    public static class HardlinkDeduplicator
    {
        private const int HashBufferBytes = 256 * 1024;
        private const uint MaxSafeHardlinksPerFile = 1020;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateHardLinkW(
            string lpFileName,
            string lpExistingFileName,
            IntPtr lpSecurityAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(
            string lpExistingFileName,
            string lpNewFileName,
            uint dwFlags);

        public static HardlinkDedupeResult DeduplicateSelected(
            List<DuplicateGroup> groups,
            CancellationToken ct,
            CleanJournalWriter journal)
        {
            HardlinkDedupeResult total = new HardlinkDedupeResult();
            if (groups == null || groups.Count == 0)
            {
                total.Success = false;
                total.Message = "Нет групп дубликатов для hardlink-дедупликации.";
                return total;
            }

            for (int i = 0; i < groups.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    total.Errors.Add("Операция прервана пользователем.");
                    break;
                }

                HardlinkDedupeResult part = DeduplicateGroupWithHardlinks(groups[i], ct, journal);
                total.LinkedCount += part.LinkedCount;
                total.SavedBytes += part.SavedBytes;
                total.SkippedCount += part.SkippedCount;
                if (part.Errors != null && part.Errors.Count > 0)
                {
                    for (int e = 0; e < part.Errors.Count; e++)
                    {
                        total.Errors.Add(part.Errors[e]);
                    }
                }
            }

            total.Success = total.LinkedCount > 0 || total.Errors.Count == 0;
            total.Message = string.Format(
                "Hardlink-дедупликация завершена: связано {0} файлов (освобождено {1}), пропущено: {2}.",
                total.LinkedCount,
                FormatHelper.FormatBytes(total.SavedBytes),
                total.SkippedCount);
            return total;
        }

        public static HardlinkDedupeResult DeduplicateGroupWithHardlinks(
            DuplicateGroup group,
            CancellationToken ct,
            CleanJournalWriter journal)
        {
            HardlinkDedupeResult res = new HardlinkDedupeResult();
            if (group == null || group.Files == null || group.Files.Count < 2)
            {
                res.Success = false;
                res.Message = "В группе меньше 2 файлов.";
                return res;
            }

            // Выбираем оригинал: помеченный IsRecommendedOriginal или первый в списке
            DuplicateFileEntry original = null;
            bool anyExplicitlySelected = false;
            for (int i = 0; i < group.Files.Count; i++)
            {
                DuplicateFileEntry f = group.Files[i];
                if (f == null || string.IsNullOrEmpty(f.Path)) continue;
                if (original == null && f.IsRecommendedOriginal)
                {
                    original = f;
                }
                if (f.IsSelectedForRecycle)
                {
                    anyExplicitlySelected = true;
                }
            }
            if (original == null)
            {
                original = group.Files[0];
            }
            if (original == null || string.IsNullOrEmpty(original.Path))
            {
                res.Success = false;
                res.Message = "Не удалось определить файл-оригинал.";
                return res;
            }

            string origPath;
            string origError;
            if (!ValidateCandidatePath(original.Path, out origPath, out origError))
            {
                res.Success = false;
                res.SkippedCount = group.Files.Count - 1;
                res.Message = "Оригинал не прошёл проверку безопасности: " + origError;
                res.Errors.Add(res.Message);
                return res;
            }

            string origRoot;
            if (!IsNtfsLocalVolume(origPath, out origRoot, out origError))
            {
                res.Success = false;
                res.SkippedCount = group.Files.Count - 1;
                res.Message = origError;
                res.Errors.Add(origError);
                return res;
            }

            uint origVol;
            ulong origIdx;
            uint origLinks;
            if (!NativeWin32.TryGetFileIdentity(origPath, out origVol, out origIdx, out origLinks) || origIdx == 0)
            {
                res.Success = false;
                res.SkippedCount = group.Files.Count - 1;
                res.Message = "Не удалось получить NTFS-идентификатор оригинала: " + origPath;
                res.Errors.Add(res.Message);
                return res;
            }

            if (!IsFileNotOpenedForWrite(origPath))
            {
                res.Success = false;
                res.SkippedCount = group.Files.Count - 1;
                res.Message = "Файл-оригинал открыт на запись другим процессом: " + origPath;
                res.Errors.Add(res.Message);
                return res;
            }

            long origSize;
            string origHash = ComputeSha256SharedRead(origPath, ct, out origSize);
            if (string.IsNullOrEmpty(origHash) || origSize <= 0)
            {
                res.Success = false;
                res.SkippedCount = group.Files.Count - 1;
                res.Message = "Не удалось вычислить контрольную сумму оригинала: " + origPath;
                res.Errors.Add(res.Message);
                return res;
            }

            uint currentLinks = origLinks;

            for (int i = 0; i < group.Files.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    res.Errors.Add("Операция прервана пользователем.");
                    break;
                }

                DuplicateFileEntry entry = group.Files[i];
                if (entry == null || object.ReferenceEquals(entry, original)) continue;
                if (anyExplicitlySelected && !entry.IsSelectedForRecycle) continue;

                string targetPath;
                string targetErr;
                if (!ValidateCandidatePath(entry.Path, out targetPath, out targetErr))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Пропущен (" + targetErr + "): " + (entry.Path ?? ""));
                    continue;
                }

                if (string.Equals(origPath, targetPath, StringComparison.OrdinalIgnoreCase))
                {
                    res.SkippedCount++;
                    continue;
                }

                string targetRoot;
                if (!IsNtfsLocalVolume(targetPath, out targetRoot, out targetErr))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Пропущен (" + targetErr + "): " + targetPath);
                    continue;
                }

                if (!string.Equals(origRoot, targetRoot, StringComparison.OrdinalIgnoreCase))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Пропущен (разные тома NTFS): " + targetPath);
                    continue;
                }

                uint tgtVol;
                ulong tgtIdx;
                uint tgtLinks;
                if (!NativeWin32.TryGetFileIdentity(targetPath, out tgtVol, out tgtIdx, out tgtLinks) || tgtIdx == 0)
                {
                    res.SkippedCount++;
                    res.Errors.Add("Не удалось получить идентификатор файла: " + targetPath);
                    continue;
                }

                if (tgtVol != origVol)
                {
                    res.SkippedCount++;
                    res.Errors.Add("Пропущен (разные серийные номера томов NTFS): " + targetPath);
                    continue;
                }

                // Пропускаем уже существующие hardlinks на тот же физический файл
                if (tgtIdx == origIdx)
                {
                    res.SkippedCount++;
                    continue;
                }

                if (currentLinks >= MaxSafeHardlinksPerFile)
                {
                    res.SkippedCount++;
                    res.Errors.Add("Достигнут предел NTFS hardlinks на один файл: " + origPath);
                    continue;
                }

                if (!IsFileNotOpenedForWrite(targetPath))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Файл открыт на запись и пропущен: " + targetPath);
                    continue;
                }

                long targetSize;
                string targetHash = ComputeSha256SharedRead(targetPath, ct, out targetSize);
                if (ct.IsCancellationRequested)
                {
                    res.Errors.Add("Операция прервана пользователем.");
                    break;
                }

                if (string.IsNullOrEmpty(targetHash) || targetSize != origSize || !string.Equals(origHash, targetHash, StringComparison.Ordinal))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Содержимое файла отличается от оригинала (пропущен): " + targetPath);
                    continue;
                }

                string replaceErr;
                if (AtomicReplaceWithHardlink(origPath, targetPath, out replaceErr))
                {
                    currentLinks++;
                    res.LinkedCount++;
                    res.SavedBytes += targetSize;
                    if (journal != null)
                    {
                        journal.WriteEntry(
                            "Hardlink-дедупликация",
                            targetPath,
                            targetSize,
                            "Заменён на hardlink -> " + origPath);
                    }
                }
                else
                {
                    res.SkippedCount++;
                    res.Errors.Add("Не удалось заменить на hardlink (" + replaceErr + "): " + targetPath);
                }
            }

            res.Success = res.LinkedCount > 0 || res.Errors.Count == 0;
            res.Message = string.Format(
                "Связано hardlinks: {0} ({1}), пропущено: {2}.",
                res.LinkedCount,
                FormatHelper.FormatBytes(res.SavedBytes),
                res.SkippedCount);
            return res;
        }

        private static bool ValidateCandidatePath(string rawPath, out string fullPath, out string error)
        {
            fullPath = "";
            error = "";
            if (string.IsNullOrEmpty(rawPath))
            {
                error = "пустой путь";
                return false;
            }

            string redReason;
            if (SafeDeleter.IsRedZonePath(rawPath, out redReason))
            {
                error = "Red-Zone: " + redReason;
                return false;
            }

            try
            {
                fullPath = Path.GetFullPath(FormatHelper.StripLongPath(rawPath.Trim()));
            }
            catch
            {
                error = "некорректный путь";
                return false;
            }

            uint attr = NativeWin32.GetAttributesSafe(fullPath);
            if (attr == NativeWin32.INVALID_FILE_ATTRIBUTES)
            {
                error = "файл не найден";
                return false;
            }
            if ((attr & NativeWin32.FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                error = "путь является каталогом";
                return false;
            }
            if (NativeWin32.IsReparsePoint(attr) || NativeWin32.IsCloudPlaceholder(attr))
            {
                error = "файл является ReparsePoint или облачным placeholder";
                return false;
            }
            if (NativeWin32.HasReparsePointInPath(fullPath))
            {
                error = "путь проходит через ReparsePoint";
                return false;
            }

            return true;
        }

        private static bool IsNtfsLocalVolume(string fullPath, out string driveRoot, out string error)
        {
            driveRoot = "";
            error = "";
            try
            {
                if (fullPath.Length < 3 || !char.IsLetter(fullPath[0]) || fullPath[1] != ':' || fullPath[2] != '\\')
                {
                    error = "требуется локальный путь с буквой диска";
                    return false;
                }
                driveRoot = FormatHelper.NormalizeDriveRoot(fullPath);
                DriveInfo di = new DriveInfo(driveRoot);
                if (!di.IsReady)
                {
                    error = "том " + driveRoot + " не готов";
                    return false;
                }
                if (!string.Equals(di.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    error = "hardlink поддерживается только на NTFS (том " + driveRoot + ": " + di.DriveFormat + ")";
                    return false;
                }
                return true;
            }
            catch
            {
                error = "не удалось проверить файловую систему тома";
                return false;
            }
        }

        private static bool IsFileNotOpenedForWrite(string fullPath)
        {
            try
            {
                using (FileStream fs = File.Open(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    return fs.CanRead;
                }
            }
            catch
            {
                return false;
            }
        }

        private static string ComputeSha256SharedRead(string fullPath, CancellationToken ct, out long fileLength)
        {
            fileLength = 0;
            try
            {
                using (FileStream fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read, HashBufferBytes, FileOptions.SequentialScan))
                using (SHA256 sha = SHA256.Create())
                {
                    fileLength = fs.Length;
                    byte[] buffer = new byte[HashBufferBytes];
                    int read;
                    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (ct.IsCancellationRequested)
                        {
                            return null;
                        }
                        sha.TransformBlock(buffer, 0, read, buffer, 0);
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    byte[] hash = sha.Hash;
                    if (hash == null) return null;
                    StringBuilder sb = new StringBuilder(hash.Length * 2);
                    for (int i = 0; i < hash.Length; i++)
                    {
                        sb.Append(hash[i].ToString("x2"));
                    }
                    return sb.ToString();
                }
            }
            catch
            {
                return null;
            }
        }

        private static bool AtomicReplaceWithHardlink(string originalPath, string targetPath, out string error)
        {
            error = "";
            string guid = Guid.NewGuid().ToString("N").Substring(0, 12);
            string tmpLink = targetPath + ".dt_hl_" + guid + ".tmp";
            string bakPath = targetPath + ".dt_bak_" + guid + ".tmp";

            string longOriginal = FormatHelper.EnsureLongPath(originalPath);
            string longTarget = FormatHelper.EnsureLongPath(targetPath);
            string longTmpLink = FormatHelper.EnsureLongPath(tmpLink);
            string longBak = FormatHelper.EnsureLongPath(bakPath);

            // Шаг 1: создать временный hardlink на оригинал
            if (!CreateHardLinkW(longTmpLink, longOriginal, IntPtr.Zero))
            {
                int err1 = Marshal.GetLastWin32Error();
                error = "CreateHardLinkW код " + err1;
                int ignore;
                NativeWin32.TryDeleteFile(tmpLink, out ignore);
                return false;
            }

            // Шаг 2: переименовать <target> -> <bak>
            if (!MoveFileExW(longTarget, longBak, 0))
            {
                int err2 = Marshal.GetLastWin32Error();
                error = "переименование target->bak код " + err2;
                int ignore;
                NativeWin32.TryDeleteFile(tmpLink, out ignore);
                return false;
            }

            // Шаг 3: переименовать <tmpLink> -> <target>
            if (!MoveFileExW(longTmpLink, longTarget, 0))
            {
                int err3 = Marshal.GetLastWin32Error();
                // Мгновенный откат <bak> обратно в <target>!
                bool rolledBack = MoveFileExW(longBak, longTarget, 0);
                int ignore;
                NativeWin32.TryDeleteFile(tmpLink, out ignore);
                error = "переименование link->target код " + err3 + (rolledBack ? " (откат выполнен)" : " (ВНИМАНИЕ: файл сохранён в " + bakPath + ")");
                return false;
            }

            // Шаг 4: удалить <bak>
            int delErr;
            NativeWin32.TryDeleteFile(bakPath, out delErr);
            return true;
        }
    }
}
