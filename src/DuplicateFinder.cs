using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DiskTriage
{
    public enum DuplicateScanScope
    {
        WholeDriveNoSystem,
        UsersOnly,
        CustomFolder
    }

    public static class DuplicateFinder
    {
        public const long DefaultMinSizeBytes = 10L * 1024L * 1024L; // 10 МБ
        private const int PartialChunkBytes = 64 * 1024;             // 64 КБ с начала + 64 КБ с конца
        private const int FullHashBufferBytes = 256 * 1024;          // 256 КБ потоковый буфер
        private const int MaxScanDepth = 96;

        private static readonly string[] ProtectedSystemPrefixes = new string[]
        {
            ":\\windows",
            ":\\$recycle.bin",
            ":\\system volume information",
            ":\\program files",
            ":\\program files (x86)",
            ":\\programdata",
            ":\\recovery",
            ":\\config.msi",
            ":\\perflogs",
            ":\\boot"
        };

        private static readonly string[] ProtectedSubpaths = new string[]
        {
            "\\appdata\\local",
            "\\appdata\\roaming",
            "\\appdata\\locallow",
            "\\.ssh",
            "\\.gnupg",
            "\\.dropbox.cache",
            "\\drivefs",
            "\\yandexdisk2"
        };

        private static readonly string[] ProtectedCloudFolderNames = new string[]
        {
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

        private static readonly HashSet<string> ProtectedFileNames = new HashSet<string>(new string[]
        {
            "NTUSER.DAT",
            "UsrClass.dat",
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "wallet.dat",
            "key_datas",
            "id_rsa",
            "id_ed25519",
            "Cookies",
            "Login Data",
            "key4.db",
            "logins.json",
            "places.sqlite",
            "cert9.db"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> ProtectedKeyExtensions = new HashSet<string>(new string[]
        {
            ".kdbx", ".pem", ".key", ".pfx", ".p12", ".ppk", ".jks", ".keystore",
            ".1cd", ".dt", ".sqlite", ".ovpn", ".rdp", ".lrcat", ".lrcat-data", ".lrcat-wal",
            ".cocatalogdb", ".cosessiondb"
        }, StringComparer.OrdinalIgnoreCase);

        public static bool IsSystemProtectedPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;

            string rawTrim = path.Trim();
            if (rawTrim.StartsWith("\\\\.\\", StringComparison.Ordinal) ||
                rawTrim.StartsWith("\\??\\", StringComparison.Ordinal) ||
                rawTrim.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            string[] rawSegs = rawTrim.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < rawSegs.Length; i++)
            {
                if (rawSegs[i].Trim() == "..") return true;
            }

            string norm;
            try
            {
                norm = Path.GetFullPath(FormatHelper.StripLongPath(rawTrim)).TrimEnd('\\');
            }
            catch
            {
                return true;
            }

            if (norm.Length <= 3 || norm.StartsWith("\\\\", StringComparison.Ordinal))
            {
                return true;
            }

            string lower = norm.ToLowerInvariant();
            if (lower.IndexOf("\\tdata\\", StringComparison.Ordinal) >= 0 || lower.EndsWith("\\tdata", StringComparison.Ordinal))
            {
                return true;
            }

            // Защита локально синхронизированных облачных папок (Users\<u>\<Cloud> и <Drive>:\<Cloud>)
            string[] normSegs = norm.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (normSegs.Length >= 4 && string.Equals(normSegs[1], "Users", StringComparison.OrdinalIgnoreCase))
            {
                if (IsProtectedCloudFolderName(normSegs[3]))
                {
                    return true;
                }
            }
            if (normSegs.Length >= 2 && !string.Equals(normSegs[1], "Users", StringComparison.OrdinalIgnoreCase))
            {
                if (IsProtectedCloudFolderName(normSegs[1]))
                {
                    return true;
                }
            }
            string driveRel = lower.Substring(1); // ":\..."
            for (int i = 0; i < ProtectedSystemPrefixes.Length; i++)
            {
                string pref = ProtectedSystemPrefixes[i];
                if (string.Equals(driveRel, pref, StringComparison.Ordinal) ||
                    driveRel.StartsWith(pref + "\\", StringComparison.Ordinal))
                {
                    return true;
                }
            }

            for (int i = 0; i < ProtectedSubpaths.Length; i++)
            {
                string sub = ProtectedSubpaths[i];
                int idx = lower.IndexOf(sub, StringComparison.Ordinal);
                while (idx >= 0)
                {
                    int end = idx + sub.Length;
                    if (end == lower.Length || lower[end] == '\\')
                    {
                        return true;
                    }
                    idx = lower.IndexOf(sub, idx + 1, StringComparison.Ordinal);
                }
            }

            string fileName = Path.GetFileName(norm);
            if (!string.IsNullOrEmpty(fileName))
            {
                if (ProtectedFileNames.Contains(fileName))
                {
                    return true;
                }
                string ext = "";
                try { ext = Path.GetExtension(fileName); } catch { }
                if (!string.IsNullOrEmpty(ext) && ProtectedKeyExtensions.Contains(ext))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool IsProtectedCloudFolderName(string seg)
        {
            if (string.IsNullOrEmpty(seg)) return false;
            for (int i = 0; i < ProtectedCloudFolderNames.Length; i++)
            {
                if (string.Equals(seg, ProtectedCloudFolderNames[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            if (seg.StartsWith("OneDrive - ", StringComparison.OrdinalIgnoreCase) ||
                seg.StartsWith("OneDrive_", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        public static DuplicateScanResult FindDuplicates(
            string rootPath,
            long minSizeBytes,
            DuplicateScanScope scope,
            CancellationToken ct,
            Action<string, int> progressCallback)
        {
            Stopwatch sw = Stopwatch.StartNew();
            DuplicateScanResult result = new DuplicateScanResult();
            result.MinSizeBytes = minSizeBytes > 0 ? minSizeBytes : DefaultMinSizeBytes;
            result.ScannedAt = DateTime.Now;

            string effectiveRoot = ResolveScanRoot(rootPath, scope);
            result.RootPath = effectiveRoot;

            if (string.IsNullOrEmpty(effectiveRoot) || !NativeWin32.IsDirectorySafe(effectiveRoot))
            {
                sw.Stop();
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                return result;
            }

            // ЭТАП 1: Группировка по точному размеру
            Report(progressCallback, "Этап 1/3: Сбор файлов >= " + FormatHelper.FormatBytes(result.MinSizeBytes) + "...", 5);

            Dictionary<long, List<DuplicateFileEntry>> bySize = new Dictionary<long, List<DuplicateFileEntry>>();
            long filesScanned = 0;
            long skippedSpecial = 0;

            Stack<Tuple<string, int>> stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(effectiveRoot, 0));

            while (stack.Count > 0 && !ct.IsCancellationRequested)
            {
                Tuple<string, int> cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                if (depth > MaxScanDepth) continue;

                if (dir.Length > 3 && IsSystemProtectedPath(dir))
                {
                    continue;
                }
                if (dir.Length > 3 && NativeWin32.IsReparsePointPath(dir))
                {
                    skippedSpecial++;
                    continue;
                }

                int err;
                List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                for (int i = 0; i < entries.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    Win32FindEntry e = entries[i];
                    if (e.IsReparsePoint || e.IsCloudPlaceholder)
                    {
                        skippedSpecial++;
                        continue;
                    }

                    string full = dir.EndsWith("\\", StringComparison.Ordinal) ? (dir + e.Name) : (dir + "\\" + e.Name);
                    if (e.IsDirectory)
                    {
                        if (!IsSystemProtectedPath(full))
                        {
                            stack.Push(Tuple.Create(full, depth + 1));
                        }
                    }
                    else
                    {
                        filesScanned++;
                        if (e.SizeBytes < result.MinSizeBytes) continue;
                        if (IsSystemProtectedPath(full)) continue;

                        DuplicateFileEntry dfe = new DuplicateFileEntry();
                        dfe.Path = full;
                        dfe.FileName = e.Name;
                        dfe.Directory = dir;
                        dfe.SizeBytes = e.SizeBytes;
                        dfe.LastWriteTime = e.LastWriteTimeUtc == DateTime.MinValue ? DateTime.MinValue : e.LastWriteTimeUtc.ToLocalTime();

                        List<DuplicateFileEntry> bucket;
                        if (!bySize.TryGetValue(e.SizeBytes, out bucket))
                        {
                            bucket = new List<DuplicateFileEntry>();
                            bySize[e.SizeBytes] = bucket;
                        }
                        bucket.Add(dfe);
                    }
                }

                if ((filesScanned & 0x3FFF) == 0)
                {
                    Report(progressCallback, "Этап 1/3: Проверено файлов: " + filesScanned + "...", 18);
                }
            }

            result.TotalFilesScanned = filesScanned;
            result.SkippedCloudOrReparse = skippedSpecial;

            if (ct.IsCancellationRequested)
            {
                result.Cancelled = true;
                sw.Stop();
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                return result;
            }

            // Отбираем только размеры с >= 2 кандидатами и фильтруем NTFS hardlinks
            List<DuplicateFileEntry> stage2Candidates = new List<DuplicateFileEntry>();
            long skippedHardlinks = 0;

            foreach (KeyValuePair<long, List<DuplicateFileEntry>> kv in bySize)
            {
                if (kv.Value.Count < 2) continue;

                HashSet<string> seenFileIds = new HashSet<string>(StringComparer.Ordinal);
                List<DuplicateFileEntry> uniquePhysical = new List<DuplicateFileEntry>();
                for (int i = 0; i < kv.Value.Count; i++)
                {
                    DuplicateFileEntry item = kv.Value[i];
                    uint vol;
                    ulong idx;
                    uint links;
                    if (NativeWin32.TryGetFileIdentity(item.Path, out vol, out idx, out links) && idx != 0)
                    {
                        item.VolumeSerial = vol;
                        item.FileIndex = idx;
                        string idKey = vol.ToString("X8") + ":" + idx.ToString("X16");
                        if (!seenFileIds.Add(idKey))
                        {
                            skippedHardlinks++;
                            continue;
                        }
                    }
                    uniquePhysical.Add(item);
                }

                if (uniquePhysical.Count >= 2)
                {
                    stage2Candidates.AddRange(uniquePhysical);
                }
            }
            bySize.Clear();

            result.SkippedHardlinks = skippedHardlinks;
            result.CandidateFilesHashed = stage2Candidates.Count;

            if (stage2Candidates.Count == 0)
            {
                sw.Stop();
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                Report(progressCallback, "Дубликаты не найдены.", 100);
                return result;
            }

            // ЭТАП 2: Частичный SHA-256 (первые 64 КБ + последние 64 КБ)
            Report(progressCallback, string.Format("Этап 2/3: Частичное хэширование {0} кандидатов...", stage2Candidates.Count), 35);

            ConcurrentDictionary<string, ConcurrentBag<DuplicateFileEntry>> byPartial =
                new ConcurrentDictionary<string, ConcurrentBag<DuplicateFileEntry>>(StringComparer.Ordinal);

            int maxPar = Math.Max(1, Math.Min(4, Environment.ProcessorCount));
            int processedStage2 = 0;
            int totalStage2 = stage2Candidates.Count;

            ParallelOptions pOpts = new ParallelOptions();
            pOpts.MaxDegreeOfParallelism = maxPar;

            Parallel.ForEach(stage2Candidates, pOpts, delegate(DuplicateFileEntry entry)
            {
                if (ct.IsCancellationRequested) return;
                string pHash = ComputePartialSha256(entry.Path, entry.SizeBytes);
                if (!string.IsNullOrEmpty(pHash))
                {
                    string key = entry.SizeBytes.ToString() + "|" + pHash;
                    ConcurrentBag<DuplicateFileEntry> bag = byPartial.GetOrAdd(key, delegate { return new ConcurrentBag<DuplicateFileEntry>(); });
                    bag.Add(entry);
                }
                int done = Interlocked.Increment(ref processedStage2);
                if ((done & 0x1F) == 0 || done == totalStage2)
                {
                    int pct = 35 + (int)((double)done * 30.0 / (double)totalStage2);
                    Report(progressCallback, string.Format("Этап 2/3: Частичный SHA-256 ({0}/{1})...", done, totalStage2), pct);
                }
            });

            if (ct.IsCancellationRequested)
            {
                result.Cancelled = true;
                sw.Stop();
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                return result;
            }

            List<DuplicateFileEntry> stage3Candidates = new List<DuplicateFileEntry>();
            foreach (KeyValuePair<string, ConcurrentBag<DuplicateFileEntry>> kv in byPartial)
            {
                if (kv.Value.Count >= 2)
                {
                    stage3Candidates.AddRange(kv.Value);
                }
            }
            byPartial.Clear();

            if (stage3Candidates.Count == 0)
            {
                sw.Stop();
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                Report(progressCallback, "Точные дубликаты не найдены.", 100);
                return result;
            }

            // ЭТАП 3: Полный SHA-256
            Report(progressCallback, string.Format("Этап 3/3: Полный SHA-256 для {0} файлов...", stage3Candidates.Count), 68);

            ConcurrentDictionary<string, ConcurrentBag<DuplicateFileEntry>> byFull =
                new ConcurrentDictionary<string, ConcurrentBag<DuplicateFileEntry>>(StringComparer.Ordinal);

            int processedStage3 = 0;
            int totalStage3 = stage3Candidates.Count;

            Parallel.ForEach(stage3Candidates, pOpts, delegate(DuplicateFileEntry entry)
            {
                if (ct.IsCancellationRequested) return;
                string fHash = ComputeFullSha256(entry.Path, ct);
                if (!string.IsNullOrEmpty(fHash))
                {
                    string key = entry.SizeBytes.ToString() + "|" + fHash;
                    ConcurrentBag<DuplicateFileEntry> bag = byFull.GetOrAdd(key, delegate { return new ConcurrentBag<DuplicateFileEntry>(); });
                    bag.Add(entry);
                }
                int done = Interlocked.Increment(ref processedStage3);
                int pct = 68 + (int)((double)done * 30.0 / (double)totalStage3);
                Report(progressCallback, string.Format("Этап 3/3: Полный SHA-256 ({0}/{1})...", done, totalStage3), Math.Min(98, pct));
            });

            if (ct.IsCancellationRequested)
            {
                result.Cancelled = true;
                sw.Stop();
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                return result;
            }

            // Формирование итоговых групп
            List<DuplicateGroup> groups = new List<DuplicateGroup>();
            foreach (KeyValuePair<string, ConcurrentBag<DuplicateFileEntry>> kv in byFull)
            {
                if (kv.Value.Count < 2) continue;

                List<DuplicateFileEntry> files = new List<DuplicateFileEntry>(kv.Value);
                files.Sort(delegate(DuplicateFileEntry a, DuplicateFileEntry b)
                {
                    int cmpDate = a.LastWriteTime.CompareTo(b.LastWriteTime);
                    if (cmpDate != 0) return cmpDate;
                    int cmpLen = a.Path.Length.CompareTo(b.Path.Length);
                    if (cmpLen != 0) return cmpLen;
                    return string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase);
                });

                int pipe = kv.Key.IndexOf('|');
                string hashHex = pipe >= 0 ? kv.Key.Substring(pipe + 1) : "";

                DuplicateGroup grp = new DuplicateGroup();
                grp.SizeBytes = files[0].SizeBytes;
                grp.FullSha256 = hashHex;
                grp.Files = files;

                for (int i = 0; i < files.Count; i++)
                {
                    files[i].IsRecommendedOriginal = (i == 0);
                    files[i].IsSelectedForRecycle = false; // Все галочки сняты по умолчанию!
                }

                groups.Add(grp);
            }

            groups.Sort(delegate(DuplicateGroup a, DuplicateGroup b)
            {
                return b.WastedBytes.CompareTo(a.WastedBytes);
            });

            long totalWasted = 0;
            long totalExtraCopies = 0;
            for (int i = 0; i < groups.Count; i++)
            {
                groups[i].GroupId = i + 1;
                totalWasted += groups[i].WastedBytes;
                totalExtraCopies += (groups[i].Files.Count - 1);
                for (int f = 0; f < groups[i].Files.Count; f++)
                {
                    groups[i].Files[f].GroupId = groups[i].GroupId;
                }
            }

            result.Groups = groups;
            result.TotalWastedBytes = totalWasted;
            result.TotalDuplicateCopies = totalExtraCopies;

            sw.Stop();
            result.DurationSeconds = sw.Elapsed.TotalSeconds;
            Report(progressCallback, string.Format("Готово: {0} групп, лишних копий: {1} ({2}).",
                groups.Count, totalExtraCopies, FormatHelper.FormatBytes(totalWasted)), 100);
            return result;
        }

        public static DuplicateRecycleResult MoveDuplicatesToRecycleBin(
            DuplicateScanResult scanResult,
            ICollection<string> selectedPaths,
            CancellationToken ct,
            Action<string, int> progressCallback)
        {
            DuplicateRecycleResult res = new DuplicateRecycleResult();
            if (scanResult == null || scanResult.Groups == null || scanResult.Groups.Count == 0)
            {
                res.Success = false;
                res.Message = "Нет результатов сканирования дубликатов.";
                return res;
            }
            if (selectedPaths == null || selectedPaths.Count == 0)
            {
                res.Success = false;
                res.Message = "Не выбрано ни одного файла для перемещения в Корзину.";
                return res;
            }

            HashSet<string> selectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string p in selectedPaths)
            {
                if (!string.IsNullOrEmpty(p))
                {
                    selectedSet.Add(p.Trim());
                }
            }

            // ЖЁСТКИЙ ИНВАРИАНТ БЕЗОПАСНОСТИ:
            // Запрещено удалять ВСЕ копии хотя бы в одной группе (минимум 1 РЕАЛЬНО СУЩЕСТВУЮЩИЙ на диске оригинал обязан остаться!).
            Dictionary<string, DuplicateFileEntry> validEntries = new Dictionary<string, DuplicateFileEntry>(StringComparer.OrdinalIgnoreCase);
            for (int g = 0; g < scanResult.Groups.Count; g++)
            {
                DuplicateGroup grp = scanResult.Groups[g];
                int selectedInGroup = 0;
                int remainingExistingOnDisk = 0;
                for (int f = 0; f < grp.Files.Count; f++)
                {
                    DuplicateFileEntry entry = grp.Files[f];
                    if (selectedSet.Contains(entry.Path))
                    {
                        selectedInGroup++;
                        validEntries[entry.Path] = entry;
                    }
                    else
                    {
                        if (NativeWin32.ExistsSafe(entry.Path) && !NativeWin32.IsReparsePointPath(entry.Path))
                        {
                            remainingExistingOnDisk++;
                        }
                    }
                }
                if (selectedInGroup > 0 && (selectedInGroup >= grp.Files.Count || remainingExistingOnDisk < 1))
                {
                    res.Success = false;
                    res.Message = string.Format(
                        "Операция заблокирована: в группе #{0} на диске не остаётся ни одной существующей копии-оригинала. Оставьте минимум 1 оригинал!",
                        grp.GroupId);
                    res.Errors.Add(res.Message);
                    return res;
                }
            }

            if (validEntries.Count == 0)
            {
                res.Success = false;
                res.Message = "Выбранные файлы не найдены в текущем списке дубликатов.";
                return res;
            }

            List<DuplicateFileEntry> toMove = new List<DuplicateFileEntry>(validEntries.Values);
            int total = toMove.Count;
            for (int i = 0; i < total; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    res.Errors.Add("Операция прервана пользователем.");
                    break;
                }

                DuplicateFileEntry entry = toMove[i];
                Report(progressCallback, "В Корзину: " + entry.FileName, (int)((double)i * 100.0 / (double)total));

                if (IsSystemProtectedPath(entry.Path))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Защищённый путь пропущен: " + entry.Path);
                    continue;
                }

                if (NativeWin32.HasReparsePointInPath(entry.Path))
                {
                    res.SkippedCount++;
                    res.Errors.Add("Путь содержит симлинк/junction и пропущен: " + entry.Path);
                    continue;
                }

                try
                {
                    FileInfo fi = new FileInfo(entry.Path);
                    if (!fi.Exists)
                    {
                        res.SkippedCount++;
                        continue;
                    }
                    if (fi.Length != entry.SizeBytes)
                    {
                        res.SkippedCount++;
                        res.Errors.Add("Файл изменился после сканирования и пропущен: " + entry.Path);
                        continue;
                    }
                }
                catch
                {
                    res.SkippedCount++;
                    res.Errors.Add("Нет доступа к файлу: " + entry.Path);
                    continue;
                }

                int errCode;
                if (NativeWin32.SendFileToRecycleBin(entry.Path, out errCode))
                {
                    res.MovedCount++;
                    res.FreedBytes += entry.SizeBytes;
                    res.MovedPaths.Add(entry.Path);
                }
                else
                {
                    res.SkippedCount++;
                    string reason = errCode == 206
                        ? "путь длиннее 259 символов (откройте в Проводнике вручную)"
                        : ("код Win32 " + errCode);
                    res.Errors.Add("Не удалось переместить в Корзину (" + reason + "): " + entry.Path);
                }
            }

            res.Success = res.MovedCount > 0 || res.Errors.Count == 0;
            res.Message = string.Format("Перемещено в Корзину: {0} файлов ({1}). Пропущено: {2}.",
                res.MovedCount, FormatHelper.FormatBytes(res.FreedBytes), res.SkippedCount);
            Report(progressCallback, res.Message, 100);
            return res;
        }

        private static string ResolveScanRoot(string rootPath, DuplicateScanScope scope)
        {
            if (scope == DuplicateScanScope.CustomFolder)
            {
                try
                {
                    return Path.GetFullPath(rootPath.Trim()).TrimEnd('\\');
                }
                catch
                {
                    return rootPath;
                }
            }

            string drive = FormatHelper.NormalizeDriveRoot(rootPath);
            if (scope == DuplicateScanScope.UsersOnly)
            {
                string usersDir = Path.Combine(drive, "Users");
                if (NativeWin32.IsDirectorySafe(usersDir))
                {
                    return usersDir;
                }
            }
            return drive;
        }

        private static string ComputePartialSha256(string path, long fileSize)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, PartialChunkBytes, FileOptions.SequentialScan))
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] sizeBytes = BitConverter.GetBytes(fileSize);
                    sha.TransformBlock(sizeBytes, 0, sizeBytes.Length, sizeBytes, 0);

                    if (fileSize <= PartialChunkBytes * 2L)
                    {
                        byte[] buf = new byte[(int)fileSize];
                        int read = ReadExact(fs, buf, buf.Length);
                        sha.TransformFinalBlock(buf, 0, read);
                    }
                    else
                    {
                        byte[] head = new byte[PartialChunkBytes];
                        int readHead = ReadExact(fs, head, PartialChunkBytes);
                        sha.TransformBlock(head, 0, readHead, head, 0);

                        fs.Seek(fileSize - PartialChunkBytes, SeekOrigin.Begin);
                        byte[] tail = new byte[PartialChunkBytes];
                        int readTail = ReadExact(fs, tail, PartialChunkBytes);
                        sha.TransformFinalBlock(tail, 0, readTail);
                    }
                    return BytesToHex(sha.Hash);
                }
            }
            catch
            {
                return null;
            }
        }

        private static string ComputeFullSha256(string path, CancellationToken ct)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FullHashBufferBytes, FileOptions.SequentialScan))
                using (SHA256 sha = SHA256.Create())
                {
                    byte[] buffer = new byte[FullHashBufferBytes];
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
                    return BytesToHex(sha.Hash);
                }
            }
            catch
            {
                return null;
            }
        }

        private static int ReadExact(FileStream fs, byte[] buffer, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = fs.Read(buffer, total, count - total);
                if (n <= 0) break;
                total += n;
            }
            return total;
        }

        private static string BytesToHex(byte[] bytes)
        {
            if (bytes == null) return "";
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
            {
                sb.Append(bytes[i].ToString("x2"));
            }
            return sb.ToString();
        }

        private static void Report(Action<string, int> callback, string message, int percent)
        {
            if (callback != null)
            {
                try { callback(message, percent); } catch { }
            }
        }
    }
}
