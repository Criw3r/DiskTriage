using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DiskTriage
{
    public class FastScanner
    {
        public const long LargeFileThresholdBytes = 500L * 1024L * 1024L; // 500 МБ
        private const long DeepFolderMinBytes = 1L * 1024L * 1024L * 1024L; // 1 ГБ
        private const long DevArtifactMinBytes = 100L * 1024L * 1024L; // 100 МБ
        private const int DevArtifactMinStaleDays = 30;
        private const int MaxScanDepth = 128;
        private const int MaxTopFolderDepth = 8;
        private const int MaxCategoryTopFiles = 20;

        private class FolderAgg
        {
            public long SizeBytes;
            public long FileCount;
        }

        private class ScanCounters
        {
            public long TotalFiles;
            public long TotalDirs;
            public long SkippedReparse;
            public long SkippedCloud;
            public long AccessDenied;
        }

        private class Depth2WorkItem
        {
            public string ParentDir;
            public FolderAgg ParentAgg;
            public string ChildDir;
        }

        public ScanResult ScanDrive(
            string driveRoot,
            CancellationToken cancellationToken,
            Action<string, int> progressCallback)
        {
            Stopwatch sw = Stopwatch.StartNew();
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);

            ScanResult result = new ScanResult();
            result.DriveRoot = root;
            result.ScannedAt = DateTime.Now;
            result.DriveBefore = NativeWin32.GetDriveUsage(root);

            ReportProgress(progressCallback, "Анализ системных областей (VSS, гибернация, Корзина)...", 5);
            result.SystemInfo = SystemInspectors.Inspect(root, cancellationToken, delegate(string msg)
            {
                ReportProgress(progressCallback, msg, 10);
            });

            if (cancellationToken.IsCancellationRequested)
            {
                result.Cancelled = true;
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                return result;
            }

            long usedBasis = result.DriveBefore.UsedBytes > 0 ? result.DriveBefore.UsedBytes : 1;
            List<FolderEntry> topFoldersForDiff = new List<FolderEntry>();

            MftScanOutput mftOutput;
            bool usedMft = MftFastScanner.TryScanDrive(root, usedBasis, cancellationToken, progressCallback, out mftOutput);
            if (usedMft && mftOutput != null)
            {
                result.UsedMftScanner = true;
                result.ScannedBytes = mftOutput.TotalScannedBytes;
                result.UnaccountedSystemBytes = result.DriveBefore.UsedBytes > mftOutput.TotalScannedBytes
                    ? (result.DriveBefore.UsedBytes - mftOutput.TotalScannedBytes)
                    : 0;
                result.TotalFilesScanned = mftOutput.TotalFiles;
                result.TotalDirsScanned = mftOutput.TotalDirectories;
                result.SkippedReparsePoints = mftOutput.SkippedReparsePoints;
                result.SkippedCloudFiles = mftOutput.SkippedCloudFiles;
                result.AccessDeniedCount = 0;

                result.TopFolders = mftOutput.TopFolders;
                result.TopLargeFiles = mftOutput.TopLargeFiles;
                result.TreemapRoot = mftOutput.TreemapRoot;
                result.ColdStorageBuckets = mftOutput.ColdStorageBuckets;
                result.AbandonedDevArtifacts = mftOutput.AbandonedDevArtifacts;
                result.SystemInfo.WinSxSBytes = mftOutput.WinSxSBytes;
                result.SystemInfo.WindowsOldBytes = mftOutput.WindowsOldBytes;
                topFoldersForDiff = mftOutput.TopFoldersForDiff;
            }
            else if (cancellationToken.IsCancellationRequested)
            {
                result.Cancelled = true;
                result.DurationSeconds = sw.Elapsed.TotalSeconds;
                return result;
            }
            else
            {
                result.UsedMftScanner = false;
                ReportProgress(progressCallback, "Быстрое многопоточное сканирование диска " + root + "...", 15);

                long deepRecordThreshold = Math.Min(DeepFolderMinBytes, Math.Max(100L * 1024L * 1024L, usedBasis / 50L)); // 1 ГБ или 2% занятого

                ConcurrentDictionary<string, FolderAgg> folderTotals = new ConcurrentDictionary<string, FolderAgg>(StringComparer.OrdinalIgnoreCase);
                ConcurrentBag<LargeFileEntry> largeFiles = new ConcurrentBag<LargeFileEntry>();
                ConcurrentBag<DevArtifactEntry> devArtifacts = new ConcurrentBag<DevArtifactEntry>();
                ColdStorageAccumulator coldAcc = new ColdStorageAccumulator();
                DateTime devStaleCutoffUtc = DateTime.UtcNow.AddDays(-DevArtifactMinStaleDays);
                ScanCounters counters = new ScanCounters();

                long rootDirectFileBytes = 0;

                int rootErr;
                List<Win32FindEntry> topEntries = NativeWin32.EnumerateDirectory(root, "*", out rootErr);
                List<string> topDirs = new List<string>();

                for (int i = 0; i < topEntries.Count; i++)
                {
                    Win32FindEntry entry = topEntries[i];
                    if (entry.IsReparsePoint)
                    {
                        Interlocked.Increment(ref counters.SkippedReparse);
                        continue;
                    }
                    if (entry.IsCloudPlaceholder)
                    {
                        Interlocked.Increment(ref counters.SkippedCloud);
                        continue;
                    }

                    if (entry.IsDirectory)
                    {
                        topDirs.Add(Path.Combine(root, entry.Name));
                    }
                    else
                    {
                        rootDirectFileBytes += entry.SizeBytes;
                        Interlocked.Increment(ref counters.TotalFiles);
                        coldAcc.AddFile(root, entry.Name, entry.SizeBytes, entry.LastWriteTimeUtc, entry.CreationTimeUtc);
                        if (entry.SizeBytes >= LargeFileThresholdBytes)
                        {
                            largeFiles.Add(MakeLargeFile(Path.Combine(root, entry.Name), entry));
                        }
                    }
                }

                // Раскрываем глубину 1 → 2, чтобы многопоточно обходить Users\*, ProgramData\*, Program Files\*, D:\Projects\*
                List<Tuple<string, FolderAgg>> depth1Aggs = new List<Tuple<string, FolderAgg>>();
                List<Depth2WorkItem> workItems = new List<Depth2WorkItem>();

                for (int i = 0; i < topDirs.Count; i++)
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    string d1 = topDirs[i];
                    FolderAgg d1Agg = new FolderAgg();
                    depth1Aggs.Add(Tuple.Create(d1, d1Agg));
                    Interlocked.Increment(ref counters.TotalDirs);

                    int d1Err;
                    List<Win32FindEntry> d1Entries = NativeWin32.EnumerateDirectory(d1, "*", out d1Err);
                    if (d1Err == 5)
                    {
                        Interlocked.Increment(ref counters.AccessDenied);
                        continue;
                    }

                    for (int j = 0; j < d1Entries.Count; j++)
                    {
                        Win32FindEntry e = d1Entries[j];
                        if (e.IsReparsePoint)
                        {
                            Interlocked.Increment(ref counters.SkippedReparse);
                            continue;
                        }
                        if (e.IsCloudPlaceholder)
                        {
                            Interlocked.Increment(ref counters.SkippedCloud);
                            continue;
                        }
                        if (e.IsDirectory)
                        {
                            Depth2WorkItem wi = new Depth2WorkItem();
                            wi.ParentDir = d1;
                            wi.ParentAgg = d1Agg;
                            wi.ChildDir = d1 + "\\" + e.Name;
                            workItems.Add(wi);
                        }
                        else
                        {
                            d1Agg.SizeBytes += e.SizeBytes;
                            d1Agg.FileCount += 1;
                            Interlocked.Increment(ref counters.TotalFiles);
                            coldAcc.AddFile(d1, e.Name, e.SizeBytes, e.LastWriteTimeUtc, e.CreationTimeUtc);
                            if (e.SizeBytes >= LargeFileThresholdBytes)
                            {
                                largeFiles.Add(MakeLargeFile(d1 + "\\" + e.Name, e));
                            }
                        }
                    }
                }

                int completedWork = 0;
                int totalWork = Math.Max(1, workItems.Count);

                ParallelOptions po = new ParallelOptions();
                po.CancellationToken = cancellationToken;
                po.MaxDegreeOfParallelism = Math.Max(2, Math.Min(Environment.ProcessorCount, 8));

                try
                {
                    Parallel.ForEach(workItems, po, delegate(Depth2WorkItem wi)
                    {
                        if (cancellationToken.IsCancellationRequested)
                        {
                            return;
                        }
                        FolderAgg sub = ScanSubtree(wi.ChildDir, 2, deepRecordThreshold, devStaleCutoffUtc, folderTotals, largeFiles, devArtifacts, coldAcc, counters, cancellationToken);
                        if (sub.SizeBytes > 0)
                        {
                            Interlocked.Add(ref wi.ParentAgg.SizeBytes, sub.SizeBytes);
                        }
                        if (sub.FileCount > 0)
                        {
                            Interlocked.Add(ref wi.ParentAgg.FileCount, sub.FileCount);
                        }
                        int done = Interlocked.Increment(ref completedWork);
                        if (done == totalWork || (done % 4) == 0)
                        {
                            int pct = 15 + (int)(60.0 * done / totalWork);
                            ReportProgress(progressCallback, string.Format("Сканирование: {0} ({1}/{2})", wi.ChildDir, done, totalWork), pct);
                        }
                    });
                }
                catch (OperationCanceledException)
                {
                    result.Cancelled = true;
                }

                long scannedTotalBytes = rootDirectFileBytes;
                for (int i = 0; i < depth1Aggs.Count; i++)
                {
                    FolderAgg d1Agg = depth1Aggs[i].Item2;
                    scannedTotalBytes += d1Agg.SizeBytes;
                    if (d1Agg.SizeBytes > 0)
                    {
                        folderTotals[depth1Aggs[i].Item1] = d1Agg;
                    }
                }

                result.ScannedBytes = scannedTotalBytes;
                result.UnaccountedSystemBytes = result.DriveBefore.UsedBytes > scannedTotalBytes
                    ? (result.DriveBefore.UsedBytes - scannedTotalBytes)
                    : 0;
                result.TotalFilesScanned = counters.TotalFiles;
                result.TotalDirsScanned = counters.TotalDirs;
                result.SkippedReparsePoints = counters.SkippedReparse;
                result.SkippedCloudFiles = counters.SkippedCloud;
                result.AccessDeniedCount = counters.AccessDenied;

                result.TopFolders = BuildTopFoldersWithoutMatryoshka(folderTotals, usedBasis, 25);
                result.ColdStorageBuckets = coldAcc.BuildBuckets();

                // Строим Treemap глубиной до 4 уровней и Топ-250 папок для Diff-снимка
                Dictionary<string, Tuple<long, long>> treemapMap = new Dictionary<string, Tuple<long, long>>(StringComparer.OrdinalIgnoreCase);
                foreach (KeyValuePair<string, FolderAgg> kv in folderTotals)
                {
                    if (kv.Value.SizeBytes <= 0) continue;
                    treemapMap[kv.Key] = Tuple.Create(kv.Value.SizeBytes, kv.Value.FileCount);
                    FolderEntry fe = new FolderEntry();
                    fe.Path = kv.Key;
                    fe.DisplayName = kv.Key;
                    fe.SizeBytes = kv.Value.SizeBytes;
                    fe.FileCount = kv.Value.FileCount;
                    fe.PercentOfUsed = Math.Min(100.0, (double)kv.Value.SizeBytes * 100.0 / (double)usedBasis);
                    topFoldersForDiff.Add(fe);
                }
                result.TreemapRoot = MftFastScanner.BuildTreemapFromFolderSizes(root, scannedTotalBytes, counters.TotalFiles, treemapMap);

                List<LargeFileEntry> sortedLarge = largeFiles.ToList();
                sortedLarge.Sort(delegate(LargeFileEntry a, LargeFileEntry b)
                {
                    return b.SizeBytes.CompareTo(a.SizeBytes);
                });
                result.TopLargeFiles = sortedLarge.Take(50).ToList();

                // WinSxS и Windows.old берутся прямо из уже посчитанных итогов сканирования (без повторных проходов!)
                string winSxS = Path.Combine(root, "Windows\\WinSxS");
                FolderAgg winSxSAgg;
                if (folderTotals.TryGetValue(winSxS, out winSxSAgg))
                {
                    result.SystemInfo.WinSxSBytes = winSxSAgg.SizeBytes;
                }

                long winOldBytes = 0;
                string[] winOldNames = new string[] { "Windows.old", "$WINDOWS.~BT", "$WINDOWS.~WS", "$GetCurrent", "$SysReset" };
                for (int i = 0; i < winOldNames.Length; i++)
                {
                    FolderAgg woAgg;
                    if (folderTotals.TryGetValue(Path.Combine(root, winOldNames[i]), out woAgg))
                    {
                        winOldBytes += woAgg.SizeBytes;
                    }
                }
                result.SystemInfo.WindowsOldBytes = winOldBytes;

                List<DevArtifactEntry> sortedArtifacts = devArtifacts.ToList();
                sortedArtifacts.Sort(delegate(DevArtifactEntry a, DevArtifactEntry b)
                {
                    return b.SizeBytes.CompareTo(a.SizeBytes);
                });
                if (sortedArtifacts.Count > 50)
                {
                    sortedArtifacts.RemoveRange(50, sortedArtifacts.Count - 50);
                }
                result.AbandonedDevArtifacts = sortedArtifacts;
            }

            // Diff-снимок и поиск уже распакованных архивов (в обоих режимах: MFT и FindFirstFileExW)
            if (!cancellationToken.IsCancellationRequested && !result.Cancelled)
            {
                ReportProgress(progressCallback, "Сравнение со снимком диска и поиск распакованных архивов...", 74);
                result.SnapshotDiff = DiskSnapshotDiff.ComputeDiff(root, topFoldersForDiff);
                result.UnpackedArchives = ColdStorageAnalyzer.FindUnpackedArchives(root, null, cancellationToken);
            }

            // Топ-20 установленных программ из реестра Uninstall
            if (!cancellationToken.IsCancellationRequested)
            {
                ReportProgress(progressCallback, "Чтение списка крупных установленных программ...", 78);
                result.InstalledPrograms = SystemInspectors.CollectInstalledPrograms(0);
            }

            // Build & estimate cleanup catalog
            if (!cancellationToken.IsCancellationRequested)
            {
                ReportProgress(progressCallback, "Подсчёт категорий очистки (Зелёная, Жёлтая и Обзор)...", 82);
                result.CleanupItems = CleanupCatalog.BuildCatalog(root);
                EstimateCleanupItems(result.CleanupItems, result.SystemInfo, result.TopLargeFiles, result.AbandonedDevArtifacts, cancellationToken, delegate(string msg)
                {
                    ReportProgress(progressCallback, msg, 90);
                });
            }

            result.DriveAfter = NativeWin32.GetDriveUsage(root);
            sw.Stop();
            result.DurationSeconds = sw.Elapsed.TotalSeconds;
            ReportProgress(progressCallback, "Сканирование завершено.", 100);
            return result;
        }

        private static FolderAgg ScanSubtree(
            string dirPath,
            int depth,
            long deepRecordThreshold,
            DateTime devStaleCutoffUtc,
            ConcurrentDictionary<string, FolderAgg> folderTotals,
            ConcurrentBag<LargeFileEntry> largeFiles,
            ConcurrentBag<DevArtifactEntry> devArtifacts,
            ColdStorageAccumulator coldAcc,
            ScanCounters counters,
            CancellationToken ct)
        {
            FolderAgg agg = new FolderAgg();
            if (ct.IsCancellationRequested || depth > MaxScanDepth)
            {
                return agg;
            }

            Interlocked.Increment(ref counters.TotalDirs);

            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dirPath, "*", out err);
            if (err == 5)
            {
                Interlocked.Increment(ref counters.AccessDenied);
                return agg;
            }

            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                Win32FindEntry entry = entries[i];
                if (entry.IsReparsePoint)
                {
                    Interlocked.Increment(ref counters.SkippedReparse);
                    continue;
                }
                if (entry.IsCloudPlaceholder)
                {
                    Interlocked.Increment(ref counters.SkippedCloud);
                    continue;
                }

                if (entry.IsDirectory)
                {
                    string subPath = dirPath + "\\" + entry.Name;
                    FolderAgg sub = ScanSubtree(subPath, depth + 1, deepRecordThreshold, devStaleCutoffUtc, folderTotals, largeFiles, devArtifacts, coldAcc, counters, ct);
                    agg.SizeBytes += sub.SizeBytes;
                    agg.FileCount += sub.FileCount;
                }
                else
                {
                    agg.SizeBytes += entry.SizeBytes;
                    agg.FileCount += 1;
                    Interlocked.Increment(ref counters.TotalFiles);
                    if (coldAcc != null)
                    {
                        coldAcc.AddFile(dirPath, entry.Name, entry.SizeBytes, entry.LastWriteTimeUtc, entry.CreationTimeUtc);
                    }

                    // Собираем fullPath ТОЛЬКО для крупных файлов >= 500 МБ (экономит ~1 ГБ GC-мусора)
                    if (entry.SizeBytes >= LargeFileThresholdBytes)
                    {
                        largeFiles.Add(MakeLargeFile(dirPath + "\\" + entry.Name, entry));
                    }
                }
            }

            // Записываем папки depth 1..3, depth 4 (>= 1 МБ для Treemap) + тяжёлые папки (>= 1 ГБ или >= 2% занятого) до глубины 8
            bool record = (depth <= 3) ||
                          (depth == 4 && agg.SizeBytes >= 1024L * 1024L) ||
                          (depth <= MaxTopFolderDepth && agg.SizeBytes >= deepRecordThreshold);
            if (record && agg.SizeBytes > 0)
            {
                folderTotals[dirPath] = agg;
            }

            // Бесплатный сбор заброшенных dev-артефактов (node_modules / .venv / venv / target >= 100 МБ и старше 30 дн)
            if (agg.SizeBytes >= DevArtifactMinBytes && depth >= 2 && depth <= 10)
            {
                TryRecordAbandonedDevArtifact(dirPath, agg.SizeBytes, devStaleCutoffUtc, devArtifacts);
            }

            return agg;
        }

        private static void TryRecordAbandonedDevArtifact(
            string dirPath,
            long sizeBytes,
            DateTime staleCutoffUtc,
            ConcurrentBag<DevArtifactEntry> devArtifacts)
        {
            string name;
            string parent;
            try
            {
                name = Path.GetFileName(dirPath);
                parent = Path.GetDirectoryName(dirPath);
            }
            catch
            {
                return;
            }
            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(parent)) return;

            string kind = null;
            string markerPath = null;

            if (string.Equals(name, "node_modules", StringComparison.OrdinalIgnoreCase))
            {
                // Не записываем вложенные node_modules внутри другого node_modules
                if (parent.IndexOf("\\node_modules", StringComparison.OrdinalIgnoreCase) >= 0) return;
                string pkg = Path.Combine(parent, "package.json");
                if (NativeWin32.ExistsSafe(pkg))
                {
                    kind = "node_modules";
                    markerPath = pkg;
                }
            }
            else if (string.Equals(name, ".venv", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "venv", StringComparison.OrdinalIgnoreCase))
            {
                string cfg = Path.Combine(dirPath, "pyvenv.cfg");
                if (NativeWin32.ExistsSafe(cfg))
                {
                    kind = "Python venv";
                    markerPath = cfg;
                }
            }
            else if (string.Equals(name, "target", StringComparison.OrdinalIgnoreCase))
            {
                string cargo = Path.Combine(parent, "Cargo.toml");
                if (NativeWin32.ExistsSafe(cargo))
                {
                    kind = "Rust target";
                    markerPath = cargo;
                }
            }

            if (string.IsNullOrEmpty(kind) || string.IsNullOrEmpty(markerPath)) return;

            try
            {
                DateTime markerMtime = File.GetLastWriteTimeUtc(markerPath);
                DateTime dirMtime = Directory.GetLastWriteTimeUtc(dirPath);
                DateTime newest = markerMtime > dirMtime ? markerMtime : dirMtime;
                if (newest > staleCutoffUtc) return;

                DevArtifactEntry entry = new DevArtifactEntry();
                entry.Kind = kind;
                entry.FullPath = dirPath;
                entry.ProjectRoot = parent;
                entry.SizeBytes = sizeBytes;
                entry.LastModifiedUtc = newest;
                devArtifacts.Add(entry);
            }
            catch
            {
            }
        }

        private static List<FolderEntry> BuildTopFoldersWithoutMatryoshka(
            ConcurrentDictionary<string, FolderAgg> folderTotals,
            long usedBasis,
            int maxCount)
        {
            List<FolderEntry> all = new List<FolderEntry>();
            foreach (KeyValuePair<string, FolderAgg> kv in folderTotals)
            {
                if (kv.Value.SizeBytes <= 0) continue;
                FolderEntry fe = new FolderEntry();
                fe.Path = kv.Key;
                fe.DisplayName = kv.Key;
                fe.SizeBytes = kv.Value.SizeBytes;
                fe.FileCount = kv.Value.FileCount;
                fe.PercentOfUsed = Math.Min(100.0, (double)kv.Value.SizeBytes * 100.0 / (double)usedBasis);
                all.Add(fe);
            }

            // Убираем «матрёшку»: если у папки P есть более глубокий потомок C,
            // занимающий >= 85% объёма P, скрываем промежуточную обёртку P в пользу конкретного виновника C.
            HashSet<string> redundantWrappers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < all.Count; i++)
            {
                FolderEntry child = all[i];
                string parent = Path.GetDirectoryName(child.Path);
                while (!string.IsNullOrEmpty(parent) && parent.Length > 3)
                {
                    FolderAgg pAgg;
                    if (folderTotals.TryGetValue(parent, out pAgg) && pAgg.SizeBytes > 0)
                    {
                        if ((double)child.SizeBytes >= (double)pAgg.SizeBytes * 0.85)
                        {
                            redundantWrappers.Add(parent);
                        }
                    }
                    parent = Path.GetDirectoryName(parent);
                }
            }

            List<FolderEntry> filtered = new List<FolderEntry>();
            for (int i = 0; i < all.Count; i++)
            {
                if (!redundantWrappers.Contains(all[i].Path))
                {
                    filtered.Add(all[i]);
                }
            }

            filtered.Sort(delegate(FolderEntry a, FolderEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });

            if (filtered.Count > maxCount)
            {
                filtered.RemoveRange(maxCount, filtered.Count - maxCount);
            }
            return filtered;
        }

        private static LargeFileEntry MakeLargeFile(string path, Win32FindEntry entry)
        {
            LargeFileEntry lf = new LargeFileEntry();
            lf.Path = path;
            lf.SizeBytes = entry.SizeBytes;
            lf.LastWriteTime = entry.LastWriteTimeUtc == DateTime.MinValue ? DateTime.MinValue : entry.LastWriteTimeUtc.ToLocalTime();
            try
            {
                lf.Extension = Path.GetExtension(entry.Name);
            }
            catch
            {
                lf.Extension = "";
            }
            return lf;
        }

        public static void EstimateCleanupItems(
            List<CleanupItem> items,
            SystemSpaceInfo sysInfo,
            List<LargeFileEntry> largeFiles,
            CancellationToken ct,
            Action<string> progressCallback)
        {
            EstimateCleanupItems(items, sysInfo, largeFiles, null, ct, progressCallback);
        }

        public static void EstimateCleanupItems(
            List<CleanupItem> items,
            SystemSpaceInfo sysInfo,
            List<LargeFileEntry> largeFiles,
            List<DevArtifactEntry> devArtifacts,
            CancellationToken ct,
            Action<string> progressCallback)
        {
            if (items == null)
            {
                return;
            }

            for (int i = 0; i < items.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }
                CleanupItem item = items[i];
                if (progressCallback != null)
                {
                    progressCallback("Оценка: " + item.Name);
                }
                EstimateSingleItem(item, sysInfo, largeFiles, devArtifacts, ct);
            }
        }

        public static void EstimateSingleItem(
            CleanupItem item,
            SystemSpaceInfo sysInfo,
            List<LargeFileEntry> largeFiles,
            CancellationToken ct)
        {
            EstimateSingleItem(item, sysInfo, largeFiles, null, ct);
        }

        public static void EstimateSingleItem(
            CleanupItem item,
            SystemSpaceInfo sysInfo,
            List<LargeFileEntry> largeFiles,
            List<DevArtifactEntry> devArtifacts,
            CancellationToken ct)
        {
            item.EstimatedBytes = 0;
            item.EstimatedFiles = 0;
            item.SkippedRecentFiles = 0;
            item.SkippedRedZoneFiles = 0;
            item.SkippedReparsePoints = 0;
            item.FoundEntries.Clear();
            item.TargetSummaries.Clear();
            item.TopFiles.Clear();

            if (item.ActionType == CleanupActionType.EmptyRecycleBin)
            {
                if (sysInfo != null)
                {
                    item.EstimatedBytes = sysInfo.RecycleBinBytes;
                    item.EstimatedFiles = sysInfo.RecycleBinItems;
                }
                item.StatusText = item.EstimatedBytes > 0
                    ? string.Format("{0} ({1} объектов)", FormatHelper.FormatBytes(item.EstimatedBytes), item.EstimatedFiles)
                    : "Пусто";
                return;
            }

            if (item.ActionType == CleanupActionType.DismComponentCleanup)
            {
                if (sysInfo != null && sysInfo.WinSxSBytes > 0)
                {
                    item.EstimatedBytes = sysInfo.WinSxSBytes / 5; // Консервативная оценка очищаемого
                    item.StatusText = string.Format("WinSxS: {0} (с учётом hardlinks; DISM очистит устаревшие)", FormatHelper.FormatBytes(sysInfo.WinSxSBytes));
                }
                else
                {
                    item.StatusText = "Штатная очистка DISM (требуются права Админа)";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.VssResize10Percent || item.ActionType == CleanupActionType.VssDeleteAll)
            {
                if (sysInfo != null && sysInfo.VssQuerySucceeded)
                {
                    item.EstimatedBytes = sysInfo.VssUsedBytes;
                    item.EstimatedFiles = sysInfo.VssShadowCount;
                    item.StatusText = sysInfo.VssDetails;
                }
                else
                {
                    item.StatusText = (sysInfo != null && !string.IsNullOrEmpty(sysInfo.VssDetails))
                        ? sysInfo.VssDetails
                        : "Требуются права Администратора";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.HibernationReduced)
            {
                if (sysInfo != null && sysInfo.HiberfilBytes > 0)
                {
                    item.EstimatedBytes = sysInfo.HiberfilBytes / 2;
                    item.EstimatedFiles = 1;
                    item.StatusText = string.Format("Сейчас {0} → освободит ~{1}",
                        FormatHelper.FormatBytes(sysInfo.HiberfilBytes),
                        FormatHelper.FormatBytes(item.EstimatedBytes));
                }
                else
                {
                    item.StatusText = "hiberfil.sys не найден (гибернация отключена)";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.DriverStoreClean)
            {
                string drvErr;
                List<DriverPackageEntry> allDrivers = DriverStoreCleaner.EnumerateDrivers(ct, out drvErr);
                long totalBytes = 0;
                long oldCount = 0;
                for (int d = 0; d < allDrivers.Count; d++)
                {
                    DriverPackageEntry pkg = allDrivers[d];
                    if (!pkg.CanSafelyDelete) continue;
                    oldCount++;
                    totalBytes += pkg.EstimatedBytes;

                    TargetSummary ts = new TargetSummary();
                    ts.Path = string.Format("{0} ({1}, v{2}, {3})", pkg.PublishedName, pkg.OriginalName, pkg.Version, pkg.ProviderName);
                    ts.SizeBytes = pkg.EstimatedBytes;
                    ts.FileCount = 1;
                    item.TargetSummaries.Add(ts);
                    item.FoundEntries.Add(string.Format("{0} ({1})", ts.Path, FormatHelper.FormatBytes(pkg.EstimatedBytes)));
                }
                item.TargetSummaries.Sort(delegate(TargetSummary a, TargetSummary b)
                {
                    return b.SizeBytes.CompareTo(a.SizeBytes);
                });
                item.EstimatedBytes = totalBytes;
                item.EstimatedFiles = oldCount;
                if (!string.IsNullOrEmpty(drvErr))
                {
                    item.StatusText = drvErr;
                }
                else if (oldCount > 0)
                {
                    item.StatusText = string.Format("{0} ({1} старых пакетов)", FormatHelper.FormatBytes(totalBytes), oldCount);
                }
                else
                {
                    item.StatusText = "Устаревшие дубликаты драйверов не найдены";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.CompactOsEnable)
            {
                string status = (sysInfo != null && !string.IsNullOrEmpty(sysInfo.CompactOsStatus)) ? sysInfo.CompactOsStatus : "";
                CompactOsState state = CompactOsState.Unknown;
                if (string.IsNullOrEmpty(status))
                {
                    state = DriverStoreCleaner.QueryCompactOsStatus(ct, out status);
                }
                else if (status.IndexOf("Включено", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    state = CompactOsState.Compact;
                }
                else if (status.IndexOf("не рекомендует", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    state = CompactOsState.NotBeneficial;
                }
                else if (status.IndexOf("Не сжата", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    state = CompactOsState.NotCompact;
                }

                item.EstimatedBytes = (state == CompactOsState.NotCompact) ? (2500L * 1024L * 1024L) : 0;
                item.EstimatedFiles = (state == CompactOsState.NotCompact) ? 1 : 0;
                item.StatusText = string.IsNullOrEmpty(status) ? "Статус CompactOS неизвестен" : status;
                return;
            }

            if (string.Equals(item.Id, "inspect_dev_artifacts", StringComparison.OrdinalIgnoreCase))
            {
                if (devArtifacts != null && devArtifacts.Count > 0)
                {
                    long totalArt = 0;
                    for (int a = 0; a < devArtifacts.Count; a++)
                    {
                        DevArtifactEntry art = devArtifacts[a];
                        totalArt += art.SizeBytes;
                        TargetSummary ts = new TargetSummary();
                        ts.Path = art.FullPath;
                        ts.SizeBytes = art.SizeBytes;
                        ts.FileCount = 1;
                        item.TargetSummaries.Add(ts);
                        item.FoundEntries.Add(string.Format("[{0}] {1} ({2})", art.Kind, art.FullPath, FormatHelper.FormatBytes(art.SizeBytes)));
                        if (string.IsNullOrEmpty(item.PrimaryOpenPath))
                        {
                            item.PrimaryOpenPath = art.ProjectRoot;
                        }
                    }
                    item.EstimatedBytes = totalArt;
                    item.EstimatedFiles = devArtifacts.Count;
                    item.StatusText = string.Format("{0} ({1} заброшенных папок)", FormatHelper.FormatBytes(totalArt), devArtifacts.Count);
                }
                else
                {
                    item.StatusText = "Не найдено / 0 Б";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.HibernationOff)
            {
                if (sysInfo != null && sysInfo.HiberfilBytes > 0)
                {
                    item.EstimatedBytes = sysInfo.HiberfilBytes;
                    item.EstimatedFiles = 1;
                    item.StatusText = string.Format("Освободит {0}", FormatHelper.FormatBytes(sysInfo.HiberfilBytes));
                }
                else
                {
                    item.StatusText = "hiberfil.sys не найден (гибернация отключена)";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.DriverStoreClean)
            {
                string drvErr;
                List<DriverPackageEntry> allDrivers = DriverStoreCleaner.EnumerateDrivers(ct, out drvErr);
                long totalBytes = 0;
                long oldCount = 0;
                for (int d = 0; d < allDrivers.Count; d++)
                {
                    DriverPackageEntry pkg = allDrivers[d];
                    if (!pkg.CanSafelyDelete) continue;
                    oldCount++;
                    totalBytes += pkg.EstimatedBytes;

                    TargetSummary ts = new TargetSummary();
                    ts.Path = string.Format("{0} ({1}, v{2}, {3})", pkg.PublishedName, pkg.OriginalName, pkg.Version, pkg.ProviderName);
                    ts.SizeBytes = pkg.EstimatedBytes;
                    ts.FileCount = 1;
                    item.TargetSummaries.Add(ts);
                    item.FoundEntries.Add(string.Format("{0} ({1})", ts.Path, FormatHelper.FormatBytes(pkg.EstimatedBytes)));
                }
                item.TargetSummaries.Sort(delegate(TargetSummary a, TargetSummary b)
                {
                    return b.SizeBytes.CompareTo(a.SizeBytes);
                });
                item.EstimatedBytes = totalBytes;
                item.EstimatedFiles = oldCount;
                if (!string.IsNullOrEmpty(drvErr))
                {
                    item.StatusText = drvErr;
                }
                else if (oldCount > 0)
                {
                    item.StatusText = string.Format("{0} ({1} старых пакетов)", FormatHelper.FormatBytes(totalBytes), oldCount);
                }
                else
                {
                    item.StatusText = "Устаревшие дубликаты драйверов не найдены";
                }
                return;
            }

            if (item.ActionType == CleanupActionType.CompactOsEnable)
            {
                string status = (sysInfo != null && !string.IsNullOrEmpty(sysInfo.CompactOsStatus)) ? sysInfo.CompactOsStatus : "";
                CompactOsState state = CompactOsState.Unknown;
                if (string.IsNullOrEmpty(status))
                {
                    state = DriverStoreCleaner.QueryCompactOsStatus(ct, out status);
                }
                else if (status.IndexOf("Включено", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    state = CompactOsState.Compact;
                }
                else if (status.IndexOf("не рекомендует", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    state = CompactOsState.NotBeneficial;
                }
                else if (status.IndexOf("Не сжата", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    state = CompactOsState.NotCompact;
                }

                item.EstimatedBytes = (state == CompactOsState.NotCompact) ? (2500L * 1024L * 1024L) : 0;
                item.EstimatedFiles = (state == CompactOsState.NotCompact) ? 1 : 0;
                item.StatusText = string.IsNullOrEmpty(status) ? "Статус CompactOS неизвестен" : status;
                return;
            }

            if (string.Equals(item.Id, "inspect_dev_artifacts", StringComparison.OrdinalIgnoreCase))
            {
                if (devArtifacts != null && devArtifacts.Count > 0)
                {
                    long totalArt = 0;
                    for (int a = 0; a < devArtifacts.Count; a++)
                    {
                        DevArtifactEntry art = devArtifacts[a];
                        totalArt += art.SizeBytes;
                        TargetSummary ts = new TargetSummary();
                        ts.Path = art.FullPath;
                        ts.SizeBytes = art.SizeBytes;
                        ts.FileCount = 1;
                        item.TargetSummaries.Add(ts);
                        item.FoundEntries.Add(string.Format("[{0}] {1} ({2})", art.Kind, art.FullPath, FormatHelper.FormatBytes(art.SizeBytes)));
                        if (string.IsNullOrEmpty(item.PrimaryOpenPath))
                        {
                            item.PrimaryOpenPath = art.ProjectRoot;
                        }
                    }
                    item.EstimatedBytes = totalArt;
                    item.EstimatedFiles = devArtifacts.Count;
                    item.StatusText = string.Format("{0} ({1} заброшенных папок)", FormatHelper.FormatBytes(totalArt), devArtifacts.Count);
                }
                else
                {
                    item.StatusText = "Не найдено / 0 Б";
                }
                return;
            }

            bool respectRedZone = !item.InspectOnly;
            DateTime cutoffUtc = item.MinAgeHours > 0
                ? DateTime.UtcNow.AddHours(-item.MinAgeHours)
                : DateTime.MaxValue;

            // Дедуплицируем корни целей ДО обхода (без HashSet всех файлов в RAM!)
            List<CleanupTarget> dedupTargets = SafeDeleter.DeduplicateTargets(item.Targets);
            List<string> measuredRoots = new List<string>();
            List<LargeFileEntry> topFiles = new List<LargeFileEntry>();

            for (int t = 0; t < dedupTargets.Count; t++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }
                CleanupTarget target = dedupTargets[t];
                if (string.IsNullOrEmpty(target.Path))
                {
                    continue;
                }

                if (respectRedZone)
                {
                    string redReason;
                    if (SafeDeleter.IsRedZonePath(target.Path, out redReason))
                    {
                        item.SkippedRedZoneFiles++;
                        continue;
                    }
                }

                if (NativeWin32.HasReparsePointInPath(target.Path))
                {
                    item.SkippedReparsePoints++;
                    continue;
                }

                if (target.IsFile)
                {
                    string dir = Path.GetDirectoryName(target.Path);
                    string name = Path.GetFileName(target.Path);
                    if (!string.IsNullOrEmpty(dir) && !string.IsNullOrEmpty(name))
                    {
                        int err;
                        List<Win32FindEntry> matches = NativeWin32.EnumerateDirectory(dir, name, out err);
                        long tBytes = 0;
                        long tFiles = 0;
                        long tRecent = 0;
                        long tRed = 0;
                        long tReparse = 0;

                        for (int m = 0; m < matches.Count; m++)
                        {
                            Win32FindEntry e = matches[m];
                            if (e.IsDirectory || e.IsCloudPlaceholder) continue;
                            if (e.IsReparsePoint)
                            {
                                tReparse++;
                                continue;
                            }
                            string fp = Path.Combine(dir, e.Name);
                            if (SafeDeleter.IsExcludedByPatterns(fp, false, target.ExcludePatterns))
                            {
                                continue;
                            }
                            if (respectRedZone)
                            {
                                string rReason;
                                if (SafeDeleter.IsRedZonePath(fp, out rReason))
                                {
                                    tRed++;
                                    continue;
                                }
                            }
                            if (SafeDeleter.IsEntryRecent(e, item.MinAgeHours, cutoffUtc))
                            {
                                tRecent++;
                                continue;
                            }
                            tBytes += e.SizeBytes;
                            tFiles += 1;
                            AddTopFileCandidate(topFiles, fp, e, MaxCategoryTopFiles);
                            if (string.IsNullOrEmpty(item.PrimaryOpenPath))
                            {
                                item.PrimaryOpenPath = dir;
                            }
                        }

                        if (tFiles > 0 || tBytes > 0)
                        {
                            TargetSummary ts = new TargetSummary();
                            ts.Path = target.Path;
                            ts.SizeBytes = tBytes;
                            ts.FileCount = tFiles;
                            ts.SkippedRecent = tRecent;
                            ts.SkippedRedZone = tRed;
                            ts.SkippedReparse = tReparse;
                            item.TargetSummaries.Add(ts);
                            measuredRoots.Add(target.Path.TrimEnd('\\'));
                        }

                        item.EstimatedBytes += tBytes;
                        item.EstimatedFiles += tFiles;
                        item.SkippedRecentFiles += tRecent;
                        item.SkippedRedZoneFiles += tRed;
                        item.SkippedReparsePoints += tReparse;
                    }
                    continue;
                }

                if (!NativeWin32.IsDirectorySafe(target.Path))
                {
                    continue;
                }

                if (string.IsNullOrEmpty(item.PrimaryOpenPath))
                {
                    item.PrimaryOpenPath = target.Path;
                }

                long bytes;
                long files;
                long skippedRecent;
                long skippedRedZone;
                long skippedReparse;
                MeasureDirectorySafe(
                    target.Path,
                    target.SearchPattern,
                    target.Recursive,
                    item.MinAgeHours,
                    cutoffUtc,
                    respectRedZone,
                    target.ExcludePatterns,
                    topFiles,
                    MaxCategoryTopFiles,
                    ct,
                    out bytes,
                    out files,
                    out skippedRecent,
                    out skippedRedZone,
                    out skippedReparse);

                if (bytes > 0 || files > 0 || skippedRecent > 0)
                {
                    TargetSummary ts = new TargetSummary();
                    ts.Path = target.Path + (string.IsNullOrEmpty(target.SearchPattern) || target.SearchPattern == "*" ? "" : (" (" + target.SearchPattern + ")"));
                    ts.SizeBytes = bytes;
                    ts.FileCount = files;
                    ts.SkippedRecent = skippedRecent;
                    ts.SkippedRedZone = skippedRedZone;
                    ts.SkippedReparse = skippedReparse;
                    item.TargetSummaries.Add(ts);
                }
                measuredRoots.Add(target.Path.TrimEnd('\\'));

                item.EstimatedBytes += bytes;
                item.EstimatedFiles += files;
                item.SkippedRecentFiles += skippedRecent;
                item.SkippedRedZoneFiles += skippedRedZone;
                item.SkippedReparsePoints += skippedReparse;
            }

            // Дополнительный автосбор крупных файлов из TopLargeFiles (для виртуальных дисков и AI-моделей на ЛЮБОМ диске)
            if (largeFiles != null && (item.Id == "yellow_vdisks" || item.Id == "yellow_ai_models"))
            {
                bool isVdisks = (item.Id == "yellow_vdisks");
                HashSet<string> seenExtra = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < largeFiles.Count; i++)
                {
                    LargeFileEntry lf = largeFiles[i];
                    string ext = (lf.Extension ?? "").ToLowerInvariant();
                    bool match = isVdisks
                        ? (ext == ".vhdx" || ext == ".vmdk" || ext == ".vdi" || ext == ".vhd")
                        : (ext == ".safetensors" || ext == ".ckpt" || ext == ".gguf");

                    if (!match || !seenExtra.Add(lf.Path))
                    {
                        continue;
                    }
                    if (IsPathUnderAnyRoot(lf.Path, measuredRoots))
                    {
                        continue;
                    }

                    item.EstimatedBytes += lf.SizeBytes;
                    item.EstimatedFiles += 1;

                    TargetSummary ts = new TargetSummary();
                    ts.Path = lf.Path;
                    ts.SizeBytes = lf.SizeBytes;
                    ts.FileCount = 1;
                    item.TargetSummaries.Add(ts);

                    AddTopFileEntry(topFiles, lf, MaxCategoryTopFiles);
                    if (string.IsNullOrEmpty(item.PrimaryOpenPath))
                    {
                        item.PrimaryOpenPath = Path.GetDirectoryName(lf.Path);
                    }
                }
            }

            // Сортируем TargetSummaries и TopFiles по убыванию размера
            item.TargetSummaries.Sort(delegate(TargetSummary a, TargetSummary b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });
            topFiles.Sort(delegate(LargeFileEntry a, LargeFileEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });

            item.TopFiles.AddRange(topFiles);
            for (int i = 0; i < topFiles.Count; i++)
            {
                item.FoundEntries.Add(string.Format("{0} ({1})", topFiles[i].Path, FormatHelper.FormatBytes(topFiles[i].SizeBytes)));
            }

            if (item.EstimatedBytes > 0 || item.EstimatedFiles > 0)
            {
                item.StatusText = string.Format("{0} ({1} файлов)", FormatHelper.FormatBytes(item.EstimatedBytes), item.EstimatedFiles);
                if (item.SkippedRecentFiles > 0)
                {
                    item.StatusText += string.Format(", свежих <{0}ч защищено: {1}", item.MinAgeHours, item.SkippedRecentFiles);
                }
                if (item.SkippedRedZoneFiles > 0)
                {
                    item.StatusText += string.Format(", Red-Zone защищено: {0}", item.SkippedRedZoneFiles);
                }
            }
            else
            {
                if (item.SkippedRecentFiles > 0)
                {
                    item.StatusText = string.Format("Пусто (свежих <{0}ч защищено: {1})", item.MinAgeHours, item.SkippedRecentFiles);
                }
                else if (item.SkippedRedZoneFiles > 0)
                {
                    item.StatusText = string.Format("Пусто (защищено Red-Zone: {0})", item.SkippedRedZoneFiles);
                }
                else
                {
                    item.StatusText = "Не найдено / 0 Б";
                }
            }
        }

        private static bool IsPathUnderAnyRoot(string path, List<string> roots)
        {
            for (int i = 0; i < roots.Count; i++)
            {
                string r = roots[i];
                if (string.Equals(path, r, StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static void AddTopFileCandidate(List<LargeFileEntry> topFiles, string path, Win32FindEntry entry, int maxCount)
        {
            if (topFiles == null || maxCount <= 0) return;
            if (topFiles.Count >= maxCount)
            {
                int minIdx = 0;
                long minVal = topFiles[0].SizeBytes;
                for (int i = 1; i < topFiles.Count; i++)
                {
                    if (topFiles[i].SizeBytes < minVal)
                    {
                        minVal = topFiles[i].SizeBytes;
                        minIdx = i;
                    }
                }
                if (entry.SizeBytes <= minVal)
                {
                    return;
                }
                topFiles[minIdx] = MakeLargeFile(path, entry);
            }
            else
            {
                topFiles.Add(MakeLargeFile(path, entry));
            }
        }

        private static void AddTopFileEntry(List<LargeFileEntry> topFiles, LargeFileEntry entry, int maxCount)
        {
            if (topFiles == null || maxCount <= 0) return;
            if (topFiles.Count >= maxCount)
            {
                int minIdx = 0;
                long minVal = topFiles[0].SizeBytes;
                for (int i = 1; i < topFiles.Count; i++)
                {
                    if (topFiles[i].SizeBytes < minVal)
                    {
                        minVal = topFiles[i].SizeBytes;
                        minIdx = i;
                    }
                }
                if (entry.SizeBytes <= minVal)
                {
                    return;
                }
                topFiles[minIdx] = entry;
            }
            else
            {
                topFiles.Add(entry);
            }
        }

        public static void MeasureDirectorySafe(
            string directoryPath,
            string searchPattern,
            bool recursive,
            int minAgeHours,
            DateTime cutoffUtc,
            bool respectRedZone,
            List<LargeFileEntry> topFiles,
            int maxTopFiles,
            CancellationToken ct,
            out long totalBytes,
            out long totalFiles,
            out long skippedRecent,
            out long skippedRedZone,
            out long skippedReparse)
        {
            MeasureDirectorySafe(
                directoryPath,
                searchPattern,
                recursive,
                minAgeHours,
                cutoffUtc,
                respectRedZone,
                null,
                topFiles,
                maxTopFiles,
                ct,
                out totalBytes,
                out totalFiles,
                out skippedRecent,
                out skippedRedZone,
                out skippedReparse);
        }

        public static void MeasureDirectorySafe(
            string directoryPath,
            string searchPattern,
            bool recursive,
            int minAgeHours,
            DateTime cutoffUtc,
            bool respectRedZone,
            List<string> excludePatterns,
            List<LargeFileEntry> topFiles,
            int maxTopFiles,
            CancellationToken ct,
            out long totalBytes,
            out long totalFiles,
            out long skippedRecent,
            out long skippedRedZone,
            out long skippedReparse)
        {
            totalBytes = 0;
            totalFiles = 0;
            skippedRecent = 0;
            skippedRedZone = 0;
            skippedReparse = 0;

            if (ct.IsCancellationRequested || string.IsNullOrEmpty(directoryPath))
            {
                return;
            }

            if (SafeDeleter.IsExcludedByPatterns(directoryPath, true, excludePatterns))
            {
                return;
            }

            if (respectRedZone)
            {
                string redReason;
                if (SafeDeleter.IsRedZonePath(directoryPath, out redReason))
                {
                    skippedRedZone++;
                    return;
                }
            }

            if (NativeWin32.IsReparsePointPath(directoryPath))
            {
                skippedReparse++;
                return;
            }

            bool isWildcardAll = string.IsNullOrEmpty(searchPattern) || searchPattern == "*" || searchPattern == "*.*";
            Stack<Tuple<string, int>> stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(directoryPath, 0));

            while (stack.Count > 0 && !ct.IsCancellationRequested)
            {
                Tuple<string, int> item = stack.Pop();
                string current = item.Item1;
                int depth = item.Item2;
                if (depth > MaxScanDepth)
                {
                    continue;
                }

                int err;
                if (!isWildcardAll)
                {
                    List<Win32FindEntry> matchedFiles = NativeWin32.EnumerateDirectory(current, searchPattern, out err);
                    for (int i = 0; i < matchedFiles.Count; i++)
                    {
                        Win32FindEntry e = matchedFiles[i];
                        if (e.IsReparsePoint)
                        {
                            skippedReparse++;
                            continue;
                        }
                        if (e.IsDirectory || e.IsCloudPlaceholder)
                        {
                            continue;
                        }
                        if (SafeDeleter.IsEntryRecent(e, minAgeHours, cutoffUtc))
                        {
                            skippedRecent++;
                            continue;
                        }
                        string fp = current + "\\" + e.Name;
                        if (SafeDeleter.IsExcludedByPatterns(fp, false, excludePatterns))
                        {
                            continue;
                        }
                        if (respectRedZone)
                        {
                            string rReason;
                            if (SafeDeleter.IsRedZonePath(fp, out rReason))
                            {
                                skippedRedZone++;
                                continue;
                            }
                        }
                        totalBytes += e.SizeBytes;
                        totalFiles += 1;
                        AddTopFileCandidate(topFiles, fp, e, maxTopFiles);
                    }

                    if (recursive)
                    {
                        List<Win32FindEntry> allEntries = NativeWin32.EnumerateDirectory(current, "*", out err);
                        for (int i = 0; i < allEntries.Count; i++)
                        {
                            Win32FindEntry e = allEntries[i];
                            if (e.IsReparsePoint)
                            {
                                skippedReparse++;
                                continue;
                            }
                            if (e.IsDirectory && !e.IsCloudPlaceholder)
                            {
                                string subDir = current + "\\" + e.Name;
                                if (SafeDeleter.IsExcludedByPatterns(subDir, true, excludePatterns))
                                {
                                    continue;
                                }
                                if (respectRedZone)
                                {
                                    string rReason;
                                    if (SafeDeleter.IsRedZonePath(subDir, out rReason))
                                    {
                                        skippedRedZone++;
                                        continue;
                                    }
                                }
                                stack.Push(Tuple.Create(subDir, depth + 1));
                            }
                        }
                    }
                }
                else
                {
                    List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(current, "*", out err);
                    for (int i = 0; i < entries.Count; i++)
                    {
                        Win32FindEntry e = entries[i];
                        if (e.IsReparsePoint)
                        {
                            skippedReparse++;
                            continue;
                        }
                        if (e.IsCloudPlaceholder)
                        {
                            continue;
                        }
                        string fp = current + "\\" + e.Name;
                        if (SafeDeleter.IsExcludedByPatterns(fp, e.IsDirectory, excludePatterns))
                        {
                            continue;
                        }
                        if (respectRedZone)
                        {
                            string rReason;
                            if (SafeDeleter.IsRedZonePath(fp, out rReason))
                            {
                                skippedRedZone++;
                                continue;
                            }
                        }
                        if (e.IsDirectory)
                        {
                            if (recursive)
                            {
                                stack.Push(Tuple.Create(fp, depth + 1));
                            }
                        }
                        else
                        {
                            if (SafeDeleter.IsEntryRecent(e, minAgeHours, cutoffUtc))
                            {
                                skippedRecent++;
                                continue;
                            }
                            totalBytes += e.SizeBytes;
                            totalFiles += 1;
                            AddTopFileCandidate(topFiles, fp, e, maxTopFiles);
                        }
                    }
                }
            }
        }

        private static void ReportProgress(Action<string, int> callback, string message, int percent)
        {
            if (callback != null)
            {
                try
                {
                    callback(message, percent);
                }
                catch
                {
                }
            }
        }
    }
}
