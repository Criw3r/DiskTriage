using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace DiskTriage
{
    public static class DiskSnapshotDiff
    {
        public const int MaxSnapshotEntries = 250;
        public const int MaxSnapshotsPerDrive = 15;
        public const long DefaultMinDeltaBytes = 10L * 1024L * 1024L; // 10 МБ

        public static DiskDiffReport ComputeDiff(
            string driveRoot,
            List<FolderEntry> currentTopFolders)
        {
            return ComputeDiff(driveRoot, currentTopFolders, FormatHelper.GetSnapshotsDirectory(), DefaultMinDeltaBytes);
        }

        public static DiskDiffReport ComputeDiff(
            string driveRoot,
            List<FolderEntry> currentTopFolders,
            string snapshotsDir)
        {
            return ComputeDiff(driveRoot, currentTopFolders, snapshotsDir, DefaultMinDeltaBytes);
        }

        public static DiskDiffReport ComputeDiff(
            string driveRoot,
            List<FolderEntry> currentTopFolders,
            string snapshotsDir,
            long minDeltaBytes)
        {
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            char driveLetter = root.Length > 0 ? char.ToUpperInvariant(root[0]) : 'C';
            DateTime nowUtc = DateTime.UtcNow;

            DiskDiffReport report = new DiskDiffReport();
            report.DriveRoot = root;
            report.CurrentSnapshotUtc = nowUtc;
            report.PreviousSnapshotUtc = DateTime.MinValue;

            string targetDir = string.IsNullOrEmpty(snapshotsDir)
                ? FormatHelper.GetSnapshotsDirectory()
                : snapshotsDir;

            try
            {
                if (!Directory.Exists(targetDir))
                {
                    Directory.CreateDirectory(targetDir);
                }
            }
            catch
            {
                return report;
            }

            List<FolderEntry> normalizedCurrent = NormalizeTopFolders(currentTopFolders, MaxSnapshotEntries);
            Dictionary<string, long> currentMap = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < normalizedCurrent.Count; i++)
            {
                FolderEntry fe = normalizedCurrent[i];
                if (!string.IsNullOrEmpty(fe.Path))
                {
                    currentMap[fe.Path] = fe.SizeBytes;
                }
            }

            string latestSnapshotPath = FindLatestSnapshotFile(targetDir, driveLetter);
            if (!string.IsNullOrEmpty(latestSnapshotPath))
            {
                report.PreviousSnapshotUtc = ParseSnapshotTimestampUtc(latestSnapshotPath);
                Dictionary<string, long> prevMap = LoadSnapshot(latestSnapshotPath);

                HashSet<string> allKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string k in currentMap.Keys) allKeys.Add(k);
                foreach (string k in prevMap.Keys) allKeys.Add(k);

                long threshold = minDeltaBytes > 0 ? minDeltaBytes : DefaultMinDeltaBytes;
                Dictionary<string, long> allDeltas = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

                foreach (string path in allKeys)
                {
                    long currBytes;
                    long prevBytes;
                    currentMap.TryGetValue(path, out currBytes);
                    prevMap.TryGetValue(path, out prevBytes);
                    long delta = currBytes - prevBytes;
                    allDeltas[path] = delta;

                    if (delta > threshold)
                    {
                        FolderDeltaEntry entry = new FolderDeltaEntry();
                        entry.Path = path;
                        entry.PreviousBytes = prevBytes;
                        entry.CurrentBytes = currBytes;
                        entry.DeltaBytes = delta;
                        report.GrownFolders.Add(entry);
                    }
                    else if (delta < -threshold)
                    {
                        FolderDeltaEntry entry = new FolderDeltaEntry();
                        entry.Path = path;
                        entry.PreviousBytes = prevBytes;
                        entry.CurrentBytes = currBytes;
                        entry.DeltaBytes = delta;
                        report.ShrunkFolders.Add(entry);
                    }
                }

                report.GrownFolders.Sort(delegate(FolderDeltaEntry a, FolderDeltaEntry b)
                {
                    return b.DeltaBytes.CompareTo(a.DeltaBytes);
                });
                report.ShrunkFolders.Sort(delegate(FolderDeltaEntry a, FolderDeltaEntry b)
                {
                    return a.DeltaBytes.CompareTo(b.DeltaBytes);
                });

                report.TotalDeltaBytes = ComputeNonOverlappingTotalDelta(allDeltas);
            }

            SaveSnapshot(driveLetter, nowUtc, normalizedCurrent, targetDir);
            PruneOldSnapshots(targetDir, driveLetter, MaxSnapshotsPerDrive);

            return report;
        }

        public static string SaveSnapshot(
            char driveLetter,
            DateTime timestampUtc,
            List<FolderEntry> folders,
            string snapshotsDir)
        {
            if (string.IsNullOrEmpty(snapshotsDir))
            {
                return "";
            }

            try
            {
                if (!Directory.Exists(snapshotsDir))
                {
                    Directory.CreateDirectory(snapshotsDir);
                }

                char dl = char.ToUpperInvariant(driveLetter);
                string baseName = string.Format(
                    CultureInfo.InvariantCulture,
                    "snapshot_{0}_{1}",
                    dl,
                    timestampUtc.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));

                string filePath = Path.Combine(snapshotsDir, baseName + ".txt");
                int suffix = 1;
                while (File.Exists(filePath) && suffix < 1000)
                {
                    filePath = Path.Combine(snapshotsDir, string.Format(CultureInfo.InvariantCulture, "{0}_{1:D3}.txt", baseName, suffix));
                    suffix++;
                }

                List<FolderEntry> toWrite = NormalizeTopFolders(folders, MaxSnapshotEntries);
                StringBuilder sb = new StringBuilder(toWrite.Count * 64);
                for (int i = 0; i < toWrite.Count; i++)
                {
                    FolderEntry fe = toWrite[i];
                    if (string.IsNullOrEmpty(fe.Path)) continue;
                    string cleanPath = fe.Path.Replace('\r', ' ').Replace('\n', ' ').Replace('|', '_');
                    sb.Append(cleanPath);
                    sb.Append('|');
                    sb.Append(fe.SizeBytes.ToString(CultureInfo.InvariantCulture));
                    sb.Append('\n');
                }

                File.WriteAllText(filePath, sb.ToString(), new UTF8Encoding(false));
                return filePath;
            }
            catch
            {
                return "";
            }
        }

        public static Dictionary<string, long> LoadSnapshot(string filePath)
        {
            Dictionary<string, long> map = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                return map;
            }

            try
            {
                string[] lines = File.ReadAllLines(filePath, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i];
                    if (string.IsNullOrEmpty(line)) continue;
                    int sep = line.LastIndexOf('|');
                    if (sep <= 0 || sep >= line.Length - 1) continue;

                    string path = line.Substring(0, sep).Trim();
                    string sizeText = line.Substring(sep + 1).Trim();
                    long bytes;
                    if (!string.IsNullOrEmpty(path) &&
                        long.TryParse(sizeText, NumberStyles.Integer, CultureInfo.InvariantCulture, out bytes) &&
                        bytes >= 0)
                    {
                        map[path] = bytes;
                    }
                }
            }
            catch
            {
            }

            return map;
        }

        private static List<FolderEntry> NormalizeTopFolders(List<FolderEntry> source, int maxCount)
        {
            List<FolderEntry> list = new List<FolderEntry>();
            if (source == null || source.Count == 0)
            {
                return list;
            }

            Dictionary<string, FolderEntry> dedup = new Dictionary<string, FolderEntry>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < source.Count; i++)
            {
                FolderEntry fe = source[i];
                if (fe == null || string.IsNullOrEmpty(fe.Path) || fe.SizeBytes <= 0)
                {
                    continue;
                }
                string normPath = fe.Path.TrimEnd('\\');
                if (normPath.Length == 2 && normPath[1] == ':')
                {
                    normPath += "\\";
                }
                FolderEntry existing;
                if (!dedup.TryGetValue(normPath, out existing) || fe.SizeBytes > existing.SizeBytes)
                {
                    FolderEntry copy = new FolderEntry();
                    copy.Path = normPath;
                    copy.DisplayName = fe.DisplayName;
                    copy.SizeBytes = fe.SizeBytes;
                    copy.FileCount = fe.FileCount;
                    copy.PercentOfUsed = fe.PercentOfUsed;
                    dedup[normPath] = copy;
                }
            }

            foreach (FolderEntry fe in dedup.Values)
            {
                list.Add(fe);
            }

            list.Sort(delegate(FolderEntry a, FolderEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });

            if (list.Count > maxCount)
            {
                list.RemoveRange(maxCount, list.Count - maxCount);
            }
            return list;
        }

        private static string FindLatestSnapshotFile(string snapshotsDir, char driveLetter)
        {
            try
            {
                string pattern = string.Format(CultureInfo.InvariantCulture, "snapshot_{0}_*.txt", char.ToUpperInvariant(driveLetter));
                string[] files = Directory.GetFiles(snapshotsDir, pattern);
                if (files == null || files.Length == 0)
                {
                    return null;
                }
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                return files[files.Length - 1];
            }
            catch
            {
                return null;
            }
        }

        private static void PruneOldSnapshots(string snapshotsDir, char driveLetter, int keepCount)
        {
            try
            {
                string pattern = string.Format(CultureInfo.InvariantCulture, "snapshot_{0}_*.txt", char.ToUpperInvariant(driveLetter));
                string[] files = Directory.GetFiles(snapshotsDir, pattern);
                if (files == null || files.Length <= keepCount)
                {
                    return;
                }
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                int toDelete = files.Length - keepCount;
                for (int i = 0; i < toDelete; i++)
                {
                    try
                    {
                        File.Delete(files[i]);
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }
        }

        private static DateTime ParseSnapshotTimestampUtc(string filePath)
        {
            try
            {
                string name = Path.GetFileNameWithoutExtension(filePath);
                // snapshot_C_YYYYMMDD-HHmmss или snapshot_C_YYYYMMDD-HHmmss_001
                if (!string.IsNullOrEmpty(name) && name.Length >= 26)
                {
                    string tsPart = name.Substring(11, 15);
                    DateTime parsed;
                    if (DateTime.TryParseExact(
                        tsPart,
                        "yyyyMMdd-HHmmss",
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                        out parsed))
                    {
                        return parsed;
                    }
                }
                return File.GetLastWriteTimeUtc(filePath);
            }
            catch
            {
                return DateTime.UtcNow;
            }
        }

        private static long ComputeNonOverlappingTotalDelta(Dictionary<string, long> deltas)
        {
            long sum = 0L;
            foreach (KeyValuePair<string, long> kv in deltas)
            {
                bool hasAncestor = false;
                string parent = GetParentDirectoryFast(kv.Key);
                while (!string.IsNullOrEmpty(parent) && parent.Length > 3)
                {
                    if (deltas.ContainsKey(parent))
                    {
                        hasAncestor = true;
                        break;
                    }
                    parent = GetParentDirectoryFast(parent);
                }
                if (!hasAncestor)
                {
                    sum += kv.Value;
                }
            }
            return sum;
        }

        private static string GetParentDirectoryFast(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length <= 3)
            {
                return null;
            }
            int idx = path.LastIndexOf('\\');
            if (idx <= 2)
            {
                return null;
            }
            return path.Substring(0, idx);
        }
    }
}
