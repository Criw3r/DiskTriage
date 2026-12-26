using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace DiskTriage
{
    public sealed class ColdStorageAccumulator
    {
        public const int CategoryCount = 6;

        public static readonly string[] CategoryNames = new string[]
        {
            "Видео",
            "Фото и RAW",
            "Архивы и образы",
            "Игры и сборки",
            "Проекты и документы",
            "Прочее"
        };

        private readonly long _cutoff1YearTicks;
        private readonly long _cutoff2YearsTicks;
        private readonly long[] _bytesOver1Year = new long[CategoryCount];
        private readonly long[] _bytesOver2Years = new long[CategoryCount];
        private readonly int[] _fileCounts = new int[CategoryCount];

        public ColdStorageAccumulator()
            : this(DateTime.UtcNow)
        {
        }

        public ColdStorageAccumulator(DateTime referenceUtc)
        {
            DateTime refTime = referenceUtc.Kind == DateTimeKind.Utc ? referenceUtc : referenceUtc.ToUniversalTime();
            _cutoff1YearTicks = refTime.AddDays(-365).Ticks;
            _cutoff2YearsTicks = refTime.AddDays(-730).Ticks;
        }

        public void AddFile(string fullOrDirPath, string fileName, long sizeBytes, DateTime lastWriteUtc, DateTime creationUtc)
        {
            if (sizeBytes <= 0 || string.IsNullOrEmpty(fileName))
            {
                return;
            }
            if (!string.IsNullOrEmpty(fullOrDirPath) && ColdStorageAnalyzer.IsExcludedSystemPath(fullOrDirPath))
            {
                return;
            }

            long effectiveTicks = GetEffectiveTimestampTicks(lastWriteUtc, creationUtc);
            if (effectiveTicks <= 0 || effectiveTicks > _cutoff1YearTicks)
            {
                return;
            }

            int cat = ColdStorageAnalyzer.ClassifyCategoryIndex(fileName);
            Interlocked.Add(ref _bytesOver1Year[cat], sizeBytes);
            Interlocked.Increment(ref _fileCounts[cat]);
            if (effectiveTicks <= _cutoff2YearsTicks)
            {
                Interlocked.Add(ref _bytesOver2Years[cat], sizeBytes);
            }
        }

        public List<ColdStorageBucket> BuildBuckets()
        {
            List<ColdStorageBucket> buckets = new List<ColdStorageBucket>(CategoryCount);
            for (int i = 0; i < CategoryCount; i++)
            {
                long b1 = Interlocked.Read(ref _bytesOver1Year[i]);
                long b2 = Interlocked.Read(ref _bytesOver2Years[i]);
                int count = Volatile.Read(ref _fileCounts[i]);
                if (count <= 0 && b1 <= 0)
                {
                    continue;
                }
                ColdStorageBucket bucket = new ColdStorageBucket();
                bucket.Category = CategoryNames[i];
                bucket.BytesOver1Year = b1;
                bucket.BytesOver2Years = b2;
                bucket.FileCount = count;
                buckets.Add(bucket);
            }

            buckets.Sort(delegate(ColdStorageBucket a, ColdStorageBucket b)
            {
                return b.BytesOver1Year.CompareTo(a.BytesOver1Year);
            });
            return buckets;
        }

        private static long GetEffectiveTimestampTicks(DateTime lastWriteUtc, DateTime creationUtc)
        {
            long lw = lastWriteUtc.Ticks;
            long cr = creationUtc.Ticks;
            long minValid = 504911232000000000L; // 1601-01-01
            if (lw <= minValid) lw = 0;
            if (cr <= minValid) cr = 0;
            if (lw == 0) return cr;
            if (cr == 0) return lw;
            return lw > cr ? lw : cr;
        }
    }

    public static class ColdStorageAnalyzer
    {
        public const long DefaultUnpackedArchiveMinBytes = 50L * 1024L * 1024L; // 50 МБ
        public const int DefaultUnpackedArchiveMinAgeDays = 30;
        public const double DefaultUnpackedFolderMinRatio = 0.80;

        private static readonly HashSet<string> VideoExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v",
            ".mpg", ".mpeg", ".ts", ".mts", ".m2ts", ".3gp", ".vob", ".ogv"
        };

        private static readonly HashSet<string> PhotoExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff", ".webp",
            ".heic", ".heif", ".raw", ".cr2", ".cr3", ".nef", ".arw", ".dng",
            ".orf", ".rw2", ".pef", ".srw", ".psd", ".psb", ".ai", ".svg"
        };

        private static readonly HashSet<string> ArchiveExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".zst",
            ".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".wim", ".esd", ".cab",
            ".msi", ".dmg", ".ova", ".ovf"
        };

        private static readonly HashSet<string> GameAndBuildExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".pak", ".vpk", ".wad", ".bsp", ".upk", ".uasset", ".umap", ".unity3d",
            ".assets", ".rpf", ".bsa", ".ba2", ".esm", ".esp", ".nsp", ".xci",
            ".rom", ".bin", ".cue", ".chd", ".gguf", ".safetensors", ".ckpt",
            ".pt", ".pth", ".onnx", ".pdb", ".ilk", ".pch", ".nupkg"
        };

        private static readonly HashSet<string> ProjectAndDocExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
            ".ods", ".odp", ".rtf", ".txt", ".md", ".csv", ".dwg", ".dxf",
            ".cdw", ".m3d", ".a3d", ".blend", ".fbx", ".obj", ".max", ".prproj",
            ".aep", ".flp", ".als", ".cpr", ".sqlite", ".db", ".bak", ".sql",
            ".accdb", ".mdb", ".pst", ".ost", ".epub", ".djvu"
        };

        private static readonly HashSet<string> UnpackedArchiveExts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".zip", ".7z", ".rar"
        };

        public static string ClassifyCategory(string fileNameOrExt)
        {
            return ColdStorageAccumulator.CategoryNames[ClassifyCategoryIndex(fileNameOrExt)];
        }

        public static int ClassifyCategoryIndex(string fileNameOrExt)
        {
            if (string.IsNullOrEmpty(fileNameOrExt))
            {
                return 5;
            }

            string ext = ExtractExtension(fileNameOrExt);
            if (string.IsNullOrEmpty(ext))
            {
                return 5;
            }

            if (VideoExts.Contains(ext)) return 0;
            if (PhotoExts.Contains(ext)) return 1;
            if (ArchiveExts.Contains(ext)) return 2;
            if (GameAndBuildExts.Contains(ext)) return 3;
            if (ProjectAndDocExts.Contains(ext)) return 4;
            return 5;
        }

        public static bool IsExcludedSystemPath(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 4)
            {
                return false;
            }

            // Ожидаем путь вида C:\Windows...
            int firstSlash = path.IndexOf('\\');
            if (firstSlash < 0 || firstSlash + 1 >= path.Length)
            {
                return false;
            }

            string rel = path.Substring(firstSlash + 1);
            if (StartsWithSegment(rel, "Windows") ||
                StartsWithSegment(rel, "$Recycle.Bin") ||
                StartsWithSegment(rel, "System Volume Information") ||
                StartsWithSegment(rel, "Recovery") ||
                StartsWithSegment(rel, "PerfLogs") ||
                StartsWithSegment(rel, "ProgramData\\Microsoft"))
            {
                return true;
            }

            return false;
        }

        public static List<UnpackedArchiveEntry> FindUnpackedArchives(
            string driveRoot,
            List<string> userProfiles,
            CancellationToken ct)
        {
            List<UnpackedArchiveEntry> results = new List<UnpackedArchiveEntry>();
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);

            List<string> profiles = new List<string>();
            if (userProfiles != null && userProfiles.Count > 0)
            {
                profiles.AddRange(userProfiles);
            }
            else
            {
                DiscoverUserProfiles(root, profiles);
            }

            HashSet<string> visitedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] subNames = new string[] { "Downloads", "Desktop" };

            for (int i = 0; i < profiles.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }
                string profile = profiles[i];
                if (string.IsNullOrEmpty(profile))
                {
                    continue;
                }

                for (int s = 0; s < subNames.Length; s++)
                {
                    if (ct.IsCancellationRequested)
                    {
                        break;
                    }
                    string targetDir = Path.Combine(profile, subNames[s]);
                    if (!visitedDirs.Add(targetDir))
                    {
                        continue;
                    }
                    if (!NativeWin32.IsDirectorySafe(targetDir) || NativeWin32.IsReparsePointPath(targetDir))
                    {
                        continue;
                    }

                    List<UnpackedArchiveEntry> found = FindUnpackedArchivesInDirectory(
                        targetDir,
                        DefaultUnpackedArchiveMinBytes,
                        DefaultUnpackedArchiveMinAgeDays,
                        DefaultUnpackedFolderMinRatio,
                        ct);
                    if (found.Count > 0)
                    {
                        results.AddRange(found);
                    }
                }
            }

            results.Sort(delegate(UnpackedArchiveEntry a, UnpackedArchiveEntry b)
            {
                return b.ArchiveBytes.CompareTo(a.ArchiveBytes);
            });
            return results;
        }

        public static List<UnpackedArchiveEntry> FindUnpackedArchivesInDirectory(string dir)
        {
            return FindUnpackedArchivesInDirectory(
                dir,
                DefaultUnpackedArchiveMinBytes,
                DefaultUnpackedArchiveMinAgeDays,
                DefaultUnpackedFolderMinRatio,
                CancellationToken.None);
        }

        public static List<UnpackedArchiveEntry> FindUnpackedArchivesInDirectory(
            string dir,
            long minArchiveBytes,
            int minAgeDays)
        {
            return FindUnpackedArchivesInDirectory(
                dir,
                minArchiveBytes,
                minAgeDays,
                DefaultUnpackedFolderMinRatio,
                CancellationToken.None);
        }

        public static List<UnpackedArchiveEntry> FindUnpackedArchivesInDirectory(
            string dir,
            long minArchiveBytes,
            int minAgeDays,
            double minFolderRatio,
            CancellationToken ct)
        {
            List<UnpackedArchiveEntry> results = new List<UnpackedArchiveEntry>();
            if (string.IsNullOrEmpty(dir) || !NativeWin32.IsDirectorySafe(dir))
            {
                return results;
            }

            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
            if (entries.Count == 0)
            {
                return results;
            }

            Dictionary<string, string> siblingDirs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < entries.Count; i++)
            {
                Win32FindEntry e = entries[i];
                if (e.IsDirectory && !e.IsReparsePoint && !e.IsCloudPlaceholder)
                {
                    siblingDirs[e.Name] = Path.Combine(dir, e.Name);
                }
            }

            if (siblingDirs.Count == 0)
            {
                return results;
            }

            DateTime cutoffUtc = minAgeDays > 0 ? DateTime.UtcNow.AddDays(-minAgeDays) : DateTime.MaxValue;
            long minSize = minArchiveBytes > 0 ? minArchiveBytes : 1L;
            double ratio = minFolderRatio > 0.0 ? minFolderRatio : DefaultUnpackedFolderMinRatio;

            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                Win32FindEntry e = entries[i];
                if (e.IsDirectory || e.IsReparsePoint || e.IsCloudPlaceholder)
                {
                    continue;
                }
                if (e.SizeBytes < minSize)
                {
                    continue;
                }

                string ext = ExtractExtension(e.Name);
                if (!UnpackedArchiveExts.Contains(ext))
                {
                    continue;
                }

                if (minAgeDays > 0 && e.LastWriteTimeUtc != DateTime.MinValue && e.LastWriteTimeUtc > cutoffUtc)
                {
                    continue;
                }

                string baseName = StripExtension(e.Name);
                if (string.IsNullOrEmpty(baseName))
                {
                    continue;
                }

                string matchingDir;
                if (!siblingDirs.TryGetValue(baseName, out matchingDir))
                {
                    continue;
                }

                long folderBytes = MeasureDirectoryBytesSafe(matchingDir, 0, ct);
                long requiredFolderBytes = (long)Math.Floor((double)e.SizeBytes * ratio);
                if (folderBytes >= requiredFolderBytes)
                {
                    UnpackedArchiveEntry entry = new UnpackedArchiveEntry();
                    entry.ArchivePath = Path.Combine(dir, e.Name);
                    entry.ArchiveBytes = e.SizeBytes;
                    entry.MatchingFolderPath = matchingDir;
                    entry.FolderBytes = folderBytes;
                    entry.LastWriteUtc = e.LastWriteTimeUtc;
                    results.Add(entry);
                }
            }

            results.Sort(delegate(UnpackedArchiveEntry a, UnpackedArchiveEntry b)
            {
                return b.ArchiveBytes.CompareTo(a.ArchiveBytes);
            });
            return results;
        }

        private static long MeasureDirectoryBytesSafe(string dirPath, int depth, CancellationToken ct)
        {
            if (ct.IsCancellationRequested || depth > 32)
            {
                return 0L;
            }

            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dirPath, "*", out err);
            long total = 0L;
            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }
                Win32FindEntry e = entries[i];
                if (e.IsReparsePoint || e.IsCloudPlaceholder)
                {
                    continue;
                }
                if (e.IsDirectory)
                {
                    total += MeasureDirectoryBytesSafe(Path.Combine(dirPath, e.Name), depth + 1, ct);
                }
                else
                {
                    total += e.SizeBytes;
                }
            }
            return total;
        }

        private static void DiscoverUserProfiles(string driveRoot, List<string> profiles)
        {
            string usersDir = Path.Combine(driveRoot, "Users");
            if (!NativeWin32.IsDirectorySafe(usersDir))
            {
                return;
            }

            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(usersDir, "*", out err);
            for (int i = 0; i < entries.Count; i++)
            {
                Win32FindEntry e = entries[i];
                if (!e.IsDirectory || e.IsReparsePoint)
                {
                    continue;
                }
                if (string.Equals(e.Name, "Public", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Default", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "Default User", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(e.Name, "All Users", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                profiles.Add(Path.Combine(usersDir, e.Name));
            }
        }

        private static string ExtractExtension(string fileNameOrExt)
        {
            int lastDot = fileNameOrExt.LastIndexOf('.');
            if (lastDot < 0 || lastDot >= fileNameOrExt.Length - 1)
            {
                return "";
            }
            int lastSlash = fileNameOrExt.LastIndexOf('\\');
            if (lastSlash > lastDot)
            {
                return "";
            }
            return fileNameOrExt.Substring(lastDot);
        }

        private static string StripExtension(string fileName)
        {
            int lastDot = fileName.LastIndexOf('.');
            if (lastDot <= 0)
            {
                return "";
            }
            return fileName.Substring(0, lastDot);
        }

        private static bool StartsWithSegment(string relPath, string segment)
        {
            if (!relPath.StartsWith(segment, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            return relPath.Length == segment.Length || relPath[segment.Length] == '\\';
        }
    }
}
