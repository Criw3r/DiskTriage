using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DiskTriage
{
    public static class WofFolderCompressor
    {
        private const int MaxSampleFiles = 30;
        private const int MaxSampleCandidates = 300;
        private const int SampleChunkBytes = 64 * 1024;
        private const long MinSampleFileBytes = 64L * 1024L;
        private const int MaxWalkDepth = 96;
        private const int EstimateTimeBudgetMs = 2000;

        private const ushort COMPRESSION_FORMAT_LZNT1 = 0x0002;
        private const ushort COMPRESSION_FORMAT_XPRESS = 0x0003;
        private const ushort COMPRESSION_ENGINE_STANDARD = 0x0000;
        private const uint STATUS_SUCCESS = 0x00000000;
        private const uint STATUS_BUFFER_TOO_SMALL = 0xC0000023;
        private const uint INVALID_FILE_SIZE = 0xFFFFFFFF;

        private static readonly HashSet<string> IncompressibleExtensions = new HashSet<string>(new string[]
        {
            ".mp4", ".mkv", ".avi", ".mov", ".webm", ".wmv", ".m4v", ".flv",
            ".mp3", ".aac", ".ogg", ".opus", ".m4a", ".wma", ".flac",
            ".jpg", ".jpeg", ".png", ".webp", ".gif", ".heic", ".heif", ".avif",
            ".zip", ".7z", ".rar", ".gz", ".xz", ".zst", ".bz2", ".cab", ".wim", ".esd", ".lz4"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly string[] BlockedCompressionPrefixes = new string[]
        {
            ":\\windows",
            ":\\windows\\system32",
            ":\\windows\\syswow64",
            ":\\windows\\winsxs",
            ":\\windows\\boot",
            ":\\boot",
            ":\\system volume information",
            ":\\$recycle.bin",
            ":\\recovery"
        };

        [DllImport("ntdll.dll")]
        private static extern uint RtlGetCompressionWorkSpaceSize(
            ushort compressionFormatAndEngine,
            out uint compressBufferWorkSpaceSize,
            out uint compressFragmentWorkSpaceSize);

        [DllImport("ntdll.dll")]
        private static extern uint RtlCompressBuffer(
            ushort compressionFormatAndEngine,
            byte[] uncompressedBuffer,
            int uncompressedBufferSize,
            byte[] compressedBuffer,
            int compressedBufferSize,
            uint uncompressedChunkSize,
            out int finalCompressedSize,
            byte[] workSpace);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetCompressedFileSizeW(string lpFileName, out uint lpFileSizeHigh);

        public static bool IsFolderBlockedForCompression(string folderPath, out string reason)
        {
            reason = "";
            if (string.IsNullOrEmpty(folderPath))
            {
                reason = "Пустой путь к папке.";
                return true;
            }

            string trimmed = folderPath.Trim();
            if (trimmed.IndexOf('"') >= 0 ||
                trimmed.IndexOf('\r') >= 0 ||
                trimmed.IndexOf('\n') >= 0 ||
                trimmed.IndexOf('\0') >= 0)
            {
                reason = "Путь содержит недопустимые управляющие символы или кавычки.";
                return true;
            }

            if (trimmed.StartsWith("\\\\.\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("\\??\\", StringComparison.Ordinal) ||
                trimmed.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase) ||
                (trimmed.StartsWith("\\\\", StringComparison.Ordinal) && !trimmed.StartsWith("\\\\?\\", StringComparison.Ordinal)))
            {
                reason = "Сетевые и служебные пути не поддерживаются.";
                return true;
            }

            string[] rawParts = trimmed.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < rawParts.Length; i++)
            {
                if (rawParts[i].Trim() == "..")
                {
                    reason = "Обнаружен недопустимый сегмент пути (..).";
                    return true;
                }
            }

            string full;
            try
            {
                full = Path.GetFullPath(FormatHelper.StripLongPath(trimmed)).TrimEnd('\\');
            }
            catch
            {
                reason = "Некорректный формат пути.";
                return true;
            }

            if (full.Length <= 3 || full[1] != ':')
            {
                reason = "Сжатие корня диска целиком запрещено.";
                return true;
            }

            string lower = full.ToLowerInvariant();
            string driveRel = lower.Substring(1); // ":\..."
            for (int i = 0; i < BlockedCompressionPrefixes.Length; i++)
            {
                string pref = BlockedCompressionPrefixes[i];
                if (string.Equals(driveRel, pref, StringComparison.Ordinal) ||
                    driveRel.StartsWith(pref + "\\", StringComparison.Ordinal))
                {
                    reason = "Системная папка Windows защищена от ручного сжатия (" + pref + ").";
                    return true;
                }
            }

            if (NativeWin32.HasReparsePointInPath(full))
            {
                reason = "Путь содержит символическую ссылку или точку соединения (ReparsePoint).";
                return true;
            }

            try
            {
                string root = FormatHelper.NormalizeDriveRoot(full);
                DriveInfo di = new DriveInfo(root);
                if (!di.IsReady || !string.Equals(di.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    reason = "WOF-сжатие поддерживается только на томах NTFS (обнаружено: " + (di.IsReady ? di.DriveFormat : "не готов") + ").";
                    return true;
                }
            }
            catch
            {
                reason = "Не удалось проверить файловую систему тома.";
                return true;
            }

            return false;
        }

        public static long GetFileSizeOnDisk(string filePath, long fallbackLogicalSize)
        {
            if (string.IsNullOrEmpty(filePath))
            {
                return fallbackLogicalSize;
            }
            try
            {
                string longPath = FormatHelper.EnsureLongPath(filePath);
                uint high;
                uint low = GetCompressedFileSizeW(longPath, out high);
                if (low == INVALID_FILE_SIZE)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (err != 0)
                    {
                        return fallbackLogicalSize;
                    }
                }
                return ((long)high << 32) | (long)low;
            }
            catch
            {
                return fallbackLogicalSize;
            }
        }

        public static long GetFolderSizeOnDisk(string folderPath, CancellationToken ct, out int fileCount)
        {
            fileCount = 0;
            if (string.IsNullOrEmpty(folderPath) || !NativeWin32.IsDirectorySafe(folderPath))
            {
                return 0L;
            }

            long totalOnDisk = 0L;
            Stack<Tuple<string, int>> stack = new Stack<Tuple<string, int>>();
            string rootClean = FormatHelper.StripLongPath(folderPath.Trim()).TrimEnd('\\');
            stack.Push(Tuple.Create(rootClean, 0));

            while (stack.Count > 0 && !ct.IsCancellationRequested)
            {
                Tuple<string, int> cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                if (depth > MaxWalkDepth) continue;

                int err;
                List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                for (int i = 0; i < entries.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    Win32FindEntry e = entries[i];
                    if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;

                    string full = dir + "\\" + e.Name;
                    if (e.IsDirectory)
                    {
                        stack.Push(Tuple.Create(full, depth + 1));
                    }
                    else
                    {
                        fileCount++;
                        totalOnDisk += GetFileSizeOnDisk(full, e.SizeBytes);
                    }
                }
            }

            return totalOnDisk;
        }

        public static CompressionEstimate EstimateCompression(string folderPath, CancellationToken ct)
        {
            CompressionEstimate est = new CompressionEstimate();
            est.TargetPath = folderPath ?? "";

            if (string.IsNullOrEmpty(folderPath) || !NativeWin32.IsDirectorySafe(folderPath))
            {
                est.Summary = "Папка не найдена.";
                return est;
            }

            string cleanRoot = FormatHelper.StripLongPath(folderPath.Trim()).TrimEnd('\\');
            est.TargetPath = cleanRoot;

            if (NativeWin32.HasReparsePointInPath(cleanRoot))
            {
                est.Summary = "Папка является символической ссылкой или содержит ReparsePoint.";
                return est;
            }

            Stopwatch sw = Stopwatch.StartNew();
            long totalBytes = 0L;
            long compressiblePoolBytes = 0L;
            List<Tuple<string, long>> candidates = new List<Tuple<string, long>>();

            Stack<Tuple<string, int>> stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(cleanRoot, 0));

            while (stack.Count > 0 && !ct.IsCancellationRequested)
            {
                if (sw.ElapsedMilliseconds > EstimateTimeBudgetMs && candidates.Count >= MaxSampleFiles)
                {
                    break;
                }

                Tuple<string, int> cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                if (depth > MaxWalkDepth) continue;

                int err;
                List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                for (int i = 0; i < entries.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    Win32FindEntry e = entries[i];
                    if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;

                    string full = dir + "\\" + e.Name;
                    if (e.IsDirectory)
                    {
                        stack.Push(Tuple.Create(full, depth + 1));
                    }
                    else
                    {
                        if (e.SizeBytes <= 0) continue;
                        totalBytes += e.SizeBytes;

                        string ext = "";
                        try { ext = Path.GetExtension(e.Name); } catch { }
                        if (!string.IsNullOrEmpty(ext) && IncompressibleExtensions.Contains(ext))
                        {
                            continue;
                        }

                        compressiblePoolBytes += e.SizeBytes;
                        if (e.SizeBytes >= MinSampleFileBytes && candidates.Count < MaxSampleCandidates)
                        {
                            candidates.Add(Tuple.Create(full, e.SizeBytes));
                        }
                    }
                }
            }

            est.TotalBytes = totalBytes;
            if (totalBytes <= 0)
            {
                est.Summary = "Папка пуста или не содержит доступных файлов.";
                return est;
            }

            if (candidates.Count == 0)
            {
                est.EstimatedSavedBytes = 0L;
                est.EstimatedRatio = 0.0;
                est.SampledFiles = 0;
                est.Recommended = false;
                est.Summary = "Нет подходящих сжимаемых файлов (>= 64 КБ); папка содержит в основном медиа/архивы или мелкие файлы.";
                return est;
            }

            // Равномерно отбираем до MaxSampleFiles файлов из собранных кандидатов
            List<Tuple<string, long>> sampleList = SelectUniformSample(candidates, MaxSampleFiles);
            byte[] readBuf = new byte[SampleChunkBytes];
            long sampledRawBytes = 0L;
            long sampledSavedBytes = 0L;
            int sampledOk = 0;

            for (int i = 0; i < sampleList.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                string fPath = sampleList[i].Item1;
                long fLen = sampleList[i].Item2;

                int read = ReadMiddleChunk(fPath, fLen, readBuf);
                if (read < 1024) continue;

                double chunkSavingRatio = EstimateBufferSavingRatio(readBuf, read);
                sampledRawBytes += read;
                sampledSavedBytes += (long)(read * chunkSavingRatio);
                sampledOk++;
            }

            est.SampledFiles = sampledOk;
            if (sampledOk == 0 || sampledRawBytes <= 0)
            {
                est.Summary = "Не удалось прочитать файлы выборки для оценки сжатия.";
                return est;
            }

            double poolRatio = (double)sampledSavedBytes / (double)sampledRawBytes;
            if (poolRatio < 0.0) poolRatio = 0.0;
            if (poolRatio > 0.95) poolRatio = 0.95;

            long estimatedSaved = (long)(compressiblePoolBytes * poolRatio);
            if (estimatedSaved > totalBytes) estimatedSaved = totalBytes;

            double overallRatio = totalBytes > 0 ? (double)estimatedSaved / (double)totalBytes : 0.0;

            est.EstimatedSavedBytes = estimatedSaved;
            est.EstimatedRatio = overallRatio;
            est.Recommended = overallRatio >= 0.12 && estimatedSaved >= 64L * 1024L;

            string pctStr = (overallRatio * 100.0).ToString("F1", CultureInfo.GetCultureInfo("ru-RU"));
            if (est.Recommended)
            {
                est.Summary = string.Format(
                    "Прогноз экономии: ~{0} ({1}%) по выборке из {2} файлов. Сжатие LZX рекомендуется.",
                    FormatHelper.FormatBytes(estimatedSaved),
                    pctStr,
                    sampledOk);
            }
            else
            {
                est.Summary = string.Format(
                    "Прогноз экономии: ~{0} ({1}%) по выборке из {2} файлов. Данные уже плохо сжимаются — выигрыш невелик.",
                    FormatHelper.FormatBytes(estimatedSaved),
                    pctStr,
                    sampledOk);
            }

            return est;
        }

        public static CompressionResult CompressFolder(string folderPath, bool useLzx, CancellationToken ct, Action<string, int> progress)
        {
            return RunCompactOperation(folderPath, true, useLzx, ct, progress);
        }

        public static CompressionResult DecompressFolder(string folderPath, CancellationToken ct, Action<string, int> progress)
        {
            return RunCompactOperation(folderPath, false, false, ct, progress);
        }

        private static CompressionResult RunCompactOperation(
            string folderPath,
            bool compress,
            bool useLzx,
            CancellationToken ct,
            Action<string, int> progress)
        {
            CompressionResult res = new CompressionResult();

            string blockReason;
            if (IsFolderBlockedForCompression(folderPath, out blockReason))
            {
                res.Success = false;
                res.Message = "Операция заблокирована: " + blockReason;
                return res;
            }

            string cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(folderPath.Trim())).TrimEnd('\\');
            if (!NativeWin32.IsDirectorySafe(cleanPath))
            {
                res.Success = false;
                res.Message = "Папка не существует: " + cleanPath;
                return res;
            }

            Report(progress, "Замер текущего размера на диске...", 5);
            int filesBefore;
            res.BytesBefore = GetFolderSizeOnDisk(cleanPath, ct, out filesBefore);
            res.ProcessedFiles = filesBefore;

            if (ct.IsCancellationRequested)
            {
                res.Success = false;
                res.Message = "Операция отменена пользователем.";
                return res;
            }

            string args;
            string opTitle;
            if (compress)
            {
                string algo = useLzx ? "lzx" : "xpress16k";
                args = string.Format("/c /s:\"{0}\" /a /i /exe:{1}", cleanPath, algo);
                opTitle = "WOF-сжатие (" + algo.ToUpperInvariant() + ")";
            }
            else
            {
                args = string.Format("/u /s:\"{0}\" /a /i", cleanPath);
                opTitle = "Распаковка WOF";
            }

            Report(progress, opTitle + ": запуск compact.exe...", 15);

            string compactExe = Path.Combine(Environment.SystemDirectory, "compact.exe");
            if (!File.Exists(compactExe))
            {
                compactExe = "compact.exe";
            }

            int exitCode;
            bool cancelled;
            string output;
            RunCompactProcess(compactExe, args, opTitle, ct, progress, out exitCode, out cancelled, out output);

            Report(progress, "Замер итогового размера на диске...", 92);
            int filesAfter;
            res.BytesAfter = GetFolderSizeOnDisk(cleanPath, CancellationToken.None, out filesAfter);
            if (filesAfter > 0)
            {
                res.ProcessedFiles = filesAfter;
            }

            if (compress)
            {
                res.SavedBytes = res.BytesBefore > res.BytesAfter ? (res.BytesBefore - res.BytesAfter) : 0L;
            }
            else
            {
                res.SavedBytes = res.BytesBefore - res.BytesAfter;
            }

            if (cancelled)
            {
                res.Success = false;
                res.Message = opTitle + " прервано пользователем. До: " +
                    FormatHelper.FormatBytes(res.BytesBefore) + ", после: " + FormatHelper.FormatBytes(res.BytesAfter) + ".";
                Report(progress, res.Message, 100);
                return res;
            }

            if (exitCode == 0)
            {
                res.Success = true;
                if (compress)
                {
                    res.Message = string.Format(
                        "{0} завершено: было {1}, стало {2} (освобождено {3}).",
                        opTitle,
                        FormatHelper.FormatBytes(res.BytesBefore),
                        FormatHelper.FormatBytes(res.BytesAfter),
                        FormatHelper.FormatBytes(res.SavedBytes));
                }
                else
                {
                    res.Message = string.Format(
                        "Распаковка завершена: было {0}, стало {1}.",
                        FormatHelper.FormatBytes(res.BytesBefore),
                        FormatHelper.FormatBytes(res.BytesAfter));
                }
            }
            else
            {
                res.Success = compress && res.SavedBytes > 0;
                res.Message = string.Format(
                    "{0} завершилось с кодом {1} (часть файлов могла быть занята). Было {2}, стало {3}.",
                    opTitle,
                    exitCode,
                    FormatHelper.FormatBytes(res.BytesBefore),
                    FormatHelper.FormatBytes(res.BytesAfter));
            }

            Report(progress, res.Message, 100);
            return res;
        }

        private static void RunCompactProcess(
            string exePath,
            string arguments,
            string opTitle,
            CancellationToken ct,
            Action<string, int> progress,
            out int exitCode,
            out bool cancelled,
            out string output)
        {
            exitCode = -1;
            cancelled = false;
            output = "";

            StringBuilder sb = new StringBuilder();
            int linesSeen = 0;

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = exePath;
                psi.Arguments = arguments;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.CreateNoWindow = true;

                using (Process proc = new Process())
                {
                    proc.StartInfo = psi;
                    proc.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (!string.IsNullOrEmpty(e.Data))
                        {
                            lock (sb)
                            {
                                if (sb.Length < 16384)
                                {
                                    sb.AppendLine(e.Data);
                                }
                            }
                            int n = Interlocked.Increment(ref linesSeen);
                            if ((n & 0x0F) == 0)
                            {
                                int pct = Math.Min(88, 18 + (n / 10));
                                Report(progress, opTitle + ": обработано строк вывода " + n + "...", pct);
                            }
                        }
                    };
                    proc.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (!string.IsNullOrEmpty(e.Data))
                        {
                            lock (sb)
                            {
                                if (sb.Length < 16384)
                                {
                                    sb.AppendLine(e.Data);
                                }
                            }
                        }
                    };

                    if (!proc.Start())
                    {
                        return;
                    }

                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();

                    while (!proc.WaitForExit(200))
                    {
                        if (ct.IsCancellationRequested)
                        {
                            cancelled = true;
                            try { proc.Kill(); } catch { }
                            try { proc.WaitForExit(2000); } catch { }
                            break;
                        }
                    }

                    if (!cancelled)
                    {
                        proc.WaitForExit();
                        exitCode = proc.ExitCode;
                    }
                }
            }
            catch (Exception ex)
            {
                lock (sb)
                {
                    sb.AppendLine(ex.Message);
                }
            }

            lock (sb)
            {
                output = sb.ToString();
            }
        }

        public static double EstimateBufferSavingRatio(byte[] data, int length)
        {
            if (data == null || length <= 0)
            {
                return 0.0;
            }
            if (length > data.Length)
            {
                length = data.Length;
            }

            int compressedSize;
            if (TryRtlCompressBuffer(data, length, out compressedSize))
            {
                if (compressedSize >= length)
                {
                    return 0.0;
                }
                return (double)(length - compressedSize) / (double)length;
            }

            // Fallback: оценка по энтропии Шеннона (0..8 бит/байт)
            double entropy = ComputeShannonEntropy(data, length);
            if (entropy >= 7.7)
            {
                return 0.0;
            }
            double ratio = 1.0 - (entropy / 8.0);
            if (ratio < 0.0) ratio = 0.0;
            if (ratio > 0.90) ratio = 0.90;
            return ratio;
        }

        private static bool TryRtlCompressBuffer(byte[] data, int length, out int compressedSize)
        {
            compressedSize = length;
            ushort[] formats = new ushort[]
            {
                (ushort)(COMPRESSION_FORMAT_XPRESS | COMPRESSION_ENGINE_STANDARD),
                (ushort)(COMPRESSION_FORMAT_LZNT1 | COMPRESSION_ENGINE_STANDARD)
            };

            for (int f = 0; f < formats.Length; f++)
            {
                try
                {
                    uint wsBuf;
                    uint wsFrag;
                    uint statusWs = RtlGetCompressionWorkSpaceSize(formats[f], out wsBuf, out wsFrag);
                    if (statusWs != STATUS_SUCCESS || wsBuf == 0 || wsBuf > 8 * 1024 * 1024)
                    {
                        continue;
                    }

                    byte[] workSpace = new byte[wsBuf];
                    byte[] outBuf = new byte[length];
                    int finalSize;
                    uint status = RtlCompressBuffer(
                        formats[f],
                        data,
                        length,
                        outBuf,
                        outBuf.Length,
                        4096,
                        out finalSize,
                        workSpace);

                    if (status == STATUS_SUCCESS && finalSize > 0)
                    {
                        compressedSize = finalSize;
                        return true;
                    }
                    if (status == STATUS_BUFFER_TOO_SMALL)
                    {
                        compressedSize = length;
                        return true;
                    }
                }
                catch
                {
                    // Пробуем следующий формат или fallback на энтропию
                }
            }

            return false;
        }

        public static double ComputeShannonEntropy(byte[] data, int length)
        {
            if (data == null || length <= 0)
            {
                return 0.0;
            }
            if (length > data.Length)
            {
                length = data.Length;
            }

            int[] freq = new int[256];
            for (int i = 0; i < length; i++)
            {
                freq[data[i]]++;
            }

            double entropy = 0.0;
            double lenD = (double)length;
            double invLn2 = 1.0 / Math.Log(2.0);
            for (int i = 0; i < 256; i++)
            {
                int c = freq[i];
                if (c > 0)
                {
                    double p = (double)c / lenD;
                    entropy -= p * Math.Log(p) * invLn2;
                }
            }
            return entropy;
        }

        private static List<Tuple<string, long>> SelectUniformSample(List<Tuple<string, long>> candidates, int maxCount)
        {
            if (candidates.Count <= maxCount)
            {
                return candidates;
            }
            List<Tuple<string, long>> res = new List<Tuple<string, long>>(maxCount);
            double step = (double)candidates.Count / (double)maxCount;
            for (int i = 0; i < maxCount; i++)
            {
                int idx = (int)(i * step);
                if (idx >= candidates.Count) idx = candidates.Count - 1;
                res.Add(candidates[idx]);
            }
            return res;
        }

        private static int ReadMiddleChunk(string filePath, long fileLength, byte[] buffer)
        {
            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long len = fs.Length;
                    if (len <= 0) return 0;
                    int toRead = (int)Math.Min(buffer.Length, len);
                    long offset = len > toRead ? ((len - toRead) / 2L) : 0L;
                    if (offset > 0)
                    {
                        fs.Seek(offset, SeekOrigin.Begin);
                    }
                    int total = 0;
                    while (total < toRead)
                    {
                        int n = fs.Read(buffer, total, toRead - total);
                        if (n <= 0) break;
                        total += n;
                    }
                    return total;
                }
            }
            catch
            {
                return 0;
            }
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
