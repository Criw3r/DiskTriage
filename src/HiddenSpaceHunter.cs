using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public static class HiddenSpaceHunter
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint OPEN_EXISTING = 3;
        private const uint FSCTL_QUERY_USN_JOURNAL = 0x000900F4;
        private const int MaxProfileWalkDepth = 64;

        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        private static readonly HashSet<string> StandardNonOrphanProfileDirs = new HashSet<string>(new string[]
        {
            "Public",
            "Default",
            "Default User",
            "All Users",
            "DefaultAppPool"
        }, StringComparer.OrdinalIgnoreCase);

        [StructLayout(LayoutKind.Sequential)]
        private struct USN_JOURNAL_DATA_V0
        {
            public ulong UsnJournalID;
            public long FirstUsn;
            public long NextUsn;
            public long LowestValidUsn;
            public long MaxUsn;
            public ulong MaximumSize;
            public ulong AllocationDelta;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(
            IntPtr hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            int nInBufferSize,
            out USN_JOURNAL_DATA_V0 lpOutBuffer,
            int nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static UsnJournalInfo InspectUsnJournal(string driveRoot)
        {
            UsnJournalInfo info = new UsnJournalInfo();
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            if (string.IsNullOrEmpty(root) || root.Length < 2 || !char.IsLetter(root[0]) || root[1] != ':')
            {
                info.Available = false;
                info.StatusText = "Некорректная буква диска для проверки USN Journal.";
                return info;
            }
            char letter = char.ToUpperInvariant(root[0]);
            string driveColon = letter + ":";

            // Способ 1: прямой Win32 DeviceIoControl (FSCTL_QUERY_USN_JOURNAL)
            string volumeDevice = "\\\\.\\" + driveColon;
            IntPtr hVol = CreateFileW(
                volumeDevice,
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero,
                OPEN_EXISTING,
                0,
                IntPtr.Zero);

            if (hVol != INVALID_HANDLE_VALUE && hVol != IntPtr.Zero)
            {
                try
                {
                    USN_JOURNAL_DATA_V0 data;
                    uint bytesReturned;
                    if (DeviceIoControl(
                        hVol,
                        FSCTL_QUERY_USN_JOURNAL,
                        IntPtr.Zero,
                        0,
                        out data,
                        Marshal.SizeOf(typeof(USN_JOURNAL_DATA_V0)),
                        out bytesReturned,
                        IntPtr.Zero))
                    {
                        long curSize = data.NextUsn > data.FirstUsn ? (data.NextUsn - data.FirstUsn) : 0L;
                        long maxSize = (long)Math.Min(data.MaximumSize, (ulong)long.MaxValue);
                        info.Available = true;
                        info.CurrentSizeBytes = curSize;
                        info.MaxSizeBytes = maxSize;
                        info.StatusText = string.Format(
                            "USN Journal ({0}): ~{1} (лимит {2})",
                            driveColon,
                            FormatHelper.FormatBytes(curSize),
                            FormatHelper.FormatBytes(maxSize));
                        return info;
                    }
                }
                finally
                {
                    CloseHandle(hVol);
                }
            }

            // Способ 2: fallback на fsutil usn queryjournal (поддерживает RU и EN)
            string output;
            int exitCode = RunProcessCapture(ResolveSystemTool("fsutil.exe"), "usn queryjournal " + driveColon, 10000, CancellationToken.None, out output);
            if (exitCode == 0 && !string.IsNullOrEmpty(output))
            {
                UsnJournalInfo parsed = ParseFsutilUsnOutput(output, driveColon);
                if (parsed.Available)
                {
                    return parsed;
                }
            }

            info.Available = false;
            if (!FormatHelper.IsAdministrator())
            {
                info.StatusText = "Нужны права Администратора для чтения USN Journal (" + driveColon + ")";
            }
            else
            {
                info.StatusText = "USN Journal недоступен на " + driveColon + " (не NTFS или журнал отключён)";
            }
            return info;
        }

        public static UsnJournalInfo ParseFsutilUsnOutput(string output, string driveColon)
        {
            UsnJournalInfo info = new UsnJournalInfo();
            if (string.IsNullOrEmpty(output))
            {
                return info;
            }

            long firstUsn = -1;
            long nextUsn = -1;
            long maxSize = -1;

            string[] lines = output.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                long val;
                if (line.IndexOf("First Usn", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    line.IndexOf("Первый USN", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    if (TryParseHexOrDecAfterColon(line, out val)) firstUsn = val;
                }
                else if (line.IndexOf("Next Usn", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         line.IndexOf("Следующий USN", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    if (TryParseHexOrDecAfterColon(line, out val)) nextUsn = val;
                }
                else if (line.IndexOf("Maximum Size", StringComparison.OrdinalIgnoreCase) >= 0 ||
                         line.IndexOf("Максимальный размер", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    if (TryParseHexOrDecAfterColon(line, out val)) maxSize = val;
                }
            }

            if (firstUsn >= 0 && nextUsn >= firstUsn)
            {
                info.Available = true;
                info.CurrentSizeBytes = nextUsn - firstUsn;
                info.MaxSizeBytes = maxSize > 0 ? maxSize : 0L;
                string label = string.IsNullOrEmpty(driveColon) ? "NTFS" : driveColon;
                info.StatusText = string.Format(
                    "USN Journal ({0}): ~{1} (лимит {2})",
                    label,
                    FormatHelper.FormatBytes(info.CurrentSizeBytes),
                    FormatHelper.FormatBytes(info.MaxSizeBytes));
            }
            return info;
        }

        public static bool ResetUsnJournal(string driveRoot, CancellationToken ct, out string message)
        {
            message = "";
            if (!FormatHelper.IsAdministrator())
            {
                message = "Для сброса NTFS USN Journal требуются права Администратора.";
                return false;
            }

            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            if (string.IsNullOrEmpty(root) || root.Length < 2 || !char.IsLetter(root[0]) || root[1] != ':')
            {
                message = "Некорректная буква диска для сброса USN Journal.";
                return false;
            }
            string driveColon = char.ToUpperInvariant(root[0]) + ":";

            try
            {
                DriveInfo di = new DriveInfo(root);
                if (!di.IsReady || !string.Equals(di.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    message = "Сброс USN Journal поддерживается только на томах NTFS.";
                    return false;
                }
            }
            catch
            {
                message = "Не удалось проверить том " + driveColon + ".";
                return false;
            }

            string fsutilExe = ResolveSystemTool("fsutil.exe");
            string delOut;
            int delCode = RunProcessCapture(fsutilExe, "usn deletejournal /d " + driveColon, 60000, ct, out delOut);
            if (ct.IsCancellationRequested)
            {
                message = "Операция прервана пользователем.";
                return false;
            }
            if (delCode != 0)
            {
                message = "Не удалось удалить USN Journal на " + driveColon + " (код " + delCode + ").";
                return false;
            }

            // Возвращаем штатный размер 32 МБ (33554432) с дельтой 4 МБ (4194304)
            string createOut;
            int createCode = RunProcessCapture(fsutilExe, "usn createjournal m=33554432 a=4194304 " + driveColon, 30000, ct, out createOut);
            if (createCode != 0)
            {
                message = "Старый USN Journal удалён, но пересоздание 32 МБ вернуло код " + createCode + ".";
                return false;
            }

            message = "USN Journal на " + driveColon + " успешно сброшен до штатных 32 МБ. Индексаторы (Everything/OneDrive/бэкап) выполнят разовый перескан.";
            return true;
        }

        public static List<OrphanedProfileEntry> FindOrphanedProfiles(string driveRoot, CancellationToken ct)
        {
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            string usersDir = Path.Combine(root, "Users");
            if (!NativeWin32.IsDirectorySafe(usersDir))
            {
                return new List<OrphanedProfileEntry>();
            }

            HashSet<string> registered = ReadRegisteredProfilePaths();
            if (registered.Count == 0)
            {
                // Fail-closed: если не удалось прочитать ProfileList в реестре, не помечаем профили как осиротевшие
                return new List<OrphanedProfileEntry>();
            }

            // Всегда добавляем текущий активный профиль пользователя в защищённый список
            try
            {
                string currentProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrEmpty(currentProfile))
                {
                    registered.Add(NormalizeProfilePath(currentProfile));
                }
            }
            catch
            {
            }

            return FindOrphanedProfilesInDir(usersDir, registered, ct);
        }

        public static List<OrphanedProfileEntry> FindOrphanedProfilesInDir(string usersDir, HashSet<string> registeredProfilePaths)
        {
            return FindOrphanedProfilesInDir(usersDir, registeredProfilePaths, CancellationToken.None);
        }

        public static List<OrphanedProfileEntry> FindOrphanedProfilesInDir(
            string usersDir,
            HashSet<string> registeredProfilePaths,
            CancellationToken ct)
        {
            List<OrphanedProfileEntry> result = new List<OrphanedProfileEntry>();
            if (string.IsNullOrEmpty(usersDir) || !NativeWin32.IsDirectorySafe(usersDir))
            {
                return result;
            }

            HashSet<string> normalizedRegistered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (registeredProfilePaths != null)
            {
                foreach (string p in registeredProfilePaths)
                {
                    if (!string.IsNullOrEmpty(p))
                    {
                        normalizedRegistered.Add(NormalizeProfilePath(p));
                    }
                }
            }

            try
            {
                string activeProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrEmpty(activeProfile))
                {
                    normalizedRegistered.Add(NormalizeProfilePath(activeProfile));
                }
            }
            catch
            {
            }

            string cleanUsersDir = NormalizeProfilePath(usersDir);
            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(cleanUsersDir, "*", out err);
            for (int i = 0; i < entries.Count; i++)
            {
                if (ct.IsCancellationRequested) break;
                Win32FindEntry e = entries[i];
                if (!e.IsDirectory) continue;
                if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                if (StandardNonOrphanProfileDirs.Contains(e.Name)) continue;

                string fullPath = cleanUsersDir + "\\" + e.Name;
                string normFull = NormalizeProfilePath(fullPath);
                if (normalizedRegistered.Contains(normFull))
                {
                    continue;
                }

                OrphanedProfileEntry orphan = new OrphanedProfileEntry();
                orphan.FolderName = e.Name;
                orphan.FullPath = fullPath;
                orphan.LastModifiedUtc = e.LastWriteTimeUtc;
                orphan.SizeBytes = MeasureDirectorySizeSafe(fullPath, ct);
                orphan.Reason = ClassifyOrphanReason(e.Name);
                result.Add(orphan);
            }

            result.Sort(delegate(OrphanedProfileEntry a, OrphanedProfileEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });

            return result;
        }

        public static string BuildDiskpartCompactScript(string vhdxPath)
        {
            if (string.IsNullOrEmpty(vhdxPath))
            {
                return "";
            }

            string clean = FormatHelper.StripLongPath(vhdxPath.Trim())
                .Replace("\"", "")
                .Replace("\r", "")
                .Replace("\n", "")
                .Replace("\0", "");

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("select vdisk file=\"" + clean + "\"");
            sb.AppendLine("attach vdisk readonly");
            sb.AppendLine("compact vdisk");
            sb.AppendLine("detach vdisk");
            sb.AppendLine("exit");
            return sb.ToString();
        }

        public static bool CompactVhdxFile(
            string vhdxPath,
            CancellationToken ct,
            Action<string> statusCallback,
            out long savedBytes,
            out string message)
        {
            savedBytes = 0L;
            message = "";

            if (!FormatHelper.IsAdministrator())
            {
                message = "Для сжатия VHDX через diskpart требуются права Администратора.";
                return false;
            }

            if (string.IsNullOrEmpty(vhdxPath))
            {
                message = "Не указан путь к VHDX-файлу.";
                return false;
            }

            string redReason;
            if (SafeDeleter.IsRedZonePath(vhdxPath, out redReason))
            {
                message = "Операция заблокирована (Red-Zone): " + redReason;
                return false;
            }

            string cleanPath;
            try
            {
                cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(vhdxPath.Trim()));
            }
            catch
            {
                message = "Некорректный путь к VHDX-файлу.";
                return false;
            }

            if (!cleanPath.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase))
            {
                message = "Поддерживаются только виртуальные диски *.vhdx.";
                return false;
            }

            uint attr = NativeWin32.GetAttributesSafe(cleanPath);
            if (attr == NativeWin32.INVALID_FILE_ATTRIBUTES || (attr & NativeWin32.FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                message = "VHDX-файл не найден: " + cleanPath;
                return false;
            }
            if (NativeWin32.IsReparsePoint(attr) || NativeWin32.IsCloudPlaceholder(attr) || NativeWin32.HasReparsePointInPath(cleanPath))
            {
                message = "Путь содержит ReparsePoint или облачный файл и заблокирован.";
                return false;
            }

            long sizeBefore = 0L;
            try
            {
                sizeBefore = new FileInfo(cleanPath).Length;
            }
            catch
            {
                message = "Не удалось прочитать размер VHDX-файла.";
                return false;
            }

            if (IsLikelyWslVhdx(cleanPath))
            {
                ReportStatus(statusCallback, "Остановка WSL2 перед сжатием VHDX (wsl --shutdown)...");
                string wslOut;
                RunProcessCapture("wsl.exe", "--shutdown", 30000, ct, out wslOut);
                if (ct.IsCancellationRequested)
                {
                    message = "Операция отменена пользователем.";
                    return false;
                }
                Thread.Sleep(1000);
            }

            string scriptContent = BuildDiskpartCompactScript(cleanPath);
            string tempScriptPath = Path.Combine(
                Path.GetTempPath(),
                "dt_compact_vhdx_" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".txt");

            try
            {
                // UTF-16LE с BOM корректно обрабатывает кириллицу в путях для diskpart /s
                File.WriteAllText(tempScriptPath, scriptContent, Encoding.Unicode);

                ReportStatus(statusCallback, "Выполнение diskpart compact vdisk (может занять несколько минут)...");
                string dpOut;
                int dpCode = RunProcessCapture(ResolveSystemTool("diskpart.exe"), "/s \"" + tempScriptPath + "\"", 900000, ct, out dpOut);

                if (ct.IsCancellationRequested)
                {
                    message = "Сжатие VHDX прервано пользователем.";
                    return false;
                }

                long sizeAfter = sizeBefore;
                try
                {
                    sizeAfter = new FileInfo(cleanPath).Length;
                }
                catch
                {
                }

                savedBytes = sizeBefore > sizeAfter ? (sizeBefore - sizeAfter) : 0L;

                if (dpCode != 0)
                {
                    message = string.Format(
                        "diskpart завершился с кодом {0} (убедитесь, что WSL/Docker/Hyper-V остановлены и диск не занят).",
                        dpCode);
                    return false;
                }

                message = string.Format(
                    "VHDX сжат: было {0}, стало {1} (освобождено {2}).",
                    FormatHelper.FormatBytes(sizeBefore),
                    FormatHelper.FormatBytes(sizeAfter),
                    FormatHelper.FormatBytes(savedBytes));
                return true;
            }
            catch (Exception ex)
            {
                message = "Ошибка при сжатии VHDX: " + ex.Message;
                return false;
            }
            finally
            {
                try
                {
                    if (File.Exists(tempScriptPath))
                    {
                        File.Delete(tempScriptPath);
                    }
                }
                catch
                {
                }
            }
        }

        private static bool IsLikelyWslVhdx(string fullPath)
        {
            string lower = fullPath.ToLowerInvariant();
            return lower.IndexOf("\\wsl\\", StringComparison.Ordinal) >= 0 ||
                   lower.IndexOf("\\docker\\wsl", StringComparison.Ordinal) >= 0 ||
                   lower.EndsWith("\\ext4.vhdx", StringComparison.Ordinal) ||
                   lower.EndsWith("\\docker_data.vhdx", StringComparison.Ordinal) ||
                   lower.IndexOf("\\packages\\", StringComparison.Ordinal) >= 0;
        }

        private static HashSet<string> ReadRegisteredProfilePaths()
        {
            HashSet<string> paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (RegistryKey baseKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (baseKey == null)
                    {
                        return paths;
                    }
                    string[] subNames = baseKey.GetSubKeyNames();
                    for (int i = 0; i < subNames.Length; i++)
                    {
                        try
                        {
                            using (RegistryKey sub = baseKey.OpenSubKey(subNames[i]))
                            {
                                if (sub == null) continue;
                                object val = sub.GetValue("ProfileImagePath");
                                if (val != null)
                                {
                                    string raw = val.ToString();
                                    if (!string.IsNullOrEmpty(raw))
                                    {
                                        string expanded = Environment.ExpandEnvironmentVariables(raw);
                                        paths.Add(NormalizeProfilePath(expanded));
                                    }
                                }
                            }
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
            }
            return paths;
        }

        private static string NormalizeProfilePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            try
            {
                return Path.GetFullPath(FormatHelper.StripLongPath(path.Trim())).TrimEnd('\\');
            }
            catch
            {
                return path.Trim().Replace('/', '\\').TrimEnd('\\');
            }
        }

        private static string ClassifyOrphanReason(string folderName)
        {
            if (string.IsNullOrEmpty(folderName))
            {
                return "Нет записи в реестре ProfileList";
            }
            if (folderName.StartsWith("TEMP", StringComparison.OrdinalIgnoreCase))
            {
                return "Временный профиль Windows (TEMP.*)";
            }
            if (folderName.EndsWith(".OLD", StringComparison.OrdinalIgnoreCase) ||
                folderName.EndsWith(".BAK", StringComparison.OrdinalIgnoreCase) ||
                folderName.IndexOf(".old", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return "Архивный/старый профиль (*.OLD)";
            }
            return "Нет записи в HKLM\\...\\ProfileList (удалённый пользователь)";
        }

        private static long MeasureDirectorySizeSafe(string rootDir, CancellationToken ct)
        {
            long total = 0L;
            Stack<Tuple<string, int>> stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(rootDir, 0));

            while (stack.Count > 0 && !ct.IsCancellationRequested)
            {
                Tuple<string, int> cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                if (depth > MaxProfileWalkDepth) continue;

                int err;
                List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                for (int i = 0; i < entries.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    Win32FindEntry e = entries[i];
                    if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;

                    if (e.IsDirectory)
                    {
                        stack.Push(Tuple.Create(dir + "\\" + e.Name, depth + 1));
                    }
                    else
                    {
                        total += e.SizeBytes;
                    }
                }
            }
            return total;
        }

        private static bool TryParseHexOrDecAfterColon(string line, out long value)
        {
            value = 0L;
            int colon = line.IndexOf(':');
            if (colon < 0 || colon + 1 >= line.Length)
            {
                return false;
            }
            string right = line.Substring(colon + 1).Trim();
            Match mHex = Regex.Match(right, @"0x([0-9a-fA-F]+)", RegexOptions.IgnoreCase);
            if (mHex.Success)
            {
                return long.TryParse(mHex.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
            }
            Match mDec = Regex.Match(right, @"(\d+)");
            if (mDec.Success)
            {
                return long.TryParse(mDec.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
            }
            return false;
        }

        private static int RunProcessCapture(string fileName, string arguments, int timeoutMs, CancellationToken ct, out string output)
        {
            output = "";
            StringBuilder sb = new StringBuilder();
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = fileName;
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
                        if (e.Data != null)
                        {
                            lock (sb) { sb.AppendLine(e.Data); }
                        }
                    };
                    proc.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (e.Data != null)
                        {
                            lock (sb) { sb.AppendLine(e.Data); }
                        }
                    };

                    if (!proc.Start())
                    {
                        return -1;
                    }

                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();

                    int waited = 0;
                    while (!proc.WaitForExit(150))
                    {
                        waited += 150;
                        if (ct.IsCancellationRequested || (timeoutMs > 0 && waited >= timeoutMs))
                        {
                            try { proc.Kill(); } catch { }
                            try { proc.WaitForExit(1500); } catch { }
                            lock (sb) { output = sb.ToString(); }
                            return -1;
                        }
                    }

                    proc.WaitForExit();
                    lock (sb) { output = sb.ToString(); }
                    return proc.ExitCode;
                }
            }
            catch (Exception ex)
            {
                output = ex.Message;
                return -1;
            }
        }

        private static string ResolveSystemTool(string exeName)
        {
            try
            {
                string full = Path.Combine(Environment.SystemDirectory, exeName);
                if (File.Exists(full))
                {
                    return full;
                }
            }
            catch
            {
            }
            return exeName;
        }

        private static void ReportStatus(Action<string> callback, string message)
        {
            if (callback != null)
            {
                try { callback(message); } catch { }
            }
        }
    }
}
