using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace DiskTriage
{
    public static class FileUnlocker
    {
        private const int ERROR_SUCCESS = 0;
        private const int ERROR_MORE_DATA = 234;
        private const int CCH_RM_MAX_APP_NAME = 255;
        private const int CCH_RM_MAX_SVC_NAME = 63;
        private const int CCH_RM_SESSION_KEY = 32;
        private const uint MOVEFILE_DELAY_UNTIL_REBOOT = 0x00000004;

        private enum RM_APP_TYPE
        {
            RmUnknownApp = 0,
            RmMainWindow = 1,
            RmOtherWindow = 2,
            RmService = 3,
            RmExplorer = 4,
            RmConsole = 5,
            RmCritical = 1000
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RM_FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RM_UNIQUE_PROCESS
        {
            public int dwProcessId;
            public RM_FILETIME ProcessStartTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RM_PROCESS_INFO
        {
            public RM_UNIQUE_PROCESS Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_APP_NAME + 1)]
            public string strAppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_SVC_NAME + 1)]
            public string strServiceShortName;
            public RM_APP_TYPE ApplicationType;
            public uint AppStatus;
            public uint TSSessionId;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bRestartable;
        }

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmRegisterResources(
            uint pSessionHandle,
            uint nFiles,
            string[] rgsFileNames,
            uint nApplications,
            IntPtr rgApplications,
            uint nServices,
            string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmGetList(
            uint dwSessionHandle,
            out uint pnProcInfoNeeded,
            ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps,
            ref uint lpdwRebootReasons);

        [DllImport("rstrtmgr.dll")]
        private static extern int RmEndSession(uint pSessionHandle);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

        private static readonly HashSet<string> CriticalProcessNames = new HashSet<string>(new string[]
        {
            "system",
            "idle",
            "registry",
            "memory compression",
            "smss",
            "csrss",
            "wininit",
            "winlogon",
            "services",
            "lsass",
            "lsaiso",
            "svchost",
            "explorer",
            "dwm",
            "fontdrvhost",
            "sihost",
            "msmpeng",
            "nissrv",
            "securityhealthservice",
            "audiodg",
            "conhost",
            "ctfmon",
            "taskhostw",
            "runtimebroker",
            "searchindexer",
            "spoolsv",
            "wudfhost",
            "dasHost",
            "dllhost"
        }, StringComparer.OrdinalIgnoreCase);

        public static bool IsCriticalSystemProcess(string processName, int pid)
        {
            if (pid <= 4)
            {
                return true;
            }
            try
            {
                if (pid == Process.GetCurrentProcess().Id)
                {
                    return true;
                }
            }
            catch
            {
            }

            if (string.IsNullOrEmpty(processName))
            {
                return true;
            }

            string clean = processName.Trim();
            if (clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                clean = clean.Substring(0, clean.Length - 4);
            }
            return CriticalProcessNames.Contains(clean);
        }

        public static List<LockingProcessInfo> GetLockingProcesses(string filePath)
        {
            List<LockingProcessInfo> result = new List<LockingProcessInfo>();
            if (string.IsNullOrEmpty(filePath))
            {
                return result;
            }

            string cleanPath;
            try
            {
                cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(filePath.Trim()));
            }
            catch
            {
                return result;
            }

            uint sessionHandle = 0;
            StringBuilder sessionKey = new StringBuilder(CCH_RM_SESSION_KEY + 1);
            int res = RmStartSession(out sessionHandle, 0, sessionKey);
            if (res != ERROR_SUCCESS)
            {
                return result;
            }

            try
            {
                string[] resources = new string[] { cleanPath };
                res = RmRegisterResources(sessionHandle, (uint)resources.Length, resources, 0, IntPtr.Zero, 0, null);
                if (res != ERROR_SUCCESS)
                {
                    return result;
                }

                uint pnProcInfoNeeded = 0;
                uint pnProcInfo = 0;
                uint rebootReasons = 0;

                res = RmGetList(sessionHandle, out pnProcInfoNeeded, ref pnProcInfo, null, ref rebootReasons);
                if (res == ERROR_MORE_DATA && pnProcInfoNeeded > 0)
                {
                    RM_PROCESS_INFO[] processInfo = new RM_PROCESS_INFO[pnProcInfoNeeded];
                    pnProcInfo = pnProcInfoNeeded;
                    res = RmGetList(sessionHandle, out pnProcInfoNeeded, ref pnProcInfo, processInfo, ref rebootReasons);
                    if (res == ERROR_SUCCESS)
                    {
                        HashSet<int> seenPids = new HashSet<int>();
                        for (int i = 0; i < (int)pnProcInfo; i++)
                        {
                            RM_PROCESS_INFO pi = processInfo[i];
                            int pid = pi.Process.dwProcessId;
                            if (!seenPids.Add(pid))
                            {
                                continue;
                            }

                            LockingProcessInfo info = new LockingProcessInfo();
                            info.Pid = pid;
                            info.AppName = pi.strAppName ?? "";
                            info.StartTimeUtc = FileTimeToUtc(pi.Process.ProcessStartTime);

                            try
                            {
                                using (Process p = Process.GetProcessById(pid))
                                {
                                    info.ProcessName = p.ProcessName ?? "";
                                    try
                                    {
                                        if (p.MainModule != null)
                                        {
                                            info.ExecutablePath = p.MainModule.FileName ?? "";
                                        }
                                    }
                                    catch
                                    {
                                    }
                                    if (info.StartTimeUtc == DateTime.MinValue)
                                    {
                                        try { info.StartTimeUtc = p.StartTime.ToUniversalTime(); } catch { }
                                    }
                                }
                            }
                            catch
                            {
                                info.ProcessName = !string.IsNullOrEmpty(pi.strServiceShortName)
                                    ? pi.strServiceShortName
                                    : (pi.strAppName ?? "");
                            }

                            info.IsCriticalSystem =
                                (pi.ApplicationType == RM_APP_TYPE.RmCritical) ||
                                IsCriticalSystemProcess(info.ProcessName, info.Pid);

                            result.Add(info);
                        }
                    }
                }
            }
            catch
            {
            }
            finally
            {
                try { RmEndSession(sessionHandle); } catch { }
            }

            return result;
        }

        public static bool TerminateLockingProcess(LockingProcessInfo procInfo, out string message)
        {
            message = "";
            if (procInfo == null)
            {
                message = "Не указан процесс для завершения.";
                return false;
            }

            if (procInfo.IsCriticalSystem || IsCriticalSystemProcess(procInfo.ProcessName, procInfo.Pid))
            {
                message = string.Format("Заблокировано: процесс {0} (PID {1}) является критическим системным процессом и не может быть завершён.",
                    procInfo.ProcessName, procInfo.Pid);
                return false;
            }

            if (string.IsNullOrEmpty(procInfo.ProcessName))
            {
                message = "Не указано имя процесса (защита от переиспользования PID).";
                return false;
            }

            try
            {
                using (Process p = Process.GetProcessById(procInfo.Pid))
                {
                    if (!string.Equals(p.ProcessName, procInfo.ProcessName, StringComparison.OrdinalIgnoreCase))
                    {
                        message = string.Format("Отменено: PID {0} теперь принадлежит процессу «{1}» вместо «{2}».",
                            procInfo.Pid, p.ProcessName, procInfo.ProcessName);
                        return false;
                    }

                    if (procInfo.StartTimeUtc > DateTime.MinValue)
                    {
                        try
                        {
                            DateTime actualStart = p.StartTime.ToUniversalTime();
                            double diffSec = Math.Abs((actualStart - procInfo.StartTimeUtc).TotalSeconds);
                            if (diffSec > 5.0)
                            {
                                message = string.Format("Отменено: время запуска PID {0} не совпадает (защита от переиспользования PID).", procInfo.Pid);
                                return false;
                            }
                        }
                        catch
                        {
                        }
                    }

                    p.Kill();
                    try { p.WaitForExit(3000); } catch { }
                    message = string.Format("Процесс {0} (PID {1}) завершён.", procInfo.ProcessName, procInfo.Pid);
                    return true;
                }
            }
            catch (ArgumentException)
            {
                message = string.Format("Процесс {0} (PID {1}) уже завершён.", procInfo.ProcessName, procInfo.Pid);
                return true;
            }
            catch (Win32Exception ex)
            {
                message = "Нет прав для завершения процесса (проверьте права Администратора): " + ex.Message;
                return false;
            }
            catch (Exception ex)
            {
                message = "Ошибка завершения процесса: " + ex.Message;
                return false;
            }
        }

        public static bool IsMicrosoftWindowsBinary(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

            string clean;
            try
            {
                clean = Path.GetFullPath(FormatHelper.StripLongPath(path.Trim()));
            }
            catch
            {
                return true;
            }

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrEmpty(winDir))
            {
                string normWin = winDir.TrimEnd('\\') + "\\";
                if (clean.StartsWith(normWin, StringComparison.OrdinalIgnoreCase))
                {
                    // Безусловный иммунитет только для защищённых системных каталогов ОС;
                    // нестандартные подпапки вроде C:\Windows\Debug\ или C:\Windows\Branding\ требуют валидной подписи Microsoft.
                    if (clean.StartsWith(normWin + "System32\\", StringComparison.OrdinalIgnoreCase) ||
                        clean.StartsWith(normWin + "SysWOW64\\", StringComparison.OrdinalIgnoreCase) ||
                        clean.StartsWith(normWin + "WinSxS\\", StringComparison.OrdinalIgnoreCase) ||
                        clean.StartsWith(normWin + "Boot\\", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            if (File.Exists(clean))
            {
                string publisher;
                if (NativeWin32.HasValidAuthenticodeSignature(clean, out publisher))
                {
                    if (!string.IsNullOrEmpty(publisher) &&
                        publisher.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        // Подписанный Microsoft бинарник внутри Windows или Program Files защищён
                        string lower = clean.ToLowerInvariant();
                        if (lower.IndexOf(":\\windows\\", StringComparison.Ordinal) >= 0 ||
                            lower.IndexOf(":\\program files", StringComparison.Ordinal) >= 0)
                        {
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        public static bool CanScheduleDeleteOnReboot(string path, out string reason)
        {
            reason = "";
            if (string.IsNullOrEmpty(path))
            {
                reason = "Не указан путь к файлу.";
                return false;
            }

            string redReason;
            if (SafeDeleter.IsRedZonePath(path, out redReason))
            {
                reason = "Заблокировано Red-Zone: " + redReason;
                return false;
            }

            string cleanPath;
            try
            {
                cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(path.Trim()));
            }
            catch
            {
                reason = "Некорректный формат пути.";
                return false;
            }

            if (NativeWin32.HasReparsePointInPath(cleanPath))
            {
                reason = "Заблокировано: в пути обнаружена символическая ссылка (ReparsePoint).";
                return false;
            }

            uint attr = NativeWin32.GetAttributesSafe(cleanPath);
            if (attr == NativeWin32.INVALID_FILE_ATTRIBUTES)
            {
                reason = "Файл не найден на диске.";
                return false;
            }

            if ((attr & NativeWin32.FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                reason = "Отложенное удаление при перезагрузке разрешено только для отдельных файлов, а не папок.";
                return false;
            }

            if (NativeWin32.IsCloudPlaceholder(attr))
            {
                reason = "Заблокировано: файл является облачным заполнителем OneDrive/Cloud.";
                return false;
            }

            if (IsMicrosoftWindowsBinary(cleanPath))
            {
                reason = "Заблокировано: защищённый системный файл Windows / Microsoft.";
                return false;
            }

            return true;
        }

        public static bool ScheduleDeleteOnReboot(string path, out string message)
        {
            message = "";
            if (!FormatHelper.IsAdministrator())
            {
                message = "Для отложенного удаления при перезагрузке требуются права Администратора.";
                return false;
            }

            string reason;
            if (!CanScheduleDeleteOnReboot(path, out reason))
            {
                message = reason;
                return false;
            }

            string cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(path.Trim()));
            if (MoveFileExW(cleanPath, null, MOVEFILE_DELAY_UNTIL_REBOOT))
            {
                message = "Файл поставлен в очередь удаления при следующей перезагрузке Windows (PendingFileRenameOperations).";
                return true;
            }

            int err = Marshal.GetLastWin32Error();
            message = string.Format("MoveFileExW завершился с ошибкой Win32 {0}.", err);
            return false;
        }

        private static DateTime FileTimeToUtc(RM_FILETIME ft)
        {
            long ticks = ((long)ft.dwHighDateTime << 32) | (long)ft.dwLowDateTime;
            if (ticks <= 0)
            {
                return DateTime.MinValue;
            }
            try
            {
                return DateTime.FromFileTimeUtc(ticks);
            }
            catch
            {
                return DateTime.MinValue;
            }
        }
    }
}
