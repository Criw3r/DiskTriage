using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DiskTriage
{
    public class FrozenProcessEntry
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ExecutablePath { get; set; }
        public IntPtr Handle { get; set; }
        public bool IsSuspended { get; set; }
        public bool IsTerminated { get; set; }

        public FrozenProcessEntry()
        {
            ProcessName = "";
            ExecutablePath = "";
            Handle = IntPtr.Zero;
        }
    }

    public sealed class FrozenProcessCluster : IDisposable
    {
        private readonly object _sync = new object();
        private readonly List<FrozenProcessEntry> _entries = new List<FrozenProcessEntry>();
        private Timer _safetyTimer;
        private bool _disposed;

        public List<FrozenProcessEntry> Entries
        {
            get { return _entries; }
        }

        public DateTime FrozenAtUtc { get; private set; }
        public int SafetyTimeoutMs { get; private set; }

        public FrozenProcessCluster(int safetyTimeoutMs)
        {
            FrozenAtUtc = DateTime.UtcNow;
            SafetyTimeoutMs = safetyTimeoutMs;
        }

        internal void AddEntry(FrozenProcessEntry entry)
        {
            if (entry == null)
            {
                return;
            }
            lock (_sync)
            {
                if (!_disposed)
                {
                    _entries.Add(entry);
                }
            }
        }

        internal void StartSafetyTimer()
        {
            lock (_sync)
            {
                if (_disposed || _entries.Count == 0 || SafetyTimeoutMs <= 0)
                {
                    return;
                }
                _safetyTimer = new Timer(OnSafetyTimeout, null, SafetyTimeoutMs, Timeout.Infinite);
            }
        }

        private void OnSafetyTimeout(object state)
        {
            ResumePendingInternal();
        }

        internal void MarkTerminated(int pid)
        {
            lock (_sync)
            {
                for (int i = 0; i < _entries.Count; i++)
                {
                    if (_entries[i].Pid == pid)
                    {
                        _entries[i].IsTerminated = true;
                        _entries[i].IsSuspended = false;
                        break;
                    }
                }
            }
        }

        internal void ResumeSingle(FrozenProcessEntry entry)
        {
            if (entry == null)
            {
                return;
            }
            lock (_sync)
            {
                if (entry.IsSuspended && !entry.IsTerminated && entry.Handle != IntPtr.Zero)
                {
                    try { ProcessFreezer.ResumeHandleInternal(entry.Handle); } catch { }
                    entry.IsSuspended = false;
                }
            }
        }

        private void ResumePendingInternal()
        {
            lock (_sync)
            {
                for (int i = 0; i < _entries.Count; i++)
                {
                    FrozenProcessEntry entry = _entries[i];
                    if (entry.IsSuspended && !entry.IsTerminated && entry.Handle != IntPtr.Zero)
                    {
                        try { ProcessFreezer.ResumeHandleInternal(entry.Handle); } catch { }
                        entry.IsSuspended = false;
                    }
                }
            }
        }

        public void Dispose()
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;

                if (_safetyTimer != null)
                {
                    try { _safetyTimer.Dispose(); } catch { }
                    _safetyTimer = null;
                }

                for (int i = 0; i < _entries.Count; i++)
                {
                    FrozenProcessEntry entry = _entries[i];
                    if (entry.IsSuspended && !entry.IsTerminated && entry.Handle != IntPtr.Zero)
                    {
                        try { ProcessFreezer.ResumeHandleInternal(entry.Handle); } catch { }
                        entry.IsSuspended = false;
                    }
                    if (entry.Handle != IntPtr.Zero)
                    {
                        try { ProcessFreezer.CloseHandleInternal(entry.Handle); } catch { }
                        entry.Handle = IntPtr.Zero;
                    }
                }
            }
        }
    }

    public static class ProcessFreezer
    {
        private const uint TH32CS_SNAPPROCESS = 0x00000002;
        private const uint PROCESS_SUSPEND_RESUME = 0x0800;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const int DefaultSafetyTimeoutMs = 5000;
        private const int MaxSafetyTimeoutMs = 10000;

        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct PROCESSENTRY32W
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        private class SnapshotProcessInfo
        {
            public int Pid;
            public int ParentPid;
            public string ExeName;
            public string ExePath;
        }

        [DllImport("ntdll.dll")]
        private static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("ntdll.dll")]
        private static extern int NtResumeProcess(IntPtr processHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        internal static void ResumeHandleInternal(IntPtr handle)
        {
            if (handle != IntPtr.Zero)
            {
                NtResumeProcess(handle);
            }
        }

        internal static void CloseHandleInternal(IntPtr handle)
        {
            if (handle != IntPtr.Zero)
            {
                CloseHandle(handle);
            }
        }

        public static List<int> CollectRelatedSuspiciousPids(string payloadPath, List<int> seedPids)
        {
            List<int> result = new List<int>();
            Dictionary<int, SnapshotProcessInfo> snap = CaptureProcessSnapshot();
            if (snap.Count == 0)
            {
                return result;
            }

            int currentPid = GetCurrentPidSafe();
            int currentParentPid = GetParentPidFromSnapshot(snap, currentPid);

            Dictionary<int, List<int>> childrenMap = new Dictionary<int, List<int>>();
            foreach (KeyValuePair<int, SnapshotProcessInfo> kv in snap)
            {
                int parent = kv.Value.ParentPid;
                List<int> list;
                if (!childrenMap.TryGetValue(parent, out list))
                {
                    list = new List<int>();
                    childrenMap[parent] = list;
                }
                list.Add(kv.Key);
            }

            string cleanPayload = "";
            string payloadDir = "";
            bool payloadInSuspiciousSubdir = false;
            if (!string.IsNullOrEmpty(payloadPath))
            {
                try
                {
                    cleanPayload = Path.GetFullPath(FormatHelper.StripLongPath(payloadPath.Trim()));
                    payloadDir = Path.GetDirectoryName(cleanPayload) ?? "";
                    payloadInSuspiciousSubdir = IsSuspiciousSubdirectory(payloadDir);
                }
                catch
                {
                    cleanPayload = "";
                    payloadDir = "";
                }
            }

            HashSet<int> queued = new HashSet<int>();
            Queue<int> bfs = new Queue<int>();

            if (seedPids != null)
            {
                for (int i = 0; i < seedPids.Count; i++)
                {
                    int pid = seedPids[i];
                    if (pid > 4 && snap.ContainsKey(pid) && queued.Add(pid))
                    {
                        bfs.Enqueue(pid);
                    }
                }
            }

            if (!string.IsNullOrEmpty(cleanPayload))
            {
                List<LockingProcessInfo> lockers = FileUnlocker.GetLockingProcesses(cleanPayload);
                for (int i = 0; i < lockers.Count; i++)
                {
                    LockingProcessInfo lp = lockers[i];
                    if (lp != null && !lp.IsCriticalSystem && lp.Pid > 4 && snap.ContainsKey(lp.Pid) && queued.Add(lp.Pid))
                    {
                        bfs.Enqueue(lp.Pid);
                    }
                }

                foreach (KeyValuePair<int, SnapshotProcessInfo> kv in snap)
                {
                    SnapshotProcessInfo info = kv.Value;
                    string exePath = EnsureExePath(info);
                    if (string.IsNullOrEmpty(exePath))
                    {
                        continue;
                    }

                    bool matchPayload = string.Equals(exePath, cleanPayload, StringComparison.OrdinalIgnoreCase);
                    bool matchSameDir = false;
                    if (!matchPayload && payloadInSuspiciousSubdir && !string.IsNullOrEmpty(payloadDir))
                    {
                        string procDir = "";
                        try { procDir = Path.GetDirectoryName(exePath) ?? ""; } catch { procDir = ""; }
                        matchSameDir = string.Equals(procDir, payloadDir, StringComparison.OrdinalIgnoreCase);
                    }

                    if ((matchPayload || matchSameDir) && queued.Add(info.Pid))
                    {
                        bfs.Enqueue(info.Pid);
                    }
                }
            }

            HashSet<int> accepted = new HashSet<int>();
            while (bfs.Count > 0)
            {
                int pid = bfs.Dequeue();
                SnapshotProcessInfo info;
                if (!snap.TryGetValue(pid, out info))
                {
                    continue;
                }

                string exePath = EnsureExePath(info);
                if (!IsSafeToFreeze(info.Pid, info.ExeName, exePath, currentPid, currentParentPid))
                {
                    continue;
                }

                if (accepted.Add(info.Pid))
                {
                    result.Add(info.Pid);
                }

                // Expand to children in suspicious directories
                List<int> children;
                if (childrenMap.TryGetValue(info.Pid, out children))
                {
                    for (int i = 0; i < children.Count; i++)
                    {
                        int childPid = children[i];
                        if (queued.Contains(childPid))
                        {
                            continue;
                        }
                        SnapshotProcessInfo childInfo;
                        if (!snap.TryGetValue(childPid, out childInfo))
                        {
                            continue;
                        }
                        string childPath = EnsureExePath(childInfo);
                        if (IsSuspiciousLocation(childPath) &&
                            !HasValidMicrosoftSignature(childPath) &&
                            IsSafeToFreeze(childInfo.Pid, childInfo.ExeName, childPath, currentPid, currentParentPid))
                        {
                            if (queued.Add(childPid))
                            {
                                bfs.Enqueue(childPid);
                            }
                        }
                    }
                }

                // Expand to parent if it also lives in a suspicious directory (watchdog parent-child pair)
                if (info.ParentPid > 4 && !queued.Contains(info.ParentPid))
                {
                    SnapshotProcessInfo parentInfo;
                    if (snap.TryGetValue(info.ParentPid, out parentInfo))
                    {
                        string parentPath = EnsureExePath(parentInfo);
                        if (IsSuspiciousLocation(parentPath) &&
                            !HasValidMicrosoftSignature(parentPath) &&
                            IsSafeToFreeze(parentInfo.Pid, parentInfo.ExeName, parentPath, currentPid, currentParentPid))
                        {
                            if (queued.Add(parentInfo.Pid))
                            {
                                bfs.Enqueue(parentInfo.Pid);
                            }
                        }
                    }
                }
            }

            return result;
        }

        public static FrozenProcessCluster FreezeCluster(List<int> pids)
        {
            return FreezeCluster(pids, DefaultSafetyTimeoutMs);
        }

        public static FrozenProcessCluster FreezeCluster(List<int> pids, int safetyTimeoutMs)
        {
            int clampedTimeout = safetyTimeoutMs <= 0 ? DefaultSafetyTimeoutMs : Math.Min(safetyTimeoutMs, MaxSafetyTimeoutMs);
            FrozenProcessCluster cluster = new FrozenProcessCluster(clampedTimeout);
            if (pids == null || pids.Count == 0)
            {
                return cluster;
            }

            try
            {
                Dictionary<int, SnapshotProcessInfo> snap = CaptureProcessSnapshot();
                int currentPid = GetCurrentPidSafe();
                int currentParentPid = GetParentPidFromSnapshot(snap, currentPid);

                HashSet<int> seen = new HashSet<int>();
                for (int i = 0; i < pids.Count; i++)
                {
                    int pid = pids[i];
                    if (!seen.Add(pid))
                    {
                        continue;
                    }

                    string exeName = "";
                    string exePath = "";
                    SnapshotProcessInfo info;
                    if (snap.TryGetValue(pid, out info))
                    {
                        exeName = info.ExeName;
                        exePath = EnsureExePath(info);
                    }
                    else
                    {
                        exePath = QueryProcessImagePath(pid);
                        if (!string.IsNullOrEmpty(exePath))
                        {
                            try { exeName = Path.GetFileName(exePath) ?? ""; } catch { exeName = ""; }
                        }
                    }

                    if (!IsSafeToFreeze(pid, exeName, exePath, currentPid, currentParentPid))
                    {
                        continue;
                    }

                    IntPtr handle = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                    if (handle == IntPtr.Zero)
                    {
                        handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
                    }
                    if (handle == IntPtr.Zero)
                    {
                        continue;
                    }

                    int status = NtSuspendProcess(handle);
                    if (status != 0)
                    {
                        CloseHandle(handle);
                        continue;
                    }

                    FrozenProcessEntry entry = new FrozenProcessEntry();
                    entry.Pid = pid;
                    entry.ProcessName = NormalizeProcessName(exeName);
                    entry.ExecutablePath = exePath ?? "";
                    entry.Handle = handle;
                    entry.IsSuspended = true;
                    entry.IsTerminated = false;
                    cluster.AddEntry(entry);
                }

                cluster.StartSafetyTimer();
                return cluster;
            }
            catch
            {
                cluster.Dispose();
                return new FrozenProcessCluster(clampedTimeout);
            }
        }

        public static int TerminateFrozenCluster(FrozenProcessCluster cluster)
        {
            string summary;
            return TerminateFrozenCluster(cluster, out summary);
        }

        public static int TerminateFrozenCluster(FrozenProcessCluster cluster, out string summary)
        {
            summary = "";
            if (cluster == null || cluster.Entries.Count == 0)
            {
                return 0;
            }

            Dictionary<int, SnapshotProcessInfo> snap = CaptureProcessSnapshot();
            int currentPid = GetCurrentPidSafe();
            int currentParentPid = GetParentPidFromSnapshot(snap, currentPid);

            int terminatedCount = 0;
            StringBuilder sb = new StringBuilder();

            for (int i = 0; i < cluster.Entries.Count; i++)
            {
                FrozenProcessEntry entry = cluster.Entries[i];
                if (entry == null || entry.IsTerminated)
                {
                    continue;
                }

                if (!IsSafeToFreeze(entry.Pid, entry.ProcessName, entry.ExecutablePath, currentPid, currentParentPid))
                {
                    cluster.ResumeSingle(entry);
                    continue;
                }

                try
                {
                    using (Process p = Process.GetProcessById(entry.Pid))
                    {
                        string actualName = NormalizeProcessName(p.ProcessName);
                        string expectedName = NormalizeProcessName(entry.ProcessName);

                        if (string.IsNullOrEmpty(expectedName) ||
                            !string.Equals(actualName, expectedName, StringComparison.OrdinalIgnoreCase))
                        {
                            // PID-reuse guard: do not kill a different process
                            cluster.ResumeSingle(entry);
                            continue;
                        }

                        p.Kill();
                        try { p.WaitForExit(3000); } catch { }
                        cluster.MarkTerminated(entry.Pid);
                        terminatedCount++;
                        sb.AppendFormat("{0} (PID {1}); ", actualName, entry.Pid);
                    }
                }
                catch (ArgumentException)
                {
                    // Process already exited
                    cluster.MarkTerminated(entry.Pid);
                }
                catch
                {
                    // Failed to terminate: resume so we don't leave it hung
                    cluster.ResumeSingle(entry);
                }
            }

            if (terminatedCount > 0)
            {
                summary = string.Format("Завершено замороженных процессов: {0} ({1}).", terminatedCount, sb.ToString().TrimEnd(' ', ';'));
            }
            return terminatedCount;
        }

        public static bool IsSuspiciousLocation(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

            string lower = path.Replace('/', '\\').ToLowerInvariant();
            if (lower.IndexOf("\\appdata\\local\\temp\\", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("\\windows\\temp\\", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("\\appdata\\roaming\\", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("\\appdata\\local\\", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("\\users\\public\\", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("\\programdata\\", StringComparison.Ordinal) >= 0)
            {
                return true;
            }

            try
            {
                string tempDir = Path.GetTempPath();
                if (!string.IsNullOrEmpty(tempDir))
                {
                    string normTemp = tempDir.Replace('/', '\\').TrimEnd('\\').ToLowerInvariant() + "\\";
                    if (lower.StartsWith(normTemp, StringComparison.Ordinal))
                    {
                        return true;
                    }
                }
            }
            catch
            {
            }

            return false;
        }

        private static bool IsSuspiciousSubdirectory(string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath))
            {
                return false;
            }
            string norm = dirPath.Replace('/', '\\').TrimEnd('\\') + "\\";
            if (!IsSuspiciousLocation(norm))
            {
                return false;
            }

            // Do not treat top-level shared folders themselves as a single-app directory
            string lower = norm.ToLowerInvariant();
            if (lower.EndsWith("\\appdata\\local\\temp\\", StringComparison.Ordinal) ||
                lower.EndsWith("\\windows\\temp\\", StringComparison.Ordinal) ||
                lower.EndsWith("\\appdata\\roaming\\", StringComparison.Ordinal) ||
                lower.EndsWith("\\appdata\\local\\", StringComparison.Ordinal) ||
                lower.EndsWith("\\users\\public\\", StringComparison.Ordinal) ||
                lower.EndsWith("\\programdata\\", StringComparison.Ordinal))
            {
                return false;
            }

            return true;
        }

        private static bool IsSafeToFreeze(int pid, string exeName, string exePath, int currentPid, int currentParentPid)
        {
            if (pid <= 4)
            {
                return false;
            }
            if (pid == currentPid || (currentParentPid > 4 && pid == currentParentPid))
            {
                return false;
            }

            string cleanName = NormalizeProcessName(exeName);
            if (string.IsNullOrEmpty(cleanName) && !string.IsNullOrEmpty(exePath))
            {
                try { cleanName = NormalizeProcessName(Path.GetFileName(exePath)); } catch { }
            }

            if (FileUnlocker.IsCriticalSystemProcess(cleanName, pid))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(exePath) && FileUnlocker.IsMicrosoftWindowsBinary(exePath))
            {
                return false;
            }

            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (FileUnlocker.IsCriticalSystemProcess(p.ProcessName, pid))
                    {
                        return false;
                    }

                    if (p.SessionId == 0)
                    {
                        // Never freeze Session 0 (system/service) processes
                        return false;
                    }
                }
            }
            catch
            {
                return false;
            }

            return true;
        }

        private static bool HasValidMicrosoftSignature(string filePath)
        {
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                return false;
            }
            string publisher;
            if (!NativeWin32.HasValidAuthenticodeSignature(filePath, out publisher))
            {
                return false;
            }
            return !string.IsNullOrEmpty(publisher) &&
                   publisher.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static Dictionary<int, SnapshotProcessInfo> CaptureProcessSnapshot()
        {
            Dictionary<int, SnapshotProcessInfo> map = new Dictionary<int, SnapshotProcessInfo>();
            IntPtr hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap == INVALID_HANDLE_VALUE || hSnap == IntPtr.Zero)
            {
                return map;
            }

            try
            {
                PROCESSENTRY32W pe = new PROCESSENTRY32W();
                pe.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
                if (Process32FirstW(hSnap, ref pe))
                {
                    do
                    {
                        int pid = unchecked((int)pe.th32ProcessID);
                        SnapshotProcessInfo info = new SnapshotProcessInfo();
                        info.Pid = pid;
                        info.ParentPid = unchecked((int)pe.th32ParentProcessID);
                        info.ExeName = pe.szExeFile ?? "";
                        info.ExePath = null;
                        map[pid] = info;
                    }
                    while (Process32NextW(hSnap, ref pe));
                }
            }
            catch
            {
            }
            finally
            {
                CloseHandle(hSnap);
            }

            return map;
        }

        private static string EnsureExePath(SnapshotProcessInfo info)
        {
            if (info == null)
            {
                return "";
            }
            if (info.ExePath != null)
            {
                return info.ExePath;
            }
            info.ExePath = QueryProcessImagePath(info.Pid);
            return info.ExePath;
        }

        internal static string QueryProcessImagePath(int pid)
        {
            if (pid <= 4)
            {
                return "";
            }

            IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (hProc != IntPtr.Zero)
            {
                try
                {
                    StringBuilder sb = new StringBuilder(1024);
                    uint size = (uint)sb.Capacity;
                    if (QueryFullProcessImageNameW(hProc, 0, sb, ref size) && size > 0)
                    {
                        return sb.ToString();
                    }
                }
                catch
                {
                }
                finally
                {
                    CloseHandle(hProc);
                }
            }

            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    if (p.MainModule != null)
                    {
                        return p.MainModule.FileName ?? "";
                    }
                }
            }
            catch
            {
            }

            return "";
        }

        private static int GetCurrentPidSafe()
        {
            try { return Process.GetCurrentProcess().Id; }
            catch { return -1; }
        }

        private static int GetParentPidFromSnapshot(Dictionary<int, SnapshotProcessInfo> snap, int pid)
        {
            SnapshotProcessInfo info;
            if (snap != null && snap.TryGetValue(pid, out info))
            {
                return info.ParentPid;
            }
            return -1;
        }

        private static string NormalizeProcessName(string name)
        {
            if (string.IsNullOrEmpty(name))
            {
                return "";
            }
            string clean = name.Trim();
            if (clean.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                clean = clean.Substring(0, clean.Length - 4);
            }
            return clean;
        }
    }
}
