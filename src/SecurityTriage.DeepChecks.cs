using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace DiskTriage
{
    public static partial class SecurityTriage
    {
        // =========================================================================
        // P/Invoke for NTFS Alternate Data Streams (ADS)
        // =========================================================================

        private enum STREAM_INFO_LEVELS
        {
            FindStreamInfoStandard = 0
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_STREAM_DATA
        {
            public long StreamSize;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
            public string cStreamName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstStreamW(
            string lpFileName,
            STREAM_INFO_LEVELS InfoLevel,
            out WIN32_FIND_STREAM_DATA lpFindStreamData,
            uint dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindNextStreamW(
            IntPtr hFindStream,
            out WIN32_FIND_STREAM_DATA lpFindStreamData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr hFindFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteFileW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        private static readonly IntPtr ADS_INVALID_HANDLE = new IntPtr(-1);
        private const uint ADS_GENERIC_READ = 0x80000000;
        private const uint ADS_FILE_SHARE_READ = 0x00000001;
        private const uint ADS_FILE_SHARE_WRITE = 0x00000002;
        private const uint ADS_FILE_SHARE_DELETE = 0x00000004;
        private const uint ADS_OPEN_EXISTING = 3;

        // =========================================================================
        // Whitelists & Known Safe Sets
        // =========================================================================

        private static readonly HashSet<string> StandardLsaPackages = new HashSet<string>(new string[]
        {
            "",
            "\"\"",
            "kerberos",
            "msv1_0",
            "schannel",
            "wdigest",
            "tspkg",
            "pku2u",
            "cloudap",
            "negoexts",
            "livessp",
            "scecli",
            "rassfm",
            "kdcsvc",
            "sfapm",
            "credssp"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> StandardPrintMonitorDrivers = new HashSet<string>(new string[]
        {
            "localspl.dll",
            "usbmon.dll",
            "tcpmon.dll",
            "wsdmon.dll",
            "apmon.dll",
            "fxsmon.dll",
            "appmon.dll",
            "pjlmon.dll",
            "win32spl.dll",
            "lprmon.dll"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> TrustedPublicDnsServers = new HashSet<string>(new string[]
        {
            "8.8.8.8",
            "8.8.4.4",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "77.88.8.8",
            "77.88.8.1",
            "77.88.8.88",
            "77.88.8.2",
            "77.88.8.7",
            "77.88.8.3",
            "94.140.14.14",
            "94.140.15.15",
            "208.67.222.222",
            "208.67.220.220",
            "4.2.2.1",
            "4.2.2.2",
            "2001:4860:4860::8888",
            "2001:4860:4860::8844",
            "2606:4700:4700::1111",
            "2606:4700:4700::1001",
            "2620:fe::fe",
            "2a10:50c0::ad1:ff",
            "2a10:50c0::ad2:ff"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> StealthExecutableExtensions = new HashSet<string>(new string[]
        {
            ".exe", ".dll", ".vbs", ".js", ".jse", ".ps1", ".bat", ".cmd", ".hta", ".scr", ".com", ".pif", ".wsf"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> SuspiciousAdsExtensions = new HashSet<string>(new string[]
        {
            ".exe", ".dll", ".ps1", ".vbs", ".bat", ".cmd", ".js", ".jse", ".hta", ".scr", ".com", ".wsf"
        }, StringComparer.OrdinalIgnoreCase);

        // =========================================================================
        // Public Testable Methods
        // =========================================================================

        public static bool AnalyzePowerShellProfileContent(string content)
        {
            string reason;
            return AnalyzePowerShellProfileContent(content, out reason);
        }

        public static bool AnalyzePowerShellProfileContent(string content, out string matchedReason)
        {
            matchedReason = "";
            if (string.IsNullOrEmpty(content))
            {
                return false;
            }

            string lower = content.ToLowerInvariant();

            if (ContainsCommandToken(lower, "iex") || lower.IndexOf("invoke-expression", StringComparison.Ordinal) >= 0)
            {
                matchedReason = "Обнаружен динамический запуск кода (IEX / Invoke-Expression)";
                return true;
            }
            if (lower.IndexOf("downloadstring", StringComparison.Ordinal) >= 0 ||
                lower.IndexOf("downloadfile", StringComparison.Ordinal) >= 0)
            {
                matchedReason = "Обнаружена загрузка удалённого содержимого (DownloadString / DownloadFile)";
                return true;
            }
            if (lower.IndexOf("frombase64string", StringComparison.Ordinal) >= 0)
            {
                matchedReason = "Обнаружено декодирование Base64 (FromBase64String)";
                return true;
            }
            if (ContainsEncodedCommandSwitch(lower))
            {
                matchedReason = "Обнаружен запуск закодированной команды (-enc / -EncodedCommand)";
                return true;
            }
            if ((lower.IndexOf("start-process", StringComparison.Ordinal) >= 0 &&
                 (lower.IndexOf("-windowstyle hidden", StringComparison.Ordinal) >= 0 ||
                  lower.IndexOf("-windowstyle  hidden", StringComparison.Ordinal) >= 0 ||
                  lower.IndexOf("-w hidden", StringComparison.Ordinal) >= 0)) ||
                lower.IndexOf("-windowstyle hidden", StringComparison.Ordinal) >= 0)
            {
                matchedReason = "Обнаружен скрытый запуск процесса (Start-Process -WindowStyle Hidden)";
                return true;
            }
            if (lower.IndexOf("add-mppreference", StringComparison.Ordinal) >= 0)
            {
                matchedReason = "Обнаружено изменение исключений Defender (Add-MpPreference)";
                return true;
            }

            return false;
        }

        public static bool IsTrustedDnsServer(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return true;
            string trimmed = ip.Trim();
            if (string.IsNullOrEmpty(trimmed)) return true;

            IPAddress addr;
            if (!IPAddress.TryParse(trimmed, out addr))
            {
                return false;
            }

            string canonical = addr.ToString();
            if (TrustedPublicDnsServers.Contains(canonical) || TrustedPublicDnsServers.Contains(trimmed))
            {
                return true;
            }

            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = addr.GetAddressBytes();
                if (b.Length == 4)
                {
                    if (b[0] == 127) return true;                                  // 127.0.0.0/8 loopback
                    if (b[0] == 10) return true;                                   // 10.0.0.0/8 RFC1918
                    if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;      // 172.16.0.0/12 RFC1918
                    if (b[0] == 192 && b[1] == 168) return true;                   // 192.168.0.0/16 RFC1918
                    if (b[0] == 169 && b[1] == 254) return true;                   // 169.254.0.0/16 link-local
                    if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;     // 100.64.0.0/10 CGNAT/VPN
                }
                return false;
            }

            if (addr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (IPAddress.IsLoopback(addr) || addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal)
                {
                    return true;
                }
                byte[] b6 = addr.GetAddressBytes();
                if (b6.Length == 16 && (b6[0] & 0xFE) == 0xFC)
                {
                    return true; // fc00::/7 ULA
                }
                return false;
            }

            return false;
        }

        public static bool IsWhitelistedAdsStream(string streamName)
        {
            if (string.IsNullOrEmpty(streamName)) return true;
            string s = streamName.Trim();
            if (string.IsNullOrEmpty(s)) return true;

            if (string.Equals(s, "::$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":Zone.Identifier:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":Zone.Identifier", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":SmartScreen:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":SmartScreen", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":WofCompressedData:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":WofCompressedData", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":OECustomProperty:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":OECustomProperty", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":SummaryInformation:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":SummaryInformation", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":\u0005SummaryInformation:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":\u0005DocumentSummaryInformation:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":encryptable:$DATA", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, ":favicon:$DATA", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (s.StartsWith(":com.dropbox.", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return false;
        }

        public static List<AdsStreamEntry> EnumerateAdsStreams(string filePath)
        {
            List<AdsStreamEntry> result = new List<AdsStreamEntry>();
            if (string.IsNullOrEmpty(filePath)) return result;

            WIN32_FIND_STREAM_DATA data;
            IntPtr hFind = FindFirstStreamW(filePath, STREAM_INFO_LEVELS.FindStreamInfoStandard, out data, 0);
            if (hFind == IntPtr.Zero || hFind == ADS_INVALID_HANDLE)
            {
                return result;
            }

            try
            {
                do
                {
                    string name = data.cStreamName ?? "";
                    if (!string.IsNullOrEmpty(name) && !IsWhitelistedAdsStream(name))
                    {
                        AdsStreamEntry entry = new AdsStreamEntry();
                        entry.FilePath = filePath;
                        entry.StreamName = name;
                        entry.SizeBytes = data.StreamSize;
                        entry.IsSuspiciousExecutable = CheckAdsStreamSuspicious(filePath, name, data.StreamSize);
                        result.Add(entry);
                    }
                }
                while (FindNextStreamW(hFind, out data));
            }
            finally
            {
                FindClose(hFind);
            }

            return result;
        }

        // =========================================================================
        // 1. Deep Persistence Inspection
        // =========================================================================

        private static void InspectDeepPersistence(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            InspectComHijacking(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectPowerShellProfiles(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectActiveSetup(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectLogonScript(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectLsaPackages(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectPrintMonitors(report, ct);
        }

        private static void InspectComHijacking(SecurityReport report, CancellationToken ct)
        {
            const string clsidRootPath = @"Software\Classes\CLSID";
            string[] serverKeys = new string[] { "InprocServer32", "LocalServer32" };

            try
            {
                using (RegistryKey clsidRoot = Registry.CurrentUser.OpenSubKey(clsidRootPath, false))
                {
                    if (clsidRoot == null) return;
                    string[] clsids = clsidRoot.GetSubKeyNames();
                    for (int i = 0; i < clsids.Length; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        string clsid = clsids[i];
                        if (string.IsNullOrEmpty(clsid)) continue;

                        for (int s = 0; s < serverKeys.Length; s++)
                        {
                            string srvName = serverKeys[s];
                            try
                            {
                                using (RegistryKey srvKey = clsidRoot.OpenSubKey(clsid + "\\" + srvName, false))
                                {
                                    if (srvKey == null) continue;
                                    string rawVal = Convert.ToString(srvKey.GetValue("") ?? "", CultureInfo.InvariantCulture).Trim();
                                    if (string.IsNullOrEmpty(rawVal)) continue;

                                    string expanded = Environment.ExpandEnvironmentVariables(rawVal);
                                    string targetExe = ResolveComServerBinaryPath(expanded);
                                    if (!IsComHijackRiskyPath(targetExe) && !IsComHijackRiskyPath(expanded))
                                    {
                                        continue;
                                    }

                                    string existingFile = ResolveExistingPayloadPath(targetExe);
                                    string pub;
                                    if (!string.IsNullOrEmpty(existingFile) &&
                                        NativeWin32.HasValidAuthenticodeSignature(existingFile, out pub))
                                    {
                                        continue;
                                    }

                                    SecurityFinding f = new SecurityFinding();
                                    f.Severity = !string.IsNullOrEmpty(existingFile) ? "ALERT" : "WARN";
                                    f.Category = "COM Hijacking";
                                    f.Title = string.Format("Перехват COM ({0}): {1}", srvName, clsid);
                                    f.Detail = expanded;
                                    f.Path = !string.IsNullOrEmpty(existingFile) ? existingFile : targetExe;
                                    f.PayloadFilePath = existingFile;
                                    f.RemediationKind = SecurityRemediationKind.RemoveComHijack;
                                    f.RemediationTarget = @"HKCU\Software\Classes\CLSID\" + clsid + "\\" + srvName;
                                    f.RemediationSubTarget = clsid;
                                    f.RemediationLabel = "Удалить COM Hijack (с бэкапом)";
                                    f.RequiresAdmin = false;
                                    lock (report.SyncRoot)
                                    {
                                        report.Findings.Add(f);
                                    }
                                }
                            }
                            catch
                            {
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectPowerShellProfiles(SecurityReport report, CancellationToken ct)
        {
            string[] profilePaths = GetStandardPowerShellProfilePaths();
            for (int i = 0; i < profilePaths.Length; i++)
            {
                if (ct.IsCancellationRequested) return;
                string path = profilePaths[i];
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) continue;

                try
                {
                    FileInfo fi = new FileInfo(path);
                    if (fi.Length > 2 * 1024 * 1024) continue;

                    string content = File.ReadAllText(path, Encoding.UTF8);
                    string reason;
                    if (AnalyzePowerShellProfileContent(content, out reason))
                    {
                        SecurityFinding f = new SecurityFinding();
                        f.Severity = "ALERT";
                        f.Category = "PowerShell $PROFILE";
                        f.Title = "Подозрительный профиль PowerShell: " + Path.GetFileName(path);
                        f.Detail = reason + " — " + path;
                        f.Path = path;
                        f.PayloadFilePath = path;
                        f.RemediationKind = SecurityRemediationKind.DisablePowerShellProfile;
                        f.RemediationTarget = path;
                        f.RemediationSubTarget = Path.GetFileName(path);
                        f.RemediationLabel = "Отключить профиль (.ps1.disabled)";
                        f.RequiresAdmin = false;
                        lock (report.SyncRoot)
                        {
                            report.Findings.Add(f);
                        }
                    }
                }
                catch
                {
                }
            }
        }

        private static void InspectActiveSetup(SecurityReport report, CancellationToken ct)
        {
            Tuple<RegistryKey, string, string, bool>[] roots = new Tuple<RegistryKey, string, string, bool>[]
            {
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\Microsoft\Active Setup\Installed Components", @"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components", true),
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components", true),
                Tuple.Create(Registry.CurrentUser, @"SOFTWARE\Microsoft\Active Setup\Installed Components", @"HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components", false)
            };

            for (int r = 0; r < roots.Length; r++)
            {
                if (ct.IsCancellationRequested) return;
                try
                {
                    using (RegistryKey baseKey = roots[r].Item1.OpenSubKey(roots[r].Item2, false))
                    {
                        if (baseKey == null) continue;
                        string[] subNames = baseKey.GetSubKeyNames();
                        for (int i = 0; i < subNames.Length; i++)
                        {
                            if (ct.IsCancellationRequested) return;
                            string compName = subNames[i];
                            try
                            {
                                using (RegistryKey compKey = baseKey.OpenSubKey(compName, false))
                                {
                                    if (compKey == null) continue;
                                    string stubRaw = Convert.ToString(compKey.GetValue("StubPath") ?? "", CultureInfo.InvariantCulture).Trim();
                                    if (string.IsNullOrEmpty(stubRaw)) continue;

                                    string expanded = Environment.ExpandEnvironmentVariables(stubRaw);
                                    string exePath = ExtractExecutablePath(expanded);
                                    bool suspiciousCmd = IsSuspiciousCommandLine(expanded);
                                    bool riskyDir = IsComHijackRiskyPath(exePath) || IsComHijackRiskyPath(expanded);

                                    if (!suspiciousCmd && !riskyDir) continue;

                                    string existing = ResolveExistingPayloadPath(exePath);
                                    string pub = "";
                                    bool signed = !string.IsNullOrEmpty(existing) &&
                                        NativeWin32.HasValidAuthenticodeSignature(existing, out pub);
                                    if (signed && !suspiciousCmd && pub.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0)
                                    {
                                        continue;
                                    }

                                    SecurityFinding f = new SecurityFinding();
                                    f.Severity = (suspiciousCmd || !signed) ? "ALERT" : "WARN";
                                    f.Category = "Active Setup";
                                    f.Title = "Подозрительный Active Setup: " + compName;
                                    f.Detail = expanded;
                                    f.Path = !string.IsNullOrEmpty(existing) ? existing : exePath;
                                    f.PayloadFilePath = signed ? "" : existing;
                                    f.RemediationKind = SecurityRemediationKind.RemoveActiveSetup;
                                    f.RemediationTarget = roots[r].Item3 + "\\" + compName;
                                    f.RemediationSubTarget = "StubPath";
                                    f.RemediationLabel = "Удалить Active Setup StubPath";
                                    f.RequiresAdmin = roots[r].Item4;
                                    lock (report.SyncRoot)
                                    {
                                        report.Findings.Add(f);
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
            }
        }

        private static void InspectLogonScript(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment", false))
                {
                    if (envKey == null) return;
                    string rawVal = Convert.ToString(envKey.GetValue("UserInitMprLogonScript") ?? "", CultureInfo.InvariantCulture).Trim();
                    if (string.IsNullOrEmpty(rawVal)) return;

                    string expanded = Environment.ExpandEnvironmentVariables(rawVal);
                    string exePath = ExtractExecutablePath(expanded);
                    string existing = ResolveExistingPayloadPath(exePath);
                    string pub;
                    bool signed = !string.IsNullOrEmpty(existing) && NativeWin32.HasValidAuthenticodeSignature(existing, out pub);

                    SecurityFinding f = new SecurityFinding();
                    f.Severity = (!signed || IsSuspiciousCommandLine(expanded)) ? "ALERT" : "WARN";
                    f.Category = "Logon Script";
                    f.Title = "Обнаружен скрытый Logon Script (UserInitMprLogonScript)";
                    f.Detail = expanded;
                    f.Path = !string.IsNullOrEmpty(existing) ? existing : exePath;
                    f.PayloadFilePath = signed ? "" : existing;
                    f.RemediationKind = SecurityRemediationKind.RemoveLogonScript;
                    f.RemediationTarget = @"HKCU\Environment";
                    f.RemediationSubTarget = "UserInitMprLogonScript";
                    f.RemediationLabel = "Удалить UserInitMprLogonScript";
                    f.RequiresAdmin = false;
                    lock (report.SyncRoot)
                    {
                        report.Findings.Add(f);
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectLsaPackages(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            string[] valueNames = new string[] { "Security Packages", "Notification Packages", "Authentication Packages" };
            try
            {
                using (RegistryKey lsaKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa", false))
                {
                    if (lsaKey == null) return;
                    for (int v = 0; v < valueNames.Length; v++)
                    {
                        if (ct.IsCancellationRequested) return;
                        object rawObj = lsaKey.GetValue(valueNames[v]);
                        if (rawObj == null) continue;

                        List<string> items = new List<string>();
                        string[] multi = rawObj as string[];
                        if (multi != null)
                        {
                            items.AddRange(multi);
                        }
                        else
                        {
                            string single = Convert.ToString(rawObj, CultureInfo.InvariantCulture);
                            if (!string.IsNullOrEmpty(single))
                            {
                                items.Add(single);
                            }
                        }

                        for (int i = 0; i < items.Count; i++)
                        {
                            string pkg = (items[i] ?? "").Trim();
                            if (string.IsNullOrEmpty(pkg) || StandardLsaPackages.Contains(pkg))
                            {
                                continue;
                            }

                            string dllPath = ResolveSystemDllPath(pkg);
                            string pub = "";
                            bool signed = !string.IsNullOrEmpty(dllPath) &&
                                NativeWin32.HasValidAuthenticodeSignature(dllPath, out pub);
                            bool signedByMs = signed && pub.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
                            if (signedByMs)
                            {
                                continue;
                            }

                            SecurityFinding f = new SecurityFinding();
                            f.Severity = (!signed || IsRiskyBinaryLocation(dllPath)) ? "ALERT" : "WARN";
                            f.Category = "LSA Security Packages";
                            f.Title = string.Format("Нестандартный LSA-пакет ({0}): {1}", valueNames[v], pkg);
                            f.Detail = string.Format("Только диагностика (без автоудаления). Файл: {0}",
                                string.IsNullOrEmpty(dllPath) ? "не найден в System32" : dllPath);
                            f.Path = dllPath;
                            f.RemediationKind = SecurityRemediationKind.None;
                            lock (report.SyncRoot)
                            {
                                report.Findings.Add(f);
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectPrintMonitors(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                using (RegistryKey monRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\Monitors", false))
                {
                    if (monRoot == null) return;
                    string[] monitors = monRoot.GetSubKeyNames();
                    for (int i = 0; i < monitors.Length; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        string monName = monitors[i];
                        try
                        {
                            using (RegistryKey mk = monRoot.OpenSubKey(monName, false))
                            {
                                if (mk == null) continue;
                                string driver = Convert.ToString(mk.GetValue("Driver") ?? "", CultureInfo.InvariantCulture).Trim();
                                if (string.IsNullOrEmpty(driver) || StandardPrintMonitorDrivers.Contains(driver))
                                {
                                    continue;
                                }

                                string dllPath = ResolveSystemDllPath(driver);
                                string pub = "";
                                bool signed = !string.IsNullOrEmpty(dllPath) &&
                                    NativeWin32.HasValidAuthenticodeSignature(dllPath, out pub);
                                if (signed && !IsRiskyBinaryLocation(dllPath))
                                {
                                    continue;
                                }

                                SecurityFinding f = new SecurityFinding();
                                f.Severity = IsRiskyBinaryLocation(dllPath) ? "ALERT" : "WARN";
                                f.Category = "Print Monitors";
                                f.Title = string.Format("Неподписанный Print Monitor: {0} ({1})", monName, driver);
                                f.Detail = string.Format("Только диагностика (без автоудаления). DLL: {0}",
                                    string.IsNullOrEmpty(dllPath) ? driver : dllPath);
                                f.Path = dllPath;
                                f.RemediationKind = SecurityRemediationKind.None;
                                lock (report.SyncRoot)
                                {
                                    report.Findings.Add(f);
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
        }

        // =========================================================================
        // 2. Defense Audit, DNS Hijack & Root CA Inspection
        // =========================================================================

        private static void InspectDefenseAndNetworkIntegrity(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            InspectDefenseSettings(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectStaticDnsServers(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectRootCertificates(report, ct);
        }

        private static void InspectDefenseSettings(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;

            // UAC EnableLUA == 0
            int uacVal;
            if (TryReadRegistryDword(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", out uacVal) &&
                uacVal == 0)
            {
                AddDefenseFinding(report, "ALERT", "UAC отключён (EnableLUA = 0)",
                    "Контроль учётных записей (UAC) отключён в политиках системы.",
                    "UAC_EnableLUA", "Включить UAC (EnableLUA = 1)", true);
            }

            // Windows Firewall profiles
            string[,] fwProfiles = new string[,]
            {
                { @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "FW_StandardProfile", "Частный профиль (StandardProfile)" },
                { @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "FW_PublicProfile", "Общедоступный профиль (PublicProfile)" },
                { @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile", "FW_DomainProfile", "Доменный профиль (DomainProfile)" }
            };

            for (int i = 0; i < fwProfiles.GetLength(0); i++)
            {
                if (ct.IsCancellationRequested) return;
                int fwEnabled;
                if (TryReadRegistryDword(Registry.LocalMachine, fwProfiles[i, 0], "EnableFirewall", out fwEnabled) &&
                    fwEnabled == 0)
                {
                    AddDefenseFinding(report, "WARN",
                        "Отключён брандмауэр Windows: " + fwProfiles[i, 2],
                        "Параметр EnableFirewall = 0 в " + fwProfiles[i, 0],
                        fwProfiles[i, 1], "Включить профиль брандмауэра", true);
                }
            }

            // DisableTaskMgr / DisableRegistryTools / DisableCMD (HKCU & HKLM)
            CheckDisabledPolicyTool(report, Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableTaskMgr", "HKCU_DisableTaskMgr", "Заблокирован Диспетчер задач (HKCU\\DisableTaskMgr)", false);
            CheckDisabledPolicyTool(report, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableTaskMgr", "HKLM_DisableTaskMgr", "Заблокирован Диспетчер задач (HKLM\\DisableTaskMgr)", true);

            CheckDisabledPolicyTool(report, Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableRegistryTools", "HKCU_DisableRegistryTools", "Заблокирован редактор реестра (HKCU\\DisableRegistryTools)", false);
            CheckDisabledPolicyTool(report, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "DisableRegistryTools", "HKLM_DisableRegistryTools", "Заблокирован редактор реестра (HKLM\\DisableRegistryTools)", true);

            CheckDisabledPolicyTool(report, Registry.CurrentUser, @"Software\Policies\Microsoft\Windows\System",
                "DisableCMD", "HKCU_DisableCMD", "Заблокирована командная строка (HKCU\\DisableCMD)", false);
            CheckDisabledPolicyTool(report, Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\System",
                "DisableCMD", "HKLM_DisableCMD", "Заблокирована командная строка (HKLM\\DisableCMD)", true);
        }

        private static void CheckDisabledPolicyTool(
            SecurityReport report,
            RegistryKey hive,
            string subKey,
            string valueName,
            string targetCode,
            string title,
            bool requiresAdmin)
        {
            int val;
            if (TryReadRegistryDword(hive, subKey, valueName, out val) && val != 0)
            {
                AddDefenseFinding(report, "ALERT", title,
                    string.Format("Обнаружена политика {0} = {1} в {2}. Часто устанавливается вредоносным ПО для блокировки лечения.", valueName, val, subKey),
                    targetCode, "Снять блокировку (" + valueName + " = 0)", requiresAdmin);
            }
        }

        private static void AddDefenseFinding(
            SecurityReport report,
            string severity,
            string title,
            string detail,
            string targetCode,
            string label,
            bool requiresAdmin)
        {
            SecurityFinding f = new SecurityFinding();
            f.Severity = severity;
            f.Category = "Ослабление защиты";
            f.Title = title;
            f.Detail = detail;
            f.RemediationKind = SecurityRemediationKind.RestoreDefenseSetting;
            f.RemediationTarget = targetCode;
            f.RemediationLabel = label;
            f.RequiresAdmin = requiresAdmin;
            lock (report.SyncRoot)
            {
                report.Findings.Add(f);
            }
        }

        private static void InspectStaticDnsServers(SecurityReport report, CancellationToken ct)
        {
            const string ifacesPath = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(ifacesPath, false))
                {
                    if (root == null) return;
                    string[] guids = root.GetSubKeyNames();
                    for (int i = 0; i < guids.Length; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        string guid = guids[i];
                        try
                        {
                            using (RegistryKey iface = root.OpenSubKey(guid, false))
                            {
                                if (iface == null) continue;
                                string rawNs = Convert.ToString(iface.GetValue("NameServer") ?? "", CultureInfo.InvariantCulture).Trim();
                                if (string.IsNullOrEmpty(rawNs)) continue;

                                string[] parts = rawNs.Split(new char[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries);
                                List<string> untrusted = new List<string>();
                                for (int p = 0; p < parts.Length; p++)
                                {
                                    string ip = parts[p].Trim();
                                    if (!string.IsNullOrEmpty(ip) && !IsTrustedDnsServer(ip))
                                    {
                                        untrusted.Add(ip);
                                    }
                                }

                                if (untrusted.Count > 0)
                                {
                                    SecurityFinding f = new SecurityFinding();
                                    f.Severity = "WARN";
                                    f.Category = "Сеть / DNS";
                                    f.Title = "Неизвестный статический DNS: " + string.Join(", ", untrusted.ToArray());
                                    f.Detail = string.Format("Интерфейс {0}, NameServer = {1}. Проверьте, не подменён ли DNS.", guid, rawNs);
                                    f.RemediationKind = SecurityRemediationKind.ResetDnsToDhcp;
                                    f.RemediationTarget = guid;
                                    f.RemediationSubTarget = rawNs;
                                    f.RemediationLabel = "Сбросить статический DNS на DHCP";
                                    f.RequiresAdmin = true;
                                    lock (report.SyncRoot)
                                    {
                                        report.Findings.Add(f);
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
        }

        private static void InspectRootCertificates(SecurityReport report, CancellationToken ct)
        {
            // 1. CurrentUser\Root — любые пользовательские корневые сертификаты (с возможностью удаления и экспортом .cer)
            try
            {
                X509Store userStore = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
                userStore.Open(OpenFlags.ReadOnly);
                try
                {
                    X509Certificate2Collection certs = userStore.Certificates;
                    for (int i = 0; i < certs.Count; i++)
                    {
                        if (ct.IsCancellationRequested) break;
                        X509Certificate2 cert = certs[i];
                        string subject = cert.Subject ?? "";
                        string issuer = cert.Issuer ?? "";
                        string thumb = cert.Thumbprint ?? "";
                        if (string.IsNullOrEmpty(thumb)) continue;

                        if (IsBuiltinMicrosoftRootCert(subject, issuer))
                        {
                            continue;
                        }

                        string cn = cert.GetNameInfo(X509NameType.SimpleName, false);
                        if (string.IsNullOrEmpty(cn)) cn = TrimText(subject, 64);
                        bool selfSigned = string.Equals(subject, issuer, StringComparison.OrdinalIgnoreCase);

                        SecurityFinding f = new SecurityFinding();
                        f.Severity = "WARN";
                        f.Category = "Корневые сертификаты (Root CA)";
                        f.Title = string.Format("Сторонний Root CA (CurrentUser): {0}", cn);
                        f.Detail = string.Format("{0}Subject: {1} | Thumbprint: {2} | До: {3:yyyy-MM-dd}",
                            selfSigned ? "[Самоподписанный] " : "",
                            TrimText(subject, 120),
                            thumb,
                            cert.NotAfter);
                        f.RemediationKind = SecurityRemediationKind.RemoveUserRootCert;
                        f.RemediationTarget = thumb;
                        f.RemediationSubTarget = cn;
                        f.RemediationLabel = "Экспортировать .cer в бэкап и удалить Root CA";
                        f.RequiresAdmin = false;
                        lock (report.SyncRoot)
                        {
                            report.Findings.Add(f);
                        }
                    }
                }
                finally
                {
                    userStore.Close();
                }
            }
            catch
            {
            }

            if (ct.IsCancellationRequested) return;

            // 2. LocalMachine\Root — только обзорный чек нетиповых перехватчиков/прокси (без удаления)
            try
            {
                X509Store lmStore = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
                lmStore.Open(OpenFlags.ReadOnly);
                try
                {
                    X509Certificate2Collection certs = lmStore.Certificates;
                    int reported = 0;
                    for (int i = 0; i < certs.Count && reported < 10; i++)
                    {
                        if (ct.IsCancellationRequested) break;
                        X509Certificate2 cert = certs[i];
                        string subject = cert.Subject ?? "";
                        string lower = subject.ToLowerInvariant();

                        bool looksLikeMitmOrLocal =
                            lower.Contains("fiddler") ||
                            lower.Contains("charles") ||
                            lower.Contains("mitmproxy") ||
                            lower.Contains("portswigger") ||
                            lower.Contains("burp") ||
                            lower.Contains("localhost") ||
                            lower.Contains("superfish") ||
                            lower.Contains("edellroot");

                        if (!looksLikeMitmOrLocal) continue;

                        string cn = cert.GetNameInfo(X509NameType.SimpleName, false);
                        if (string.IsNullOrEmpty(cn)) cn = TrimText(subject, 64);

                        SecurityFinding f = new SecurityFinding();
                        f.Severity = "INFO";
                        f.Category = "Корневые сертификаты (Root CA)";
                        f.Title = "Обзор LocalMachine\\Root: " + cn;
                        f.Detail = string.Format("Только обзор (без автоудаления). Subject: {0} | Thumbprint: {1}",
                            TrimText(subject, 120), cert.Thumbprint ?? "");
                        f.RemediationKind = SecurityRemediationKind.None;
                        lock (report.SyncRoot)
                        {
                            report.Findings.Add(f);
                        }
                        reported++;
                    }
                }
                finally
                {
                    lmStore.Close();
                }
            }
            catch
            {
            }
        }

        // =========================================================================
        // 3. Stealth Files (Hidden+System) & NTFS ADS Scanner
        // =========================================================================

        private static void InspectStealthFilesAndAds(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            InspectHiddenSystemFiles(report, ct);
            if (ct.IsCancellationRequested) return;
            InspectNtfsAdsStreams(report, ct);
        }

        private static void InspectHiddenSystemFiles(SecurityReport report, CancellationToken ct)
        {
            List<string> roots = new List<string>();
            HashSet<string> seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddUniqueExistingDir(roots, seenRoots, Path.GetTempPath());
            AddUniqueExistingDir(roots, seenRoots, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            AddUniqueExistingDir(roots, seenRoots, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));

            const uint hiddenAndSystem = NativeWin32.FILE_ATTRIBUTE_HIDDEN | NativeWin32.FILE_ATTRIBUTE_SYSTEM;

            for (int r = 0; r < roots.Count; r++)
            {
                if (ct.IsCancellationRequested) return;
                Queue<Tuple<string, int>> queue = new Queue<Tuple<string, int>>();
                queue.Enqueue(Tuple.Create(roots[r], 0));
                int inspected = 0;

                while (queue.Count > 0 && inspected < 2500 && !ct.IsCancellationRequested)
                {
                    Tuple<string, int> cur = queue.Dequeue();
                    string dir = cur.Item1;
                    int depth = cur.Item2;

                    int err;
                    List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                    for (int i = 0; i < entries.Count && inspected < 2500; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        Win32FindEntry e = entries[i];
                        if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                        inspected++;

                        string full = Path.Combine(dir, e.Name);
                        if (e.IsDirectory)
                        {
                            if (depth < 2)
                            {
                                queue.Enqueue(Tuple.Create(full, depth + 1));
                            }
                            continue;
                        }

                        if (string.Equals(e.Name, "desktop.ini", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(e.Name, "Thumbs.db", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        if ((e.Attributes & hiddenAndSystem) != hiddenAndSystem)
                        {
                            continue;
                        }

                        string ext = Path.GetExtension(e.Name);
                        if (string.IsNullOrEmpty(ext) || !StealthExecutableExtensions.Contains(ext))
                        {
                            continue;
                        }

                        string pub;
                        if (NativeWin32.HasValidAuthenticodeSignature(full, out pub))
                        {
                            continue;
                        }

                        SecurityFinding f = new SecurityFinding();
                        f.Severity = "ALERT";
                        f.Category = "Скрытые файлы (Hidden+System)";
                        f.Title = "Неподписанный файл Hidden+System: " + e.Name;
                        f.Detail = full;
                        f.Path = full;
                        f.PayloadFilePath = full;
                        f.RemediationKind = SecurityRemediationKind.QuarantineFile;
                        f.RemediationTarget = full;
                        f.RemediationLabel = "Обезвредить в Карантин";
                        f.RequiresAdmin = false;
                        lock (report.SyncRoot)
                        {
                            report.Findings.Add(f);
                        }
                    }
                }
            }
        }

        private static void InspectNtfsAdsStreams(SecurityReport report, CancellationToken ct)
        {
            List<string> roots = new List<string>();
            HashSet<string> seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            AddUniqueExistingDir(roots, seenRoots, Path.GetTempPath());
            AddUniqueExistingDir(roots, seenRoots, Environment.GetEnvironmentVariable("PUBLIC"));
            AddUniqueExistingDir(roots, seenRoots, Environment.GetFolderPath(Environment.SpecialFolder.Startup));
            AddUniqueExistingDir(roots, seenRoots, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));

            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(userProfile))
            {
                AddUniqueExistingDir(roots, seenRoots, Path.Combine(userProfile, "Downloads"));
            }

            int totalFilesChecked = 0;
            const int maxTotalFiles = 3000;

            for (int r = 0; r < roots.Count && totalFilesChecked < maxTotalFiles; r++)
            {
                if (ct.IsCancellationRequested) return;
                Queue<Tuple<string, int>> queue = new Queue<Tuple<string, int>>();
                queue.Enqueue(Tuple.Create(roots[r], 0));

                while (queue.Count > 0 && totalFilesChecked < maxTotalFiles && !ct.IsCancellationRequested)
                {
                    Tuple<string, int> cur = queue.Dequeue();
                    string dir = cur.Item1;
                    int depth = cur.Item2;

                    int err;
                    List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                    for (int i = 0; i < entries.Count && totalFilesChecked < maxTotalFiles; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        Win32FindEntry e = entries[i];
                        if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;

                        string full = Path.Combine(dir, e.Name);
                        if (e.IsDirectory)
                        {
                            if (depth < 1)
                            {
                                queue.Enqueue(Tuple.Create(full, depth + 1));
                            }
                            continue;
                        }

                        totalFilesChecked++;
                        List<AdsStreamEntry> streams = EnumerateAdsStreams(full);
                        for (int s = 0; s < streams.Count; s++)
                        {
                            AdsStreamEntry st = streams[s];
                            if (!st.IsSuspiciousExecutable) continue;

                            SecurityFinding f = new SecurityFinding();
                            f.Severity = "ALERT";
                            f.Category = "Скрытые потоки NTFS (ADS)";
                            f.Title = string.Format("Подозрительный поток ADS: {0}{1}", Path.GetFileName(st.FilePath), st.StreamName);
                            f.Detail = string.Format("Файл: {0} | Поток: {1} ({2} Б)", st.FilePath, st.StreamName, st.SizeBytes);
                            f.Path = st.FilePath;
                            f.PayloadFilePath = st.FilePath;
                            f.RemediationKind = SecurityRemediationKind.DeleteAdsStream;
                            f.RemediationTarget = st.FilePath;
                            f.RemediationSubTarget = st.StreamName;
                            f.RemediationLabel = "Сохранить бэкап и удалить поток ADS";
                            f.RequiresAdmin = false;
                            lock (report.SyncRoot)
                            {
                                report.Findings.Add(f);
                            }
                        }
                    }
                }
            }
        }

        // =========================================================================
        // 4. Network Telemetry Integration
        // =========================================================================

        private static void InspectNetworkTelemetry(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                List<NetworkConnectionEntry> conns = NetworkTelemetry.GetSuspiciousExternalConnections();
                if (conns == null || conns.Count == 0) return;

                HashSet<string> seenProcRemote = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < conns.Count; i++)
                {
                    if (ct.IsCancellationRequested) return;
                    NetworkConnectionEntry conn = conns[i];
                    if (conn == null) continue;

                    lock (report.SyncRoot)
                    {
                        report.SuspiciousConnections.Add(conn);
                    }

                    string dedupeKey = conn.Pid.ToString(CultureInfo.InvariantCulture) + "|" + conn.RemoteAddress + ":" + conn.RemotePort.ToString(CultureInfo.InvariantCulture);
                    if (!seenProcRemote.Add(dedupeKey))
                    {
                        continue;
                    }

                    SecurityFinding f = new SecurityFinding();
                    f.Severity = conn.IsSuspiciousLocation ? "ALERT" : "WARN";
                    f.Category = "Сетевая телеметрия (TCP)";
                    f.Title = string.Format("Внешнее соединение неподписанного процесса: {0} (PID {1}) -> {2}:{3}",
                        conn.ProcessName, conn.Pid, conn.RemoteAddress, conn.RemotePort);
                    f.Detail = string.Format("Состояние: {0} | Локальный: {1} | Файл: {2}",
                        conn.State, conn.LocalEndpoint, conn.ExecutablePath);
                    f.Path = conn.ExecutablePath;
                    f.PayloadFilePath = ResolveExistingPayloadPath(conn.ExecutablePath);
                    f.RemediationKind = SecurityRemediationKind.TerminateProcess;
                    f.RemediationTarget = conn.Pid.ToString(CultureInfo.InvariantCulture);
                    f.RemediationSubTarget = conn.ProcessName ?? "";
                    f.RemediationLabel = "Завершить процесс";
                    f.RequiresAdmin = false;
                    lock (report.SyncRoot)
                    {
                        report.Findings.Add(f);
                    }
                }
            }
            catch
            {
            }
        }

        // =========================================================================
        // 5. Remediations for v6.0 Deep Checks
        // =========================================================================

        private static void RemediateRemoveComHijack(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string target = (finding.RemediationTarget ?? "").Trim().Replace('/', '\\').TrimEnd('\\');
            const string prefix = @"HKCU\Software\Classes\CLSID\";
            if (!target.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                target.IndexOf("..", StringComparison.Ordinal) >= 0)
            {
                res.Success = false;
                res.Message = "Заблокировано: путь не входит в белый список HKCU\\Software\\Classes\\CLSID.";
                return;
            }

            string rel = target.Substring(prefix.Length);
            int slash = rel.IndexOf('\\');
            if (slash <= 0 || slash >= rel.Length - 1 || rel.IndexOf('\\', slash + 1) >= 0)
            {
                res.Success = false;
                res.Message = "Заблокировано: некорректная структура ключа CLSID.";
                return;
            }

            string clsid = rel.Substring(0, slash);
            string serverSubKey = rel.Substring(slash + 1);
            if (!string.Equals(serverSubKey, "InprocServer32", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(serverSubKey, "LocalServer32", StringComparison.OrdinalIgnoreCase))
            {
                res.Success = false;
                res.Message = "Заблокировано: разрешено удалять только InprocServer32 или LocalServer32.";
                return;
            }

            try
            {
                string parentPath = @"Software\Classes\CLSID\" + clsid;
                using (RegistryKey parentKey = Registry.CurrentUser.OpenSubKey(parentPath, true))
                {
                    if (parentKey == null)
                    {
                        res.Success = false;
                        res.Message = "Ключ CLSID уже отсутствует.";
                        return;
                    }

                    StringBuilder backup = new StringBuilder();
                    backup.AppendLine("# DiskTriage COM Hijack Backup");
                    backup.AppendLine("Key=" + target);
                    using (RegistryKey srvKey = parentKey.OpenSubKey(serverSubKey, false))
                    {
                        if (srvKey == null)
                        {
                            res.Success = false;
                            res.Message = "Подключ " + serverSubKey + " уже отсутствует.";
                            return;
                        }
                        string[] valNames = srvKey.GetValueNames();
                        for (int i = 0; i < valNames.Length; i++)
                        {
                            string vn = valNames[i];
                            object v = srvKey.GetValue(vn);
                            backup.AppendLine(string.Format("{0}={1}", string.IsNullOrEmpty(vn) ? "(Default)" : vn, v));
                        }
                    }

                    SaveTextBackup("com-hijack", backup.ToString());
                    parentKey.DeleteSubKeyTree(serverSubKey, false);
                    res.Success = true;
                    res.Message = string.Format("COM Hijack ({0}\\{1}) удалён (бэкап сохранён в backups\\).", clsid, serverSubKey);
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления COM Hijack: " + ex.Message;
            }
        }

        private static void RemediateDisablePowerShellProfile(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string rawPath = (finding.RemediationTarget ?? "").Trim();
            if (string.IsNullOrEmpty(rawPath))
            {
                res.Success = false;
                res.Message = "Не указан путь к профилю PowerShell.";
                return;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(rawPath);
            }
            catch
            {
                res.Success = false;
                res.Message = "Некорректный путь к профилю PowerShell.";
                return;
            }

            bool allowed = false;
            string[] allowedPaths = GetStandardPowerShellProfilePaths();
            for (int i = 0; i < allowedPaths.Length; i++)
            {
                if (!string.IsNullOrEmpty(allowedPaths[i]) &&
                    string.Equals(fullPath, Path.GetFullPath(allowedPaths[i]), StringComparison.OrdinalIgnoreCase))
                {
                    allowed = true;
                    break;
                }
            }

            if (!allowed)
            {
                res.Success = false;
                res.Message = "Заблокировано: файл не входит в список стандартных профилей PowerShell.";
                return;
            }

            if (NativeWin32.HasReparsePointInPath(fullPath))
            {
                res.Success = false;
                res.Message = "Заблокировано: в пути обнаружена символическая ссылка (ReparsePoint).";
                return;
            }

            if (!File.Exists(fullPath))
            {
                res.Success = false;
                res.Message = "Файл профиля уже отсутствует.";
                return;
            }

            try
            {
                string content = File.ReadAllText(fullPath, Encoding.UTF8);
                SaveTextBackup("ps-profile", "# PowerShell Profile Backup\r\nPath=" + fullPath + "\r\n---\r\n" + content);

                string disabledPath = fullPath + ".disabled";
                if (File.Exists(disabledPath))
                {
                    disabledPath = fullPath + "." + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".disabled";
                }
                File.Move(fullPath, disabledPath);
                res.Success = true;
                res.Message = "Профиль PowerShell отключён (" + Path.GetFileName(disabledPath) + "; бэкап сохранён).";
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка отключения профиля PowerShell: " + ex.Message;
            }
        }

        private static void RemediateRemoveActiveSetup(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string target = (finding.RemediationTarget ?? "").Trim().Replace('/', '\\').TrimEnd('\\');
            if (string.IsNullOrEmpty(target) || target.IndexOf("..", StringComparison.Ordinal) >= 0)
            {
                res.Success = false;
                res.Message = "Некорректный путь Active Setup.";
                return;
            }

            RegistryHive hive = RegistryHive.LocalMachine;
            string subKey = "";
            string[] allowedPrefixes = new string[]
            {
                @"HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\",
                @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components\",
                @"HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components\"
            };

            bool matched = false;
            for (int i = 0; i < allowedPrefixes.Length; i++)
            {
                if (target.StartsWith(allowedPrefixes[i], StringComparison.OrdinalIgnoreCase) &&
                    target.Length > allowedPrefixes[i].Length)
                {
                    string tail = target.Substring(allowedPrefixes[i].Length);
                    if (tail.IndexOf('\\') < 0)
                    {
                        hive = target.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase)
                            ? RegistryHive.LocalMachine
                            : RegistryHive.CurrentUser;
                        subKey = target.Substring(5);
                        matched = true;
                        break;
                    }
                }
            }

            if (!matched)
            {
                res.Success = false;
                res.Message = "Заблокировано: ветка не входит в белый список Active Setup.";
                return;
            }

            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(subKey, true))
                {
                    if (key == null || key.GetValue("StubPath") == null)
                    {
                        res.Success = false;
                        res.Message = "Параметр Active Setup StubPath уже отсутствует.";
                        return;
                    }

                    string oldVal = Convert.ToString(key.GetValue("StubPath") ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("active-setup", string.Format("# Active Setup Backup\r\nKey={0}\r\nStubPath={1}\r\n", target, oldVal));
                    key.DeleteValue("StubPath", false);
                    res.Success = true;
                    res.Message = "Параметр Active Setup StubPath удалён (бэкап сохранён).";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления Active Setup: " + ex.Message;
            }
        }

        private static void RemediateRemoveLogonScript(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            if (!string.Equals((finding.RemediationTarget ?? "").Trim(), @"HKCU\Environment", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals((finding.RemediationSubTarget ?? "").Trim(), "UserInitMprLogonScript", StringComparison.OrdinalIgnoreCase))
            {
                res.Success = false;
                res.Message = "Заблокировано: разрешено удалять только HKCU\\Environment\\UserInitMprLogonScript.";
                return;
            }

            try
            {
                using (RegistryKey envKey = Registry.CurrentUser.OpenSubKey("Environment", true))
                {
                    if (envKey == null || envKey.GetValue("UserInitMprLogonScript") == null)
                    {
                        res.Success = false;
                        res.Message = "Параметр UserInitMprLogonScript уже отсутствует.";
                        return;
                    }

                    string oldVal = Convert.ToString(envKey.GetValue("UserInitMprLogonScript") ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("logon-script", "# Logon Script Backup\r\nKey=HKCU\\Environment\r\nUserInitMprLogonScript=" + oldVal + "\r\n");
                    envKey.DeleteValue("UserInitMprLogonScript", false);
                    res.Success = true;
                    res.Message = "Параметр UserInitMprLogonScript удалён (бэкап сохранён).";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления Logon Script: " + ex.Message;
            }
        }

        private static void RemediateRestoreDefenseSetting(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string code = (finding.RemediationTarget ?? "").Trim();
            RegistryKey hive = null;
            string subKey = "";
            string valueName = "";
            int targetValue = 0;

            if (string.Equals(code, "UAC_EnableLUA", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
                valueName = "EnableLUA";
                targetValue = 1;
            }
            else if (string.Equals(code, "FW_StandardProfile", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile";
                valueName = "EnableFirewall";
                targetValue = 1;
            }
            else if (string.Equals(code, "FW_PublicProfile", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile";
                valueName = "EnableFirewall";
                targetValue = 1;
            }
            else if (string.Equals(code, "FW_DomainProfile", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile";
                valueName = "EnableFirewall";
                targetValue = 1;
            }
            else if (string.Equals(code, "HKCU_DisableTaskMgr", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.CurrentUser;
                subKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
                valueName = "DisableTaskMgr";
                targetValue = 0;
            }
            else if (string.Equals(code, "HKLM_DisableTaskMgr", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
                valueName = "DisableTaskMgr";
                targetValue = 0;
            }
            else if (string.Equals(code, "HKCU_DisableRegistryTools", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.CurrentUser;
                subKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
                valueName = "DisableRegistryTools";
                targetValue = 0;
            }
            else if (string.Equals(code, "HKLM_DisableRegistryTools", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
                valueName = "DisableRegistryTools";
                targetValue = 0;
            }
            else if (string.Equals(code, "HKCU_DisableCMD", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.CurrentUser;
                subKey = @"Software\Policies\Microsoft\Windows\System";
                valueName = "DisableCMD";
                targetValue = 0;
            }
            else if (string.Equals(code, "HKLM_DisableCMD", StringComparison.OrdinalIgnoreCase))
            {
                hive = Registry.LocalMachine;
                subKey = @"SOFTWARE\Policies\Microsoft\Windows\System";
                valueName = "DisableCMD";
                targetValue = 0;
            }
            else
            {
                res.Success = false;
                res.Message = "Заблокировано: неизвестный код параметра защиты.";
                return;
            }

            try
            {
                using (RegistryKey key = hive.OpenSubKey(subKey, true))
                {
                    if (key == null)
                    {
                        res.Success = false;
                        res.Message = "Ветка реестра не найдена.";
                        return;
                    }

                    object oldObj = key.GetValue(valueName);
                    SaveTextBackup("defense-setting",
                        string.Format("# Defense Setting Backup\r\nCode={0}\r\nSubKey={1}\r\n{2}={3}\r\n", code, subKey, valueName, oldObj));

                    key.SetValue(valueName, targetValue, RegistryValueKind.DWord);
                    res.Success = true;
                    res.Message = string.Format("Параметр {0} восстановлен в значение {1} (бэкап сохранён).", valueName, targetValue);
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка восстановления параметра защиты (проверьте права Администратора): " + ex.Message;
            }
        }

        private static void RemediateResetDnsToDhcp(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string guid = (finding.RemediationTarget ?? "").Trim();
            Guid parsedGuid;
            if (string.IsNullOrEmpty(guid) ||
                guid.IndexOf('\\') >= 0 ||
                guid.IndexOf('/') >= 0 ||
                guid.IndexOf("..", StringComparison.Ordinal) >= 0 ||
                !Guid.TryParse(guid, out parsedGuid))
            {
                res.Success = false;
                res.Message = "Заблокировано: некорректный GUID сетевого интерфейса.";
                return;
            }

            try
            {
                string ifaceSubKey = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + guid;
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(ifaceSubKey, true))
                {
                    if (key == null)
                    {
                        res.Success = false;
                        res.Message = "Сетевой интерфейс не найден в реестре.";
                        return;
                    }

                    string oldNs = Convert.ToString(key.GetValue("NameServer") ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("dns-reset",
                        string.Format("# DNS Reset Backup\r\nInterface={0}\r\nNameServer={1}\r\n", guid, oldNs));

                    key.SetValue("NameServer", "", RegistryValueKind.String);
                    res.Success = true;
                    res.Message = "Статический DNS очищен (переведён на DHCP; бэкап сохранён).";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка сброса DNS (проверьте права Администратора): " + ex.Message;
            }
        }

        private static void RemediateRemoveUserRootCert(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string thumb = (finding.RemediationTarget ?? "").Trim().Replace(" ", "");
            if (string.IsNullOrEmpty(thumb) || thumb.Length < 16 || !IsStrictHexString(thumb))
            {
                res.Success = false;
                res.Message = "Некорректный отпечаток сертификата (Thumbprint).";
                return;
            }

            try
            {
                X509Store store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                try
                {
                    X509Certificate2Collection found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, false);
                    if (found == null || found.Count == 0)
                    {
                        res.Success = false;
                        res.Message = "Сертификат уже отсутствует в CurrentUser\\Root.";
                        return;
                    }

                    X509Certificate2 cert = found[0];
                    if (IsBuiltinMicrosoftRootCert(cert.Subject, cert.Issuer))
                    {
                        res.Success = false;
                        res.Message = "Заблокировано: встроенный корневой сертификат Microsoft защищён от удаления.";
                        return;
                    }
                    string backupsDir = FormatHelper.GetBackupsDirectory();
                    if (!Directory.Exists(backupsDir))
                    {
                        Directory.CreateDirectory(backupsDir);
                    }

                    string shortThumb = thumb.Length > 12 ? thumb.Substring(0, 12) : thumb;
                    string cerPath = Path.Combine(backupsDir,
                        string.Format("rootca-{0}-{1}.cer", shortThumb, DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)));
                    byte[] rawCer = cert.Export(X509ContentType.Cert);
                    File.WriteAllBytes(cerPath, rawCer);

                    store.Remove(cert);
                    res.Success = true;
                    res.Message = string.Format("Сертификат удалён из CurrentUser\\Root (резервная копия: {0}).", Path.GetFileName(cerPath));
                }
                finally
                {
                    store.Close();
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления сертификата: " + ex.Message;
            }
        }

        public static bool IsValidDeletableAdsStreamName(string streamName)
        {
            if (string.IsNullOrEmpty(streamName)) return false;
            string s = streamName.Trim();
            if (s.Length < 2 || !s.StartsWith(":", StringComparison.Ordinal)) return false;
            if (IsWhitelistedAdsStream(s)) return false;
            if (s.IndexOf('\\') >= 0 || s.IndexOf('/') >= 0 || s.IndexOf("..", StringComparison.Ordinal) >= 0) return false;

            string body = s.Substring(1);
            if (body.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase))
            {
                body = body.Substring(0, body.Length - 6);
            }

            if (string.IsNullOrEmpty(body) || string.IsNullOrWhiteSpace(body)) return false;

            for (int i = 0; i < body.Length; i++)
            {
                char ch = body[i];
                if (ch < 32 || ch == ':' || ch == '\\' || ch == '/' ||
                    ch == '*' || ch == '?' || ch == '"' || ch == '<' || ch == '>' || ch == '|')
                {
                    return false;
                }
            }

            return true;
        }

        private static bool IsStrictHexString(string value)
        {
            if (string.IsNullOrEmpty(value)) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char ch = value[i];
                bool isHex = (ch >= '0' && ch <= '9') ||
                             (ch >= 'a' && ch <= 'f') ||
                             (ch >= 'A' && ch <= 'F');
                if (!isHex) return false;
            }
            return true;
        }

        private static void RemediateDeleteAdsStream(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string rawFilePath = (finding.RemediationTarget ?? "").Trim();
            string streamName = (finding.RemediationSubTarget ?? "").Trim();

            if (string.IsNullOrEmpty(rawFilePath) || !IsValidDeletableAdsStreamName(streamName))
            {
                res.Success = false;
                res.Message = "Заблокировано: некорректное или защищённое имя потока ADS.";
                return;
            }

            string redReason;
            if (SafeDeleter.IsRedZonePath(rawFilePath, out redReason))
            {
                res.Success = false;
                res.Message = "Заблокировано Red-Zone: " + redReason;
                return;
            }

            string filePath;
            try
            {
                filePath = Path.GetFullPath(FormatHelper.StripLongPath(rawFilePath));
            }
            catch
            {
                res.Success = false;
                res.Message = "Некорректный путь к файлу-носителю ADS.";
                return;
            }

            uint attr = NativeWin32.GetAttributesSafe(filePath);
            if (attr == NativeWin32.INVALID_FILE_ATTRIBUTES || (attr & NativeWin32.FILE_ATTRIBUTE_DIRECTORY) != 0)
            {
                res.Success = false;
                res.Message = "Исходный файл отсутствует или является каталогом.";
                return;
            }

            if (NativeWin32.IsReparsePoint(attr) || NativeWin32.IsCloudPlaceholder(attr) || NativeWin32.HasReparsePointInPath(filePath))
            {
                res.Success = false;
                res.Message = "Заблокировано: в пути обнаружена символическая ссылка (ReparsePoint) или облачный файл.";
                return;
            }

            string fullStreamPath = filePath + streamName;
            try
            {
                // Сохраняем резервную копию содержимого потока в backups\
                string backupsDir = FormatHelper.GetBackupsDirectory();
                if (!Directory.Exists(backupsDir))
                {
                    Directory.CreateDirectory(backupsDir);
                }

                string safeStream = SanitizeFileNamePart(streamName);
                string backupBin = Path.Combine(backupsDir,
                    string.Format("ads-{0}-{1}.bin", safeStream, DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)));

                using (SafeFileHandle hRead = CreateFileW(
                    fullStreamPath,
                    ADS_GENERIC_READ,
                    ADS_FILE_SHARE_READ | ADS_FILE_SHARE_WRITE | ADS_FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    ADS_OPEN_EXISTING,
                    0,
                    IntPtr.Zero))
                {
                    if (!hRead.IsInvalid)
                    {
                        using (FileStream src = new FileStream(hRead, FileAccess.Read))
                        using (FileStream dst = new FileStream(backupBin, FileMode.Create, FileAccess.Write, FileShare.None))
                        {
                            byte[] buf = new byte[8192];
                            int total = 0;
                            int read;
                            while ((read = src.Read(buf, 0, buf.Length)) > 0 && total < 16 * 1024 * 1024)
                            {
                                dst.Write(buf, 0, read);
                                total += read;
                            }
                        }
                    }
                }

                SaveTextBackup("ads-meta",
                    string.Format("# ADS Stream Deletion Backup\r\nFilePath={0}\r\nStreamName={1}\r\nBackupFile={2}\r\n",
                        filePath, streamName, Path.GetFileName(backupBin)));

                if (DeleteFileW(fullStreamPath))
                {
                    res.Success = true;
                    res.Message = string.Format("Поток ADS {0} удалён (копия сохранена в backups\\).", streamName);
                }
                else
                {
                    int err = Marshal.GetLastWin32Error();
                    res.Success = false;
                    res.Message = string.Format("Не удалось удалить поток ADS (код Win32: {0}).", err);
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления потока ADS: " + ex.Message;
            }
        }

        // =========================================================================
        // Internal Helpers for Deep Checks
        // =========================================================================

        private static string[] GetStandardPowerShellProfilePaths()
        {
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (string.IsNullOrEmpty(docs))
            {
                return new string[0];
            }

            return new string[]
            {
                Path.Combine(docs, @"WindowsPowerShell\Microsoft.PowerShell_profile.ps1"),
                Path.Combine(docs, @"WindowsPowerShell\profile.ps1"),
                Path.Combine(docs, @"PowerShell\Microsoft.PowerShell_profile.ps1"),
                Path.Combine(docs, @"PowerShell\profile.ps1")
            };
        }

        private static bool ContainsCommandToken(string lowerText, string token)
        {
            int idx = 0;
            while ((idx = lowerText.IndexOf(token, idx, StringComparison.Ordinal)) >= 0)
            {
                bool leftOk = (idx == 0) || !IsIdentifierChar(lowerText[idx - 1]);
                int end = idx + token.Length;
                bool rightOk = (end >= lowerText.Length) || !IsIdentifierChar(lowerText[end]);
                if (leftOk && rightOk)
                {
                    return true;
                }
                idx = end;
            }
            return false;
        }

        private static bool ContainsEncodedCommandSwitch(string lowerText)
        {
            if (lowerText.IndexOf("-encodedcommand", StringComparison.Ordinal) >= 0)
            {
                return true;
            }
            int idx = 0;
            while ((idx = lowerText.IndexOf("-enc", idx, StringComparison.Ordinal)) >= 0)
            {
                bool leftOk = (idx == 0) || char.IsWhiteSpace(lowerText[idx - 1]) || lowerText[idx - 1] == '"' || lowerText[idx - 1] == '\'';
                int end = idx + 4;
                bool rightOk = (end >= lowerText.Length) || char.IsWhiteSpace(lowerText[end]);
                if (leftOk && rightOk)
                {
                    return true;
                }
                idx = end;
            }
            return false;
        }

        private static bool IsIdentifierChar(char ch)
        {
            return char.IsLetterOrDigit(ch) || ch == '_' || ch == '-';
        }

        private static string ResolveComServerBinaryPath(string expanded)
        {
            if (string.IsNullOrEmpty(expanded)) return "";
            string trimmed = expanded.Trim().Trim('"');
            try
            {
                if (File.Exists(trimmed))
                {
                    return trimmed;
                }
            }
            catch
            {
            }
            return ExtractExecutablePath(expanded);
        }

        private static bool IsComHijackRiskyPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return path.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\AppData\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\Downloads\\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string ResolveSystemDllPath(string moduleName)
        {
            if (string.IsNullOrEmpty(moduleName)) return "";
            string clean = moduleName.Trim().Trim('"');
            if (clean.IndexOf('\\') >= 0 || clean.IndexOf('/') >= 0)
            {
                return ResolveExistingPayloadPath(clean);
            }

            string candidate = Path.Combine(Environment.SystemDirectory, clean);
            if (File.Exists(candidate)) return candidate;
            if (!clean.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            {
                string withDll = candidate + ".dll";
                if (File.Exists(withDll)) return withDll;
            }
            return "";
        }

        private static bool TryReadRegistryDword(RegistryKey hive, string subKey, string valueName, out int value)
        {
            value = 0;
            try
            {
                using (RegistryKey key = hive.OpenSubKey(subKey, false))
                {
                    if (key == null) return false;
                    object obj = key.GetValue(valueName);
                    if (obj == null) return false;
                    value = Convert.ToInt32(obj, CultureInfo.InvariantCulture);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool IsBuiltinMicrosoftRootCert(string subject, string issuer)
        {
            string s = (subject ?? "").ToLowerInvariant();
            string iss = (issuer ?? "").ToLowerInvariant();
            return s.Contains("microsoft root certificate authority") ||
                   s.Contains("microsoft root authority") ||
                   s.Contains("microsoft identity verification root") ||
                   s.Contains("microsoft time stamp root") ||
                   iss.Contains("microsoft root certificate authority");
        }

        private static void AddUniqueExistingDir(List<string> list, HashSet<string> seen, string rawDir)
        {
            if (string.IsNullOrEmpty(rawDir)) return;
            try
            {
                string full = Path.GetFullPath(rawDir).TrimEnd('\\');
                if (Directory.Exists(full) && seen.Add(full))
                {
                    list.Add(full);
                }
            }
            catch
            {
            }
        }

        private static bool CheckAdsStreamSuspicious(string filePath, string streamName, long streamSize)
        {
            string bare = streamName;
            if (bare.StartsWith(":", StringComparison.Ordinal))
            {
                bare = bare.Substring(1);
            }
            if (bare.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase))
            {
                bare = bare.Substring(0, bare.Length - 6);
            }

            string ext = Path.GetExtension(bare);
            if (!string.IsNullOrEmpty(ext) && SuspiciousAdsExtensions.Contains(ext))
            {
                return true;
            }

            if (streamSize >= 2)
            {
                try
                {
                    using (SafeFileHandle hFile = CreateFileW(
                        filePath + streamName,
                        ADS_GENERIC_READ,
                        ADS_FILE_SHARE_READ | ADS_FILE_SHARE_WRITE | ADS_FILE_SHARE_DELETE,
                        IntPtr.Zero,
                        ADS_OPEN_EXISTING,
                        0,
                        IntPtr.Zero))
                    {
                        if (!hFile.IsInvalid)
                        {
                            using (FileStream fs = new FileStream(hFile, FileAccess.Read))
                            {
                                int b0 = fs.ReadByte();
                                int b1 = fs.ReadByte();
                                if (b0 == 0x4D && b1 == 0x5A) // "MZ"
                                {
                                    return true;
                                }
                            }
                        }
                    }
                }
                catch
                {
                }
            }

            return false;
        }

        private static string SanitizeFileNamePart(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return "stream";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < raw.Length && sb.Length < 40; i++)
            {
                char ch = raw[i];
                if (char.IsLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.')
                {
                    sb.Append(ch);
                }
                else
                {
                    sb.Append('_');
                }
            }
            string s = sb.ToString().Trim('_');
            return string.IsNullOrEmpty(s) ? "stream" : s;
        }
    }
}
