using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace DiskTriage
{
    public static partial class SecurityTriage
    {
        private static readonly HashSet<string> CriticalWindowsServices = new HashSet<string>(new string[]
        {
            "WinDefend",
            "WdNisSvc",
            "SecurityHealthService",
            "Sense",
            "EventLog",
            "RpcSs",
            "RpcEptMapper",
            "DcomLaunch",
            "LSM",
            "SamSs",
            "PlugPlay",
            "Power",
            "ProfSvc",
            "Schedule",
            "Dhcp",
            "Dnscache",
            "LanmanWorkstation",
            "LanmanServer",
            "BFE",
            "MpsSvc",
            "wuauserv",
            "TrustedInstaller",
            "CryptSvc",
            "BITS",
            "Winmgmt",
            "AudioSrv",
            "AudioEndpointBuilder",
            "Themes",
            "UserManager",
            "StateRepository",
            "BrokerInfrastructure",
            "SystemEventsBroker",
            "CoreMessagingRegistrar",
            "TermService",
            "Netman",
            "NlaSvc",
            "nsi",
            "VaultSvc",
            "KeyIso",
            "Appinfo",
            "gpsvc",
            "W32Time"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly HashSet<string> HighValueIfeoTargets = new HashSet<string>(new string[]
        {
            "taskmgr.exe",
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "regedit.exe",
            "msconfig.exe",
            "msmpeng.exe",
            "mrt.exe",
            "explorer.exe",
            "procexp.exe",
            "procexp64.exe",
            "processhacker.exe",
            "systeminformer.exe",
            "mbam.exe",
            "avp.exe"
        }, StringComparer.OrdinalIgnoreCase);

        private static readonly string[] AllowedBrowserPolicySubKeys = new string[]
        {
            @"SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist",
            @"SOFTWARE\WOW6432Node\Policies\Google\Chrome\ExtensionInstallForcelist",
            @"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist",
            @"SOFTWARE\WOW6432Node\Policies\Microsoft\Edge\ExtensionInstallForcelist",
            @"SOFTWARE\Policies\YandexBrowser\ExtensionInstallForcelist",
            @"SOFTWARE\WOW6432Node\Policies\YandexBrowser\ExtensionInstallForcelist",
            @"SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist",
            @"SOFTWARE\WOW6432Node\Policies\BraveSoftware\Brave\ExtensionInstallForcelist"
        };

        // =========================================================================
        // Public Testable Heuristics & Whitelists
        // =========================================================================

        public static bool IsCriticalWindowsService(string serviceName)
        {
            if (string.IsNullOrEmpty(serviceName)) return true;
            return CriticalWindowsServices.Contains(serviceName.Trim());
        }

        public static bool AnalyzeWinlogonValues(string shellValue, string userinitValue, out string shellIssue, out string userinitIssue)
        {
            shellIssue = "";
            userinitIssue = "";

            string shellTrim = (shellValue ?? "").Trim();
            if (!string.IsNullOrEmpty(shellTrim))
            {
                bool shellOk =
                    string.Equals(shellTrim, "explorer.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(shellTrim, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), StringComparison.OrdinalIgnoreCase);
                if (!shellOk)
                {
                    shellIssue = "Нестандартное значение Winlogon\\Shell: " + shellTrim;
                }
            }

            string uiTrim = (userinitValue ?? "").Trim();
            if (!string.IsNullOrEmpty(uiTrim))
            {
                string expectedSys32 = Path.Combine(Environment.SystemDirectory, "userinit.exe");
                string uiNoComma = uiTrim.TrimEnd(',').Trim();
                bool hasMultiple = uiNoComma.IndexOf(',') >= 0;
                bool uiOk = !hasMultiple &&
                    (string.Equals(uiNoComma, expectedSys32, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(uiNoComma, @"C:\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(uiNoComma, @"%SystemRoot%\system32\userinit.exe", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(uiNoComma, "userinit.exe", StringComparison.OrdinalIgnoreCase));
                if (!uiOk)
                {
                    userinitIssue = "Нестандартное значение Winlogon\\Userinit: " + uiTrim;
                }
            }

            return string.IsNullOrEmpty(shellIssue) && string.IsNullOrEmpty(userinitIssue);
        }

        public static bool IsAllowedIfeoKey(string fullKeyPath, out string subKeyPath)
        {
            subKeyPath = "";
            if (string.IsNullOrEmpty(fullKeyPath)) return false;

            string norm = fullKeyPath.Trim().Replace('/', '\\').TrimEnd('\\');
            if (norm.IndexOf("..", StringComparison.Ordinal) >= 0) return false;

            const string prefixIfeo64 = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";
            const string prefixIfeo32 = @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";
            const string prefixSilent64 = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\";
            const string prefixSilent32 = @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\";

            string[] prefixes = new string[] { prefixIfeo64, prefixIfeo32, prefixSilent64, prefixSilent32 };
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (norm.StartsWith(prefixes[i], StringComparison.OrdinalIgnoreCase) && norm.Length > prefixes[i].Length)
                {
                    string tail = norm.Substring(prefixes[i].Length);
                    // Разрешаем ровно 1 сегмент (<exeName>), без вложенных путей
                    if (tail.IndexOf('\\') < 0 && tail.Length > 0)
                    {
                        subKeyPath = norm.Substring(5); // strip "HKLM\"
                        return true;
                    }
                }
            }
            return false;
        }

        public static bool IsAllowedBrowserPolicyKey(string fullKeyPath, out RegistryHive hive, out string subKeyPath)
        {
            hive = RegistryHive.LocalMachine;
            subKeyPath = "";
            if (string.IsNullOrEmpty(fullKeyPath)) return false;

            string norm = fullKeyPath.Trim().Replace('/', '\\').TrimEnd('\\');
            if (norm.IndexOf("..", StringComparison.Ordinal) >= 0) return false;

            bool isHklm = norm.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase);
            bool isHkcu = norm.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase);
            if (!isHklm && !isHkcu) return false;

            string rel = norm.Substring(5);
            for (int i = 0; i < AllowedBrowserPolicySubKeys.Length; i++)
            {
                if (string.Equals(rel, AllowedBrowserPolicySubKeys[i], StringComparison.OrdinalIgnoreCase))
                {
                    hive = isHklm ? RegistryHive.LocalMachine : RegistryHive.CurrentUser;
                    subKeyPath = AllowedBrowserPolicySubKeys[i];
                    return true;
                }
            }
            return false;
        }

        public static bool IsSuspiciousCommandLine(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return false;
            string lower = cmd.ToLowerInvariant();
            if (lower.Contains("\\temp\\") || lower.Contains("%temp%")) return true;
            if (lower.Contains("\\users\\public\\")) return true;
            if (lower.Contains("powershell") || lower.Contains("pwsh"))
            {
                if (lower.Contains("-enc") || lower.Contains("-encodedcommand") ||
                    lower.Contains("hidden") || lower.Contains("-w h") ||
                    lower.Contains("downloadstring") || lower.Contains("downloadfile") ||
                    lower.Contains("iex") || lower.Contains("invoke-expression") ||
                    lower.Contains("irm ") || lower.Contains("iwr ") ||
                    (lower.Contains("-nop") && lower.Contains("http")))
                {
                    return true;
                }
            }
            if (lower.Contains("mshta") ||
                lower.Contains("regsvr32 /s /u") ||
                lower.Contains("regsvr32 /u /s") ||
                lower.Contains("certutil -urlcache") ||
                lower.Contains("bitsadmin /transfer"))
            {
                return true;
            }
            if (lower.Contains("rundll32") &&
                (lower.Contains("javascript:") || lower.Contains("\\appdata\\") || lower.Contains("\\programdata\\") || lower.Contains("http")))
            {
                return true;
            }
            if ((lower.Contains("wscript") || lower.Contains("cscript")) &&
                (lower.Contains("\\appdata\\") || lower.Contains("\\programdata\\") || lower.Contains(".vbs") || lower.Contains(".js")))
            {
                return true;
            }
            if (lower.Contains("msiexec") && lower.Contains("/q") && lower.Contains("http"))
            {
                return true;
            }
            return false;
        }

        public static string ResolveShortcutCommandLine(string lnkPath)
        {
            if (string.IsNullOrEmpty(lnkPath) || !File.Exists(lnkPath))
            {
                return "";
            }
            object shell = null;
            object shortcut = null;
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return "";
                shell = Activator.CreateInstance(shellType);
                shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                if (shortcut == null) return "";

                Type scType = shortcut.GetType();
                string target = scType.InvokeMember("TargetPath", BindingFlags.GetProperty, null, shortcut, null) as string;
                string args = scType.InvokeMember("Arguments", BindingFlags.GetProperty, null, shortcut, null) as string;
                target = (target ?? "").Trim();
                args = (args ?? "").Trim();
                if (string.IsNullOrEmpty(target)) return args;
                return string.IsNullOrEmpty(args) ? target : (target + " " + args);
            }
            catch
            {
                return "";
            }
            finally
            {
                if (shortcut != null) { try { Marshal.FinalReleaseComObject(shortcut); } catch { } }
                if (shell != null) { try { Marshal.FinalReleaseComObject(shell); } catch { } }
            }
        }

        // =========================================================================
        // Persistence Inspections
        // =========================================================================

        private static void InspectWmiSubscriptions(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                ManagementScope scope = new ManagementScope(@"\\.\root\subscription");
                scope.Connect();

                Dictionary<string, string> filtersByName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                using (ManagementObjectSearcher sFilters = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Name, Query FROM __EventFilter")))
                using (ManagementObjectCollection cFilters = sFilters.Get())
                {
                    foreach (ManagementBaseObject obj in cFilters)
                    {
                        try
                        {
                            string name = Convert.ToString(obj["Name"] ?? "", CultureInfo.InvariantCulture);
                            string query = Convert.ToString(obj["Query"] ?? "", CultureInfo.InvariantCulture);
                            if (!string.IsNullOrEmpty(name))
                            {
                                filtersByName[name] = query;
                            }
                        }
                        finally
                        {
                            obj.Dispose();
                        }
                    }
                }

                // 1. CommandLineEventConsumer
                InspectWmiConsumerClass(scope, "CommandLineEventConsumer", filtersByName, report, ct);
                // 2. ActiveScriptEventConsumer
                InspectWmiConsumerClass(scope, "ActiveScriptEventConsumer", filtersByName, report, ct);
            }
            catch
            {
                // Без прав Админа доступ к root\subscription может быть ограничен — не падаем
            }
        }

        private static void InspectWmiConsumerClass(
            ManagementScope scope,
            string consumerClass,
            Dictionary<string, string> filtersByName,
            SecurityReport report,
            CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM " + consumerClass)))
                using (ManagementObjectCollection items = searcher.Get())
                {
                    foreach (ManagementBaseObject obj in items)
                    {
                        try
                        {
                            if (ct.IsCancellationRequested) break;
                            string name = Convert.ToString(obj["Name"] ?? "", CultureInfo.InvariantCulture).Trim();
                            if (string.IsNullOrEmpty(name)) continue;

                            string detail = "";
                            string payload = "";
                            bool highRisk = string.Equals(consumerClass, "ActiveScriptEventConsumer", StringComparison.OrdinalIgnoreCase);

                            if (string.Equals(consumerClass, "CommandLineEventConsumer", StringComparison.OrdinalIgnoreCase))
                            {
                                string exePath = Convert.ToString(obj["ExecutablePath"] ?? "", CultureInfo.InvariantCulture).Trim();
                                string cmdTpl = Convert.ToString(obj["CommandLineTemplate"] ?? "", CultureInfo.InvariantCulture).Trim();
                                detail = string.IsNullOrEmpty(cmdTpl) ? exePath : cmdTpl;
                                payload = ResolveExistingPayloadPath(!string.IsNullOrEmpty(exePath) ? exePath : ExtractExecutablePath(cmdTpl));
                                if (IsSuspiciousCommandLine(detail) || string.IsNullOrEmpty(payload))
                                {
                                    highRisk = true;
                                }
                                else
                                {
                                    string pub;
                                    if (!NativeWin32.HasValidAuthenticodeSignature(payload, out pub))
                                    {
                                        highRisk = true;
                                    }
                                }
                            }
                            else
                            {
                                string engine = Convert.ToString(obj["ScriptingEngine"] ?? "", CultureInfo.InvariantCulture).Trim();
                                string scriptFile = Convert.ToString(obj["ScriptFileName"] ?? "", CultureInfo.InvariantCulture).Trim();
                                string scriptText = Convert.ToString(obj["ScriptText"] ?? "", CultureInfo.InvariantCulture).Trim();
                                payload = ResolveExistingPayloadPath(scriptFile);
                                detail = string.Format("[{0}] {1}", engine, !string.IsNullOrEmpty(scriptFile) ? scriptFile : TrimText(scriptText, 140));
                            }

                            SecurityFinding f = new SecurityFinding();
                            f.Severity = highRisk ? "ALERT" : "WARN";
                            f.Category = "WMI-подписки";
                            f.Title = string.Format("Постоянная WMI-подписка ({0}): {1}", consumerClass, name);
                            f.Detail = detail;
                            f.Path = payload;
                            f.PayloadFilePath = payload;
                            f.RemediationKind = SecurityRemediationKind.RemoveWmiSubscription;
                            f.RemediationTarget = consumerClass;
                            f.RemediationSubTarget = name;
                            f.RemediationLabel = "Удалить WMI-подписку";
                            f.RequiresAdmin = true;
                            lock (report.SyncRoot)
                            {
                                report.Findings.Add(f);
                            }
                        }
                        finally
                        {
                            obj.Dispose();
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectIfeoAndSilentExit(SecurityReport report, CancellationToken ct)
        {
            RegistryView[] views = new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 };
            for (int v = 0; v < views.Length; v++)
            {
                if (ct.IsCancellationRequested) return;
                bool is32 = (views[v] == RegistryView.Registry32);
                string ifeoPrefix = is32
                    ? @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\"
                    : @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\";
                string silentPrefix = is32
                    ? @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\"
                    : @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\";

                // 1. IFEO\*\Debugger
                try
                {
                    using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, views[v]))
                    using (RegistryKey ifeoRoot = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", false))
                    {
                        if (ifeoRoot != null)
                        {
                            string[] exeNames = ifeoRoot.GetSubKeyNames();
                            for (int i = 0; i < exeNames.Length; i++)
                            {
                                if (ct.IsCancellationRequested) return;
                                string exeName = exeNames[i];
                                try
                                {
                                    using (RegistryKey sub = ifeoRoot.OpenSubKey(exeName, false))
                                    {
                                        if (sub == null) continue;
                                        string debugger = Convert.ToString(sub.GetValue("Debugger") ?? "", CultureInfo.InvariantCulture).Trim();
                                        if (string.IsNullOrEmpty(debugger)) continue;

                                        string dbgExe = ResolveExistingPayloadPath(ExtractExecutablePath(debugger));
                                        string publisher = "";
                                        bool signedByMs = !string.IsNullOrEmpty(dbgExe) &&
                                            NativeWin32.HasValidAuthenticodeSignature(dbgExe, out publisher) &&
                                            publisher.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;

                                        bool isLegitProcexp = string.Equals(exeName, "taskmgr.exe", StringComparison.OrdinalIgnoreCase) &&
                                            signedByMs &&
                                            dbgExe.IndexOf("procexp", StringComparison.OrdinalIgnoreCase) >= 0;

                                        bool isHighValue = HighValueIfeoTargets.Contains(exeName);
                                        string severity = isLegitProcexp ? "INFO" : ((isHighValue && !signedByMs) || IsSuspiciousCommandLine(debugger) ? "ALERT" : "WARN");

                                        SecurityFinding f = new SecurityFinding();
                                        f.Severity = severity;
                                        f.Category = "IFEO / Подмена запуска";
                                        f.Title = string.Format("IFEO Debugger для {0}{1}", exeName, is32 ? " (WOW64)" : "");
                                        f.Detail = debugger;
                                        f.Path = dbgExe;
                                        f.PayloadFilePath = signedByMs ? "" : dbgExe;
                                        f.RemediationKind = SecurityRemediationKind.RemoveIfeoHijack;
                                        f.RemediationTarget = ifeoPrefix + exeName;
                                        f.RemediationSubTarget = "Debugger";
                                        f.RemediationLabel = "Удалить подмену IFEO Debugger";
                                        f.RequiresAdmin = true;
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

                // 2. SilentProcessExit\*\MonitorProcess
                try
                {
                    using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, views[v]))
                    using (RegistryKey silentRoot = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit", false))
                    {
                        if (silentRoot != null)
                        {
                            string[] exeNames = silentRoot.GetSubKeyNames();
                            for (int i = 0; i < exeNames.Length; i++)
                            {
                                if (ct.IsCancellationRequested) return;
                                string exeName = exeNames[i];
                                try
                                {
                                    using (RegistryKey sub = silentRoot.OpenSubKey(exeName, false))
                                    {
                                        if (sub == null) continue;
                                        string monitorProc = Convert.ToString(sub.GetValue("MonitorProcess") ?? "", CultureInfo.InvariantCulture).Trim();
                                        if (string.IsNullOrEmpty(monitorProc)) continue;

                                        string payload = ResolveExistingPayloadPath(ExtractExecutablePath(monitorProc));
                                        string pub;
                                        bool signed = !string.IsNullOrEmpty(payload) && NativeWin32.HasValidAuthenticodeSignature(payload, out pub);

                                        SecurityFinding f = new SecurityFinding();
                                        f.Severity = (!signed || IsSuspiciousCommandLine(monitorProc)) ? "ALERT" : "WARN";
                                        f.Category = "IFEO / Подмена запуска";
                                        f.Title = string.Format("SilentProcessExit MonitorProcess для {0}", exeName);
                                        f.Detail = monitorProc;
                                        f.Path = payload;
                                        f.PayloadFilePath = signed ? "" : payload;
                                        f.RemediationKind = SecurityRemediationKind.RemoveIfeoHijack;
                                        f.RemediationTarget = silentPrefix + exeName;
                                        f.RemediationSubTarget = "MonitorProcess";
                                        f.RemediationLabel = "Удалить MonitorProcess (SilentProcessExit)";
                                        f.RequiresAdmin = true;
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
        }

        private static void InspectWinlogonAndAppInit(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;

            // 1. HKLM Winlogon
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", false))
                {
                    if (key != null)
                    {
                        string shell = Convert.ToString(key.GetValue("Shell") ?? "", CultureInfo.InvariantCulture);
                        string userinit = Convert.ToString(key.GetValue("Userinit") ?? "", CultureInfo.InvariantCulture);
                        string shellIssue;
                        string userinitIssue;
                        AnalyzeWinlogonValues(shell, userinit, out shellIssue, out userinitIssue);

                        if (!string.IsNullOrEmpty(shellIssue))
                        {
                            SecurityFinding f = new SecurityFinding();
                            f.Severity = "ALERT";
                            f.Category = "Winlogon / AppInit";
                            f.Title = "Изменён HKLM\\Winlogon\\Shell";
                            f.Detail = shellIssue;
                            f.RemediationKind = SecurityRemediationKind.RestoreWinlogonValue;
                            f.RemediationTarget = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
                            f.RemediationSubTarget = "Shell";
                            f.RemediationLabel = "Восстановить эталон Winlogon\\Shell";
                            f.RequiresAdmin = true;
                            lock (report.SyncRoot) { report.Findings.Add(f); }
                        }

                        if (!string.IsNullOrEmpty(userinitIssue))
                        {
                            SecurityFinding f = new SecurityFinding();
                            f.Severity = "ALERT";
                            f.Category = "Winlogon / AppInit";
                            f.Title = "Изменён HKLM\\Winlogon\\Userinit";
                            f.Detail = userinitIssue;
                            f.RemediationKind = SecurityRemediationKind.RestoreWinlogonValue;
                            f.RemediationTarget = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
                            f.RemediationSubTarget = "Userinit";
                            f.RemediationLabel = "Восстановить эталон Winlogon\\Userinit";
                            f.RequiresAdmin = true;
                            lock (report.SyncRoot) { report.Findings.Add(f); }
                        }
                    }
                }
            }
            catch
            {
            }

            // 2. HKCU Winlogon (в норме Shell/Userinit здесь отсутствуют)
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", false))
                {
                    if (key != null)
                    {
                        string[] watchVals = new string[] { "Shell", "Userinit" };
                        for (int i = 0; i < watchVals.Length; i++)
                        {
                            string v = Convert.ToString(key.GetValue(watchVals[i]) ?? "", CultureInfo.InvariantCulture).Trim();
                            if (!string.IsNullOrEmpty(v))
                            {
                                SecurityFinding f = new SecurityFinding();
                                f.Severity = "ALERT";
                                f.Category = "Winlogon / AppInit";
                                f.Title = "Подмена HKCU\\Winlogon\\" + watchVals[i];
                                f.Detail = v;
                                f.PayloadFilePath = ResolveExistingPayloadPath(ExtractExecutablePath(v));
                                f.Path = f.PayloadFilePath;
                                f.RemediationKind = SecurityRemediationKind.RestoreWinlogonValue;
                                f.RemediationTarget = @"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
                                f.RemediationSubTarget = watchVals[i];
                                f.RemediationLabel = "Удалить перехват HKCU\\Winlogon";
                                f.RequiresAdmin = false;
                                lock (report.SyncRoot) { report.Findings.Add(f); }
                            }
                        }
                    }
                }
            }
            catch
            {
            }

            // 3. AppInit_DLLs (x64 & x32)
            RegistryView[] views = new RegistryView[] { RegistryView.Registry64, RegistryView.Registry32 };
            for (int v = 0; v < views.Length; v++)
            {
                if (ct.IsCancellationRequested) return;
                bool is32 = (views[v] == RegistryView.Registry32);
                try
                {
                    using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, views[v]))
                    using (RegistryKey winKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", false))
                    {
                        if (winKey == null) continue;
                        string dlls = Convert.ToString(winKey.GetValue("AppInit_DLLs") ?? "", CultureInfo.InvariantCulture).Trim();
                        int loadFlag = 0;
                        object loadObj = winKey.GetValue("LoadAppInit_DLLs");
                        if (loadObj != null)
                        {
                            try { loadFlag = Convert.ToInt32(loadObj, CultureInfo.InvariantCulture); } catch { }
                        }

                        if (!string.IsNullOrEmpty(dlls))
                        {
                            SecurityFinding f = new SecurityFinding();
                            f.Severity = loadFlag != 0 ? "ALERT" : "WARN";
                            f.Category = "Winlogon / AppInit";
                            f.Title = string.Format("Обнаружена запись AppInit_DLLs{0} (Load={1})", is32 ? " (WOW64)" : "", loadFlag);
                            f.Detail = dlls;
                            f.RemediationKind = SecurityRemediationKind.ClearAppInitDlls;
                            f.RemediationTarget = is32 ? "WOW64" : "NATIVE";
                            f.RemediationSubTarget = "AppInit_DLLs";
                            f.RemediationLabel = "Очистить AppInit_DLLs и отключить загрузку";
                            f.RequiresAdmin = true;
                            lock (report.SyncRoot) { report.Findings.Add(f); }
                        }
                    }
                }
                catch
                {
                }
            }
        }

        private static void InspectSuspiciousServices(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                using (RegistryKey servicesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", false))
                {
                    if (servicesKey == null) return;
                    string[] names = servicesKey.GetSubKeyNames();
                    for (int i = 0; i < names.Length; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        string svcName = names[i];
                        if (IsCriticalWindowsService(svcName)) continue;

                        try
                        {
                            using (RegistryKey sk = servicesKey.OpenSubKey(svcName, false))
                            {
                                if (sk == null) continue;
                                int typeVal = 0;
                                int startVal = 4;
                                object typeObj = sk.GetValue("Type");
                                object startObj = sk.GetValue("Start");
                                if (typeObj != null) try { typeVal = Convert.ToInt32(typeObj, CultureInfo.InvariantCulture); } catch { }
                                if (startObj != null) try { startVal = Convert.ToInt32(startObj, CultureInfo.InvariantCulture); } catch { }

                                // Только Win32-службы (0x10 / 0x20), ядерные драйверы (1/2) не трогаем; отключённые (4) пропускаем
                                if ((typeVal & 0x30) == 0 || startVal == 4)
                                {
                                    continue;
                                }

                                string rawImg = Convert.ToString(sk.GetValue("ImagePath") ?? "", CultureInfo.InvariantCulture).Trim();
                                if (string.IsNullOrEmpty(rawImg)) continue;

                                string expandedImg = Environment.ExpandEnvironmentVariables(rawImg);
                                string targetPath = ExtractExecutablePath(expandedImg);
                                string serviceDll = "";

                                if (expandedImg.IndexOf("svchost.exe", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    try
                                    {
                                        using (RegistryKey pk = sk.OpenSubKey("Parameters", false))
                                        {
                                            if (pk != null)
                                            {
                                                string rawDll = Convert.ToString(pk.GetValue("ServiceDll") ?? "", CultureInfo.InvariantCulture).Trim();
                                                if (!string.IsNullOrEmpty(rawDll))
                                                {
                                                    serviceDll = Environment.ExpandEnvironmentVariables(rawDll);
                                                }
                                            }
                                        }
                                    }
                                    catch
                                    {
                                    }
                                }

                                string inspectBinary = !string.IsNullOrEmpty(serviceDll) ? serviceDll : targetPath;
                                bool suspiciousCmd = IsSuspiciousCommandLine(expandedImg);
                                bool inRiskyDir = IsRiskyBinaryLocation(inspectBinary);

                                if (!suspiciousCmd && !inRiskyDir)
                                {
                                    continue;
                                }

                                string existingPayload = ResolveExistingPayloadPath(inspectBinary);
                                string publisher = "";
                                bool signed = !string.IsNullOrEmpty(existingPayload) &&
                                    NativeWin32.HasValidAuthenticodeSignature(existingPayload, out publisher);

                                // Подписанные службы в ProgramData не считаем угрозой (если команда не LOLBin)
                                if (signed && !suspiciousCmd)
                                {
                                    continue;
                                }

                                bool isTempOrPublic = inspectBinary.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    inspectBinary.IndexOf("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                    inspectBinary.IndexOf("\\AppData\\", StringComparison.OrdinalIgnoreCase) >= 0;

                                SecurityFinding f = new SecurityFinding();
                                f.Severity = (suspiciousCmd || isTempOrPublic) ? "ALERT" : "WARN";
                                f.Category = "Службы Windows";
                                f.Title = "Подозрительная служба: " + svcName;
                                f.Detail = !string.IsNullOrEmpty(serviceDll) ? ("ServiceDll: " + serviceDll) : expandedImg;
                                f.Path = existingPayload;
                                f.PayloadFilePath = signed ? "" : existingPayload;
                                f.RemediationKind = SecurityRemediationKind.DisableSuspiciousService;
                                f.RemediationTarget = svcName;
                                f.RemediationSubTarget = startVal.ToString(CultureInfo.InvariantCulture);
                                f.RemediationLabel = "Остановить и отключить службу";
                                f.RequiresAdmin = true;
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

        private static void InspectBrowserPoliciesAndProxy(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;

            // 1. Принудительные расширения браузеров (ExtensionInstallForcelist)
            RegistryKey[] hives = new RegistryKey[] { Registry.LocalMachine, Registry.CurrentUser };
            string[] hiveNames = new string[] { "HKLM", "HKCU" };

            for (int h = 0; h < hives.Length; h++)
            {
                for (int k = 0; k < AllowedBrowserPolicySubKeys.Length; k++)
                {
                    if (ct.IsCancellationRequested) return;
                    string subKey = AllowedBrowserPolicySubKeys[k];
                    try
                    {
                        using (RegistryKey key = hives[h].OpenSubKey(subKey, false))
                        {
                            if (key == null) continue;
                            string[] valNames = key.GetValueNames();
                            for (int v = 0; v < valNames.Length; v++)
                            {
                                string vName = valNames[v];
                                string vData = Convert.ToString(key.GetValue(vName) ?? "", CultureInfo.InvariantCulture).Trim();
                                if (string.IsNullOrEmpty(vData)) continue;

                                SecurityFinding f = new SecurityFinding();
                                f.Severity = "WARN";
                                f.Category = "Политики браузеров";
                                f.Title = string.Format("Принудительное расширение [{0}]: {1}", hiveNames[h], TrimText(vData, 64));
                                f.Detail = hiveNames[h] + "\\" + subKey + " -> " + vName + " = " + vData;
                                f.RemediationKind = SecurityRemediationKind.RemoveBrowserForceExtension;
                                f.RemediationTarget = hiveNames[h] + "\\" + subKey;
                                f.RemediationSubTarget = vName;
                                f.RemediationLabel = "Удалить принудительную политику расширения";
                                f.RequiresAdmin = (h == 0);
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

            // 2. WinINET системный прокси (ProxyEnable / AutoConfigURL)
            try
            {
                using (RegistryKey inet = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false))
                {
                    if (inet != null)
                    {
                        int proxyEnable = 0;
                        object peObj = inet.GetValue("ProxyEnable");
                        if (peObj != null) try { proxyEnable = Convert.ToInt32(peObj, CultureInfo.InvariantCulture); } catch { }
                        string proxyServer = Convert.ToString(inet.GetValue("ProxyServer") ?? "", CultureInfo.InvariantCulture).Trim();
                        string autoConfig = Convert.ToString(inet.GetValue("AutoConfigURL") ?? "", CultureInfo.InvariantCulture).Trim();

                        if (proxyEnable != 0 && !string.IsNullOrEmpty(proxyServer))
                        {
                            SecurityFinding f = new SecurityFinding();
                            f.Severity = "WARN";
                            f.Category = "Сеть / Прокси";
                            f.Title = "Включён системный прокси Windows: " + proxyServer;
                            f.Detail = "Если VPN/прокси не используется осознанно, это может быть перехват трафика Adware.";
                            f.RemediationKind = SecurityRemediationKind.DisableSystemProxy;
                            f.RemediationTarget = "ProxyServer";
                            f.RemediationSubTarget = proxyServer;
                            f.RemediationLabel = "Отключить системный прокси";
                            f.RequiresAdmin = false;
                            lock (report.SyncRoot) { report.Findings.Add(f); }
                        }

                        if (!string.IsNullOrEmpty(autoConfig))
                        {
                            bool localPac = autoConfig.StartsWith("file:", StringComparison.OrdinalIgnoreCase);
                            SecurityFinding f = new SecurityFinding();
                            f.Severity = localPac ? "ALERT" : "WARN";
                            f.Category = "Сеть / Прокси";
                            f.Title = "Задан сценарий автонастройки прокси (AutoConfigURL)";
                            f.Detail = autoConfig;
                            f.RemediationKind = SecurityRemediationKind.DisableSystemProxy;
                            f.RemediationTarget = "AutoConfigURL";
                            f.RemediationSubTarget = autoConfig;
                            f.RemediationLabel = "Очистить AutoConfigURL";
                            f.RequiresAdmin = false;
                            lock (report.SyncRoot) { report.Findings.Add(f); }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static void InspectPublicDropZone(SecurityReport report, CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            string publicDir = Environment.GetEnvironmentVariable("PUBLIC");
            if (string.IsNullOrEmpty(publicDir) || !Directory.Exists(publicDir))
            {
                return;
            }

            HashSet<string> riskyExts = new HashSet<string>(new string[]
            {
                ".exe", ".dll", ".vbs", ".js", ".ps1", ".bat", ".cmd", ".hta", ".scr"
            }, StringComparer.OrdinalIgnoreCase);

            Queue<Tuple<string, int>> queue = new Queue<Tuple<string, int>>();
            queue.Enqueue(Tuple.Create(publicDir, 0));
            int inspected = 0;

            while (queue.Count > 0 && inspected < 500 && !ct.IsCancellationRequested)
            {
                Tuple<string, int> cur = queue.Dequeue();
                string dir = cur.Item1;
                int depth = cur.Item2;

                int err;
                List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(dir, "*", out err);
                for (int i = 0; i < entries.Count && inspected < 500; i++)
                {
                    if (ct.IsCancellationRequested) return;
                    Win32FindEntry e = entries[i];
                    if (e.IsReparsePoint || e.IsCloudPlaceholder) continue;
                    inspected++;

                    string full = Path.Combine(dir, e.Name);
                    if (e.IsDirectory)
                    {
                        if (depth < 2 &&
                            !string.Equals(e.Name, "Desktop", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(e.Name, "Documents", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(e.Name, "Downloads", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(e.Name, "Pictures", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(e.Name, "Music", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(e.Name, "Videos", StringComparison.OrdinalIgnoreCase))
                        {
                            queue.Enqueue(Tuple.Create(full, depth + 1));
                        }
                        continue;
                    }

                    string ext = Path.GetExtension(e.Name);
                    if (string.IsNullOrEmpty(ext) || !riskyExts.Contains(ext))
                    {
                        continue;
                    }

                    bool isHiddenOrSys = (e.Attributes & (NativeWin32.FILE_ATTRIBUTE_HIDDEN | NativeWin32.FILE_ATTRIBUTE_SYSTEM)) != 0;
                    string pub;
                    bool signed = NativeWin32.HasValidAuthenticodeSignature(full, out pub);
                    if (signed && !isHiddenOrSys)
                    {
                        continue;
                    }

                    SecurityFinding f = new SecurityFinding();
                    f.Severity = isHiddenOrSys ? "ALERT" : "WARN";
                    f.Category = "Подозрительные файлы";
                    f.Title = string.Format("{0}файл в Users\\Public: {1}", isHiddenOrSys ? "Скрытый " : "Неподписанный ", e.Name);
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

        // =========================================================================
        // New Remediations (Safe, Whitelisted, Backed Up)
        // =========================================================================

        internal static SecurityRemediationItemResult ApplySingleRemediationForQuarantine(SecurityFinding finding, CancellationToken ct)
        {
            return ApplySingleRemediation(finding, ct);
        }

        private static void RemediateWmiSubscription(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string consumerClass = (finding.RemediationTarget ?? "").Trim();
            string consumerName = (finding.RemediationSubTarget ?? "").Trim();

            if ((!string.Equals(consumerClass, "CommandLineEventConsumer", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(consumerClass, "ActiveScriptEventConsumer", StringComparison.OrdinalIgnoreCase)) ||
                string.IsNullOrEmpty(consumerName))
            {
                res.Success = false;
                res.Message = "Некорректные параметры WMI-подписки.";
                return;
            }

            try
            {
                ManagementScope scope = new ManagementScope(@"\\.\root\subscription");
                scope.Connect();

                StringBuilder backupLog = new StringBuilder();
                backupLog.AppendLine("# DiskTriage WMI Subscription Backup");
                backupLog.AppendLine("# Created: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
                backupLog.AppendLine("ConsumerClass=" + consumerClass);
                backupLog.AppendLine("ConsumerName=" + consumerName);

                List<string> candidateFilters = new List<string>();
                int deletedBindings = 0;

                // 1. Сначала удаляем __FilterToConsumerBinding, ссылающиеся на этого Consumer
                using (ManagementObjectSearcher sBind = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding")))
                using (ManagementObjectCollection cBind = sBind.Get())
                {
                    foreach (ManagementObject bind in cBind)
                    {
                        try
                        {
                            string consRef = Convert.ToString(bind["Consumer"] ?? "", CultureInfo.InvariantCulture);
                            string filtRef = Convert.ToString(bind["Filter"] ?? "", CultureInfo.InvariantCulture);
                            if (MatchesWmiRef(consRef, consumerClass, consumerName))
                            {
                                backupLog.AppendLine("Binding.Filter=" + filtRef);
                                backupLog.AppendLine("Binding.Consumer=" + consRef);
                                if (!string.IsNullOrEmpty(filtRef))
                                {
                                    candidateFilters.Add(filtRef);
                                }
                                bind.Delete();
                                deletedBindings++;
                            }
                        }
                        finally
                        {
                            bind.Dispose();
                        }
                    }
                }

                // 2. Удаляем сам Consumer
                bool deletedConsumer = false;
                string wqlName = EscapeWqlLiteral(consumerName);
                using (ManagementObjectSearcher sCons = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM " + consumerClass + " WHERE Name='" + wqlName + "'")))
                using (ManagementObjectCollection cCons = sCons.Get())
                {
                    foreach (ManagementObject cons in cCons)
                    {
                        try
                        {
                            backupLog.AppendLine("Consumer.Path=" + cons.Path.RelativePath);
                            cons.Delete();
                            deletedConsumer = true;
                        }
                        finally
                        {
                            cons.Dispose();
                        }
                    }
                }

                // 3. Удаляем неиспользуемые __EventFilter, которые были привязаны к этому Consumer
                HashSet<string> stillUsedFilters = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                using (ManagementObjectSearcher sRem = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Filter FROM __FilterToConsumerBinding")))
                using (ManagementObjectCollection cRem = sRem.Get())
                {
                    foreach (ManagementBaseObject b in cRem)
                    {
                        try
                        {
                            string fr = Convert.ToString(b["Filter"] ?? "", CultureInfo.InvariantCulture);
                            if (!string.IsNullOrEmpty(fr)) stillUsedFilters.Add(fr);
                        }
                        finally
                        {
                            b.Dispose();
                        }
                    }
                }

                int deletedFilters = 0;
                for (int i = 0; i < candidateFilters.Count; i++)
                {
                    string fRef = candidateFilters[i];
                    if (stillUsedFilters.Contains(fRef)) continue;
                    try
                    {
                        using (ManagementObject fObj = new ManagementObject(scope, new ManagementPath(fRef), null))
                        {
                            fObj.Get();
                            backupLog.AppendLine("Filter.Query=" + Convert.ToString(fObj["Query"] ?? "", CultureInfo.InvariantCulture));
                            fObj.Delete();
                            deletedFilters++;
                        }
                    }
                    catch
                    {
                    }
                }

                SaveTextBackup("wmi-subscription", backupLog.ToString());

                if (deletedConsumer || deletedBindings > 0)
                {
                    res.Success = true;
                    res.Message = string.Format("WMI-подписка удалена (Binding: {0}, Consumer: {1}, Filter: {2}; бэкап сохранён).",
                        deletedBindings, deletedConsumer ? 1 : 0, deletedFilters);
                }
                else
                {
                    res.Success = false;
                    res.Message = "Указанная WMI-подписка уже отсутствует.";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления WMI-подписки (проверьте права Администратора): " + ex.Message;
            }
        }

        private static void RemediateIfeoHijack(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string subKeyPath;
            if (!IsAllowedIfeoKey(finding.RemediationTarget, out subKeyPath))
            {
                res.Success = false;
                res.Message = "Заблокировано: ветка реестра не входит в белый список IFEO / SilentProcessExit.";
                return;
            }

            string valName = (finding.RemediationSubTarget ?? "").Trim();
            if (!string.Equals(valName, "Debugger", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(valName, "MonitorProcess", StringComparison.OrdinalIgnoreCase))
            {
                res.Success = false;
                res.Message = "Заблокировано: разрешено удалять только Debugger или MonitorProcess.";
                return;
            }

            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(subKeyPath, true))
                {
                    if (key == null)
                    {
                        res.Success = false;
                        res.Message = "Ключ реестра уже отсутствует.";
                        return;
                    }
                    object oldVal = key.GetValue(valName);
                    if (oldVal == null)
                    {
                        res.Success = false;
                        res.Message = "Параметр уже отсутствует.";
                        return;
                    }

                    SaveTextBackup("ifeo-remediation",
                        string.Format("# IFEO Backup\r\nKey=HKLM\\{0}\r\n{1}={2}\r\n", subKeyPath, valName, oldVal));
                    key.DeleteValue(valName, false);
                    res.Success = true;
                    res.Message = string.Format("Параметр {0} удалён (бэкап сохранён в backups\\).", valName);
                }
            }
            catch (UnauthorizedAccessException)
            {
                res.Success = false;
                res.Message = "Нет прав записи в HKLM (требуются права Администратора).";
            }
            catch (SecurityException)
            {
                res.Success = false;
                res.Message = "Доступ запрещён (требуются права Администратора).";
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления IFEO: " + ex.Message;
            }
        }

        private static void RemediateWinlogonValue(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string target = (finding.RemediationTarget ?? "").Trim();
            string valName = (finding.RemediationSubTarget ?? "").Trim();

            bool isHklm = string.Equals(target, @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", StringComparison.OrdinalIgnoreCase);
            bool isHkcu = string.Equals(target, @"HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", StringComparison.OrdinalIgnoreCase);
            if ((!isHklm && !isHkcu) ||
                (!string.Equals(valName, "Shell", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(valName, "Userinit", StringComparison.OrdinalIgnoreCase)))
            {
                res.Success = false;
                res.Message = "Заблокировано: некорректный параметр Winlogon.";
                return;
            }

            try
            {
                RegistryKey root = isHklm ? Registry.LocalMachine : Registry.CurrentUser;
                using (RegistryKey key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", true))
                {
                    if (key == null)
                    {
                        res.Success = false;
                        res.Message = "Ветка Winlogon не найдена.";
                        return;
                    }

                    string oldVal = Convert.ToString(key.GetValue(valName) ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("winlogon-remediation",
                        string.Format("# Winlogon Backup\r\nKey={0}\r\n{1}={2}\r\n", target, valName, oldVal));

                    if (isHkcu)
                    {
                        key.DeleteValue(valName, false);
                        res.Success = true;
                        res.Message = "Перехват HKCU\\Winlogon\\" + valName + " удалён.";
                    }
                    else if (string.Equals(valName, "Shell", StringComparison.OrdinalIgnoreCase))
                    {
                        key.SetValue("Shell", "explorer.exe", RegistryValueKind.String);
                        res.Success = true;
                        res.Message = "Значение HKLM\\Winlogon\\Shell восстановлено на explorer.exe.";
                    }
                    else
                    {
                        string expected = Path.Combine(Environment.SystemDirectory, "userinit.exe") + ",";
                        key.SetValue("Userinit", expected, RegistryValueKind.String);
                        res.Success = true;
                        res.Message = "Значение HKLM\\Winlogon\\Userinit восстановлено на " + expected;
                    }
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка восстановления Winlogon (проверьте права Администратора): " + ex.Message;
            }
        }

        private static void RemediateAppInitDlls(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            RegistryView view = string.Equals(finding.RemediationTarget, "WOW64", StringComparison.OrdinalIgnoreCase)
                ? RegistryView.Registry32
                : RegistryView.Registry64;

            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (RegistryKey winKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", true))
                {
                    if (winKey == null)
                    {
                        res.Success = false;
                        res.Message = "Ветка Windows NT\\CurrentVersion\\Windows не найдена.";
                        return;
                    }

                    string oldDlls = Convert.ToString(winKey.GetValue("AppInit_DLLs") ?? "", CultureInfo.InvariantCulture);
                    string oldLoad = Convert.ToString(winKey.GetValue("LoadAppInit_DLLs") ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("appinit-remediation",
                        string.Format("# AppInit_DLLs Backup ({0})\r\nAppInit_DLLs={1}\r\nLoadAppInit_DLLs={2}\r\n",
                            finding.RemediationTarget, oldDlls, oldLoad));

                    winKey.SetValue("LoadAppInit_DLLs", 0, RegistryValueKind.DWord);
                    winKey.SetValue("AppInit_DLLs", "", RegistryValueKind.String);
                    res.Success = true;
                    res.Message = "AppInit_DLLs очищен, LoadAppInit_DLLs установлен в 0 (бэкап сохранён).";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка очистки AppInit_DLLs (проверьте права Администратора): " + ex.Message;
            }
        }

        private static void RemediateDisableService(SecurityFinding finding, SecurityRemediationItemResult res, CancellationToken ct)
        {
            string svcName = (finding.RemediationTarget ?? "").Trim();
            if (string.IsNullOrEmpty(svcName) || IsCriticalWindowsService(svcName))
            {
                res.Success = false;
                res.Message = "Заблокировано: системная служба Windows защищена от отключения.";
                return;
            }

            // Строгая валидация имени службы (защита от command injection в sc.exe)
            for (int i = 0; i < svcName.Length; i++)
            {
                char ch = svcName[i];
                bool ok = char.IsLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.' || ch == '$';
                if (!ok)
                {
                    res.Success = false;
                    res.Message = "Заблокировано: недопустимые символы в имени службы.";
                    return;
                }
            }

            SaveTextBackup("service-disable",
                string.Format("# Service Disable Backup\r\nService={0}\r\nPreviousStart={1}\r\n", svcName, finding.RemediationSubTarget));

            // 1. Сначала отключаем автозапуск (Start = disabled), чтобы триггер Service Recovery не перезапустил службу!
            string scOut;
            int code = SystemInspectors.RunProcessCapture("sc.exe", "config \"" + svcName + "\" start= disabled", 15000, ct, out scOut);
            if (code == -3 || ct.IsCancellationRequested)
            {
                res.Success = false;
                res.Message = "Отменено пользователем.";
                return;
            }
            if (code != 0)
            {
                res.Success = false;
                res.Message = string.Format("Не удалось отключить службу «{0}» (код {1}): {2}", svcName, code, TrimText(scOut, 150));
                return;
            }

            // 2. Только после перевода в disabled останавливаем службу через ServiceController
            try
            {
                using (ServiceController sc = new ServiceController(svcName))
                {
                    if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
                    {
                        sc.Stop();
                        try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(6)); } catch { }
                    }
                }
            }
            catch
            {
            }

            res.Success = true;
            res.Message = string.Format("Служба «{0}» отключена (start=disabled) и остановлена.", svcName);
        }

        private static void RemediateBrowserForceExtension(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            RegistryHive hive;
            string subKey;
            if (!IsAllowedBrowserPolicyKey(finding.RemediationTarget, out hive, out subKey))
            {
                res.Success = false;
                res.Message = "Заблокировано: ветка не входит в белый список политик браузеров.";
                return;
            }

            string valName = (finding.RemediationSubTarget ?? "").Trim();
            if (string.IsNullOrEmpty(valName))
            {
                res.Success = false;
                res.Message = "Не указано имя параметра политики расширения.";
                return;
            }

            try
            {
                using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default))
                using (RegistryKey key = baseKey.OpenSubKey(subKey, true))
                {
                    if (key == null || key.GetValue(valName) == null)
                    {
                        res.Success = false;
                        res.Message = "Запись политики уже отсутствует.";
                        return;
                    }

                    string oldVal = Convert.ToString(key.GetValue(valName) ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("browser-policy",
                        string.Format("# Browser Policy Backup\r\nKey={0}\r\n{1}={2}\r\n", finding.RemediationTarget, valName, oldVal));
                    key.DeleteValue(valName, false);
                    res.Success = true;
                    res.Message = "Принудительная политика расширения удалена (перезапустите браузер).";
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка удаления политики браузера: " + ex.Message;
            }
        }

        private static void RemediateDisableSystemProxy(SecurityFinding finding, SecurityRemediationItemResult res)
        {
            string mode = (finding.RemediationTarget ?? "").Trim();
            try
            {
                using (RegistryKey inet = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
                {
                    if (inet == null)
                    {
                        res.Success = false;
                        res.Message = "Ветка Internet Settings не найдена.";
                        return;
                    }

                    string oldProxy = Convert.ToString(inet.GetValue("ProxyServer") ?? "", CultureInfo.InvariantCulture);
                    string oldPac = Convert.ToString(inet.GetValue("AutoConfigURL") ?? "", CultureInfo.InvariantCulture);
                    SaveTextBackup("proxy-remediation",
                        string.Format("# WinINET Proxy Backup\r\nProxyServer={0}\r\nAutoConfigURL={1}\r\n", oldProxy, oldPac));

                    if (string.Equals(mode, "AutoConfigURL", StringComparison.OrdinalIgnoreCase))
                    {
                        inet.DeleteValue("AutoConfigURL", false);
                        res.Success = true;
                        res.Message = "Параметр AutoConfigURL очищен (бэкап сохранён).";
                    }
                    else
                    {
                        inet.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                        res.Success = true;
                        res.Message = "Системный прокси отключён (ProxyEnable = 0, бэкап сохранён).";
                    }
                }
            }
            catch (Exception ex)
            {
                res.Success = false;
                res.Message = "Ошибка отключения системного прокси: " + ex.Message;
            }
        }

        private static void RemediateQuarantineFile(SecurityFinding finding, SecurityRemediationItemResult res, CancellationToken ct)
        {
            SecurityRemediationItemResult qRes = QuarantineManager.NeutralizeThreat(finding, ct);
            res.Success = qRes.Success;
            res.Message = qRes.Message;
        }

        // =========================================================================
        // Internal Helpers
        // =========================================================================

        private static bool IsRiskyBinaryLocation(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return path.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\AppData\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\Users\\Public\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\Downloads\\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   path.IndexOf("\\ProgramData\\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string ResolveExistingPayloadPath(string rawPath)
        {
            if (string.IsNullOrEmpty(rawPath)) return "";
            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(rawPath.Trim().Trim('"'));
                if (File.Exists(expanded))
                {
                    return Path.GetFullPath(expanded);
                }
            }
            catch
            {
            }
            return "";
        }

        private static bool MatchesWmiRef(string refStr, string className, string name)
        {
            if (string.IsNullOrEmpty(refStr)) return false;
            return refStr.IndexOf(className, StringComparison.OrdinalIgnoreCase) >= 0 &&
                   refStr.IndexOf("\"" + name + "\"", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string EscapeWqlLiteral(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return s.Replace("\\", "\\\\").Replace("'", "\\'");
        }

        private static void SaveTextBackup(string prefix, string content)
        {
            try
            {
                string dir = FormatHelper.GetBackupsDirectory();
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                string fileName = string.Format("{0}-{1}-{2}.txt",
                    prefix,
                    DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture),
                    Guid.NewGuid().ToString("N").Substring(0, 4));
                File.WriteAllText(Path.Combine(dir, fileName), content ?? "", new UTF8Encoding(false));
            }
            catch
            {
            }
        }
    }
}
