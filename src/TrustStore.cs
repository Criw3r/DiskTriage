using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace DiskTriage
{
    public static class TrustStore
    {
        public static string DefaultPath
        {
            get
            {
                return FormatHelper.GetTrustedStorePath();
            }
        }

        public static bool IsTrustableKind(SecurityRemediationKind kind)
        {
            switch (kind)
            {
                case SecurityRemediationKind.RemoveDefenderExclusionPath:
                case SecurityRemediationKind.RemoveDefenderExclusionProcess:
                case SecurityRemediationKind.RemoveDefenderExclusionExtension:
                case SecurityRemediationKind.RemoveStartupRunValue:
                case SecurityRemediationKind.RecycleStartupShortcut:
                case SecurityRemediationKind.DisableScheduledTask:
                case SecurityRemediationKind.CommentHostsEntry:
                case SecurityRemediationKind.RemoveWmiSubscription:
                case SecurityRemediationKind.RemoveIfeoHijack:
                case SecurityRemediationKind.RestoreWinlogonValue:
                case SecurityRemediationKind.ClearAppInitDlls:
                case SecurityRemediationKind.DisableSuspiciousService:
                case SecurityRemediationKind.RemoveBrowserForceExtension:
                case SecurityRemediationKind.DisableSystemProxy:
                case SecurityRemediationKind.QuarantineFile:
                case SecurityRemediationKind.RemoveComHijack:
                case SecurityRemediationKind.DisablePowerShellProfile:
                case SecurityRemediationKind.RemoveActiveSetup:
                case SecurityRemediationKind.RemoveLogonScript:
                case SecurityRemediationKind.RestoreDefenseSetting:
                case SecurityRemediationKind.ResetDnsToDhcp:
                case SecurityRemediationKind.RemoveUserRootCert:
                case SecurityRemediationKind.DeleteAdsStream:
                case SecurityRemediationKind.ResetFileAclAndQuarantine:
                    return true;
                default:
                    return false;
            }
        }

        public static bool IsTrustable(SecurityFinding finding)
        {
            if (finding == null) return false;
            SecurityRemediationKind kind = GetEffectiveKind(finding);
            if (!IsTrustableKind(kind)) return false;
            string target = SanitizePart(finding.RemediationTarget);
            return !string.IsNullOrEmpty(target);
        }

        public static string BuildKey(SecurityFinding finding)
        {
            if (finding == null) return "";
            SecurityRemediationKind kind = GetEffectiveKind(finding);
            if (!IsTrustableKind(kind)) return "";

            string target = SanitizePart(finding.RemediationTarget);
            if (string.IsNullOrEmpty(target)) return "";

            string subTarget = SanitizePart(finding.RemediationSubTarget);
            if (!string.IsNullOrEmpty(subTarget))
            {
                return kind.ToString() + "|" + target + "|" + subTarget;
            }
            return kind.ToString() + "|" + target;
        }

        public static HashSet<string> Load()
        {
            return Load(DefaultPath);
        }

        public static HashSet<string> Load(string path)
        {
            HashSet<string> result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                return result;
            }

            try
            {
                string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = (lines[i] ?? "").Trim();
                    if (string.IsNullOrEmpty(line)) continue;
                    if (line.StartsWith("#", StringComparison.Ordinal) ||
                        line.StartsWith(";", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (line.StartsWith("[", StringComparison.Ordinal) &&
                        line.EndsWith("]", StringComparison.Ordinal))
                    {
                        continue;
                    }
                    if (line.IndexOf('|') > 0)
                    {
                        result.Add(line);
                    }
                }
            }
            catch
            {
            }

            return result;
        }

        public static void Save(IEnumerable<string> keys)
        {
            Save(DefaultPath, keys);
        }

        public static void Save(string path, IEnumerable<string> keys)
        {
            if (string.IsNullOrEmpty(path)) return;

            List<string> sorted = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (keys != null)
            {
                foreach (string raw in keys)
                {
                    string k = SanitizePart(raw);
                    if (!string.IsNullOrEmpty(k) && k.IndexOf('|') > 0 && seen.Add(k))
                    {
                        sorted.Add(k);
                    }
                }
            }
            sorted.Sort(StringComparer.OrdinalIgnoreCase);

            string dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            List<string> output = new List<string>();
            output.Add("# DiskTriage trusted security findings");
            output.Add("# Format: RemediationKind|Target[|SubTarget]");
            output.Add("[Trusted]");
            for (int i = 0; i < sorted.Count; i++)
            {
                output.Add(sorted[i]);
            }

            File.WriteAllLines(path, output.ToArray(), new UTF8Encoding(false));
        }

        public static bool IsTrusted(SecurityFinding finding)
        {
            return IsTrusted(finding, DefaultPath);
        }

        public static bool IsTrusted(SecurityFinding finding, string path)
        {
            string key = BuildKey(finding);
            if (string.IsNullOrEmpty(key)) return false;
            HashSet<string> trusted = Load(path);
            return trusted.Contains(key);
        }

        public static bool IsTrusted(SecurityFinding finding, HashSet<string> trustedKeys)
        {
            if (trustedKeys == null || trustedKeys.Count == 0) return false;
            string key = BuildKey(finding);
            if (string.IsNullOrEmpty(key)) return false;
            return trustedKeys.Contains(key);
        }

        public static bool AddTrusted(SecurityFinding finding)
        {
            return AddTrusted(finding, DefaultPath);
        }

        public static bool AddTrusted(SecurityFinding finding, string path)
        {
            string key = BuildKey(finding);
            if (string.IsNullOrEmpty(key)) return false;

            HashSet<string> trusted = Load(path);
            trusted.Add(key);
            Save(path, trusted);
            return true;
        }

        public static bool RemoveTrusted(SecurityFinding finding)
        {
            return RemoveTrusted(finding, DefaultPath);
        }

        public static bool RemoveTrusted(SecurityFinding finding, string path)
        {
            string key = BuildKey(finding);
            if (string.IsNullOrEmpty(key)) return false;

            HashSet<string> trusted = Load(path);
            bool removed = trusted.Remove(key);
            if (removed)
            {
                Save(path, trusted);
            }
            return removed;
        }

        public static void ApplyToFinding(SecurityFinding finding, HashSet<string> trustedKeys)
        {
            if (finding == null) return;

            if (string.IsNullOrEmpty(finding.OriginalSeverity))
            {
                finding.OriginalSeverity = finding.Severity;
            }
            if (finding.OriginalRemediationKind == SecurityRemediationKind.None &&
                finding.RemediationKind != SecurityRemediationKind.None)
            {
                finding.OriginalRemediationKind = finding.RemediationKind;
            }

            if (IsTrusted(finding, trustedKeys))
            {
                finding.IsTrusted = true;
                finding.Severity = "OK";
                finding.IsSelectedForFix = false;
            }
            else
            {
                if (finding.IsTrusted)
                {
                    finding.IsTrusted = false;
                    if (!string.IsNullOrEmpty(finding.OriginalSeverity))
                    {
                        finding.Severity = finding.OriginalSeverity;
                    }
                    if (finding.OriginalRemediationKind != SecurityRemediationKind.None)
                    {
                        finding.RemediationKind = finding.OriginalRemediationKind;
                    }
                }
            }
        }

        public static void ApplyToReport(SecurityReport report)
        {
            ApplyToReport(report, DefaultPath);
        }

        public static void ApplyToReport(SecurityReport report, string path)
        {
            if (report == null) return;
            HashSet<string> trusted = Load(path);
            lock (report.SyncRoot)
            {
                for (int i = 0; i < report.Findings.Count; i++)
                {
                    ApplyToFinding(report.Findings[i], trusted);
                }
            }
        }

        private static SecurityRemediationKind GetEffectiveKind(SecurityFinding finding)
        {
            if (finding.OriginalRemediationKind != SecurityRemediationKind.None)
            {
                return finding.OriginalRemediationKind;
            }
            return finding.RemediationKind;
        }

        private static string SanitizePart(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            return value.Replace('\r', ' ').Replace('\n', ' ').Trim();
        }
    }
}
