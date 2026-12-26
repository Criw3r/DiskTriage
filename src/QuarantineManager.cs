using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace DiskTriage
{
    public static class QuarantineManager
    {
        private static readonly byte[] MagicHeader = new byte[] { (byte)'D', (byte)'T', (byte)'Q', (byte)'1' };
        private const byte XorMask = 0x5A;
        private const int BufferSize = 65536;

        public static bool CanQuarantineFile(string path, out string reason)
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
                reason = "В Карантин можно помещать только отдельные файлы, а не папки.";
                return false;
            }

            if (NativeWin32.IsCloudPlaceholder(attr))
            {
                reason = "Заблокировано: облачный файл-заполнитель не помещается в Карантин.";
                return false;
            }

            if (FileUnlocker.IsMicrosoftWindowsBinary(cleanPath))
            {
                reason = "Заблокировано: системный бинарный файл Windows / Microsoft.";
                return false;
            }

            return true;
        }

        public static bool QuarantineFile(
            string sourcePath,
            string threatCategory,
            string threatTitle,
            string persistenceAction,
            out QuarantineEntry entry,
            out string message)
        {
            return QuarantineFile(
                sourcePath,
                FormatHelper.GetQuarantineDirectory(),
                threatCategory,
                threatTitle,
                persistenceAction,
                out entry,
                out message);
        }

        public static bool QuarantineFile(
            string sourcePath,
            string quarantineDir,
            string threatCategory,
            string threatTitle,
            string persistenceAction,
            out QuarantineEntry entry,
            out string message)
        {
            entry = null;
            message = "";

            string reason;
            if (!CanQuarantineFile(sourcePath, out reason))
            {
                message = reason;
                return false;
            }

            if (string.IsNullOrEmpty(quarantineDir))
            {
                message = "Не указана папка Карантина.";
                return false;
            }

            string cleanSource = Path.GetFullPath(FormatHelper.StripLongPath(sourcePath.Trim()));
            string originalSddl = "";
            bool aclResetAttempted = false;
            bool aclWasReset = false;

            for (int attempt = 0; attempt < 2; attempt++)
            {
                string qPath = "";
                string metaPath = "";

                try
                {
                    if (!Directory.Exists(quarantineDir))
                    {
                        Directory.CreateDirectory(quarantineDir);
                    }

                    string origName = Path.GetFileName(cleanSource) ?? "file";
                    string safeName = SanitizeFileName(origName);
                    string stamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture);
                    string shortGuid = Guid.NewGuid().ToString("N").Substring(0, 8);
                    string id = string.Format("{0}_{1}_{2}", stamp, safeName, shortGuid);

                    qPath = Path.Combine(quarantineDir, id + ".quarantine");
                    metaPath = Path.Combine(quarantineDir, id + ".meta");

                    long totalSize = 0;
                    string sha256Hex = "";

                    using (SHA256 sha = SHA256.Create())
                    using (FileStream src = new FileStream(cleanSource, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                    using (FileStream dst = new FileStream(qPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        dst.Write(MagicHeader, 0, MagicHeader.Length);

                        byte[] inBuf = new byte[BufferSize];
                        byte[] outBuf = new byte[BufferSize];
                        int read;
                        while ((read = src.Read(inBuf, 0, inBuf.Length)) > 0)
                        {
                            sha.TransformBlock(inBuf, 0, read, null, 0);
                            for (int i = 0; i < read; i++)
                            {
                                outBuf[i] = (byte)(inBuf[i] ^ XorMask);
                            }
                            dst.Write(outBuf, 0, read);
                            totalSize += read;
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        sha256Hex = BytesToHex(sha.Hash);
                        dst.Flush();
                    }

                    DateTime nowUtc = DateTime.UtcNow;
                    QuarantineEntry created = new QuarantineEntry();
                    created.Id = id;
                    created.QuarantinePath = qPath;
                    created.MetaPath = metaPath;
                    created.OriginalPath = cleanSource;
                    created.Sha256 = sha256Hex;
                    created.SizeBytes = totalSize;
                    created.QuarantinedAtUtc = nowUtc;
                    created.ThreatCategory = SanitizeMetaValue(threatCategory);
                    created.ThreatTitle = SanitizeMetaValue(threatTitle);
                    created.PersistenceAction = SanitizeMetaValue(persistenceAction);

                    WriteMetaFile(metaPath, created, originalSddl);

                    int delErr;
                    if (!NativeWin32.TryDeleteFile(cleanSource, out delErr))
                    {
                        if (delErr == 5 && !aclResetAttempted && FormatHelper.IsAdministrator())
                        {
                            aclResetAttempted = true;
                            string sddl;
                            string aclMsg;
                            if (AclResetter.TryTakeOwnershipAndClearDenyAces(cleanSource, out sddl, out aclMsg))
                            {
                                aclWasReset = true;
                                originalSddl = sddl ?? "";
                                WriteMetaFile(metaPath, created, originalSddl);
                                if (NativeWin32.TryDeleteFile(cleanSource, out delErr))
                                {
                                    entry = created;
                                    message = string.Format("Враждебный ACL сброшен, файл обезврежен и перемещён в Карантин ({0}, SHA-256 и OriginalSddl сохранены).", Path.GetFileName(qPath));
                                    return true;
                                }
                            }
                        }

                        // Откатываем незавершённый перенос, если оригинал заблокирован
                        TryDeleteQuiet(qPath);
                        TryDeleteQuiet(metaPath);
                        message = string.Format("Файл заблокирован и не может быть удалён после копирования (код Win32 {0}).", delErr);
                        return false;
                    }

                    entry = created;
                    message = aclWasReset
                        ? string.Format("Враждебный ACL сброшен, файл обезврежен и перемещён в Карантин ({0}, SHA-256 и OriginalSddl сохранены).", Path.GetFileName(qPath))
                        : string.Format("Файл обезврежен и перемещён в Карантин ({0}, SHA-256 сохранён).", Path.GetFileName(qPath));
                    return true;
                }
                catch (UnauthorizedAccessException ex)
                {
                    TryDeleteQuiet(qPath);
                    TryDeleteQuiet(metaPath);

                    if (!aclResetAttempted && FormatHelper.IsAdministrator())
                    {
                        aclResetAttempted = true;
                        string sddl;
                        string aclMsg;
                        if (AclResetter.TryTakeOwnershipAndClearDenyAces(cleanSource, out sddl, out aclMsg))
                        {
                            aclWasReset = true;
                            originalSddl = sddl ?? "";
                            continue;
                        }
                        message = "Доступ запрещён; сброс ACL не удался: " + aclMsg;
                        return false;
                    }

                    message = "Ошибка помещения файла в Карантин: " + ex.Message;
                    return false;
                }
                catch (Exception ex)
                {
                    TryDeleteQuiet(qPath);
                    TryDeleteQuiet(metaPath);
                    message = "Ошибка помещения файла в Карантин: " + ex.Message;
                    return false;
                }
            }

            message = "Не удалось поместить файл в Карантин после сброса ACL.";
            return false;
        }

        public static List<QuarantineEntry> ListEntries()
        {
            return ListEntries(FormatHelper.GetQuarantineDirectory());
        }

        public static List<QuarantineEntry> ListEntries(string quarantineDir)
        {
            List<QuarantineEntry> entries = new List<QuarantineEntry>();
            if (string.IsNullOrEmpty(quarantineDir) || !Directory.Exists(quarantineDir))
            {
                return entries;
            }

            try
            {
                string[] metaFiles = Directory.GetFiles(quarantineDir, "*.meta");
                for (int i = 0; i < metaFiles.Length; i++)
                {
                    QuarantineEntry parsed = ParseMetaFile(metaFiles[i]);
                    if (parsed != null && File.Exists(parsed.QuarantinePath))
                    {
                        entries.Add(parsed);
                    }
                }
            }
            catch
            {
            }

            entries.Sort(delegate(QuarantineEntry a, QuarantineEntry b)
            {
                return b.QuarantinedAtUtc.CompareTo(a.QuarantinedAtUtc);
            });
            return entries;
        }

        public static bool RestoreFile(QuarantineEntry entry, out string message)
        {
            message = "";
            if (entry == null || string.IsNullOrEmpty(entry.QuarantinePath) || string.IsNullOrEmpty(entry.OriginalPath))
            {
                message = "Некорректная запись Карантина.";
                return false;
            }

            if (!File.Exists(entry.QuarantinePath))
            {
                message = "Файл в Карантине отсутствует на диске.";
                return false;
            }

            string targetPath;
            try
            {
                targetPath = Path.GetFullPath(FormatHelper.StripLongPath(entry.OriginalPath.Trim()));
            }
            catch
            {
                message = "Некорректный исходный путь восстановления.";
                return false;
            }

            if (File.Exists(targetPath))
            {
                message = "Восстановление отменено: по исходному пути уже существует файл.";
                return false;
            }

            string targetDir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(targetDir) && !Directory.Exists(targetDir))
            {
                try
                {
                    Directory.CreateDirectory(targetDir);
                }
                catch (Exception ex)
                {
                    message = "Не удалось создать папку для восстановления: " + ex.Message;
                    return false;
                }
            }

            string tempRestorePath = targetPath + ".dt_restore_" + Guid.NewGuid().ToString("N").Substring(0, 6);
            try
            {
                string actualSha256;
                using (SHA256 sha = SHA256.Create())
                using (FileStream src = new FileStream(entry.QuarantinePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    byte[] header = new byte[MagicHeader.Length];
                    int hdrRead = src.Read(header, 0, header.Length);
                    if (hdrRead != MagicHeader.Length ||
                        header[0] != MagicHeader[0] ||
                        header[1] != MagicHeader[1] ||
                        header[2] != MagicHeader[2] ||
                        header[3] != MagicHeader[3])
                    {
                        message = "Повреждённый формат файла Карантина (неверный заголовок DTQ1).";
                        return false;
                    }

                    using (FileStream dst = new FileStream(tempRestorePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        byte[] inBuf = new byte[BufferSize];
                        byte[] outBuf = new byte[BufferSize];
                        int read;
                        while ((read = src.Read(inBuf, 0, inBuf.Length)) > 0)
                        {
                            for (int i = 0; i < read; i++)
                            {
                                outBuf[i] = (byte)(inBuf[i] ^ XorMask);
                            }
                            sha.TransformBlock(outBuf, 0, read, null, 0);
                            dst.Write(outBuf, 0, read);
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        actualSha256 = BytesToHex(sha.Hash);
                        dst.Flush();
                    }
                }

                if (!string.IsNullOrEmpty(entry.Sha256) &&
                    !string.Equals(actualSha256, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteQuiet(tempRestorePath);
                    message = "Ошибка целостности: контрольная сумма SHA-256 не совпадает с метаданными Карантина.";
                    return false;
                }

                File.Move(tempRestorePath, targetPath);
                TryDeleteQuiet(entry.QuarantinePath);
                TryDeleteQuiet(entry.MetaPath);

                message = "Файл успешно восстановлен (SHA-256 подтверждён): " + targetPath;
                return true;
            }
            catch (Exception ex)
            {
                TryDeleteQuiet(tempRestorePath);
                message = "Ошибка восстановления из Карантина: " + ex.Message;
                return false;
            }
        }

        public static bool DeleteQuarantineEntry(QuarantineEntry entry, out string message)
        {
            message = "";
            if (entry == null)
            {
                message = "Не выбрана запись Карантина.";
                return false;
            }

            try
            {
                int err;
                if (!string.IsNullOrEmpty(entry.QuarantinePath) && File.Exists(entry.QuarantinePath))
                {
                    if (!NativeWin32.TryDeleteFile(entry.QuarantinePath, out err))
                    {
                        message = string.Format("Не удалось удалить файл Карантина (код Win32 {0}).", err);
                        return false;
                    }
                }
                if (!string.IsNullOrEmpty(entry.MetaPath) && File.Exists(entry.MetaPath))
                {
                    NativeWin32.TryDeleteFile(entry.MetaPath, out err);
                }
                message = "Запись окончательно удалена из Карантина.";
                return true;
            }
            catch (Exception ex)
            {
                message = "Ошибка удаления из Карантина: " + ex.Message;
                return false;
            }
        }

        public static SecurityRemediationItemResult NeutralizeThreat(SecurityFinding finding, CancellationToken ct)
        {
            SecurityRemediationItemResult res = new SecurityRemediationItemResult();
            if (finding == null)
            {
                res.Success = false;
                res.Message = "Не указана находка безопасности.";
                return res;
            }

            res.Kind = finding.RemediationKind;
            res.Title = finding.Title;
            res.Target = finding.RemediationTarget;

            StringBuilder steps = new StringBuilder();
            bool persistenceHandled = false;
            string persistenceAction = "";

            // 1. Определяем целевой файл-источник и возможный seed PID
            string payloadPath = !string.IsNullOrEmpty(finding.PayloadFilePath)
                ? finding.PayloadFilePath
                : ((finding.RemediationKind == SecurityRemediationKind.QuarantineFile ||
                    finding.RemediationKind == SecurityRemediationKind.ResetFileAclAndQuarantine)
                    ? finding.RemediationTarget
                    : finding.Path);

            List<int> seedPids = new List<int>();
            if (finding.RemediationKind == SecurityRemediationKind.TerminateProcess && !string.IsNullOrEmpty(finding.RemediationTarget))
            {
                int seedPid;
                if (int.TryParse(finding.RemediationTarget.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out seedPid) && seedPid > 4)
                {
                    seedPids.Add(seedPid);
                }
            }

            // 2. Атомарно замораживаем кластер связанных подозрительных процессов (сторожи не могут перезапустить друг друга или вернуть закрепление)
            List<int> relatedPids = ct.IsCancellationRequested
                ? new List<int>()
                : ProcessFreezer.CollectRelatedSuspiciousPids(payloadPath, seedPids);

            using (FrozenProcessCluster frozen = ProcessFreezer.FreezeCluster(relatedPids))
            {
                if (frozen.Entries.Count > 0)
                {
                    steps.AppendFormat("Заморожено связанных процессов: {0}. ", frozen.Entries.Count);
                }

                // 3. Пока кластер заморожен — отключаем точку закрепления
                if (!ct.IsCancellationRequested &&
                    finding.RemediationKind != SecurityRemediationKind.None &&
                    finding.RemediationKind != SecurityRemediationKind.QuarantineFile &&
                    finding.RemediationKind != SecurityRemediationKind.ResetFileAclAndQuarantine &&
                    finding.RemediationKind != SecurityRemediationKind.TerminateProcess)
                {
                    SecurityRemediationItemResult persistRes = SecurityTriage.ApplySingleRemediationForQuarantine(finding, ct);
                    persistenceHandled = persistRes.Success;
                    persistenceAction = finding.RemediationKind.ToString() + "|" + (finding.RemediationTarget ?? "");
                    steps.Append(persistRes.Success ? "Закрепление отключено. " : ("Закрепление: " + persistRes.Message + " "));
                }

                // 4. Завершаем замороженный кластер процессов (в finally Dispose() гарантированно вызовет NtResumeProcess для всех незавершённых)
                if (!ct.IsCancellationRequested && frozen.Entries.Count > 0)
                {
                    string freezeKillSummary;
                    int killed = ProcessFreezer.TerminateFrozenCluster(frozen, out freezeKillSummary);
                    if (killed > 0 && !string.IsNullOrEmpty(freezeKillSummary))
                    {
                        steps.Append(freezeKillSummary + " ");
                    }
                }

                // 5. Добиваем оставшиеся некритические процессы-блокировщики через Restart Manager
                if (!ct.IsCancellationRequested && !string.IsNullOrEmpty(payloadPath) && File.Exists(payloadPath))
                {
                    List<LockingProcessInfo> lockers = FileUnlocker.GetLockingProcesses(payloadPath);
                    for (int i = 0; i < lockers.Count; i++)
                    {
                        if (ct.IsCancellationRequested) break;
                        LockingProcessInfo lp = lockers[i];
                        if (!lp.IsCriticalSystem)
                        {
                            string killMsg;
                            if (FileUnlocker.TerminateLockingProcess(lp, out killMsg))
                            {
                                steps.Append(killMsg + " ");
                            }
                        }
                    }
                }
            }

            if (string.IsNullOrEmpty(payloadPath) || !File.Exists(payloadPath))
            {
                res.Success = persistenceHandled;
                res.Message = steps.Length > 0
                    ? steps.ToString().Trim()
                    : "Целевой файл не найден на диске.";
                return res;
            }

            // 6. Перемещаем файл в Карантин (с автоматическим сбросом враждебного ACL при Access Denied под Администратором)
            QuarantineEntry qEntry;
            string qMsg;
            if (QuarantineFile(payloadPath, finding.Category, finding.Title, persistenceAction, out qEntry, out qMsg))
            {
                res.Success = true;
                steps.Append(qMsg);
                res.Message = steps.ToString().Trim();
                return res;
            }

            // 7. Если файл всё ещё заблокирован, пробуем отложенное удаление при перезагрузке (если есть права Админа)
            string rebootReason;
            if (FormatHelper.IsAdministrator() && FileUnlocker.CanScheduleDeleteOnReboot(payloadPath, out rebootReason))
            {
                string rebootMsg;
                if (FileUnlocker.ScheduleDeleteOnReboot(payloadPath, out rebootMsg))
                {
                    res.Success = true;
                    steps.Append("Карантин не удался (файл занят). " + rebootMsg);
                    res.Message = steps.ToString().Trim();
                    return res;
                }
            }

            res.Success = persistenceHandled;
            steps.Append(qMsg);
            res.Message = steps.ToString().Trim();
            return res;
        }

        private static void WriteMetaFile(string metaPath, QuarantineEntry entry, string originalSddl)
        {
            List<string> lines = new List<string>();
            lines.Add("# DiskTriage Quarantine Metadata");
            lines.Add("Id=" + entry.Id);
            lines.Add("OriginalPath=" + entry.OriginalPath);
            lines.Add("Sha256=" + entry.Sha256);
            lines.Add("SizeBytes=" + entry.SizeBytes.ToString(CultureInfo.InvariantCulture));
            lines.Add("QuarantinedAtUtc=" + entry.QuarantinedAtUtc.ToString("o", CultureInfo.InvariantCulture));
            lines.Add("ThreatCategory=" + entry.ThreatCategory);
            lines.Add("ThreatTitle=" + entry.ThreatTitle);
            lines.Add("PersistenceAction=" + entry.PersistenceAction);
            if (!string.IsNullOrEmpty(originalSddl))
            {
                lines.Add("OriginalSddl=" + SanitizeMetaValue(originalSddl));
            }
            lines.Add("Encoding=DTQ1_XOR5A");
            File.WriteAllLines(metaPath, lines.ToArray(), new UTF8Encoding(false));
        }

        private static QuarantineEntry ParseMetaFile(string metaPath)
        {
            try
            {
                string[] lines = File.ReadAllLines(metaPath, Encoding.UTF8);
                QuarantineEntry e = new QuarantineEntry();
                e.MetaPath = metaPath;
                e.Id = Path.GetFileNameWithoutExtension(metaPath);
                e.QuarantinePath = Path.Combine(Path.GetDirectoryName(metaPath) ?? "", e.Id + ".quarantine");

                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i];
                    if (string.IsNullOrEmpty(line) || line.StartsWith("#", StringComparison.Ordinal)) continue;
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq).Trim();
                    string v = line.Substring(eq + 1).Trim();

                    if (string.Equals(k, "Id", StringComparison.OrdinalIgnoreCase)) e.Id = v;
                    else if (string.Equals(k, "OriginalPath", StringComparison.OrdinalIgnoreCase)) e.OriginalPath = v;
                    else if (string.Equals(k, "Sha256", StringComparison.OrdinalIgnoreCase)) e.Sha256 = v;
                    else if (string.Equals(k, "SizeBytes", StringComparison.OrdinalIgnoreCase))
                    {
                        long sz;
                        if (long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out sz)) e.SizeBytes = sz;
                    }
                    else if (string.Equals(k, "QuarantinedAtUtc", StringComparison.OrdinalIgnoreCase))
                    {
                        DateTime dt;
                        if (DateTime.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out dt)) e.QuarantinedAtUtc = dt;
                    }
                    else if (string.Equals(k, "ThreatCategory", StringComparison.OrdinalIgnoreCase)) e.ThreatCategory = v;
                    else if (string.Equals(k, "ThreatTitle", StringComparison.OrdinalIgnoreCase)) e.ThreatTitle = v;
                    else if (string.Equals(k, "PersistenceAction", StringComparison.OrdinalIgnoreCase)) e.PersistenceAction = v;
                }

                return !string.IsNullOrEmpty(e.OriginalPath) ? e : null;
            }
            catch
            {
                return null;
            }
        }

        private static string SanitizeFileName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "file";
            char[] invalid = Path.GetInvalidFileNameChars();
            StringBuilder sb = new StringBuilder(name.Length);
            for (int i = 0; i < name.Length && sb.Length < 48; i++)
            {
                char ch = name[i];
                bool bad = false;
                for (int j = 0; j < invalid.Length; j++)
                {
                    if (ch == invalid[j]) { bad = true; break; }
                }
                sb.Append(bad || ch == ' ' ? '_' : ch);
            }
            string res = sb.ToString().Trim('_');
            return string.IsNullOrEmpty(res) ? "file" : res;
        }

        private static string SanitizeMetaValue(string val)
        {
            if (string.IsNullOrEmpty(val)) return "";
            return val.Replace('\r', ' ').Replace('\n', ' ').Trim();
        }

        private static string BytesToHex(byte[] data)
        {
            if (data == null) return "";
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }

        private static void TryDeleteQuiet(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                if (File.Exists(path))
                {
                    int err;
                    NativeWin32.TryDeleteFile(path, out err);
                }
            }
            catch
            {
            }
        }
    }
}
