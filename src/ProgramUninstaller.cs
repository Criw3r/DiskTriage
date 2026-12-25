using System;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;

namespace DiskTriage
{
    public static class ProgramUninstaller
    {
        private static readonly string[] KnownExecExtensions = new string[]
        {
            ".exe", ".msi", ".bat", ".cmd", ".com"
        };

        /// <summary>
        /// Аккуратно разбирает строку UninstallString на (FileName, Arguments)
        /// и автоматически меняет MsiExec /I на /X (как в BCUninstaller).
        /// </summary>
        public static bool ParseUninstallCommand(string rawCommand, out string fileName, out string arguments)
        {
            fileName = "";
            arguments = "";
            if (string.IsNullOrEmpty(rawCommand))
            {
                return false;
            }

            string cmd = Environment.ExpandEnvironmentVariables(rawCommand.Trim());
            if (cmd.Length == 0)
            {
                return false;
            }

            // Случай 1: Путь в кавычках "C:\Program Files\App\unins000.exe" /arg1
            if (cmd[0] == '"')
            {
                int closing = cmd.IndexOf('"', 1);
                if (closing > 1)
                {
                    fileName = cmd.Substring(1, closing - 1).Trim();
                    arguments = closing + 1 < cmd.Length ? cmd.Substring(closing + 1).Trim() : "";
                }
                else
                {
                    fileName = cmd.Trim('"');
                    arguments = "";
                }
            }
            else
            {
                // Случай 2: Без кавычек (возможны пробелы в пути, напр. C:\Program Files\App\uninst.exe /S)
                if (!TrySplitUnquotedCommand(cmd, out fileName, out arguments))
                {
                    int firstSpace = cmd.IndexOf(' ');
                    if (firstSpace > 0)
                    {
                        fileName = cmd.Substring(0, firstSpace).Trim();
                        arguments = cmd.Substring(firstSpace + 1).Trim();
                    }
                    else
                    {
                        fileName = cmd;
                        arguments = "";
                    }
                }
            }

            if (string.IsNullOrEmpty(fileName))
            {
                return false;
            }

            // Автоподмена MsiExec /I{GUID} или -i "{GUID}" -> /X для штатного удаления вместо режима изменения
            string exeOnly = "";
            try
            {
                exeOnly = Path.GetFileName(fileName) ?? "";
            }
            catch
            {
                exeOnly = "";
            }
            if (string.Equals(exeOnly, "msiexec.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(exeOnly, "msiexec", StringComparison.OrdinalIgnoreCase))
            {
                arguments = Regex.Replace(
                    arguments,
                    @"(^|\s)[/-][Ii](?=\s|\{|""|$)",
                    "$1/X",
                    RegexOptions.CultureInvariant);
            }

            return true;
        }

        private static bool TrySplitUnquotedCommand(string cmd, out string fileName, out string arguments)
        {
            fileName = "";
            arguments = "";

            // 1. Если вся строка — существующий файл
            if (File.Exists(cmd))
            {
                fileName = cmd;
                arguments = "";
                return true;
            }

            // 2. Ищем слева направо по пробелам существующий файл на диске (как делает CreateProcess)
            int idx = cmd.IndexOf(' ');
            while (idx > 0)
            {
                string cand = cmd.Substring(0, idx).Trim();
                if (File.Exists(cand))
                {
                    fileName = cand;
                    arguments = cmd.Substring(idx + 1).Trim();
                    return true;
                }
                idx = cmd.IndexOf(' ', idx + 1);
            }

            // 3. Фолбэк по известным расширениям (.exe/.msi/.bat/.cmd/.com) на случай, если файла нет в текущей среде (или в тестах)
            for (int e = 0; e < KnownExecExtensions.Length; e++)
            {
                string ext = KnownExecExtensions[e];
                int pos = cmd.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
                while (pos >= 0)
                {
                    int end = pos + ext.Length;
                    if (end == cmd.Length || char.IsWhiteSpace(cmd[end]))
                    {
                        fileName = cmd.Substring(0, end).Trim();
                        arguments = end < cmd.Length ? cmd.Substring(end).Trim() : "";
                        return true;
                    }
                    pos = cmd.IndexOf(ext, pos + 1, StringComparison.OrdinalIgnoreCase);
                }
            }

            return false;
        }

        public static bool IsQuietOnly(InstalledProgramEntry entry)
        {
            if (entry == null) return false;
            return string.IsNullOrEmpty(entry.UninstallString) && !string.IsNullOrEmpty(entry.QuietUninstallString);
        }

        public static bool LaunchUninstaller(InstalledProgramEntry entry, out string error)
        {
            return LaunchUninstaller(entry, false, out error);
        }

        public static bool LaunchUninstaller(InstalledProgramEntry entry, bool allowQuiet, out string error)
        {
            error = "";
            if (entry == null)
            {
                error = "Программа не выбрана.";
                return false;
            }

            string rawCmd = entry.UninstallString;
            if (string.IsNullOrEmpty(rawCmd))
            {
                if (!string.IsNullOrEmpty(entry.QuietUninstallString))
                {
                    if (!allowQuiet)
                    {
                        error = "У этой программы в реестре указан только тихий деинсталлятор (QuietUninstallString) без интерактивного окна удаления. Требуется явное подтверждение.";
                        return false;
                    }
                    rawCmd = entry.QuietUninstallString;
                }
                else
                {
                    error = "Для этой программы в реестре не указана команда удаления (UninstallString).";
                    return false;
                }
            }

            string fileName;
            string arguments;
            if (!ParseUninstallCommand(rawCmd, out fileName, out arguments))
            {
                error = "Не удалось разобрать команду деинсталляции: " + rawCmd;
                return false;
            }

            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = fileName;
                psi.Arguments = arguments;
                psi.UseShellExecute = true;
                Process.Start(psi);
                return true;
            }
            catch (Exception ex)
            {
                error = "Не удалось запустить деинсталлятор: " + ex.Message;
                return false;
            }
        }

        public static bool OpenInstallFolder(InstalledProgramEntry entry, out string error)
        {
            error = "";
            if (entry == null || string.IsNullOrEmpty(entry.InstallLocation))
            {
                error = "Папка установки не указана в реестре.";
                return false;
            }

            string dir = entry.InstallLocation.Trim().Trim('"');
            if (!NativeWin32.IsDirectorySafe(dir))
            {
                error = "Папка установки не найдена на диске: " + dir;
                return false;
            }

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = "\"" + dir + "\"",
                    UseShellExecute = true
                });
                return true;
            }
            catch (Exception ex)
            {
                error = "Не удалось открыть папку: " + ex.Message;
                return false;
            }
        }
    }
}
