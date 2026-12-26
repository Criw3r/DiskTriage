using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace DiskTriage
{
    public static class AclResetter
    {
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID_AND_ATTRIBUTES
        {
            public LUID Luid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID_AND_ATTRIBUTES Privileges;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle,
            [MarshalAs(UnmanagedType.Bool)] bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState,
            uint BufferLength,
            IntPtr PreviousState,
            IntPtr ReturnLength);

        public static bool CanResetFileAcl(string filePath, out string reason)
        {
            reason = "";
            if (!FormatHelper.IsAdministrator())
            {
                reason = "Сброс ACL файла требует прав Администратора.";
                return false;
            }

            if (string.IsNullOrEmpty(filePath))
            {
                reason = "Не указан путь к файлу.";
                return false;
            }

            string cleanPath;
            try
            {
                cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(filePath.Trim()));
            }
            catch
            {
                reason = "Некорректный формат пути.";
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
                reason = "Сброс ACL разрешён строго для одиночного файла, но не для папок.";
                return false;
            }

            string quarantineReason;
            if (!QuarantineManager.CanQuarantineFile(cleanPath, out quarantineReason))
            {
                reason = quarantineReason;
                return false;
            }

            return true;
        }

        public static bool TryTakeOwnershipAndClearDenyAces(string filePath, out string originalSddl, out string message)
        {
            originalSddl = "";
            message = "";

            string reason;
            if (!CanResetFileAcl(filePath, out reason))
            {
                message = reason;
                return false;
            }

            string cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(filePath.Trim()));

            bool privTakeOwnership = EnablePrivilege("SeTakeOwnershipPrivilege");
            bool privRestore = EnablePrivilege("SeRestorePrivilege");
            if (!privTakeOwnership && !privRestore)
            {
                message = "Не удалось активировать привилегии SeTakeOwnershipPrivilege / SeRestorePrivilege.";
                return false;
            }

            try
            {
                // Попытка прочитать исходный SDDL до смены владельца
                originalSddl = TryReadSddlSafe(cleanPath);

                SecurityIdentifier adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

                // 1. Переводим владельца на BUILTIN\Administrators
                FileSecurity ownerSec = new FileSecurity();
                ownerSec.SetOwner(adminsSid);
                File.SetAccessControl(cleanPath, ownerSec);

                // 2. Если до смены владельца SDDL не читался из-за DENY, читаем сейчас до очистки DACL
                if (string.IsNullOrEmpty(originalSddl))
                {
                    originalSddl = TryReadSddlSafe(cleanPath);
                }

                // 3. Читаем DACL, удаляем все Deny-правила и выдаём FullControl для Administrators
                FileSecurity dacl = File.GetAccessControl(cleanPath, AccessControlSections.Access);
                AuthorizationRuleCollection rules = dacl.GetAccessRules(true, false, typeof(SecurityIdentifier));
                int removedDenyCount = 0;
                for (int i = 0; i < rules.Count; i++)
                {
                    FileSystemAccessRule fsRule = rules[i] as FileSystemAccessRule;
                    if (fsRule != null && fsRule.AccessControlType == AccessControlType.Deny)
                    {
                        dacl.RemoveAccessRuleSpecific(fsRule);
                        removedDenyCount++;
                    }
                }

                FileSystemAccessRule allowAdmins = new FileSystemAccessRule(
                    adminsSid,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow);
                dacl.AddAccessRule(allowAdmins);
                File.SetAccessControl(cleanPath, dacl);

                message = string.Format("Владелец файла переведён на Administrators, снято DENY-правил: {0}.", removedDenyCount);
                return true;
            }
            catch (Exception ex)
            {
                message = "Не удалось сбросить враждебный ACL файла: " + ex.Message;
                return false;
            }
        }

        private static string TryReadSddlSafe(string cleanPath)
        {
            try
            {
                FileSecurity sec = File.GetAccessControl(cleanPath, AccessControlSections.Owner | AccessControlSections.Access);
                return sec.GetSecurityDescriptorSddlForm(AccessControlSections.Owner | AccessControlSections.Access) ?? "";
            }
            catch
            {
                try
                {
                    FileSecurity sec = File.GetAccessControl(cleanPath, AccessControlSections.Access);
                    return sec.GetSecurityDescriptorSddlForm(AccessControlSections.Access) ?? "";
                }
                catch
                {
                    return "";
                }
            }
        }

        private static bool EnablePrivilege(string privilegeName)
        {
            IntPtr tokenHandle = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out tokenHandle))
                {
                    return false;
                }

                LUID luid;
                if (!LookupPrivilegeValueW(null, privilegeName, out luid))
                {
                    return false;
                }

                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Privileges = new LUID_AND_ATTRIBUTES();
                tp.Privileges.Luid = luid;
                tp.Privileges.Attributes = SE_PRIVILEGE_ENABLED;

                if (!AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                {
                    return false;
                }

                int err = Marshal.GetLastWin32Error();
                return err == 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (tokenHandle != IntPtr.Zero)
                {
                    CloseHandle(tokenHandle);
                }
            }
        }
    }
}
