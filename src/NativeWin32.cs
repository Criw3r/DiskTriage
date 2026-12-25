using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace DiskTriage
{
    public struct Win32FindEntry
    {
        public string Name;
        public uint Attributes;
        public long SizeBytes;
        public DateTime CreationTimeUtc;
        public DateTime LastAccessTimeUtc;
        public DateTime LastWriteTimeUtc;

        public bool IsDirectory
        {
            get { return (Attributes & NativeWin32.FILE_ATTRIBUTE_DIRECTORY) != 0; }
        }

        public bool IsReparsePoint
        {
            get { return (Attributes & NativeWin32.FILE_ATTRIBUTE_REPARSE_POINT) != 0; }
        }

        public bool IsCloudPlaceholder
        {
            get { return NativeWin32.IsCloudPlaceholder(Attributes); }
        }
    }

    public static class NativeWin32
    {
        public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF;
        public const uint FILE_ATTRIBUTE_READONLY = 0x00000001;
        public const uint FILE_ATTRIBUTE_HIDDEN = 0x00000002;
        public const uint FILE_ATTRIBUTE_SYSTEM = 0x00000004;
        public const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
        public const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
        public const uint FILE_ATTRIBUTE_OFFLINE = 0x00001000;
        public const uint FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000;
        public const uint FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000;

        public const int FIND_FIRST_EX_LARGE_FETCH = 0x00000002;
        public const int ATTACH_PARENT_PROCESS = -1;

        public const uint SHERB_NOCONFIRMATION = 0x00000001;
        public const uint SHERB_NOPROGRESSUI = 0x00000002;
        public const uint SHERB_NOSOUND = 0x00000004;

        private const uint FO_DELETE = 0x0003;
        private const ushort FOF_SILENT = 0x0004;
        private const ushort FOF_NOCONFIRMATION = 0x0010;
        private const ushort FOF_ALLOWUNDO = 0x0040;
        private const ushort FOF_NOERRORUI = 0x0400;

        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        private enum FINDEX_INFO_LEVELS
        {
            FindExInfoStandard = 0,
            FindExInfoBasic = 1
        }

        private enum FINDEX_SEARCH_OPS
        {
            FindExSearchNameMatch = 0
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        private struct SHQUERYRBINFO
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 1)]
        private struct SHFILEOPSTRUCTW32
        {
            public IntPtr hwnd;
            public uint wFunc;
            public IntPtr pFrom;
            public IntPtr pTo;
            public ushort fFlags;
            [MarshalAs(UnmanagedType.Bool)]
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            public IntPtr lpszProgressTitle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHFILEOPSTRUCTW64
        {
            public IntPtr hwnd;
            public uint wFunc;
            public IntPtr pFrom;
            public IntPtr pTo;
            public ushort fFlags;
            [MarshalAs(UnmanagedType.Bool)]
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            public IntPtr lpszProgressTitle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint dwFileAttributes;
            public FILETIME ftCreationTime;
            public FILETIME ftLastAccessTime;
            public FILETIME ftLastWriteTime;
            public uint dwVolumeSerialNumber;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint nNumberOfLinks;
            public uint nFileIndexHigh;
            public uint nFileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileExW(
            string lpFileName,
            FINDEX_INFO_LEVELS fInfoLevelId,
            out WIN32_FIND_DATAW lpFindFileData,
            FINDEX_SEARCH_OPS fSearchOp,
            IntPtr lpSearchFilter,
            int dwAdditionalFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr hFindFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileAttributesW(string lpFileName, uint dwFileAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteFileW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RemoveDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetDiskFreeSpaceExW(
            string lpDirectoryName,
            out ulong lpFreeBytesAvailable,
            out ulong lpTotalNumberOfBytes,
            out ulong lpTotalNumberOfFreeBytes);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern uint SHEmptyRecycleBinW(IntPtr hwnd, string pszRootPath, uint dwFlags);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHQueryRecycleBinW(string pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHFileOperationW")]
        private static extern int SHFileOperationW32(ref SHFILEOPSTRUCTW32 lpFileOp);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHFileOperationW")]
        private static extern int SHFileOperationW64(ref SHFILEOPSTRUCTW64 lpFileOp);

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
        private static extern bool GetFileInformationByHandle(
            IntPtr hFile,
            out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetProcessDPIAware();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AttachConsole(int dwProcessId);

        public static bool IsReparsePoint(uint attributes)
        {
            return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        }

        public static bool IsCloudPlaceholder(uint attributes)
        {
            if (attributes == INVALID_FILE_ATTRIBUTES)
            {
                return false;
            }
            return (attributes & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)) != 0;
        }

        public static uint GetAttributesSafe(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return INVALID_FILE_ATTRIBUTES;
            }
            string longPath = FormatHelper.EnsureLongPath(path);
            return GetFileAttributesW(longPath);
        }

        public static bool ExistsSafe(string path)
        {
            return GetAttributesSafe(path) != INVALID_FILE_ATTRIBUTES;
        }

        public static bool IsDirectorySafe(string path)
        {
            uint attr = GetAttributesSafe(path);
            return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }

        public static bool IsReparsePointPath(string path)
        {
            uint attr = GetAttributesSafe(path);
            return IsReparsePoint(attr);
        }

        /// <summary>
        /// Проверяет каждый сегмент пути на наличие ReparsePoint (junction/symlink).
        /// </summary>
        public static bool HasReparsePointInPath(string fullPath)
        {
            if (string.IsNullOrEmpty(fullPath))
            {
                return false;
            }
            string clean = FormatHelper.StripLongPath(fullPath).Replace('/', '\\');
            clean = clean.TrimEnd('\\');
            if (clean.Length <= 3)
            {
                return false;
            }

            string root = Path.GetPathRoot(clean);
            if (string.IsNullOrEmpty(root))
            {
                return false;
            }

            string remainder = clean.Substring(root.Length);
            if (string.IsNullOrEmpty(remainder))
            {
                return false;
            }

            string[] parts = remainder.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            string current = root.TrimEnd('\\');
            for (int i = 0; i < parts.Length; i++)
            {
                current = current + "\\" + parts[i];
                uint attr = GetAttributesSafe(current);
                if (attr == INVALID_FILE_ATTRIBUTES)
                {
                    break;
                }
                if (IsReparsePoint(attr))
                {
                    return true;
                }
            }
            return false;
        }

        public static List<Win32FindEntry> EnumerateDirectory(string directoryPath, string pattern, out int errorCode)
        {
            List<Win32FindEntry> results = new List<Win32FindEntry>();
            errorCode = 0;

            if (string.IsNullOrEmpty(directoryPath))
            {
                return results;
            }

            string cleanDir = FormatHelper.StripLongPath(directoryPath).TrimEnd('\\');
            if (cleanDir.Length == 2 && cleanDir[1] == ':')
            {
                cleanDir += "\\";
            }

            string mask = string.IsNullOrEmpty(pattern) ? "*" : pattern;
            string searchPath = FormatHelper.EnsureLongPath(cleanDir.EndsWith("\\", StringComparison.Ordinal) ? (cleanDir + mask) : (cleanDir + "\\" + mask));

            WIN32_FIND_DATAW data;
            IntPtr handle = FindFirstFileExW(
                searchPath,
                FINDEX_INFO_LEVELS.FindExInfoBasic,
                out data,
                FINDEX_SEARCH_OPS.FindExSearchNameMatch,
                IntPtr.Zero,
                FIND_FIRST_EX_LARGE_FETCH);

            if (handle == INVALID_HANDLE_VALUE)
            {
                int err = Marshal.GetLastWin32Error();
                if (err == 87) // ERROR_INVALID_PARAMETER fallback
                {
                    handle = FindFirstFileExW(
                        searchPath,
                        FINDEX_INFO_LEVELS.FindExInfoStandard,
                        out data,
                        FINDEX_SEARCH_OPS.FindExSearchNameMatch,
                        IntPtr.Zero,
                        0);
                    if (handle == INVALID_HANDLE_VALUE)
                    {
                        errorCode = Marshal.GetLastWin32Error();
                        return results;
                    }
                }
                else
                {
                    errorCode = err;
                    return results;
                }
            }

            try
            {
                do
                {
                    string name = data.cFileName;
                    if (name != "." && name != "..")
                    {
                        Win32FindEntry entry = new Win32FindEntry();
                        entry.Name = name;
                        entry.Attributes = data.dwFileAttributes;
                        entry.SizeBytes = ((long)data.nFileSizeHigh << 32) | (long)data.nFileSizeLow;
                        entry.CreationTimeUtc = FileTimeToUtc(data.ftCreationTime);
                        entry.LastAccessTimeUtc = FileTimeToUtc(data.ftLastAccessTime);
                        entry.LastWriteTimeUtc = FileTimeToUtc(data.ftLastWriteTime);
                        results.Add(entry);
                    }
                }
                while (FindNextFileW(handle, out data));
            }
            finally
            {
                FindClose(handle);
            }

            return results;
        }

        private static DateTime FileTimeToUtc(FILETIME ft)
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

        public static DriveUsageInfo GetDriveUsage(string driveRoot)
        {
            DriveUsageInfo info = new DriveUsageInfo();
            info.DriveRoot = FormatHelper.NormalizeDriveRoot(driveRoot);

            ulong freeAvail;
            ulong totalBytes;
            ulong totalFree;
            if (GetDiskFreeSpaceExW(info.DriveRoot, out freeAvail, out totalBytes, out totalFree))
            {
                info.TotalBytes = (long)Math.Min(totalBytes, (ulong)long.MaxValue);
                info.FreeBytes = (long)Math.Min(totalFree, (ulong)long.MaxValue);
            }
            return info;
        }

        public static bool QueryRecycleBin(string driveRoot, out long sizeBytes, out long itemCount)
        {
            sizeBytes = 0;
            itemCount = 0;
            try
            {
                SHQUERYRBINFO info = new SHQUERYRBINFO();
                info.cbSize = Marshal.SizeOf(typeof(SHQUERYRBINFO));
                int hr = SHQueryRecycleBinW(driveRoot, ref info);
                if (hr == 0)
                {
                    sizeBytes = info.i64Size;
                    itemCount = info.i64NumItems;
                    return true;
                }
            }
            catch
            {
            }
            return false;
        }

        public static bool EmptyRecycleBin(string driveRoot, out string error)
        {
            error = "";
            try
            {
                uint hr = SHEmptyRecycleBinW(
                    IntPtr.Zero,
                    driveRoot,
                    SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);

                // 0 = S_OK, 0x8000FFFF / 0x80070002 when already empty
                if (hr == 0 || hr == 0x8000FFFF || hr == 0x80070002)
                {
                    return true;
                }
                error = string.Format("SHEmptyRecycleBin вернул код 0x{0:X8}", hr);
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool SendFileToRecycleBin(string path, out int errorCode)
        {
            errorCode = 0;
            if (string.IsNullOrEmpty(path))
            {
                errorCode = 87; // ERROR_INVALID_PARAMETER
                return false;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(FormatHelper.StripLongPath(path.Trim()));
            }
            catch
            {
                errorCode = 87;
                return false;
            }

            if (fullPath.StartsWith("\\\\", StringComparison.Ordinal))
            {
                errorCode = 5;
                return false;
            }

            // SHFileOperationW не поддерживает \\?\ и длинные пути >= 260 символов
            if (fullPath.Length >= 260)
            {
                errorCode = 206; // ERROR_FILENAME_EXCED_RANGE
                return false;
            }

            uint attr = GetAttributesSafe(fullPath);
            if (attr == INVALID_FILE_ATTRIBUTES)
            {
                errorCode = 2; // ERROR_FILE_NOT_FOUND
                return false;
            }
            if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || IsCloudPlaceholder(attr))
            {
                errorCode = 5;
                return false;
            }

            IntPtr pFrom = IntPtr.Zero;
            try
            {
                char[] buf = (fullPath + "\0\0").ToCharArray();
                pFrom = Marshal.AllocHGlobal(buf.Length * 2);
                Marshal.Copy(buf, 0, pFrom, buf.Length);

                ushort flags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI);
                int result;
                bool aborted;

                if (IntPtr.Size == 8)
                {
                    SHFILEOPSTRUCTW64 op64 = new SHFILEOPSTRUCTW64();
                    op64.hwnd = IntPtr.Zero;
                    op64.wFunc = FO_DELETE;
                    op64.pFrom = pFrom;
                    op64.pTo = IntPtr.Zero;
                    op64.fFlags = flags;
                    op64.fAnyOperationsAborted = false;
                    op64.hNameMappings = IntPtr.Zero;
                    op64.lpszProgressTitle = IntPtr.Zero;
                    result = SHFileOperationW64(ref op64);
                    aborted = op64.fAnyOperationsAborted;
                }
                else
                {
                    SHFILEOPSTRUCTW32 op32 = new SHFILEOPSTRUCTW32();
                    op32.hwnd = IntPtr.Zero;
                    op32.wFunc = FO_DELETE;
                    op32.pFrom = pFrom;
                    op32.pTo = IntPtr.Zero;
                    op32.fFlags = flags;
                    op32.fAnyOperationsAborted = false;
                    op32.hNameMappings = IntPtr.Zero;
                    op32.lpszProgressTitle = IntPtr.Zero;
                    result = SHFileOperationW32(ref op32);
                    aborted = op32.fAnyOperationsAborted;
                }

                if (result != 0)
                {
                    errorCode = result;
                    return false;
                }
                if (aborted)
                {
                    errorCode = 1223; // ERROR_CANCELLED
                    return false;
                }
                return true;
            }
            catch
            {
                errorCode = -1;
                return false;
            }
            finally
            {
                if (pFrom != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(pFrom);
                }
            }
        }

        public static bool TryGetFileIdentity(string path, out uint volSerial, out ulong fileIndex, out uint linkCount)
        {
            volSerial = 0;
            fileIndex = 0;
            linkCount = 0;
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

            string longPath = FormatHelper.EnsureLongPath(path);
            IntPtr handle = CreateFileW(
                longPath,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                IntPtr.Zero);

            if (handle == INVALID_HANDLE_VALUE || handle == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                BY_HANDLE_FILE_INFORMATION info;
                if (!GetFileInformationByHandle(handle, out info))
                {
                    return false;
                }
                volSerial = info.dwVolumeSerialNumber;
                fileIndex = ((ulong)info.nFileIndexHigh << 32) | (ulong)info.nFileIndexLow;
                linkCount = info.nNumberOfLinks;
                return true;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        public static bool TryDeleteFile(string path, out int win32Error)
        {
            win32Error = 0;
            string longPath = FormatHelper.EnsureLongPath(path);
            uint attr = GetFileAttributesW(longPath);
            if (attr == INVALID_FILE_ATTRIBUTES)
            {
                return true;
            }
            if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || IsCloudPlaceholder(attr))
            {
                win32Error = 5; // Refuse to touch reparse points or OneDrive placeholders
                return false;
            }
            if (DeleteFileW(longPath))
            {
                return true;
            }
            win32Error = Marshal.GetLastWin32Error();
            if (win32Error == 5 && (attr & FILE_ATTRIBUTE_READONLY) != 0)
            {
                if (SetFileAttributesW(longPath, attr & ~FILE_ATTRIBUTE_READONLY))
                {
                    if (DeleteFileW(longPath))
                    {
                        win32Error = 0;
                        return true;
                    }
                    win32Error = Marshal.GetLastWin32Error();
                    SetFileAttributesW(longPath, attr);
                }
            }
            return false;
        }

        public static bool TryRemoveEmptyDirectory(string path, out int win32Error)
        {
            win32Error = 0;
            string longPath = FormatHelper.EnsureLongPath(path);
            uint attr = GetFileAttributesW(longPath);
            if (attr == INVALID_FILE_ATTRIBUTES)
            {
                return true;
            }
            if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || IsCloudPlaceholder(attr))
            {
                win32Error = 5;
                return false;
            }
            if (RemoveDirectoryW(longPath))
            {
                return true;
            }
            win32Error = Marshal.GetLastWin32Error();
            if (win32Error == 5 && (attr & FILE_ATTRIBUTE_READONLY) != 0)
            {
                if (SetFileAttributesW(longPath, attr & ~FILE_ATTRIBUTE_READONLY))
                {
                    if (RemoveDirectoryW(longPath))
                    {
                        win32Error = 0;
                        return true;
                    }
                    win32Error = Marshal.GetLastWin32Error();
                    SetFileAttributesW(longPath, attr);
                }
            }
            return false;
        }

        private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public string pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, ref WINTRUST_DATA pWVTData);

        public static bool HasValidAuthenticodeSignature(string filePath, out string publisher)
        {
            publisher = "";
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath))
            {
                return false;
            }

            // Офлайн-проверка целостности и доверенной цепочки PE-подписи через WinVerifyTrust
            // (WTD_REVOCATION_CHECK_NONE + WTD_CACHE_ONLY_URL_RETRIEVAL — не тормозит без интернета)
            IntPtr fileInfoPtr = IntPtr.Zero;
            try
            {
                WINTRUST_FILE_INFO fileInfo = new WINTRUST_FILE_INFO();
                fileInfo.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO));
                fileInfo.pcwszFilePath = filePath;
                fileInfo.hFile = IntPtr.Zero;
                fileInfo.pgKnownSubject = IntPtr.Zero;

                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                WINTRUST_DATA data = new WINTRUST_DATA();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA));
                data.dwUIChoice = 2;             // WTD_UI_NONE
                data.fdwRevocationChecks = 0;    // WTD_REVOKE_NONE
                data.dwUnionChoice = 1;          // WTD_CHOICE_FILE
                data.pFile = fileInfoPtr;
                data.dwStateAction = 1;          // WTD_STATEACTION_VERIFY
                data.dwProvFlags = 0x00000010 | 0x00001000; // WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL

                int status = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                // Освобождаем состояние WinVerifyTrust
                data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);

                if (status != 0)
                {
                    return false;
                }

                try
                {
                    using (X509Certificate cert = X509Certificate.CreateFromSignedFile(filePath))
                    {
                        if (cert != null)
                        {
                            using (X509Certificate2 cert2 = new X509Certificate2(cert))
                            {
                                publisher = cert2.GetNameInfo(X509NameType.SimpleName, false);
                                if (string.IsNullOrEmpty(publisher))
                                {
                                    publisher = cert2.Subject;
                                }
                            }
                        }
                    }
                }
                catch
                {
                }
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure(fileInfoPtr, typeof(WINTRUST_FILE_INFO));
                    Marshal.FreeHGlobal(fileInfoPtr);
                }
            }
        }
    }
}
