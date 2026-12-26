using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DiskTriage
{
    public sealed class MftScanOutput
    {
        public long TotalScannedBytes { get; set; }
        public long TotalFiles { get; set; }
        public long TotalDirectories { get; set; }
        public long SkippedReparsePoints { get; set; }
        public long SkippedCloudFiles { get; set; }
        public long WinSxSBytes { get; set; }
        public long WindowsOldBytes { get; set; }
        public TreemapNode TreemapRoot { get; set; }
        public List<FolderEntry> TopFolders { get; set; }
        public List<FolderEntry> TopFoldersForDiff { get; set; }
        public List<LargeFileEntry> TopLargeFiles { get; set; }
        public List<ColdStorageBucket> ColdStorageBuckets { get; set; }
        public List<DevArtifactEntry> AbandonedDevArtifacts { get; set; }

        public MftScanOutput()
        {
            TopFolders = new List<FolderEntry>();
            TopFoldersForDiff = new List<FolderEntry>();
            TopLargeFiles = new List<LargeFileEntry>();
            ColdStorageBuckets = new List<ColdStorageBucket>();
            AbandonedDevArtifacts = new List<DevArtifactEntry>();
        }
    }

    public static class MftFastScanner
    {
        private const uint GENERIC_READ = 0x80000000;
        private const uint FILE_SHARE_READ = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
        private const uint FILE_BEGIN = 0;
        private const uint FSCTL_GET_NTFS_VOLUME_DATA = 0x00090064;

        private const uint ATTR_STANDARD_INFORMATION = 0x10;
        private const uint ATTR_ATTRIBUTE_LIST = 0x20;
        private const uint ATTR_FILE_NAME = 0x30;
        private const uint ATTR_DATA = 0x80;
        private const uint ATTR_END = 0xFFFFFFFF;

        private const byte FLAG_IN_USE = 0x01;
        private const byte FLAG_IS_DIR = 0x02;
        private const byte FLAG_SKIP = 0x04;
        private const byte FLAG_HAS_DATA = 0x08;
        private const byte FLAG_HAS_WOF = 0x10;

        private const int ChunkSizeBytes = 4 * 1024 * 1024; // 4 МБ
        private const int MaxSupportedRecords = 16000000;
        private const int MaxTreeDepth = 128;
        private const int TreemapMaxDepth = 4;
        private const double TreemapOtherThresholdRatio = 0.003; // 0.3%
        private const int TreemapMaxDirectChildren = 40;
        private const long DevArtifactMinBytes = 100L * 1024L * 1024L;
        private const int DevArtifactMinStaleDays = 30;

        private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

        [StructLayout(LayoutKind.Sequential)]
        private struct NTFS_VOLUME_DATA_BUFFER
        {
            public long VolumeSerialNumber;
            public long NumberSectors;
            public long TotalClusters;
            public long FreeClusters;
            public long TotalReserved;
            public uint BytesPerSector;
            public uint BytesPerCluster;
            public uint BytesPerFileRecordSegment;
            public uint ClustersPerFileRecordSegment;
            public long MftValidDataLength;
            public long MftStartLcn;
            public long Mft2StartLcn;
            public long MftZoneStart;
            public long MftZoneEnd;
        }

        private struct MftRun
        {
            public long Lcn;
            public long ClusterCount;
        }

        private struct ParsedRecordFields
        {
            public bool Valid;
            public bool InUse;
            public bool IsDirectory;
            public bool IsExtension;
            public long Frn;
            public long BaseFrn;
            public long ParentFrn;
            public string Name;
            public byte NamePriority;
            public long DefaultDataSize;
            public bool HasDefaultData;
            public long WofDataSize;
            public bool HasWofData;
            public long FileNameAllocSize;
            public long CreationFileTime;
            public long LastWriteFileTime;
            public uint FileAttributes;
            public bool HasAttributeList;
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
            uint nInBufferSize,
            out NTFS_VOLUME_DATA_BUFFER lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFilePointerEx(
            IntPtr hFile,
            long liDistanceToMove,
            out long lpNewFilePointer,
            uint dwMoveMethod);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReadFile(
            IntPtr hFile,
            byte[] lpBuffer,
            uint nNumberOfBytesToRead,
            out uint lpNumberOfBytesRead,
            IntPtr lpOverlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        /// <summary>
        /// Публичный тестируемый разборщик одной синтетической MFT-записи (для автотеста #26).
        /// </summary>
        public static bool ParseSyntheticMftRecord(
            byte[] record,
            int bytesPerSector,
            out long frn,
            out long parentFrn,
            out string name,
            out long allocatedSize,
            out bool isDirectory)
        {
            frn = -1;
            parentFrn = -1;
            name = "";
            allocatedSize = 0;
            isDirectory = false;

            if (record == null || record.Length < 48)
            {
                return false;
            }

            byte[] workCopy = new byte[record.Length];
            Buffer.BlockCopy(record, 0, workCopy, 0, record.Length);

            int sectorSize = (bytesPerSector >= 512 && bytesPerSector <= 65536) ? bytesPerSector : 512;
            ParsedRecordFields parsed;
            if (!ParseRecordBuffer(workCopy, 0, workCopy.Length, sectorSize, -1, out parsed))
            {
                return false;
            }
            if (!parsed.Valid || !parsed.InUse)
            {
                return false;
            }

            frn = parsed.Frn;
            parentFrn = parsed.ParentFrn;
            name = parsed.Name ?? "";
            isDirectory = parsed.IsDirectory;

            if (isDirectory)
            {
                allocatedSize = 0;
            }
            else if (parsed.HasWofData)
            {
                allocatedSize = parsed.WofDataSize;
            }
            else if (parsed.HasDefaultData)
            {
                allocatedSize = parsed.DefaultDataSize;
            }
            else
            {
                allocatedSize = parsed.FileNameAllocSize;
            }

            return true;
        }

        /// <summary>
        /// Прямое чтение NTFS $MFT под Администратором.
        /// При отсутствии прав, не-NTFS томе или любой ошибке чтения тихо возвращает false для fallback на FastScanner.
        /// </summary>
        public static bool TryScanDrive(
            string driveRoot,
            long usedBasis,
            CancellationToken ct,
            Action<string, int> progressCallback,
            out MftScanOutput output)
        {
            output = null;

            if (!FormatHelper.IsAdministrator())
            {
                return false;
            }

            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            if (string.IsNullOrEmpty(root) || !char.IsLetter(root[0]))
            {
                return false;
            }

            char driveLetter = char.ToUpperInvariant(root[0]);
            try
            {
                DriveInfo di = new DriveInfo(driveLetter.ToString());
                if (!di.IsReady || !string.Equals(di.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
            catch
            {
                return false;
            }

            IntPtr hVolume = INVALID_HANDLE_VALUE;
            try
            {
                string volumePath = "\\\\.\\" + driveLetter + ":";
                hVolume = CreateFileW(
                    volumePath,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_SEQUENTIAL_SCAN,
                    IntPtr.Zero);

                if (hVolume == INVALID_HANDLE_VALUE || hVolume == IntPtr.Zero)
                {
                    return false;
                }

                NTFS_VOLUME_DATA_BUFFER volData;
                uint bytesReturned;
                bool ok = DeviceIoControl(
                    hVolume,
                    FSCTL_GET_NTFS_VOLUME_DATA,
                    IntPtr.Zero,
                    0,
                    out volData,
                    (uint)Marshal.SizeOf(typeof(NTFS_VOLUME_DATA_BUFFER)),
                    out bytesReturned,
                    IntPtr.Zero);

                if (!ok)
                {
                    return false;
                }

                int bytesPerSector = (int)volData.BytesPerSector;
                int bytesPerCluster = (int)volData.BytesPerCluster;
                int recordSize = (int)volData.BytesPerFileRecordSegment;
                long mftValidLen = volData.MftValidDataLength;

                if (bytesPerSector < 512 || bytesPerCluster < bytesPerSector ||
                    recordSize < 512 || recordSize > 65536 ||
                    mftValidLen < recordSize || volData.MftStartLcn <= 0)
                {
                    return false;
                }

                long estimatedRecords = mftValidLen / recordSize;
                if (estimatedRecords <= 16 || estimatedRecords > MaxSupportedRecords)
                {
                    return false;
                }

                ReportProgress(progressCallback, "Прямое чтение NTFS $MFT (" + root + ")...", 15);

                // Читаем запись #0 ($MFT), чтобы получить список экстентов (runlist)
                List<MftRun> mftRuns = ReadMftRunlist(hVolume, volData);
                if (mftRuns == null || mftRuns.Count == 0)
                {
                    return false;
                }

                int capacity = (int)estimatedRecords + 1024;
                int[] parentFrns = new int[capacity];
                for (int i = 0; i < capacity; i++) parentFrns[i] = -1;
                string[] names = new string[capacity];
                byte[] namePriorities = new byte[capacity];
                long[] sizes = new long[capacity];
                long[] lastWriteTicks = new long[capacity];
                long[] creationTicks = new long[capacity];
                byte[] nodeFlags = new byte[capacity];
                Dictionary<int, long> wofSizes = new Dictionary<int, long>();

                long skippedReparse = 0;
                long skippedCloud = 0;

                if (!ReadAllMftRuns(
                    hVolume,
                    mftRuns,
                    bytesPerCluster,
                    bytesPerSector,
                    recordSize,
                    mftValidLen,
                    capacity,
                    parentFrns,
                    names,
                    namePriorities,
                    sizes,
                    lastWriteTicks,
                    creationTicks,
                    nodeFlags,
                    wofSizes,
                    ref skippedReparse,
                    ref skippedCloud,
                    ct,
                    progressCallback))
                {
                    return false;
                }

                if (ct.IsCancellationRequested)
                {
                    return false;
                }

                // Применяем реальные WOF-размеры для WOF/CompactOS сжатых файлов
                foreach (KeyValuePair<int, long> kv in wofSizes)
                {
                    int idx = kv.Key;
                    if (idx >= 0 && idx < capacity && (nodeFlags[idx] & FLAG_IS_DIR) == 0)
                    {
                        sizes[idx] = kv.Value;
                    }
                }

                ReportProgress(progressCallback, "Построение дерева папок и карты диска...", 66);

                output = BuildScanOutput(
                    root,
                    usedBasis > 0 ? usedBasis : 1L,
                    capacity,
                    parentFrns,
                    names,
                    sizes,
                    lastWriteTicks,
                    creationTicks,
                    nodeFlags,
                    skippedReparse,
                    skippedCloud,
                    ct);

                return output != null;
            }
            catch
            {
                output = null;
                return false;
            }
            finally
            {
                if (hVolume != INVALID_HANDLE_VALUE && hVolume != IntPtr.Zero)
                {
                    CloseHandle(hVolume);
                }
            }
        }

        private static List<MftRun> ReadMftRunlist(IntPtr hVolume, NTFS_VOLUME_DATA_BUFFER volData)
        {
            int bytesPerSector = (int)volData.BytesPerSector;
            int bytesPerCluster = (int)volData.BytesPerCluster;
            int recordSize = (int)volData.BytesPerFileRecordSegment;

            int readLen = Math.Max(recordSize, bytesPerSector);
            if ((readLen % bytesPerSector) != 0)
            {
                readLen = ((readLen / bytesPerSector) + 1) * bytesPerSector;
            }

            byte[] rec0 = new byte[readLen];
            long mftByteOffset = volData.MftStartLcn * (long)bytesPerCluster;
            if (!SeekAndReadExact(hVolume, mftByteOffset, rec0, readLen))
            {
                return null;
            }

            if (!IsFileRecordMagic(rec0, 0) || !ApplyUsaFixup(rec0, 0, recordSize, bytesPerSector))
            {
                return null;
            }

            List<MftRun> runs = ExtractUnnamedDataRunlist(rec0, 0, recordSize);
            if (runs != null && runs.Count > 0)
            {
                return runs;
            }

            // Если $MFT сильно фрагментирован и $DATA вынесен через $ATTRIBUTE_LIST,
            // безопаснее и надёжнее вернуть null для прозрачного fallback на FastScanner.
            return null;
        }

        private static bool ReadAllMftRuns(
            IntPtr hVolume,
            List<MftRun> runs,
            int bytesPerCluster,
            int bytesPerSector,
            int recordSize,
            long mftValidLen,
            int capacity,
            int[] parentFrns,
            string[] names,
            byte[] namePriorities,
            long[] sizes,
            long[] lastWriteTicks,
            long[] creationTicks,
            byte[] nodeFlags,
            Dictionary<int, long> wofSizes,
            ref long skippedReparse,
            ref long skippedCloud,
            CancellationToken ct,
            Action<string, int> progressCallback)
        {
            int alignedChunk = (ChunkSizeBytes / recordSize) * recordSize;
            if (alignedChunk < recordSize) alignedChunk = recordSize;
            if ((alignedChunk % bytesPerSector) != 0)
            {
                alignedChunk = ((alignedChunk / bytesPerSector) + 1) * bytesPerSector;
            }

            byte[] buffer = new byte[alignedChunk];
            byte[] carry = new byte[recordSize];
            int carryLen = 0;

            long totalProcessedBytes = 0;
            long currentRecordIndex = 0;
            int lastReportedPct = 15;

            for (int r = 0; r < runs.Count; r++)
            {
                if (ct.IsCancellationRequested)
                {
                    return false;
                }
                if (totalProcessedBytes >= mftValidLen)
                {
                    break;
                }

                MftRun run = runs[r];
                if (run.Lcn < 0 || run.ClusterCount <= 0 ||
                    run.Lcn > (long.MaxValue / (long)bytesPerCluster) ||
                    run.ClusterCount > (long.MaxValue / (long)bytesPerCluster))
                {
                    return false;
                }
                long runOffsetBytes = run.Lcn * (long)bytesPerCluster;
                long runLengthBytes = run.ClusterCount * (long)bytesPerCluster;
                long remainingValid = mftValidLen - totalProcessedBytes;
                if (runLengthBytes > remainingValid)
                {
                    runLengthBytes = remainingValid;
                    long rem = runLengthBytes % bytesPerSector;
                    if (rem != 0)
                    {
                        runLengthBytes += (bytesPerSector - rem);
                    }
                }

                long newPos;
                if (!SetFilePointerEx(hVolume, runOffsetBytes, out newPos, FILE_BEGIN))
                {
                    return false;
                }

                long runBytesLeft = runLengthBytes;
                while (runBytesLeft > 0)
                {
                    if (ct.IsCancellationRequested)
                    {
                        return false;
                    }

                    int toRead = (int)Math.Min((long)buffer.Length, runBytesLeft);
                    if ((toRead % bytesPerSector) != 0)
                    {
                        toRead = ((toRead / bytesPerSector) + 1) * bytesPerSector;
                        if (toRead > buffer.Length) toRead = buffer.Length;
                    }

                    uint bytesRead;
                    if (!ReadFile(hVolume, buffer, (uint)toRead, out bytesRead, IntPtr.Zero) || bytesRead == 0)
                    {
                        return false;
                    }

                    int offset = 0;
                    int validInBuf = (int)bytesRead;

                    // Если остался хвост записи от предыдущего экстента
                    if (carryLen > 0)
                    {
                        int needed = recordSize - carryLen;
                        if (validInBuf >= needed)
                        {
                            Buffer.BlockCopy(buffer, 0, carry, carryLen, needed);
                            ProcessSingleRecord(
                                carry, 0, recordSize, bytesPerSector, currentRecordIndex, capacity,
                                parentFrns, names, namePriorities, sizes, lastWriteTicks, creationTicks,
                                nodeFlags, wofSizes, ref skippedReparse, ref skippedCloud);
                            currentRecordIndex++;
                            offset = needed;
                            carryLen = 0;
                        }
                        else
                        {
                            Buffer.BlockCopy(buffer, 0, carry, carryLen, validInBuf);
                            carryLen += validInBuf;
                            offset = validInBuf;
                        }
                    }

                    while (offset + recordSize <= validInBuf)
                    {
                        if (currentRecordIndex >= capacity)
                        {
                            break;
                        }
                        ProcessSingleRecord(
                            buffer, offset, recordSize, bytesPerSector, currentRecordIndex, capacity,
                            parentFrns, names, namePriorities, sizes, lastWriteTicks, creationTicks,
                            nodeFlags, wofSizes, ref skippedReparse, ref skippedCloud);
                        currentRecordIndex++;
                        offset += recordSize;
                    }

                    if (offset < validInBuf && currentRecordIndex < capacity)
                    {
                        carryLen = validInBuf - offset;
                        if (carryLen < recordSize)
                        {
                            Buffer.BlockCopy(buffer, offset, carry, 0, carryLen);
                        }
                        else
                        {
                            carryLen = 0;
                        }
                    }

                    runBytesLeft -= bytesRead;
                    totalProcessedBytes += bytesRead;

                    int pct = 15 + (int)(Math.Min(1.0, (double)totalProcessedBytes / (double)mftValidLen) * 50.0);
                    if (pct >= lastReportedPct + 3)
                    {
                        lastReportedPct = pct;
                        ReportProgress(progressCallback, string.Format("Чтение $MFT: {0:N0} записей...", currentRecordIndex), pct);
                    }
                }
            }

            return currentRecordIndex > 16;
        }

        private static void ProcessSingleRecord(
            byte[] buf,
            int offset,
            int recordSize,
            int bytesPerSector,
            long fallbackFrn,
            int capacity,
            int[] parentFrns,
            string[] names,
            byte[] namePriorities,
            long[] sizes,
            long[] lastWriteTicks,
            long[] creationTicks,
            byte[] nodeFlags,
            Dictionary<int, long> wofSizes,
            ref long skippedReparse,
            ref long skippedCloud)
        {
            ParsedRecordFields parsed;
            if (!ParseRecordBuffer(buf, offset, recordSize, bytesPerSector, fallbackFrn, out parsed))
            {
                return;
            }
            if (!parsed.Valid || !parsed.InUse)
            {
                return;
            }

            long targetFrnLong = parsed.IsExtension ? parsed.BaseFrn : parsed.Frn;
            if (targetFrnLong < 0 || targetFrnLong >= capacity)
            {
                return;
            }
            int idx = (int)targetFrnLong;

            if (!parsed.IsExtension)
            {
                byte fl = (byte)(nodeFlags[idx] | FLAG_IN_USE);
                if (parsed.IsDirectory)
                {
                    fl |= FLAG_IS_DIR;
                }

                bool isReparse = (parsed.FileAttributes & NativeWin32.FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                bool isCloud = NativeWin32.IsCloudPlaceholder(parsed.FileAttributes);
                if (isCloud)
                {
                    fl |= FLAG_SKIP;
                    skippedCloud++;
                }
                else if (isReparse && parsed.IsDirectory)
                {
                    // Пропускаем junction/symlink-каталоги, но НЕ пропускаем файлы с WOF reparse-тегом!
                    fl |= FLAG_SKIP;
                    skippedReparse++;
                }

                nodeFlags[idx] = fl;

                if (parsed.LastWriteFileTime > 0)
                {
                    lastWriteTicks[idx] = parsed.LastWriteFileTime;
                }
                if (parsed.CreationFileTime > 0)
                {
                    creationTicks[idx] = parsed.CreationFileTime;
                }
            }

            // Имя и родитель (приоритет Win32 / Win32+DOS; дедупликация hardlinks за счёт 1 записи на FRN)
            if (!string.IsNullOrEmpty(parsed.Name) && parsed.NamePriority > namePriorities[idx])
            {
                names[idx] = parsed.Name;
                namePriorities[idx] = parsed.NamePriority;
                if (parsed.ParentFrn >= 0 && parsed.ParentFrn < capacity)
                {
                    parentFrns[idx] = (int)parsed.ParentFrn;
                }
            }

            // Размеры $DATA (учёт WofCompressedData и non-resident allocated/compressed)
            if (parsed.HasWofData && parsed.WofDataSize >= 0)
            {
                wofSizes[idx] = parsed.WofDataSize;
                nodeFlags[idx] |= FLAG_HAS_WOF;
            }
            if (parsed.HasDefaultData && parsed.DefaultDataSize >= 0)
            {
                if ((nodeFlags[idx] & FLAG_HAS_DATA) == 0 || parsed.DefaultDataSize > sizes[idx])
                {
                    sizes[idx] = parsed.DefaultDataSize;
                    nodeFlags[idx] |= FLAG_HAS_DATA;
                }
            }
            else if ((nodeFlags[idx] & FLAG_HAS_DATA) == 0 && !parsed.IsDirectory && parsed.FileNameAllocSize > 0 && sizes[idx] == 0)
            {
                sizes[idx] = parsed.FileNameAllocSize;
            }
        }

        private static bool ParseRecordBuffer(
            byte[] buf,
            int offset,
            int recordSize,
            int bytesPerSector,
            long fallbackFrn,
            out ParsedRecordFields result)
        {
            result = new ParsedRecordFields();
            result.Frn = fallbackFrn;
            result.ParentFrn = -1;

            if (offset < 0 || recordSize < 48 || offset > buf.Length - recordSize)
            {
                return false;
            }

            if (!IsFileRecordMagic(buf, offset))
            {
                return false;
            }

            ushort flags = ReadUInt16(buf, offset + 0x16);
            result.InUse = (flags & 0x0001) != 0;
            result.IsDirectory = (flags & 0x0002) != 0;
            if (!result.InUse)
            {
                result.Valid = true;
                return true;
            }

            if (!ApplyUsaFixup(buf, offset, recordSize, bytesPerSector))
            {
                return false;
            }

            ushort firstAttrOffset = ReadUInt16(buf, offset + 0x14);
            uint usedSize = ReadUInt32(buf, offset + 0x18);
            int limit = (usedSize > 0 && usedSize <= (uint)recordSize) ? (int)usedSize : recordSize;
            if (firstAttrOffset < 42 || firstAttrOffset >= limit)
            {
                return false;
            }

            long baseRefRaw = ReadInt64(buf, offset + 0x20);
            long baseFrn = baseRefRaw & 0x0000FFFFFFFFFFFFL;
            if (baseFrn != 0)
            {
                result.IsExtension = true;
                result.BaseFrn = baseFrn;
            }

            // В NTFS 3.1+ номер записи лежит по смещению 0x2C
            if (firstAttrOffset >= 0x30)
            {
                uint headerFrn = ReadUInt32(buf, offset + 0x2C);
                if (fallbackFrn < 0 || headerFrn > 0)
                {
                    result.Frn = (long)headerFrn;
                }
            }

            int pos = offset + firstAttrOffset;
            int end = offset + limit;
            int guard = 0;

            while (pos + 16 <= end && guard < 256)
            {
                guard++;
                uint attrType = ReadUInt32(buf, pos);
                if (attrType == ATTR_END || attrType == 0)
                {
                    break;
                }

                int attrLen = ReadInt32(buf, pos + 4);
                if (attrLen < 16 || attrLen > end - pos)
                {
                    break;
                }

                byte nonResident = buf[pos + 8];
                byte nameLen = buf[pos + 9];
                ushort nameOffset = ReadUInt16(buf, pos + 10);
                ushort attrFlags = ReadUInt16(buf, pos + 12);

                if (attrType == ATTR_STANDARD_INFORMATION && nonResident == 0 && attrLen >= 24)
                {
                    int valLen = ReadInt32(buf, pos + 16);
                    ushort valOff = ReadUInt16(buf, pos + 20);
                    int contentPos = pos + valOff;
                    if (valLen >= 36 && contentPos + 36 <= pos + attrLen)
                    {
                        result.CreationFileTime = ReadInt64(buf, contentPos + 0);
                        result.LastWriteFileTime = ReadInt64(buf, contentPos + 8);
                        result.FileAttributes = ReadUInt32(buf, contentPos + 32);
                    }
                }
                else if (attrType == ATTR_ATTRIBUTE_LIST)
                {
                    result.HasAttributeList = true;
                }
                else if (attrType == ATTR_FILE_NAME && nonResident == 0 && attrLen >= 24)
                {
                    int valLen = ReadInt32(buf, pos + 16);
                    ushort valOff = ReadUInt16(buf, pos + 20);
                    int contentPos = pos + valOff;
                    if (valLen >= 66 && contentPos + 66 <= pos + attrLen)
                    {
                        byte fnNameLen = buf[contentPos + 64];
                        byte fnNamespace = buf[contentPos + 65];
                        int nameByteLen = fnNameLen * 2;
                        if (fnNameLen > 0 && contentPos + 66 + nameByteLen <= pos + attrLen)
                        {
                            byte prio = GetNamespacePriority(fnNamespace);
                            if (prio > result.NamePriority)
                            {
                                result.ParentFrn = ReadInt64(buf, contentPos + 0) & 0x0000FFFFFFFFFFFFL;
                                result.Name = Encoding.Unicode.GetString(buf, contentPos + 66, nameByteLen);
                                result.NamePriority = prio;
                                result.FileNameAllocSize = ReadInt64(buf, contentPos + 40);
                                if (result.CreationFileTime == 0)
                                {
                                    result.CreationFileTime = ReadInt64(buf, contentPos + 8);
                                }
                                if (result.LastWriteFileTime == 0)
                                {
                                    result.LastWriteFileTime = ReadInt64(buf, contentPos + 16);
                                }
                            }
                        }
                    }
                }
                else if (attrType == ATTR_DATA)
                {
                    bool isUnnamed = (nameLen == 0);
                    bool isWof = false;
                    if (!isUnnamed && nameLen == 17 && pos + nameOffset + 34 <= pos + attrLen)
                    {
                        string streamName = Encoding.Unicode.GetString(buf, pos + nameOffset, 34);
                        isWof = string.Equals(streamName, "WofCompressedData", StringComparison.OrdinalIgnoreCase);
                    }

                    if (isUnnamed || isWof)
                    {
                        long dataSize = -1;
                        if (nonResident == 0 && attrLen >= 24)
                        {
                            dataSize = (long)ReadInt32(buf, pos + 16);
                            if (dataSize < 0) dataSize = 0;
                        }
                        else if (nonResident == 1 && attrLen >= 64)
                        {
                            long startVcn = ReadInt64(buf, pos + 16);
                            if (startVcn == 0)
                            {
                                long allocSize = ReadInt64(buf, pos + 40);
                                long realSize = ReadInt64(buf, pos + 48);
                                ushort mpOffset = ReadUInt16(buf, pos + 32);
                                bool isCompressedOrSparse = (attrFlags & 0x8001) != 0;
                                if (isCompressedOrSparse && mpOffset >= 72 && attrLen >= 72)
                                {
                                    long compSize = ReadInt64(buf, pos + 64);
                                    if (compSize >= 0 && (allocSize <= 0 || compSize <= allocSize))
                                    {
                                        dataSize = compSize;
                                    }
                                    else
                                    {
                                        dataSize = allocSize > 0 ? allocSize : realSize;
                                    }
                                }
                                else
                                {
                                    dataSize = allocSize > 0 ? allocSize : realSize;
                                }
                            }
                        }

                        if (dataSize >= 0)
                        {
                            if (isWof)
                            {
                                result.HasWofData = true;
                                result.WofDataSize = dataSize;
                            }
                            else
                            {
                                result.HasDefaultData = true;
                                result.DefaultDataSize = dataSize;
                            }
                        }
                    }
                }

                pos += attrLen;
            }

            result.Valid = true;
            return true;
        }

        private static bool ApplyUsaFixup(byte[] buf, int offset, int recordSize, int bytesPerSector)
        {
            ushort usaOffset = ReadUInt16(buf, offset + 0x04);
            ushort usaCount = ReadUInt16(buf, offset + 0x06);

            if (usaCount <= 1)
            {
                return true;
            }

            int fixupCount = usaCount - 1;
            if (usaOffset < 42 || usaOffset + usaCount * 2 > recordSize)
            {
                return false;
            }

            int stride = 512;
            if (bytesPerSector > 512 && bytesPerSector <= recordSize && (long)fixupCount * (long)bytesPerSector <= (long)recordSize)
            {
                stride = bytesPerSector;
            }

            ushort usn = ReadUInt16(buf, offset + usaOffset);
            for (int s = 1; s <= fixupCount; s++)
            {
                long sectorEndLong = (long)offset + (long)s * (long)stride - 2L;
                if (sectorEndLong < (long)offset || sectorEndLong + 2L > (long)offset + (long)recordSize)
                {
                    break;
                }
                int sectorEnd = (int)sectorEndLong;
                ushort actual = ReadUInt16(buf, sectorEnd);
                if (actual != usn)
                {
                    return false;
                }
                int fixPos = offset + usaOffset + s * 2;
                buf[sectorEnd] = buf[fixPos];
                buf[sectorEnd + 1] = buf[fixPos + 1];
            }

            return true;
        }

        private static List<MftRun> ExtractUnnamedDataRunlist(byte[] rec, int offset, int recordSize)
        {
            ushort firstAttrOffset = ReadUInt16(rec, offset + 0x14);
            uint usedSize = ReadUInt32(rec, offset + 0x18);
            int limit = (usedSize > 0 && usedSize <= (uint)recordSize) ? (int)usedSize : recordSize;
            if (firstAttrOffset < 42 || firstAttrOffset >= limit)
            {
                return null;
            }
            int pos = offset + firstAttrOffset;
            int end = offset + limit;
            int guard = 0;

            while (pos + 16 <= end && guard < 256)
            {
                guard++;
                uint attrType = ReadUInt32(rec, pos);
                if (attrType == ATTR_END || attrType == 0) break;
                int attrLen = ReadInt32(rec, pos + 4);
                if (attrLen < 16 || attrLen > end - pos) break;

                byte nonResident = rec[pos + 8];
                byte nameLen = rec[pos + 9];

                if (attrType == ATTR_DATA && nameLen == 0 && nonResident == 1 && attrLen >= 64)
                {
                    ushort runOffset = ReadUInt16(rec, pos + 32);
                    if (runOffset >= 64 && runOffset < attrLen)
                    {
                        int runPos = pos + runOffset;
                        int runEnd = pos + attrLen;
                        return DecodeRunlist(rec, runPos, runEnd);
                    }
                }

                pos += attrLen;
            }

            return null;
        }

        private static List<MftRun> DecodeRunlist(byte[] buf, int start, int end)
        {
            List<MftRun> runs = new List<MftRun>();
            int pos = start;
            long currentLcn = 0;

            while (pos < end)
            {
                byte header = buf[pos++];
                if (header == 0)
                {
                    break;
                }

                int lenBytes = header & 0x0F;
                int offBytes = (header >> 4) & 0x0F;
                if (lenBytes == 0 || lenBytes > 8 || offBytes > 8 || pos + lenBytes + offBytes > end)
                {
                    break;
                }

                long clusterCount = ReadUnsignedLittleEndian(buf, pos, lenBytes);
                pos += lenBytes;

                long lcnDelta = 0;
                if (offBytes > 0)
                {
                    lcnDelta = ReadSignedLittleEndian(buf, pos, offBytes);
                    pos += offBytes;
                }

                currentLcn += lcnDelta;
                if (offBytes > 0 && clusterCount > 0 && currentLcn >= 0)
                {
                    MftRun run = new MftRun();
                    run.Lcn = currentLcn;
                    run.ClusterCount = clusterCount;
                    runs.Add(run);
                }
            }

            return runs;
        }

        private static MftScanOutput BuildScanOutput(
            string root,
            long usedBasis,
            int capacity,
            int[] parentFrns,
            string[] names,
            long[] sizes,
            long[] lastWriteTicks,
            long[] creationTicks,
            byte[] nodeFlags,
            long skippedReparse,
            long skippedCloud,
            CancellationToken ct)
        {
            const int RootFrn = 5;
            if (capacity <= RootFrn)
            {
                return null;
            }

            // Вычисляем глубину каждой директории (-1 = недостижима/сирота, 0 = корень FRN 5)
            short[] depth = new short[capacity];
            for (int i = 0; i < capacity; i++) depth[i] = -2; // -2 = не посещена
            depth[RootFrn] = 0;

            int[] chain = new int[MaxTreeDepth + 4];
            int maxObservedDirDepth = 0;

            for (int i = 0; i < capacity; i++)
            {
                if ((nodeFlags[i] & FLAG_IN_USE) == 0 || (nodeFlags[i] & FLAG_IS_DIR) == 0)
                {
                    continue;
                }
                if (i < 16 && i != RootFrn)
                {
                    depth[i] = -1;
                    continue;
                }
                if ((nodeFlags[i] & FLAG_SKIP) != 0)
                {
                    depth[i] = -1;
                    continue;
                }
                if (depth[i] != -2)
                {
                    continue;
                }

                int chainLen = 0;
                int cur = i;
                short resolvedBase = -1;

                while (cur >= 0 && cur < capacity && chainLen <= MaxTreeDepth)
                {
                    if (depth[cur] != -2)
                    {
                        resolvedBase = depth[cur];
                        break;
                    }
                    if ((nodeFlags[cur] & FLAG_IN_USE) == 0 || (nodeFlags[cur] & FLAG_SKIP) != 0 || (cur < 16 && cur != RootFrn))
                    {
                        resolvedBase = -1;
                        break;
                    }
                    chain[chainLen++] = cur;
                    int p = parentFrns[cur];
                    if (p == cur || p < 0 || p >= capacity)
                    {
                        resolvedBase = -1;
                        break;
                    }
                    cur = p;
                }

                if (resolvedBase < 0 || resolvedBase + chainLen > MaxTreeDepth)
                {
                    for (int c = 0; c < chainLen; c++)
                    {
                        depth[chain[c]] = -1;
                    }
                }
                else
                {
                    for (int c = chainLen - 1; c >= 0; c--)
                    {
                        resolvedBase++;
                        depth[chain[c]] = resolvedBase;
                        if (resolvedBase > maxObservedDirDepth)
                        {
                            maxObservedDirDepth = resolvedBase;
                        }
                    }
                }
            }

            long[] dirFileCounts = new long[capacity];
            long totalFiles = 0;
            long totalDirs = 0;
            long totalScannedBytes = 0;

            ColdStorageAccumulator coldAcc = new ColdStorageAccumulator();
            List<LargeFileEntry> largeFiles = new List<LargeFileEntry>();

            // Шаг 1: суммируем файлы в их родительские каталоги
            for (int i = 16; i < capacity; i++)
            {
                byte fl = nodeFlags[i];
                if ((fl & FLAG_IN_USE) == 0 || (fl & FLAG_IS_DIR) != 0 || (fl & FLAG_SKIP) != 0)
                {
                    continue;
                }

                int p = parentFrns[i];
                if (p < 0 || p >= capacity || depth[p] < 0)
                {
                    continue;
                }

                long sz = sizes[i];
                if (sz < 0) sz = 0;

                sizes[p] += sz;
                dirFileCounts[p] += 1;
                totalFiles++;
                totalScannedBytes += sz;

                if (sz > 0)
                {
                    DateTime lwUtc = FileTimeToUtcSafe(lastWriteTicks[i]);
                    DateTime crUtc = FileTimeToUtcSafe(creationTicks[i]);
                    string dirHint = (depth[p] == 0) ? root : BuildQuickTopSegmentHint(root, p, parentFrns, names);
                    coldAcc.AddFile(dirHint, names[i], sz, lwUtc, crUtc);

                    if (sz >= FastScanner.LargeFileThresholdBytes)
                    {
                        string fullPath = ReconstructPath(root, i, parentFrns, names);
                        LargeFileEntry lf = new LargeFileEntry();
                        lf.Path = fullPath;
                        lf.SizeBytes = sz;
                        lf.LastWriteTime = lwUtc == DateTime.MinValue ? DateTime.MinValue : lwUtc.ToLocalTime();
                        try
                        {
                            lf.Extension = Path.GetExtension(names[i] ?? "");
                        }
                        catch
                        {
                            lf.Extension = "";
                        }
                        largeFiles.Add(lf);
                    }
                }
            }

            if (ct.IsCancellationRequested)
            {
                return null;
            }

            // Шаг 2: группируем каталоги по глубине и сворачиваем снизу вверх
            List<int>[] dirsByDepth = new List<int>[maxObservedDirDepth + 1];
            for (int d = 0; d <= maxObservedDirDepth; d++)
            {
                dirsByDepth[d] = new List<int>();
            }
            for (int i = 0; i < capacity; i++)
            {
                if ((nodeFlags[i] & FLAG_IN_USE) != 0 && (nodeFlags[i] & FLAG_IS_DIR) != 0 && depth[i] > 0)
                {
                    dirsByDepth[depth[i]].Add(i);
                    totalDirs++;
                }
            }

            for (int d = maxObservedDirDepth; d >= 1; d--)
            {
                List<int> level = dirsByDepth[d];
                for (int j = 0; j < level.Count; j++)
                {
                    int dirIdx = level[j];
                    int p = parentFrns[dirIdx];
                    if (p >= 0 && p < capacity)
                    {
                        sizes[p] += sizes[dirIdx];
                        dirFileCounts[p] += dirFileCounts[dirIdx];
                    }
                }
            }

            // Шаг 3: собираем кандидатов для TopFolders (depth 1..3 + тяжёлые до depth 8)
            long deepRecordThreshold = Math.Min(1L * 1024L * 1024L * 1024L, Math.Max(100L * 1024L * 1024L, usedBasis / 50L));
            Dictionary<string, FolderEntry> folderMap = new Dictionary<string, FolderEntry>(StringComparer.OrdinalIgnoreCase);
            List<DevArtifactEntry> devArtifacts = new List<DevArtifactEntry>();
            DateTime devStaleCutoffUtc = DateTime.UtcNow.AddDays(-DevArtifactMinStaleDays);

            int maxFolderDepth = Math.Min(maxObservedDirDepth, 10);
            for (int d = 1; d <= maxFolderDepth; d++)
            {
                List<int> level = dirsByDepth[d];
                for (int j = 0; j < level.Count; j++)
                {
                    int dirIdx = level[j];
                    long sz = sizes[dirIdx];
                    if (sz <= 0) continue;

                    bool wantFolder = (d <= 3) || (d <= 8 && sz >= deepRecordThreshold);
                    bool maybeDev = (d >= 2 && sz >= DevArtifactMinBytes && IsDevArtifactDirName(names[dirIdx]));
                    if (!wantFolder && !maybeDev)
                    {
                        continue;
                    }

                    string fullPath = ReconstructPath(root, dirIdx, parentFrns, names);
                    if (wantFolder)
                    {
                        FolderEntry fe = new FolderEntry();
                        fe.Path = fullPath;
                        fe.DisplayName = fullPath;
                        fe.SizeBytes = sz;
                        fe.FileCount = dirFileCounts[dirIdx];
                        fe.PercentOfUsed = Math.Min(100.0, (double)sz * 100.0 / (double)usedBasis);
                        folderMap[fullPath] = fe;
                    }

                    if (maybeDev)
                    {
                        TryCollectDevArtifact(fullPath, sz, devStaleCutoffUtc, devArtifacts);
                    }
                }
            }

            // Шаг 4: строим TreemapNode (верхние 4 уровня, агрегируя < 0.3% в «Прочие файлы»)
            TreemapNode treemapRoot = BuildTreemapFromMft(
                root,
                RootFrn,
                totalScannedBytes,
                totalFiles,
                dirsByDepth,
                maxObservedDirDepth,
                parentFrns,
                names,
                sizes,
                dirFileCounts);

            // Шаг 5: TopFolders (без матрёшки) + Top250 для Diff + WinSxS/Windows.old
            MftScanOutput output = new MftScanOutput();
            output.TotalScannedBytes = totalScannedBytes;
            output.TotalFiles = totalFiles;
            output.TotalDirectories = totalDirs;
            output.SkippedReparsePoints = skippedReparse;
            output.SkippedCloudFiles = skippedCloud;
            output.TreemapRoot = treemapRoot;
            output.ColdStorageBuckets = coldAcc.BuildBuckets();

            output.TopFolders = BuildTopFoldersWithoutMatryoshka(folderMap, 25);
            output.TopFoldersForDiff = BuildTopFoldersRaw(folderMap, DiskSnapshotDiff.MaxSnapshotEntries);

            largeFiles.Sort(delegate(LargeFileEntry a, LargeFileEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });
            if (largeFiles.Count > 50)
            {
                largeFiles.RemoveRange(50, largeFiles.Count - 50);
            }
            output.TopLargeFiles = largeFiles;

            devArtifacts.Sort(delegate(DevArtifactEntry a, DevArtifactEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });
            if (devArtifacts.Count > 50)
            {
                devArtifacts.RemoveRange(50, devArtifacts.Count - 50);
            }
            output.AbandonedDevArtifacts = devArtifacts;

            FolderEntry winSxS;
            if (folderMap.TryGetValue(Path.Combine(root, "Windows\\WinSxS"), out winSxS))
            {
                output.WinSxSBytes = winSxS.SizeBytes;
            }

            long winOldBytes = 0;
            string[] winOldNames = new string[] { "Windows.old", "$WINDOWS.~BT", "$WINDOWS.~WS", "$GetCurrent", "$SysReset" };
            for (int i = 0; i < winOldNames.Length; i++)
            {
                FolderEntry wo;
                if (folderMap.TryGetValue(Path.Combine(root, winOldNames[i]), out wo))
                {
                    winOldBytes += wo.SizeBytes;
                }
            }
            output.WindowsOldBytes = winOldBytes;

            return output;
        }

        private static TreemapNode BuildTreemapFromMft(
            string root,
            int rootFrn,
            long totalScannedBytes,
            long totalFiles,
            List<int>[] dirsByDepth,
            int maxObservedDirDepth,
            int[] parentFrns,
            string[] names,
            long[] sizes,
            long[] dirFileCounts)
        {
            int maxDepth = Math.Min(maxObservedDirDepth, TreemapMaxDepth);
            Dictionary<int, List<int>> childrenByParent = new Dictionary<int, List<int>>();

            for (int d = 1; d <= maxDepth; d++)
            {
                List<int> level = dirsByDepth[d];
                for (int i = 0; i < level.Count; i++)
                {
                    int dirIdx = level[i];
                    if (sizes[dirIdx] <= 0) continue;
                    int p = parentFrns[dirIdx];
                    List<int> list;
                    if (!childrenByParent.TryGetValue(p, out list))
                    {
                        list = new List<int>();
                        childrenByParent[p] = list;
                    }
                    list.Add(dirIdx);
                }
            }

            TreemapNode rootNode = new TreemapNode();
            rootNode.Name = root;
            rootNode.FullPath = root;
            rootNode.SizeBytes = totalScannedBytes;
            rootNode.FileCount = totalFiles;
            rootNode.IsDirectory = true;

            PopulateTreemapNodeMft(rootNode, rootFrn, 0, maxDepth, childrenByParent, names, sizes, dirFileCounts);
            return rootNode;
        }

        private static void PopulateTreemapNodeMft(
            TreemapNode node,
            int dirFrn,
            int currentDepth,
            int maxDepth,
            Dictionary<int, List<int>> childrenByParent,
            string[] names,
            long[] sizes,
            long[] dirFileCounts)
        {
            if (currentDepth >= maxDepth || node.SizeBytes <= 0)
            {
                return;
            }

            List<int> childDirs;
            childrenByParent.TryGetValue(dirFrn, out childDirs);

            long childDirsSum = 0;
            long childDirsFiles = 0;
            long threshold = (long)(node.SizeBytes * TreemapOtherThresholdRatio);
            long otherBytes = 0;
            long otherFiles = 0;

            if (childDirs != null && childDirs.Count > 0)
            {
                childDirs.Sort(delegate(int a, int b)
                {
                    return sizes[b].CompareTo(sizes[a]);
                });

                int kept = 0;
                for (int i = 0; i < childDirs.Count; i++)
                {
                    int cFrn = childDirs[i];
                    long cSize = sizes[cFrn];
                    long cFiles = dirFileCounts[cFrn];
                    childDirsSum += cSize;
                    childDirsFiles += cFiles;

                    if (cSize >= threshold && kept < TreemapMaxDirectChildren)
                    {
                        string cName = names[cFrn] ?? "";
                        string cPath = CombineFast(node.FullPath, cName);
                        TreemapNode child = new TreemapNode();
                        child.Name = cName;
                        child.FullPath = cPath;
                        child.SizeBytes = cSize;
                        child.FileCount = cFiles;
                        child.IsDirectory = true;
                        node.Children.Add(child);
                        kept++;

                        PopulateTreemapNodeMft(child, cFrn, currentDepth + 1, maxDepth, childrenByParent, names, sizes, dirFileCounts);
                    }
                    else
                    {
                        otherBytes += cSize;
                        otherFiles += cFiles;
                    }
                }
            }

            long directFilesBytes = node.SizeBytes - childDirsSum;
            long directFilesCount = node.FileCount - childDirsFiles;
            if (directFilesBytes > 0)
            {
                otherBytes += directFilesBytes;
                if (directFilesCount > 0) otherFiles += directFilesCount;
            }

            if (otherBytes > 0 && node.Children.Count > 0)
            {
                TreemapNode otherNode = new TreemapNode();
                otherNode.Name = "Прочие файлы";
                otherNode.FullPath = node.FullPath;
                otherNode.SizeBytes = otherBytes;
                otherNode.FileCount = otherFiles;
                otherNode.IsDirectory = false;
                node.Children.Add(otherNode);
            }
        }

        /// <summary>
        /// Строит компактное дерево TreemapNode из словаря папок (используется в fallback-ветке FastScanner без Админа).
        /// </summary>
        public static TreemapNode BuildTreemapFromFolderSizes(
            string driveRoot,
            long totalScannedBytes,
            long totalFiles,
            IDictionary<string, Tuple<long, long>> folderSizesAndCounts)
        {
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            TreemapNode rootNode = new TreemapNode();
            rootNode.Name = root;
            rootNode.FullPath = root;
            rootNode.SizeBytes = totalScannedBytes;
            rootNode.FileCount = totalFiles;
            rootNode.IsDirectory = true;

            if (folderSizesAndCounts == null || folderSizesAndCounts.Count == 0 || totalScannedBytes <= 0)
            {
                return rootNode;
            }

            Dictionary<string, List<KeyValuePair<string, Tuple<long, long>>>> childrenByParent =
                new Dictionary<string, List<KeyValuePair<string, Tuple<long, long>>>>(StringComparer.OrdinalIgnoreCase);

            foreach (KeyValuePair<string, Tuple<long, long>> kv in folderSizesAndCounts)
            {
                if (string.IsNullOrEmpty(kv.Key) || kv.Value == null || kv.Value.Item1 <= 0)
                {
                    continue;
                }
                string p = GetParentPathNormalized(kv.Key, root);
                if (string.IsNullOrEmpty(p))
                {
                    continue;
                }
                List<KeyValuePair<string, Tuple<long, long>>> list;
                if (!childrenByParent.TryGetValue(p, out list))
                {
                    list = new List<KeyValuePair<string, Tuple<long, long>>>();
                    childrenByParent[p] = list;
                }
                list.Add(kv);
            }

            PopulateTreemapFromMap(rootNode, 0, TreemapMaxDepth, childrenByParent);
            return rootNode;
        }

        private static void PopulateTreemapFromMap(
            TreemapNode node,
            int currentDepth,
            int maxDepth,
            Dictionary<string, List<KeyValuePair<string, Tuple<long, long>>>> childrenByParent)
        {
            if (currentDepth >= maxDepth || node.SizeBytes <= 0)
            {
                return;
            }

            List<KeyValuePair<string, Tuple<long, long>>> children;
            childrenByParent.TryGetValue(node.FullPath, out children);

            long childSum = 0;
            long childFiles = 0;
            long threshold = (long)(node.SizeBytes * TreemapOtherThresholdRatio);
            long otherBytes = 0;
            long otherFiles = 0;

            if (children != null && children.Count > 0)
            {
                children.Sort(delegate(KeyValuePair<string, Tuple<long, long>> a, KeyValuePair<string, Tuple<long, long>> b)
                {
                    return b.Value.Item1.CompareTo(a.Value.Item1);
                });

                int kept = 0;
                for (int i = 0; i < children.Count; i++)
                {
                    string cPath = children[i].Key;
                    long cSize = children[i].Value.Item1;
                    long cFiles = children[i].Value.Item2;
                    childSum += cSize;
                    childFiles += cFiles;

                    if (cSize >= threshold && kept < TreemapMaxDirectChildren)
                    {
                        TreemapNode child = new TreemapNode();
                        child.Name = ExtractFileNameFast(cPath);
                        child.FullPath = cPath;
                        child.SizeBytes = cSize;
                        child.FileCount = cFiles;
                        child.IsDirectory = true;
                        node.Children.Add(child);
                        kept++;

                        PopulateTreemapFromMap(child, currentDepth + 1, maxDepth, childrenByParent);
                    }
                    else
                    {
                        otherBytes += cSize;
                        otherFiles += cFiles;
                    }
                }
            }

            long directBytes = node.SizeBytes - childSum;
            long directFiles = node.FileCount - childFiles;
            if (directBytes > 0)
            {
                otherBytes += directBytes;
                if (directFiles > 0) otherFiles += directFiles;
            }

            if (otherBytes > 0 && node.Children.Count > 0)
            {
                TreemapNode otherNode = new TreemapNode();
                otherNode.Name = "Прочие файлы";
                otherNode.FullPath = node.FullPath;
                otherNode.SizeBytes = otherBytes;
                otherNode.FileCount = otherFiles;
                otherNode.IsDirectory = false;
                node.Children.Add(otherNode);
            }
        }

        private static List<FolderEntry> BuildTopFoldersWithoutMatryoshka(
            Dictionary<string, FolderEntry> folderMap,
            int maxCount)
        {
            List<FolderEntry> all = new List<FolderEntry>(folderMap.Values);
            HashSet<string> redundantWrappers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < all.Count; i++)
            {
                FolderEntry child = all[i];
                string parent = Path.GetDirectoryName(child.Path);
                while (!string.IsNullOrEmpty(parent) && parent.Length > 3)
                {
                    FolderEntry pEntry;
                    if (folderMap.TryGetValue(parent, out pEntry) && pEntry.SizeBytes > 0)
                    {
                        if ((double)child.SizeBytes >= (double)pEntry.SizeBytes * 0.85)
                        {
                            redundantWrappers.Add(parent);
                        }
                    }
                    parent = Path.GetDirectoryName(parent);
                }
            }

            List<FolderEntry> filtered = new List<FolderEntry>();
            for (int i = 0; i < all.Count; i++)
            {
                if (!redundantWrappers.Contains(all[i].Path))
                {
                    filtered.Add(all[i]);
                }
            }

            filtered.Sort(delegate(FolderEntry a, FolderEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });

            if (filtered.Count > maxCount)
            {
                filtered.RemoveRange(maxCount, filtered.Count - maxCount);
            }
            return filtered;
        }

        private static List<FolderEntry> BuildTopFoldersRaw(Dictionary<string, FolderEntry> folderMap, int maxCount)
        {
            List<FolderEntry> all = new List<FolderEntry>(folderMap.Values);
            all.Sort(delegate(FolderEntry a, FolderEntry b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });
            if (all.Count > maxCount)
            {
                all.RemoveRange(maxCount, all.Count - maxCount);
            }
            return all;
        }

        private static bool IsDevArtifactDirName(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            return string.Equals(name, "node_modules", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, ".venv", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "venv", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(name, "target", StringComparison.OrdinalIgnoreCase);
        }

        private static void TryCollectDevArtifact(
            string dirPath,
            long sizeBytes,
            DateTime staleCutoffUtc,
            List<DevArtifactEntry> devArtifacts)
        {
            string name;
            string parent;
            try
            {
                name = Path.GetFileName(dirPath);
                parent = Path.GetDirectoryName(dirPath);
            }
            catch
            {
                return;
            }
            if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(parent)) return;

            string kind = null;
            string markerPath = null;

            if (string.Equals(name, "node_modules", StringComparison.OrdinalIgnoreCase))
            {
                if (parent.IndexOf("\\node_modules", StringComparison.OrdinalIgnoreCase) >= 0) return;
                string pkg = Path.Combine(parent, "package.json");
                if (NativeWin32.ExistsSafe(pkg))
                {
                    kind = "node_modules";
                    markerPath = pkg;
                }
            }
            else if (string.Equals(name, ".venv", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "venv", StringComparison.OrdinalIgnoreCase))
            {
                string cfg = Path.Combine(dirPath, "pyvenv.cfg");
                if (NativeWin32.ExistsSafe(cfg))
                {
                    kind = "Python venv";
                    markerPath = cfg;
                }
            }
            else if (string.Equals(name, "target", StringComparison.OrdinalIgnoreCase))
            {
                string cargo = Path.Combine(parent, "Cargo.toml");
                if (NativeWin32.ExistsSafe(cargo))
                {
                    kind = "Rust target";
                    markerPath = cargo;
                }
            }

            if (string.IsNullOrEmpty(kind) || string.IsNullOrEmpty(markerPath)) return;

            try
            {
                DateTime markerMtime = File.GetLastWriteTimeUtc(markerPath);
                DateTime dirMtime = Directory.GetLastWriteTimeUtc(dirPath);
                DateTime newest = markerMtime > dirMtime ? markerMtime : dirMtime;
                if (newest > staleCutoffUtc) return;

                DevArtifactEntry entry = new DevArtifactEntry();
                entry.Kind = kind;
                entry.FullPath = dirPath;
                entry.ProjectRoot = parent;
                entry.SizeBytes = sizeBytes;
                entry.LastModifiedUtc = newest;
                devArtifacts.Add(entry);
            }
            catch
            {
            }
        }

        private static string ReconstructPath(string root, int frn, int[] parentFrns, string[] names)
        {
            const int RootFrn = 5;
            if (frn == RootFrn) return root;

            List<string> segments = new List<string>(8);
            int cur = frn;
            int guard = 0;
            while (cur != RootFrn && cur >= 0 && cur < parentFrns.Length && guard < MaxTreeDepth)
            {
                guard++;
                string seg = names[cur];
                if (!string.IsNullOrEmpty(seg))
                {
                    segments.Add(seg);
                }
                int p = parentFrns[cur];
                if (p == cur) break;
                cur = p;
            }

            StringBuilder sb = new StringBuilder(root.Length + segments.Count * 16);
            sb.Append(root);
            for (int i = segments.Count - 1; i >= 0; i--)
            {
                if (sb.Length > 0 && sb[sb.Length - 1] != '\\')
                {
                    sb.Append('\\');
                }
                sb.Append(segments[i]);
            }
            return sb.ToString();
        }

        private static string BuildQuickTopSegmentHint(string root, int dirFrn, int[] parentFrns, string[] names)
        {
            const int RootFrn = 5;
            int cur = dirFrn;
            int prev = dirFrn;
            int prev2 = -1;
            int guard = 0;
            while (cur != RootFrn && cur >= 0 && cur < parentFrns.Length && guard < MaxTreeDepth)
            {
                guard++;
                prev2 = prev;
                prev = cur;
                int p = parentFrns[cur];
                if (p == cur) break;
                cur = p;
            }
            string top1 = (prev >= 0 && prev < names.Length) ? names[prev] : null;
            if (string.IsNullOrEmpty(top1)) return root;
            if (prev2 >= 0 && prev2 != prev && prev2 < names.Length && !string.IsNullOrEmpty(names[prev2]))
            {
                return root + top1 + "\\" + names[prev2];
            }
            return root + top1;
        }

        private static string GetParentPathNormalized(string fullPath, string driveRoot)
        {
            string trimmed = fullPath.TrimEnd('\\');
            if (trimmed.Length <= 2) return null;
            int lastSlash = trimmed.LastIndexOf('\\');
            if (lastSlash < 0) return null;
            if (lastSlash == 2 && trimmed[1] == ':')
            {
                return driveRoot;
            }
            return trimmed.Substring(0, lastSlash);
        }

        private static string ExtractFileNameFast(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            string trimmed = path.TrimEnd('\\');
            int idx = trimmed.LastIndexOf('\\');
            if (idx < 0 || idx >= trimmed.Length - 1) return trimmed;
            return trimmed.Substring(idx + 1);
        }

        private static string CombineFast(string parent, string childName)
        {
            if (string.IsNullOrEmpty(parent)) return childName ?? "";
            if (parent.EndsWith("\\", StringComparison.Ordinal))
            {
                return parent + childName;
            }
            return parent + "\\" + childName;
        }

        private static bool SeekAndReadExact(IntPtr hFile, long byteOffset, byte[] buf, int count)
        {
            long newPos;
            if (!SetFilePointerEx(hFile, byteOffset, out newPos, FILE_BEGIN))
            {
                return false;
            }
            uint read;
            return ReadFile(hFile, buf, (uint)count, out read, IntPtr.Zero) && (int)read >= count;
        }

        private static bool IsFileRecordMagic(byte[] buf, int offset)
        {
            return buf[offset] == 0x46 && // 'F'
                   buf[offset + 1] == 0x49 && // 'I'
                   buf[offset + 2] == 0x4C && // 'L'
                   buf[offset + 3] == 0x45;   // 'E'
        }

        private static byte GetNamespacePriority(byte ns)
        {
            if (ns == 3) return 4; // Win32 & DOS
            if (ns == 1) return 3; // Win32
            if (ns == 0) return 2; // POSIX
            if (ns == 2) return 1; // DOS
            return 1;
        }

        private static DateTime FileTimeToUtcSafe(long fileTime)
        {
            if (fileTime <= 0) return DateTime.MinValue;
            try
            {
                return DateTime.FromFileTimeUtc(fileTime);
            }
            catch
            {
                return DateTime.MinValue;
            }
        }

        private static ushort ReadUInt16(byte[] buf, int pos)
        {
            return (ushort)(buf[pos] | (buf[pos + 1] << 8));
        }

        private static int ReadInt32(byte[] buf, int pos)
        {
            return buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16) | (buf[pos + 3] << 24);
        }

        private static uint ReadUInt32(byte[] buf, int pos)
        {
            return (uint)ReadInt32(buf, pos);
        }

        private static long ReadInt64(byte[] buf, int pos)
        {
            uint lo = ReadUInt32(buf, pos);
            uint hi = ReadUInt32(buf, pos + 4);
            return (long)(((ulong)hi << 32) | lo);
        }

        private static long ReadUnsignedLittleEndian(byte[] buf, int pos, int count)
        {
            long val = 0;
            for (int i = 0; i < count; i++)
            {
                val |= ((long)buf[pos + i]) << (8 * i);
            }
            return val;
        }

        private static long ReadSignedLittleEndian(byte[] buf, int pos, int count)
        {
            long val = 0;
            for (int i = 0; i < count; i++)
            {
                val |= ((long)buf[pos + i]) << (8 * i);
            }
            if (count > 0 && count < 8 && (buf[pos + count - 1] & 0x80) != 0)
            {
                val |= (-1L << (8 * count));
            }
            return val;
        }

        private static void ReportProgress(Action<string, int> callback, string message, int percent)
        {
            if (callback != null)
            {
                callback(message, percent);
            }
        }
    }
}
