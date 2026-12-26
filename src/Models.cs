using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Principal;

namespace DiskTriage
{
    public enum RiskZone
    {
        Green,
        Yellow,
        Red
    }

    public enum CleanupSource
    {
        BuiltIn,
        Winapp2
    }

    public enum CleanupActionType
    {
        DeleteDirectoryContents,
        DeleteFilesByPattern,
        DeleteSinglePath,
        WindowsUpdateCache,
        DeliveryOptimizationCache,
        DismComponentCleanup,
        EmptyRecycleBin,
        VssResize10Percent,
        VssDeleteAll,
        HibernationReduced,
        HibernationOff,
        DriverStoreClean,
        CompactOsEnable,
        InspectOnly
    }

    public class DriveUsageInfo
    {
        public string DriveRoot { get; set; }
        public long TotalBytes { get; set; }
        public long FreeBytes { get; set; }
        public long UsedBytes
        {
            get { return TotalBytes > FreeBytes ? TotalBytes - FreeBytes : 0; }
        }
        public double UsedPercent
        {
            get { return TotalBytes > 0 ? (double)UsedBytes * 100.0 / (double)TotalBytes : 0.0; }
        }

        public DriveUsageInfo()
        {
            DriveRoot = "C:\\";
        }
    }

    public class FolderEntry
    {
        public string Path { get; set; }
        public string DisplayName { get; set; }
        public long SizeBytes { get; set; }
        public long FileCount { get; set; }
        public double PercentOfUsed { get; set; }
    }

    public class LargeFileEntry
    {
        public string Path { get; set; }
        public long SizeBytes { get; set; }
        public DateTime LastWriteTime { get; set; }
        public string Extension { get; set; }
    }

    public class TargetSummary
    {
        public string Path { get; set; }
        public long SizeBytes { get; set; }
        public long FileCount { get; set; }
        public long SkippedRecent { get; set; }
        public long SkippedRedZone { get; set; }
        public long SkippedReparse { get; set; }
    }

    public class InstalledProgramEntry
    {
        public string DisplayName { get; set; }
        public string DisplayVersion { get; set; }
        public string Publisher { get; set; }
        public long EstimatedSizeBytes { get; set; }
        public string InstallLocation { get; set; }
        public string UninstallString { get; set; }
        public string QuietUninstallString { get; set; }
        public string InstallDateRaw { get; set; }
        public string InstallDateDisplay { get; set; }
        public bool IsMsi { get; set; }
        public string SourceHive { get; set; }
        public string RegistryKeyPath { get; set; }
        public bool HasMultipleVersions { get; set; }
        public string FamilyKey { get; set; }

        public InstalledProgramEntry()
        {
            DisplayName = "";
            DisplayVersion = "";
            Publisher = "";
            InstallLocation = "";
            UninstallString = "";
            QuietUninstallString = "";
            InstallDateRaw = "";
            InstallDateDisplay = "";
            SourceHive = "";
            RegistryKeyPath = "";
            FamilyKey = "";
        }
    }

    public enum AppKind
    {
        Game,
        Program,
        Portable
    }

    public enum AppDetectionSource
    {
        Registry,
        Launcher,
        Standalone
    }

    public class DetectedAppEntry
    {
        public string Name { get; set; }
        public AppKind Kind { get; set; }
        public AppDetectionSource Source { get; set; }
        public string LauncherName { get; set; }
        public string InstallPath { get; set; }
        public long SizeBytes { get; set; }
        public long FileCount { get; set; }
        public bool SizeMeasuredFromDisk { get; set; }
        public string MainExecutable { get; set; }
        public string LocalUninstallerPath { get; set; }
        public string RegistryUninstallString { get; set; }
        public string RegistryQuietUninstallString { get; set; }
        public bool IsQuietOnly { get; set; }
        public bool IsMsi { get; set; }
        public string Publisher { get; set; }
        public string Version { get; set; }
        public string InstallDate { get; set; }
        public bool HasMultipleVersions { get; set; }
        public string FamilyKey { get; set; }
        public List<string> RelatedShortcuts { get; set; }
        public string ConfidenceReason { get; set; }
        public bool CanSafeRemoveFolder { get; set; }
        public string SafeRemoveBlockReason { get; set; }

        public bool HasStandardUninstaller
        {
            get
            {
                return !string.IsNullOrEmpty(RegistryUninstallString) ||
                       !string.IsNullOrEmpty(RegistryQuietUninstallString) ||
                       !string.IsNullOrEmpty(LocalUninstallerPath);
            }
        }

        public DetectedAppEntry()
        {
            Name = "";
            Kind = AppKind.Program;
            Source = AppDetectionSource.Registry;
            LauncherName = "Реестр";
            InstallPath = "";
            MainExecutable = "";
            LocalUninstallerPath = "";
            RegistryUninstallString = "";
            RegistryQuietUninstallString = "";
            Publisher = "";
            Version = "";
            InstallDate = "";
            FamilyKey = "";
            RelatedShortcuts = new List<string>();
            ConfidenceReason = "";
            SafeRemoveBlockReason = "";
        }
    }

    public class AppFolderInspection
    {
        public string FolderPath { get; set; }
        public long TotalBytes { get; set; }
        public long FileCount { get; set; }
        public long DirCount { get; set; }
        public List<LargeFileEntry> TopFiles { get; set; }
        public List<string> TopSubfolders { get; set; }
        public bool Truncated { get; set; }

        public AppFolderInspection()
        {
            FolderPath = "";
            TopFiles = new List<LargeFileEntry>();
            TopSubfolders = new List<string>();
        }
    }

    public class AppRemoveResult
    {
        public bool Success { get; set; }
        public bool UsedRecycleBin { get; set; }
        public long DeletedFiles { get; set; }
        public long DeletedDirs { get; set; }
        public long FreedBytes { get; set; }
        public int RecycledShortcuts { get; set; }
        public string JournalPath { get; set; }
        public string Message { get; set; }
        public List<string> Errors { get; set; }

        public AppRemoveResult()
        {
            JournalPath = "";
            Message = "";
            Errors = new List<string>();
        }
    }

    public class SystemSpaceInfo
    {
        public long VssUsedBytes { get; set; }
        public long VssAllocatedBytes { get; set; }
        public long VssMaxBytes { get; set; }
        public int VssShadowCount { get; set; }
        public string VssDetails { get; set; }
        public bool VssQuerySucceeded { get; set; }

        public long HiberfilBytes { get; set; }
        public long PagefileBytes { get; set; }
        public long WinSxSBytes { get; set; }
        public long WindowsOldBytes { get; set; }
        public long RecycleBinBytes { get; set; }
        public long RecycleBinItems { get; set; }

        public bool IsAdmin { get; set; }
        public string CompactOsStatus { get; set; }
        public List<string> Notes { get; set; }

        public SystemSpaceInfo()
        {
            VssDetails = "Нет данных";
            CompactOsStatus = "";
            Notes = new List<string>();
        }
    }

    public class CleanupTarget
    {
        public string Path { get; set; }
        public string SearchPattern { get; set; }
        public bool Recursive { get; set; }
        public bool IsFile { get; set; }
        public bool DeleteRootFolder { get; set; }
        public List<string> ExcludePatterns { get; set; }

        public CleanupTarget()
        {
            SearchPattern = "*";
            Recursive = true;
            IsFile = false;
            DeleteRootFolder = false;
            ExcludePatterns = new List<string>();
        }
    }

    public class CleanupItem
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Category { get; set; }
        public string SubCategory { get; set; }
        public CleanupSource Source { get; set; }
        public RiskZone Zone { get; set; }
        public CleanupActionType ActionType { get; set; }
        public string Description { get; set; }
        public string Warning { get; set; }
        public bool InspectOnly { get; set; }
        public bool DefaultChecked { get; set; }
        public bool IsChecked { get; set; }
        public bool RequiresAdmin { get; set; }
        public int MinAgeHours { get; set; }
        public bool CheckPhotoshopClosed { get; set; }
        public string PrimaryOpenPath { get; set; }

        public List<CleanupTarget> Targets { get; set; }
        public List<string> AllowedRoots { get; set; }
        public List<string> FoundEntries { get; set; }
        public List<TargetSummary> TargetSummaries { get; set; }
        public List<LargeFileEntry> TopFiles { get; set; }

        public long EstimatedBytes { get; set; }
        public long EstimatedFiles { get; set; }
        public long SkippedRecentFiles { get; set; }
        public long SkippedRedZoneFiles { get; set; }
        public long SkippedReparsePoints { get; set; }
        public string StatusText { get; set; }

        public CleanupItem()
        {
            SubCategory = "";
            Source = CleanupSource.BuiltIn;
            Targets = new List<CleanupTarget>();
            AllowedRoots = new List<string>();
            FoundEntries = new List<string>();
            TargetSummaries = new List<TargetSummary>();
            TopFiles = new List<LargeFileEntry>();
            StatusText = "";
        }
    }

    public class DuplicateFileEntry
    {
        public int GroupId { get; set; }
        public string Path { get; set; }
        public string FileName { get; set; }
        public string Directory { get; set; }
        public long SizeBytes { get; set; }
        public DateTime LastWriteTime { get; set; }
        public bool IsRecommendedOriginal { get; set; }
        public bool IsSelectedForRecycle { get; set; }
        public uint VolumeSerial { get; set; }
        public ulong FileIndex { get; set; }

        public DuplicateFileEntry()
        {
            Path = "";
            FileName = "";
            Directory = "";
        }
    }

    public class DuplicateGroup
    {
        public int GroupId { get; set; }
        public long SizeBytes { get; set; }
        public string FullSha256 { get; set; }
        public List<DuplicateFileEntry> Files { get; set; }

        public long WastedBytes
        {
            get { return Files != null && Files.Count > 1 ? SizeBytes * (Files.Count - 1) : 0L; }
        }

        public DuplicateGroup()
        {
            FullSha256 = "";
            Files = new List<DuplicateFileEntry>();
        }
    }

    public class DuplicateScanResult
    {
        public string RootPath { get; set; }
        public long MinSizeBytes { get; set; }
        public DateTime ScannedAt { get; set; }
        public double DurationSeconds { get; set; }
        public bool Cancelled { get; set; }
        public long TotalFilesScanned { get; set; }
        public long CandidateFilesHashed { get; set; }
        public long SkippedHardlinks { get; set; }
        public long SkippedCloudOrReparse { get; set; }
        public long TotalWastedBytes { get; set; }
        public long TotalDuplicateCopies { get; set; }
        public List<DuplicateGroup> Groups { get; set; }

        public DuplicateScanResult()
        {
            RootPath = "";
            ScannedAt = DateTime.Now;
            Groups = new List<DuplicateGroup>();
        }
    }

    public class DuplicateRecycleResult
    {
        public bool Success { get; set; }
        public long MovedCount { get; set; }
        public long FreedBytes { get; set; }
        public long SkippedCount { get; set; }
        public List<string> MovedPaths { get; set; }
        public List<string> Errors { get; set; }
        public string Message { get; set; }

        public DuplicateRecycleResult()
        {
            MovedPaths = new List<string>();
            Errors = new List<string>();
            Message = "";
        }
    }

    public class ScanResult
    {
        public string DriveRoot { get; set; }
        public DateTime ScannedAt { get; set; }
        public double DurationSeconds { get; set; }
        public bool Cancelled { get; set; }

        public DriveUsageInfo DriveBefore { get; set; }
        public DriveUsageInfo DriveAfter { get; set; }
        public SystemSpaceInfo SystemInfo { get; set; }

        public List<FolderEntry> TopFolders { get; set; }
        public List<LargeFileEntry> TopLargeFiles { get; set; }
        public List<CleanupItem> CleanupItems { get; set; }
        public List<InstalledProgramEntry> InstalledPrograms { get; set; }
        public List<DetectedAppEntry> DetectedApps { get; set; }
        public List<DevArtifactEntry> AbandonedDevArtifacts { get; set; }
        public List<LeftoverEntry> Leftovers { get; set; }
        public bool UsedMftScanner { get; set; }
        public TreemapNode TreemapRoot { get; set; }
        public DiskDiffReport SnapshotDiff { get; set; }
        public List<ColdStorageBucket> ColdStorageBuckets { get; set; }
        public List<UnpackedArchiveEntry> UnpackedArchives { get; set; }
        public UsnJournalInfo UsnInfo { get; set; }
        public List<OrphanedProfileEntry> OrphanedProfiles { get; set; }

        public long ScannedBytes { get; set; }
        public long UnaccountedSystemBytes { get; set; }
        public long TotalFilesScanned { get; set; }
        public long TotalDirsScanned { get; set; }
        public long SkippedReparsePoints { get; set; }
        public long SkippedCloudFiles { get; set; }
        public long AccessDeniedCount { get; set; }

        public ScanResult()
        {
            DriveRoot = "C:\\";
            ScannedAt = DateTime.Now;
            DriveBefore = new DriveUsageInfo();
            DriveAfter = new DriveUsageInfo();
            SystemInfo = new SystemSpaceInfo();
            TopFolders = new List<FolderEntry>();
            TopLargeFiles = new List<LargeFileEntry>();
            CleanupItems = new List<CleanupItem>();
            InstalledPrograms = new List<InstalledProgramEntry>();
            DetectedApps = new List<DetectedAppEntry>();
            AbandonedDevArtifacts = new List<DevArtifactEntry>();
            Leftovers = new List<LeftoverEntry>();
            ColdStorageBuckets = new List<ColdStorageBucket>();
            UnpackedArchives = new List<UnpackedArchiveEntry>();
            UsnInfo = new UsnJournalInfo();
            OrphanedProfiles = new List<OrphanedProfileEntry>();
        }
    }

    public class CleanLiveProgress
    {
        public long ProcessedBytes { get; set; }
        public long ProcessedFiles { get; set; }
        public long ProtectedCount { get; set; }
        public string CurrentCategory { get; set; }
        public string CurrentPath { get; set; }
        public int Percent { get; set; }
        public bool IsDryRun { get; set; }
        public double ElapsedSeconds { get; set; }

        public CleanLiveProgress()
        {
            CurrentCategory = "";
            CurrentPath = "";
        }
    }

    public class CleanItemResult
    {
        public string ItemId { get; set; }
        public string ItemName { get; set; }
        public CleanupSource Source { get; set; }
        public RiskZone Zone { get; set; }
        public bool DryRun { get; set; }
        public bool Success { get; set; }
        public long FreedBytes { get; set; }
        public long DeletedFiles { get; set; }
        public long DeletedDirs { get; set; }
        public long SkippedLocked { get; set; }
        public long SkippedRecent { get; set; }
        public long BlockedRedZone { get; set; }
        public long SkippedReparse { get; set; }
        public string Message { get; set; }
        public List<string> LockedFilePaths { get; set; }

        public CleanItemResult()
        {
            Source = CleanupSource.BuiltIn;
            Message = "";
            LockedFilePaths = new List<string>();
        }
    }

    public class CleanSummary
    {
        public string DriveRoot { get; set; }
        public bool DryRun { get; set; }
        public DateTime ExecutedAt { get; set; }
        public double DurationSeconds { get; set; }

        public long TotalFreedBytes { get; set; }
        public long TotalDeletedFiles { get; set; }
        public long TotalDeletedDirs { get; set; }
        public long TotalSkippedLocked { get; set; }
        public long TotalSkippedRecent { get; set; }
        public long TotalBlockedRedZone { get; set; }
        public long TotalSkippedReparse { get; set; }

        public long DuplicatesMovedCount { get; set; }
        public long DuplicatesFreedBytes { get; set; }
        public DuplicateRecycleResult DuplicateCleanup { get; set; }

        public DriveUsageInfo DriveBefore { get; set; }
        public DriveUsageInfo DriveAfter { get; set; }
        public List<CleanItemResult> Items { get; set; }
        public List<string> LockedFilePaths { get; set; }
        public string JournalPath { get; set; }
        public int JournalEntryCount { get; set; }

        public CleanSummary()
        {
            DriveRoot = "C:\\";
            ExecutedAt = DateTime.Now;
            Items = new List<CleanItemResult>();
            LockedFilePaths = new List<string>();
            JournalPath = "";
        }
    }

    public enum SecurityRemediationKind
    {
        None,
        RemoveDefenderExclusionPath,
        RemoveDefenderExclusionProcess,
        RemoveDefenderExclusionExtension,
        RemoveStartupRunValue,
        RecycleStartupShortcut,
        DisableScheduledTask,
        CommentHostsEntry,
        TerminateProcess,
        RemoveWmiSubscription,
        RemoveIfeoHijack,
        RestoreWinlogonValue,
        ClearAppInitDlls,
        DisableSuspiciousService,
        RemoveBrowserForceExtension,
        DisableSystemProxy,
        QuarantineFile,
        RemoveComHijack,
        DisablePowerShellProfile,
        RemoveActiveSetup,
        RemoveLogonScript,
        RestoreDefenseSetting,
        ResetDnsToDhcp,
        RemoveUserRootCert,
        DeleteAdsStream,
        ResetFileAclAndQuarantine
    }

    public class SecurityFinding
    {
        public string Severity { get; set; }
        public string Category { get; set; }
        public string Title { get; set; }
        public string Detail { get; set; }
        public string Path { get; set; }
        public string PayloadFilePath { get; set; }

        public SecurityRemediationKind RemediationKind { get; set; }
        public string RemediationTarget { get; set; }
        public string RemediationSubTarget { get; set; }
        public string RemediationLabel { get; set; }
        public bool RequiresAdmin { get; set; }
        public bool IsSelectedForFix { get; set; }
        public bool IsTrusted { get; set; }
        public string OriginalSeverity { get; set; }
        public SecurityRemediationKind OriginalRemediationKind { get; set; }

        public bool CanRemediate
        {
            get { return !IsTrusted && RemediationKind != SecurityRemediationKind.None; }
        }

        public SecurityFinding()
        {
            Severity = "INFO";
            Category = "";
            Title = "";
            Detail = "";
            Path = "";
            PayloadFilePath = "";
            RemediationKind = SecurityRemediationKind.None;
            RemediationTarget = "";
            RemediationSubTarget = "";
            RemediationLabel = "";
            RequiresAdmin = false;
            IsSelectedForFix = false;
            IsTrusted = false;
            OriginalSeverity = "";
            OriginalRemediationKind = SecurityRemediationKind.None;
        }
    }

    public class DefenderExclusionBackupEntry
    {
        public SecurityRemediationKind Kind { get; set; }
        public string Value { get; set; }

        public DefenderExclusionBackupEntry()
        {
            Kind = SecurityRemediationKind.None;
            Value = "";
        }

        public DefenderExclusionBackupEntry(SecurityRemediationKind kind, string value)
        {
            Kind = kind;
            Value = value ?? "";
        }
    }

    public class SecurityRemediationItemResult
    {
        public SecurityRemediationKind Kind { get; set; }
        public string Title { get; set; }
        public string Target { get; set; }
        public bool Success { get; set; }
        public string Message { get; set; }

        public SecurityRemediationItemResult()
        {
            Kind = SecurityRemediationKind.None;
            Title = "";
            Target = "";
            Success = false;
            Message = "";
        }
    }

    public class SecurityRemediationSummary
    {
        public DateTime ExecutedAt { get; set; }
        public int TotalAttempted { get; set; }
        public int Succeeded { get; set; }
        public int Failed { get; set; }
        public bool Cancelled { get; set; }
        public string DefenderBackupPath { get; set; }
        public List<SecurityRemediationItemResult> Items { get; set; }

        public SecurityRemediationSummary()
        {
            ExecutedAt = DateTime.Now;
            DefenderBackupPath = "";
            Items = new List<SecurityRemediationItemResult>();
        }
    }

    public class SecurityReport
    {
        public readonly object SyncRoot = new object();

        public DateTime CheckedAt { get; set; }
        public bool IsAdmin { get; set; }

        public bool DefenderKnown { get; set; }
        public bool DefenderEnabled { get; set; }
        public bool RealTimeProtectionEnabled { get; set; }
        public int SignatureAgeDays { get; set; }
        public string SignatureVersion { get; set; }
        public string DefenderStatusText { get; set; }

        public List<string> DefenderExclusions { get; set; }
        public List<SecurityFinding> StartupItems { get; set; }
        public List<SecurityFinding> SuspiciousTasks { get; set; }
        public List<string> HostsEntries { get; set; }
        public List<SecurityFinding> SuspiciousProcesses { get; set; }
        public List<string> TopCpuProcesses { get; set; }
        public List<NetworkConnectionEntry> SuspiciousConnections { get; set; }

        public bool QuickScanRun { get; set; }
        public int QuickScanExitCode { get; set; }
        public string QuickScanSummary { get; set; }

        public bool HollowsHunterRun { get; set; }
        public string HollowsHunterSummary { get; set; }

        public List<SecurityFinding> Findings { get; set; }
        public string Verdict { get; set; }

        public SecurityReport()
        {
            CheckedAt = DateTime.Now;
            SignatureAgeDays = -1;
            SignatureVersion = "Неизвестно";
            DefenderStatusText = "Проверка не выполнялась";
            DefenderExclusions = new List<string>();
            StartupItems = new List<SecurityFinding>();
            SuspiciousTasks = new List<SecurityFinding>();
            HostsEntries = new List<string>();
            SuspiciousProcesses = new List<SecurityFinding>();
            TopCpuProcesses = new List<string>();
            SuspiciousConnections = new List<NetworkConnectionEntry>();
            QuickScanSummary = "Не запускалось";
            HollowsHunterSummary = "Не запускалось";
            Findings = new List<SecurityFinding>();
            Verdict = "Не проверялось";
        }
    }

    public class LeftoverEntry
    {
        public string FolderName { get; set; }
        public string FullPath { get; set; }
        public long SizeBytes { get; set; }
        public long FileCount { get; set; }
        public DateTime LastModifiedUtc { get; set; }
        public string Confidence { get; set; }
        public bool HasSavesWarning { get; set; }
        public string Note { get; set; }

        public LeftoverEntry()
        {
            FolderName = "";
            FullPath = "";
            Confidence = "Medium";
            Note = "";
        }
    }

    public class DriverPackageEntry
    {
        public string PublishedName { get; set; }
        public string OriginalName { get; set; }
        public string ProviderName { get; set; }
        public string ClassName { get; set; }
        public string ClassGuid { get; set; }
        public string Version { get; set; }
        public string Date { get; set; }
        public bool IsActive { get; set; }
        public long EstimatedBytes { get; set; }
        public bool CanSafelyDelete { get; set; }

        public DriverPackageEntry()
        {
            PublishedName = "";
            OriginalName = "";
            ProviderName = "";
            ClassName = "";
            ClassGuid = "";
            Version = "";
            Date = "";
        }
    }

    public class LockingProcessInfo
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string AppName { get; set; }
        public bool IsCriticalSystem { get; set; }
        public string ExecutablePath { get; set; }
        public DateTime StartTimeUtc { get; set; }

        public LockingProcessInfo()
        {
            ProcessName = "";
            AppName = "";
            ExecutablePath = "";
        }
    }

    public class QuarantineEntry
    {
        public string Id { get; set; }
        public string QuarantinePath { get; set; }
        public string MetaPath { get; set; }
        public string OriginalPath { get; set; }
        public string Sha256 { get; set; }
        public long SizeBytes { get; set; }
        public DateTime QuarantinedAtUtc { get; set; }
        public string ThreatCategory { get; set; }
        public string ThreatTitle { get; set; }
        public string PersistenceAction { get; set; }

        public QuarantineEntry()
        {
            Id = "";
            QuarantinePath = "";
            MetaPath = "";
            OriginalPath = "";
            Sha256 = "";
            ThreatCategory = "";
            ThreatTitle = "";
            PersistenceAction = "";
        }
    }

    public class DevArtifactEntry
    {
        public string Kind { get; set; }
        public string FullPath { get; set; }
        public string ProjectRoot { get; set; }
        public long SizeBytes { get; set; }
        public DateTime LastModifiedUtc { get; set; }

        public DevArtifactEntry()
        {
            Kind = "";
            FullPath = "";
            ProjectRoot = "";
        }
    }

    public class TreemapNode
    {
        public string Name { get; set; }
        public string FullPath { get; set; }
        public long SizeBytes { get; set; }
        public long FileCount { get; set; }
        public bool IsDirectory { get; set; }
        public List<TreemapNode> Children { get; set; }

        public TreemapNode()
        {
            Name = "";
            FullPath = "";
            Children = new List<TreemapNode>();
        }
    }

    public class FolderDeltaEntry
    {
        public string Path { get; set; }
        public long PreviousBytes { get; set; }
        public long CurrentBytes { get; set; }
        public long DeltaBytes { get; set; }

        public FolderDeltaEntry()
        {
            Path = "";
        }
    }

    public class DiskDiffReport
    {
        public string DriveRoot { get; set; }
        public DateTime PreviousSnapshotUtc { get; set; }
        public DateTime CurrentSnapshotUtc { get; set; }
        public long TotalDeltaBytes { get; set; }
        public List<FolderDeltaEntry> GrownFolders { get; set; }
        public List<FolderDeltaEntry> ShrunkFolders { get; set; }

        public DiskDiffReport()
        {
            DriveRoot = "C:\\";
            GrownFolders = new List<FolderDeltaEntry>();
            ShrunkFolders = new List<FolderDeltaEntry>();
        }
    }

    public class ColdStorageBucket
    {
        public string Category { get; set; }
        public long BytesOver1Year { get; set; }
        public long BytesOver2Years { get; set; }
        public int FileCount { get; set; }

        public ColdStorageBucket()
        {
            Category = "";
        }
    }

    public class UnpackedArchiveEntry
    {
        public string ArchivePath { get; set; }
        public long ArchiveBytes { get; set; }
        public string MatchingFolderPath { get; set; }
        public long FolderBytes { get; set; }
        public DateTime LastWriteUtc { get; set; }

        public UnpackedArchiveEntry()
        {
            ArchivePath = "";
            MatchingFolderPath = "";
        }
    }

    public class CompressionEstimate
    {
        public string TargetPath { get; set; }
        public long TotalBytes { get; set; }
        public long EstimatedSavedBytes { get; set; }
        public double EstimatedRatio { get; set; }
        public int SampledFiles { get; set; }
        public bool Recommended { get; set; }
        public string Summary { get; set; }

        public CompressionEstimate()
        {
            TargetPath = "";
            Summary = "";
        }
    }

    public class CompressionResult
    {
        public bool Success { get; set; }
        public long BytesBefore { get; set; }
        public long BytesAfter { get; set; }
        public long SavedBytes { get; set; }
        public int ProcessedFiles { get; set; }
        public string Message { get; set; }

        public CompressionResult()
        {
            Message = "";
        }
    }

    public class HardlinkDedupeResult
    {
        public bool Success { get; set; }
        public int LinkedCount { get; set; }
        public long SavedBytes { get; set; }
        public int SkippedCount { get; set; }
        public string Message { get; set; }
        public List<string> Errors { get; set; }

        public HardlinkDedupeResult()
        {
            Message = "";
            Errors = new List<string>();
        }
    }

    public class UsnJournalInfo
    {
        public bool Available { get; set; }
        public long CurrentSizeBytes { get; set; }
        public long MaxSizeBytes { get; set; }
        public string StatusText { get; set; }

        public UsnJournalInfo()
        {
            StatusText = "";
        }
    }

    public class OrphanedProfileEntry
    {
        public string FolderName { get; set; }
        public string FullPath { get; set; }
        public long SizeBytes { get; set; }
        public DateTime LastModifiedUtc { get; set; }
        public string Reason { get; set; }

        public OrphanedProfileEntry()
        {
            FolderName = "";
            FullPath = "";
            Reason = "";
        }
    }

    public class AdsStreamEntry
    {
        public string FilePath { get; set; }
        public string StreamName { get; set; }
        public long SizeBytes { get; set; }
        public bool IsSuspiciousExecutable { get; set; }

        public AdsStreamEntry()
        {
            FilePath = "";
            StreamName = "";
        }
    }

    public class NetworkConnectionEntry
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ExecutablePath { get; set; }
        public string LocalEndpoint { get; set; }
        public string RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public string State { get; set; }
        public bool IsSigned { get; set; }
        public bool IsSuspiciousLocation { get; set; }

        public NetworkConnectionEntry()
        {
            ProcessName = "";
            ExecutablePath = "";
            LocalEndpoint = "";
            RemoteAddress = "";
            State = "";
        }
    }

    public class FileReputationInfo
    {
        public string FilePath { get; set; }
        public string Sha256 { get; set; }
        public long SizeBytes { get; set; }
        public double Entropy { get; set; }
        public bool LooksPacked { get; set; }
        public bool HasValidSignature { get; set; }
        public string SignerName { get; set; }
        public string VirusTotalUrl { get; set; }

        public FileReputationInfo()
        {
            FilePath = "";
            Sha256 = "";
            SignerName = "";
            VirusTotalUrl = "";
        }
    }

    public static class FormatHelper
    {
        public static string FormatBytes(long bytes)
        {
            if (bytes < 0)
            {
                return "-" + FormatBytes(-bytes);
            }
            string[] units = new string[] { "Б", "КБ", "МБ", "ГБ", "ТБ" };
            double val = (double)bytes;
            int idx = 0;
            while (val >= 1024.0 && idx < units.Length - 1)
            {
                val /= 1024.0;
                idx++;
            }
            if (idx == 0)
            {
                return string.Format(CultureInfo.InvariantCulture, "{0} {1}", bytes, units[0]);
            }
            return string.Format(CultureInfo.GetCultureInfo("ru-RU"), "{0:N2} {1}", val, units[idx]);
        }

        public static string NormalizeDriveRoot(string input)
        {
            if (string.IsNullOrEmpty(input))
            {
                string sys = Path.GetPathRoot(Environment.SystemDirectory);
                return string.IsNullOrEmpty(sys) ? "C:\\" : sys;
            }
            string trimmed = input.Trim().Trim('"');
            if (trimmed.Length == 1 && char.IsLetter(trimmed[0]))
            {
                return char.ToUpperInvariant(trimmed[0]) + ":\\";
            }
            if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
            {
                return char.ToUpperInvariant(trimmed[0]) + ":\\";
            }
            try
            {
                string root = Path.GetPathRoot(trimmed);
                if (!string.IsNullOrEmpty(root))
                {
                    if (!root.EndsWith("\\", StringComparison.Ordinal))
                    {
                        root += "\\";
                    }
                    return root.ToUpperInvariant();
                }
            }
            catch
            {
            }
            return "C:\\";
        }

        public static bool IsAdministrator()
        {
            try
            {
                WindowsIdentity identity = WindowsIdentity.GetCurrent();
                if (identity == null)
                {
                    return false;
                }
                WindowsPrincipal principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        public static string EnsureLongPath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return path;
            }
            string norm = path.Replace('/', '\\');
            if (norm.StartsWith("\\\\?\\", StringComparison.Ordinal))
            {
                return norm;
            }
            if (norm.StartsWith("\\\\", StringComparison.Ordinal))
            {
                return "\\\\?\\UNC\\" + norm.Substring(2);
            }
            return "\\\\?\\" + norm;
        }

        public static string StripLongPath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return path;
            }
            if (path.StartsWith("\\\\?\\UNC\\", StringComparison.Ordinal))
            {
                return "\\\\" + path.Substring(8);
            }
            if (path.StartsWith("\\\\?\\", StringComparison.Ordinal))
            {
                return path.Substring(4);
            }
            return path;
        }

        private static string _cachedAppVersion;

        public static string AppVersion
        {
            get
            {
                if (_cachedAppVersion != null) return _cachedAppVersion;
                try
                {
                    System.Reflection.Assembly asm = System.Reflection.Assembly.GetExecutingAssembly();
                    object[] attrs = asm.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false);
                    if (attrs != null && attrs.Length > 0)
                    {
                        System.Reflection.AssemblyInformationalVersionAttribute iv = attrs[0] as System.Reflection.AssemblyInformationalVersionAttribute;
                        if (iv != null && !string.IsNullOrEmpty(iv.InformationalVersion))
                        {
                            _cachedAppVersion = iv.InformationalVersion;
                            return _cachedAppVersion;
                        }
                    }
                    Version v = asm.GetName().Version;
                    if (v != null)
                    {
                        _cachedAppVersion = string.Format("{0}.{1}.{2}", v.Major, v.Minor, v.Build);
                        return _cachedAppVersion;
                    }
                }
                catch { }
                _cachedAppVersion = "6.0.0";
                return _cachedAppVersion;
            }
        }

        public static string AppVersionShort
        {
            get
            {
                string v = AppVersion;
                string[] parts = v.Split('.');
                if (parts.Length >= 2) return "v" + parts[0] + "." + parts[1];
                return "v" + v;
            }
        }

        private static readonly object _writableDirLock = new object();
        private static string _cachedWritableDataDir;

        public static string GetWritableDataDirectory()
        {
            if (_cachedWritableDataDir != null)
            {
                return _cachedWritableDataDir;
            }

            lock (_writableDirLock)
            {
                if (_cachedWritableDataDir != null)
                {
                    return _cachedWritableDataDir;
                }

                string preferredDir = "";
                try
                {
                    preferredDir = AppDomain.CurrentDomain.BaseDirectory;
                }
                catch
                {
                    preferredDir = "";
                }

                string fallbackDir = "";
                try
                {
                    string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    if (!string.IsNullOrEmpty(localAppData))
                    {
                        fallbackDir = Path.Combine(localAppData, "DiskTriage");
                    }
                }
                catch
                {
                    fallbackDir = "";
                }

                if (string.IsNullOrEmpty(fallbackDir))
                {
                    try
                    {
                        fallbackDir = Path.Combine(Path.GetTempPath(), "DiskTriage");
                    }
                    catch
                    {
                        fallbackDir = "DiskTriage";
                    }
                }

                _cachedWritableDataDir = ResolveWritableDataDirectory(preferredDir, fallbackDir);
                return _cachedWritableDataDir;
            }
        }

        public static string ResolveWritableDataDirectory(string preferredDir, string fallbackDir)
        {
            if (!string.IsNullOrEmpty(preferredDir))
            {
                string trimmedPreferred = preferredDir.Trim();
                if (!string.IsNullOrEmpty(trimmedPreferred) && TryProbeDirectoryWritable(trimmedPreferred))
                {
                    return trimmedPreferred;
                }
            }

            string targetFallback = fallbackDir;
            if (string.IsNullOrEmpty(targetFallback))
            {
                try
                {
                    targetFallback = Path.Combine(Path.GetTempPath(), "DiskTriage");
                }
                catch
                {
                    targetFallback = "DiskTriage";
                }
            }
            else
            {
                targetFallback = targetFallback.Trim();
            }

            try
            {
                if (!Directory.Exists(targetFallback))
                {
                    Directory.CreateDirectory(targetFallback);
                }
            }
            catch
            {
            }

            return targetFallback;
        }

        private static bool TryProbeDirectoryWritable(string dirPath)
        {
            if (string.IsNullOrEmpty(dirPath))
            {
                return false;
            }

            string probePath = null;
            try
            {
                if (File.Exists(dirPath))
                {
                    return false;
                }
                if (!Directory.Exists(dirPath))
                {
                    Directory.CreateDirectory(dirPath);
                }

                probePath = Path.Combine(dirPath, ".dt_write_probe_" + Guid.NewGuid().ToString("N") + ".tmp");
                using (FileStream fs = new FileStream(probePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.WriteByte(0);
                    fs.Flush();
                }

                File.Delete(probePath);
                probePath = null;
                return true;
            }
            catch
            {
                if (!string.IsNullOrEmpty(probePath))
                {
                    try
                    {
                        if (File.Exists(probePath))
                        {
                            File.Delete(probePath);
                        }
                    }
                    catch
                    {
                    }
                }
                return false;
            }
        }

        public static string GetToolsDirectory()
        {
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                return Path.Combine(baseDir, "tools");
            }
            catch
            {
                return "tools";
            }
        }

        public static string GetRulesDirectory()
        {
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                return Path.Combine(baseDir, "rules");
            }
            catch
            {
                return "rules";
            }
        }

        public static string GetWritableRulesDirectory()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "rules");
            }
            catch
            {
                return "rules";
            }
        }

        public static string GetBackupsDirectory()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "backups");
            }
            catch
            {
                return "backups";
            }
        }

        public static string GetQuarantineDirectory()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "quarantine");
            }
            catch
            {
                return "quarantine";
            }
        }

        public static string GetSnapshotsDirectory()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "snapshots");
            }
            catch
            {
                return "snapshots";
            }
        }

        public static string GetLogsDirectory()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "logs");
            }
            catch
            {
                return "logs";
            }
        }

        public static string GetTrustedStorePath()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "trusted.ini");
            }
            catch
            {
                return "trusted.ini";
            }
        }

        public static string GetSettingsPath()
        {
            try
            {
                return Path.Combine(GetWritableDataDirectory(), "settings.ini");
            }
            catch
            {
                return "settings.ini";
            }
        }
    }
}
