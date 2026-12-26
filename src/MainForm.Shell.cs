using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DiskTriage
{
    public partial class MainForm : Form
    {
        // Runtime state
        private ScanResult _scanResult;
        private CleanSummary _lastRealCleanSummary;
        private CleanSummary _lastDryRunSummary;
        private SecurityReport _securityReport;
        private DuplicateScanResult _dupScanResult;
        private List<InstalledProgramEntry> _allPrograms = new List<InstalledProgramEntry>();
        private List<DetectedAppEntry> _detectedApps = new List<DetectedAppEntry>();
        private List<LeftoverEntry> _leftovers = new List<LeftoverEntry>();
        private DriveUsageInfo _initialDriveUsage;
        private DriveUsageInfo _currentDriveUsage;
        private CancellationTokenSource _cts;
        private bool _isBusy;
        private bool _isCleaningActive;
        private bool _isDupScanning;
        private bool _updatingChecks;
        private int _tempProtectionHours = 24;
        private AppSettings _appSettings;
        private CleanupProfile _currentCleanupProfile = CleanupProfile.Normal;
        private bool _loadingSettings;
        private string _lastReportPath;
        private string _dupCustomFolder = "";

        // Top bar
        private DarkComboBox _cmbDrives;
        private DarkButton _btnQuickAudit;
        private DarkButton _btnFullInspect;
        private DarkButton _btnCancel;
        private DarkButton _btnElevate;
        private DarkBadgeLabel _badgeAdmin;
        private Label _lblDriveSummary;
        private DarkDiskBar _diskBar;

        // Navigation & Pages
        private DarkNavBar _navBar;
        private Panel _pageHost;
        private Panel _pageDisk;
        private Panel _pageCleanup;
        private Panel _pageDuplicates;
        private Panel _pageSecurity;
        private Panel _pageReport;

        // Tab 1: Disk Overview
        private DarkMetricCard _cardVss;
        private DarkMetricCard _cardHiber;
        private DarkMetricCard _cardPage;
        private DarkMetricCard _cardWinSxS;
        private DarkMetricCard _cardWinOld;
        private DarkMetricCard _cardRecycle;
        private DarkSubTabBar _subTabsDisk;
        private Panel _pnlDiskActions;
        private DarkButton _btnOpenDiskItem;
        private DarkButton _btnWinDirStat;
        private DarkButton _btnDiskInsights;
        private Panel _pnlDiskViewHost;
        private Panel _viewTopFolders;
        private Panel _viewLargeFiles;
        private Panel _viewPrograms;
        private Panel _viewLeftovers;
        private Panel _viewTreemap;
        private DarkTreemapControl _treemapControl;
        private DarkListView _lvTopFolders;
        private DarkListView _lvLargeFiles;
        private DarkListView _lvPrograms;
        private DarkListView _lvLeftovers;
        private DarkButton _btnScanLeftovers;
        private DarkButton _btnOpenLeftoverFolder;
        private DarkButton _btnRecycleLeftovers;
        private Label _lblLeftoversSummary;
        private DarkComboBox _cmbAppKindFilter;
        private DarkTextBox _txtProgramSearch;
        private DarkButton _btnScanApps;
        private Panel _pnlAppActionCard;
        private Label _lblAppCardTitle;
        private Label _lblAppCardPath;
        private DarkButton _btnAppInspectFiles;
        private DarkButton _btnAppOpenFolder;
        private DarkButton _btnAppStandardUninstall;
        private DarkButton _btnAppRemoveFolder;
        private DarkButton _btnAppRemoveShortcuts;
        private DarkButton _btnAppCompress;
        private ToolTip _appToolTip;
        private Label _lblScanStats;

        // Tab 2: Cleanup
        private DarkButton _btnSelectGreen;
        private DarkButton _btnUnselectAll;
        private DarkButton _btnShowCategoryFiles;
        private DarkButton _btnOpenCleanupPath;
        private DarkButton _btnDryRun;
        private DarkButton _btnCleanSelected;
        private DarkButton _btnLockedFiles;
        private DarkComboBox _cmbCleanupProfile;
        private DarkComboBox _cmbCleanupSource;
        private DarkTextBox _txtCleanupSearch;
        private DarkToggleSwitch _chkHideEmpty;
        private DarkStepSlider _sliderTempProtection;
        private DarkButton _btnUpdateWinapp2;
        private Label _lblWinapp2Status;
        private DarkCleanTelemetryPanel _cleanTelemetry;
        private DarkListView _lvCleanup;
        private DarkTextBox _txtCleanupDetails;

        // Tab 3: Duplicates
        private DarkComboBox _cmbDupScope;
        private DarkButton _btnDupBrowse;
        private DarkStepSlider _sliderDupMinSize;
        private DarkButton _btnDupScan;
        private DarkButton _btnDupStop;
        private Label _lblDupScopePath;
        private Label _lblDupSummary;
        private DarkButton _btnDupSelectCopies;
        private DarkButton _btnDupUnselect;
        private DarkButton _btnDupOpen;
        private DarkButton _btnDupHardlink;
        private DarkButton _btnDupRecycle;
        private DarkListView _lvDuplicates;
        private DarkTextBox _txtDupSelectedInfo;

        // Tab 4: Security
        private DarkButton _btnExpressTriage;
        private DarkButton _btnDefenderQuickScan;
        private DarkButton _btnHollowsHunter;
        private DarkButton _btnSecSelectAlertWarn;
        private DarkButton _btnSecUnselectAll;
        private DarkButton _btnSecOpenPath;
        private DarkButton _btnSecQuarantine;
        private DarkButton _btnSecUnlocker;
        private DarkButton _btnSecRemediate;
        private DarkButton _btnSecTrust;
        private DarkButton _btnSecUntrust;
        private DarkButton _btnSecRestoreExcl;
        private DarkButton _btnSecReputation;
        private DarkToggleSwitch _chkSecShowTrusted;
        private Label _lblSecSelectedCount;
        private DarkBadgeLabel _badgeSecurityVerdict;
        private DarkMetricCard _cardSecDefender;
        private DarkMetricCard _cardSecExclHosts;
        private DarkMetricCard _cardSecStartupTasks;
        private DarkMetricCard _cardSecProcScans;
        private Label _lblSecTopCpu;
        private DarkListView _lvSecurityFindings;

        // Tab 5: Report
        private DarkButton _btnGenerateOpenReport;
        private DarkButton _btnSaveReportAs;
        private DarkButton _btnOpenReportFolder;
        private DarkTextBox _txtReportPreview;

        // Bottom Status Bar
        private DarkStatusBar _statusBar;

        public MainForm()
        {
            _appSettings = AppSettings.Load();
            _currentCleanupProfile = _appSettings.CleanupProfile;
            _tempProtectionHours = AppSettings.NormalizeTempHours(_appSettings.TempMinAgeHours);

            _loadingSettings = true;
            try
            {
                InitializeUi();
            }
            finally
            {
                _loadingSettings = false;
            }

            LoadDrives();
            UpdateOptionalToolsState();
            RefreshWinapp2StatusLabel();
            ResetDriveState(GetSelectedDriveRoot());
            LoadInstalledProgramsAsync(false);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_isCleaningActive)
            {
                e.Cancel = true;
                DarkMessageBox.Show(
                    this,
                    "Идёт активная очистка (могут быть временно остановлены службы Windows Update / BITS).\r\n" +
                    "Дождитесь завершения операции или нажмите «Отмена».",
                    "DiskTriage — Идёт очистка",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return;
            }
            if (_isBusy && _cts != null)
            {
                try { _cts.Cancel(); } catch { }
            }
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                DisposeCts();
                if (_appToolTip != null)
                {
                    try { _appToolTip.Dispose(); } catch { }
                    _appToolTip = null;
                }
            }
            base.Dispose(disposing);
        }

        private void ResetCts()
        {
            DisposeCts();
            _cts = new CancellationTokenSource();
        }

        private void DisposeCts()
        {
            if (_cts != null)
            {
                try { _cts.Dispose(); } catch { }
                _cts = null;
            }
        }

        // =========================================================================
        // UI Construction (Graphite & Forest Emerald, 0 white spots, 0 emojis)
        // =========================================================================
        private void InitializeUi()
        {
            bool isAdmin = FormatHelper.IsAdministrator();
            Theme.StyleForm(this);
            this.AutoScaleDimensions = new SizeF(96F, 96F);
            this.AutoScaleMode = AutoScaleMode.Dpi;
            this.Text = "DiskTriage " + FormatHelper.AppVersionShort + " — Диагностика и безопасная очистка диска" + (isAdmin ? " [Администратор]" : " [Обычный режим]");
            this.Size = new Size(1240, 800);
            this.MinimumSize = new Size(1040, 680);
            this.StartPosition = FormStartPosition.CenterScreen;

            // 1. Top Compact Bar
            Panel topPanel = new Panel();
            topPanel.Dock = DockStyle.Top;
            topPanel.Size = new Size(this.ClientSize.Width, 88);
            topPanel.BackColor = Theme.BgSurface;
            topPanel.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                }
            };

            Panel brandBox = new Panel();
            brandBox.Location = new Point(14, 12);
            brandBox.Size = new Size(146, 26);
            brandBox.BackColor = Theme.BgSurface;
            brandBox.Paint += delegate(object sender, PaintEventArgs e)
            {
                Theme.DrawBrandEmblem(e.Graphics, new Rectangle(0, 7, 12, 12));
                TextRenderer.DrawText(e.Graphics, "DISKTRIAGE", Theme.FontBrand, new Rectangle(19, 1, 100, 24), Theme.TextPrimary, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                TextRenderer.DrawText(e.Graphics, FormatHelper.AppVersionShort, Theme.FontMono, new Rectangle(115, 2, 34, 24), Theme.TextMuted, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            };

            Label lblDrive = new Label();
            lblDrive.Text = "Диск:";
            lblDrive.AutoSize = true;
            lblDrive.Location = new Point(162, 17);
            lblDrive.Font = Theme.FontSmallBold;
            lblDrive.ForeColor = Theme.TextSecondary;

            _btnElevate = new DarkButton("Права администратора", ButtonVariant.Caution, 178, 30);
            _btnElevate.Location = new Point(topPanel.ClientSize.Width - 192, 10);
            _btnElevate.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnElevate.Visible = !isAdmin;
            _btnElevate.Click += OnElevateClick;

            _badgeAdmin = new DarkBadgeLabel();
            _badgeAdmin.SetBadge("АДМИНИСТРАТОР", TagStyle.Safe);
            _badgeAdmin.Height = 26;
            _badgeAdmin.Location = new Point(topPanel.ClientSize.Width - _badgeAdmin.Width - 14, 12);
            _badgeAdmin.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _badgeAdmin.Visible = isAdmin;

            int rightBlockAnchor = isAdmin
                ? (topPanel.ClientSize.Width - _badgeAdmin.Width - 24)
                : (topPanel.ClientSize.Width - 202);

            _btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 78, 30);
            _btnCancel.Location = new Point(rightBlockAnchor - 78, 10);
            _btnCancel.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnCancel.Enabled = false;
            _btnCancel.Click += OnCancelClick;

            _btnFullInspect = new DarkButton("Полный осмотр", ButtonVariant.Secondary, 136, 30);
            _btnFullInspect.Location = new Point(_btnCancel.Left - 8 - 136, 10);
            _btnFullInspect.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnFullInspect.Click += OnFullInspectionClick;

            _btnQuickAudit = new DarkButton("Быстрый аудит", ButtonVariant.Primary, 136, 30);
            _btnQuickAudit.Location = new Point(_btnFullInspect.Left - 8 - 136, 10);
            _btnQuickAudit.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _btnQuickAudit.Click += OnQuickAuditClick;

            _cmbDrives = new DarkComboBox();
            _cmbDrives.Location = new Point(204, 11);
            _cmbDrives.Width = Math.Max(220, _btnQuickAudit.Left - 10 - 204);
            _cmbDrives.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _cmbDrives.SelectedIndexChanged += delegate
            {
                if (!_isBusy)
                {
                    ResetDriveState(GetSelectedDriveRoot());
                }
            };

            _lblDriveSummary = new Label();
            _lblDriveSummary.Location = new Point(14, 48);
            _lblDriveSummary.Size = new Size(topPanel.ClientSize.Width - 28, 17);
            _lblDriveSummary.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblDriveSummary.Font = Theme.FontSmall;
            _lblDriveSummary.ForeColor = Theme.TextSecondary;
            _lblDriveSummary.AutoEllipsis = true;
            _lblDriveSummary.Text = "Выберите диск и нажмите «Быстрый аудит» или «Полный осмотр».";

            _diskBar = new DarkDiskBar();
            _diskBar.Location = new Point(14, 69);
            _diskBar.Size = new Size(topPanel.ClientSize.Width - 28, 10);
            _diskBar.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            topPanel.Controls.Add(brandBox);
            topPanel.Controls.Add(lblDrive);
            topPanel.Controls.Add(_cmbDrives);
            topPanel.Controls.Add(_btnQuickAudit);
            topPanel.Controls.Add(_btnFullInspect);
            topPanel.Controls.Add(_btnCancel);
            topPanel.Controls.Add(_btnElevate);
            topPanel.Controls.Add(_badgeAdmin);
            topPanel.Controls.Add(_lblDriveSummary);
            topPanel.Controls.Add(_diskBar);

            // 2. Main Navigation Bar (5 clean tabs)
            _navBar = new DarkNavBar();
            _navBar.Dock = DockStyle.Top;
            _navBar.AddTab("disk", "Обзор диска");
            _navBar.AddTab("cleanup", "Очистка");
            _navBar.AddTab("duplicates", "Дубликаты");
            _navBar.AddTab("security", "Безопасность");
            _navBar.AddTab("report", "Отчёт");
            _navBar.SelectedIndexChanged += delegate { SwitchMainPage(_navBar.SelectedIndex); };

            // 3. Page Host
            _pageHost = new Panel();
            _pageHost.Dock = DockStyle.Fill;
            _pageHost.BackColor = Theme.BgBase;

            _pageDisk = CreatePagePanel();
            _pageCleanup = CreatePagePanel();
            _pageDuplicates = CreatePagePanel();
            _pageSecurity = CreatePagePanel();
            _pageReport = CreatePagePanel();

            BuildTab1DiskOverview(_pageDisk);
            BuildTab2Cleanup(_pageCleanup);
            BuildTab3Duplicates(_pageDuplicates);
            BuildTab4Security(_pageSecurity);
            BuildTab5Report(_pageReport);

            _pageHost.Controls.Add(_pageDisk);
            _pageHost.Controls.Add(_pageCleanup);
            _pageHost.Controls.Add(_pageDuplicates);
            _pageHost.Controls.Add(_pageSecurity);
            _pageHost.Controls.Add(_pageReport);

            // 4. Bottom Status Bar
            _statusBar = new DarkStatusBar();
            _statusBar.StatusLabel.Text = "Готово к работе. Автоудаление отключено; личные файлы, проекты и пароли защищены Red-Zone.";

            // Dock order: Fill first, then Top/Bottom in reverse visual order
            this.Controls.Add(_pageHost);
            this.Controls.Add(_navBar);
            this.Controls.Add(topPanel);
            this.Controls.Add(_statusBar);

            SwitchMainPage(0);
        }

        private Panel CreatePagePanel()
        {
            Panel p = new Panel();
            p.Dock = DockStyle.Fill;
            p.BackColor = Theme.BgBase;
            p.Padding = new Padding(14, 12, 14, 10);
            p.Visible = false;
            return p;
        }

        private void SwitchMainPage(int index)
        {
            Panel[] pages = new Panel[] { _pageDisk, _pageCleanup, _pageDuplicates, _pageSecurity, _pageReport };
            for (int i = 0; i < pages.Length; i++)
            {
                bool active = (i == index);
                pages[i].Visible = active;
                if (active)
                {
                    pages[i].BringToFront();
                }
            }

            if (index == 0)
            {
                _lvTopFolders.AdjustFillColumn();
                _lvLargeFiles.AdjustFillColumn();
                _lvPrograms.AdjustFillColumn();
            }
            else if (index == 1)
            {
                _lvCleanup.AdjustFillColumn();
            }
            else if (index == 2)
            {
                _lvDuplicates.AdjustFillColumn();
            }
            else if (index == 3)
            {
                _lvSecurityFindings.AdjustFillColumn();
            }
        }

        private static void DrawBoxBorderPaint(object sender, PaintEventArgs e)
        {
            Panel p = sender as Panel;
            if (p != null)
            {
                e.Graphics.DrawRectangle(Theme.PenBorderSubtle, 0, 0, p.Width - 1, p.Height - 1);
            }
        }

        private ContextMenuStrip BuildPathContextMenu(Func<string> pathProvider, bool selectFile)
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            menu.Renderer = Theme.CreateDarkMenuRenderer();
            menu.ShowImageMargin = false;
            menu.BackColor = Theme.BgSurface;
            menu.ForeColor = Theme.TextPrimary;
            menu.Font = Theme.FontSmall;

            ToolStripMenuItem miOpen = new ToolStripMenuItem("Открыть в Проводнике");
            miOpen.Click += delegate
            {
                string p = pathProvider();
                if (!string.IsNullOrEmpty(p))
                {
                    OpenPathInExplorer(p, selectFile && File.Exists(p));
                }
            };

            ToolStripMenuItem miCopy = new ToolStripMenuItem("Копировать путь");
            miCopy.Click += delegate
            {
                string p = pathProvider();
                if (!string.IsNullOrEmpty(p))
                {
                    try { Clipboard.SetText(p); } catch { }
                }
            };

            menu.Items.Add(miOpen);
            menu.Items.Add(miCopy);
            return menu;
        }

        // =========================================================================
        // Drive Selection, State Reset & Busy Control
        // =========================================================================
        private void LoadDrives()
        {
            _cmbDrives.Items.Clear();
            DriveInfo[] drives = DriveInfo.GetDrives();
            int defaultIdx = 0;
            string sysRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));

            for (int i = 0; i < drives.Length; i++)
            {
                DriveInfo d = drives[i];
                if (!d.IsReady) continue;
                if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;

                string label = string.Format("{0} ({1}, свободно {2} из {3})",
                    d.Name,
                    string.IsNullOrEmpty(d.VolumeLabel) ? "Локальный диск" : d.VolumeLabel,
                    FormatHelper.FormatBytes(d.AvailableFreeSpace),
                    FormatHelper.FormatBytes(d.TotalSize));

                int idx = _cmbDrives.Items.Add(label);
                if (string.Equals(d.Name, sysRoot, StringComparison.OrdinalIgnoreCase))
                {
                    defaultIdx = idx;
                }
            }

            if (_cmbDrives.Items.Count > 0)
            {
                _cmbDrives.SelectedIndex = defaultIdx;
            }
        }

        private string GetSelectedDriveRoot()
        {
            if (_cmbDrives.SelectedItem == null)
            {
                return "C:\\";
            }
            string text = _cmbDrives.SelectedItem.ToString();
            if (text.Length >= 3)
            {
                return FormatHelper.NormalizeDriveRoot(text.Substring(0, 3));
            }
            return "C:\\";
        }

        private void ResetDriveState(string driveRoot)
        {
            _scanResult = null;
            _lastRealCleanSummary = null;
            _lastDryRunSummary = null;
            _dupScanResult = null;

            _cardVss.SetMetric("—", null, null);
            _cardHiber.SetMetric("—", null, null);
            _cardPage.SetMetric("—", null, null);
            _cardWinSxS.SetMetric("—", null, null);
            _cardWinOld.SetMetric("—", null, null);
            _cardRecycle.SetMetric("—", null, null);
            _lblScanStats.Text = "Диск " + driveRoot + " выбран. Нажмите «Быстрый аудит» для анализа.";

            _lvTopFolders.ClearRows();
            _lvLargeFiles.ClearRows();
            _leftovers.Clear();
            if (_lvLeftovers != null) _lvLeftovers.ClearRows();
            if (_treemapControl != null) _treemapControl.SetRoot(null);
            _subTabsDisk.SetTabTitle(0, "Тяжёлые папки");
            _subTabsDisk.SetTabTitle(1, "Крупные файлы");
            _subTabsDisk.SetTabTitle(3, "Хвосты");
            _subTabsDisk.SetTabTitle(4, "Карта диска");
            if (_lblLeftoversSummary != null)
            {
                _lblLeftoversSummary.Text = "Нажмите «Найти хвосты» для поиска осиротевших папок удалённых программ (≥ 50 МБ, не менялись ≥ 30 дней).";
            }
            if (_btnLockedFiles != null)
            {
                _btnLockedFiles.Visible = false;
                _btnLockedFiles.Text = "Заблокированные (0)…";
            }

            _lvCleanup.ClearRows();
            _navBar.SetTabBadge(1, "", TagStyle.Neutral);
            _navBar.SetTabBadge(2, "", TagStyle.Neutral);
            _cleanTelemetry.SetIdleSummary("Диск " + driveRoot + " ещё не просканирован. Нажмите «Быстрый аудит».", 0, 0, _tempProtectionHours, false, false);
            _txtCleanupDetails.Text = "Выбран диск " + driveRoot + ". Выполните «Быстрый аудит» перед просмотром и очисткой категорий.";

            _lvDuplicates.ClearRows();
            _lblDupSummary.Text = "Диск " + driveRoot + " выбран. Нажмите «Найти дубликаты» для 3-ступенчатого поиска по SHA-256.";
            _txtDupSelectedInfo.Text = "Выбранный файл: —\r\nSHA-256: —";
            UpdateDupScopeLabel();

            _statusBar.SetFreedText("Освобождено: 0 Б", false);

            RefreshDriveBar(driveRoot, true);
            UpdateActionButtonsEnabled();
            UpdateReportPreviewText();
        }

        private void UpdateActionButtonsEnabled()
        {
            bool hasCurrentScan = !_isBusy && _scanResult != null &&
                string.Equals(_scanResult.DriveRoot, GetSelectedDriveRoot(), StringComparison.OrdinalIgnoreCase);

            _btnDryRun.Enabled = hasCurrentScan;
            _btnCleanSelected.Enabled = hasCurrentScan;
            _btnSelectGreen.Enabled = hasCurrentScan;
            _btnUnselectAll.Enabled = hasCurrentScan;
            _btnShowCategoryFiles.Enabled = hasCurrentScan;
            _btnOpenCleanupPath.Enabled = hasCurrentScan;

            bool hasDups = !_isBusy && _dupScanResult != null && _dupScanResult.Groups != null && _dupScanResult.Groups.Count > 0;
            _btnDupSelectCopies.Enabled = hasDups;
            _btnDupUnselect.Enabled = hasDups;
            _btnDupOpen.Enabled = hasDups;
            if (_btnDupHardlink != null) _btnDupHardlink.Enabled = hasDups;
            _btnDupRecycle.Enabled = hasDups;
            if (_btnDiskInsights != null) _btnDiskInsights.Enabled = !_isBusy;

            UpdateSecurityActionButtons();
            UpdateLeftoversActionButtons();
            RefreshQuarantineButtonCount();
        }

        private void UpdateOptionalToolsState()
        {
            string wds = SecurityTriage.FindWinDirStatPath();
            _btnWinDirStat.Enabled = !_isBusy && !string.IsNullOrEmpty(wds);
            _btnWinDirStat.Text = string.IsNullOrEmpty(wds) ? "WinDirStat (нет)" : "WinDirStat";

            string hh = SecurityTriage.FindHollowsHunterPath();
            _btnHollowsHunter.Enabled = !_isBusy && !string.IsNullOrEmpty(hh);
            _btnHollowsHunter.Text = string.IsNullOrEmpty(hh) ? "hollows_hunter (нет в tools\\)" : "hollows_hunter (tools\\)";
        }

        private void RefreshDriveBar(string driveRoot, bool resetInitial)
        {
            RefreshDriveBar(driveRoot, resetInitial, 0L);
        }

        private void RefreshDriveBar(string driveRoot, bool resetInitial, long previewFreedBytes)
        {
            DriveUsageInfo usage = NativeWin32.GetDriveUsage(driveRoot);
            _currentDriveUsage = usage;
            if (resetInitial || _initialDriveUsage == null || !string.Equals(_initialDriveUsage.DriveRoot, usage.DriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                _initialDriveUsage = usage;
            }

            long gained = _currentDriveUsage.FreeBytes - _initialDriveUsage.FreeBytes;
            long displayGain = gained > 1024 * 1024 ? gained : Math.Max(0L, previewFreedBytes);
            double freedPct = (displayGain > 0 && usage.TotalBytes > 0)
                ? (double)displayGain * 100.0 / (double)usage.TotalBytes
                : 0.0;

            string deltaStr = "";
            if (gained > 1024 * 1024)
            {
                deltaStr = string.Format("  |  Было свободно: {0} -> Стало: {1} (+{2})",
                    FormatHelper.FormatBytes(_initialDriveUsage.FreeBytes),
                    FormatHelper.FormatBytes(_currentDriveUsage.FreeBytes),
                    FormatHelper.FormatBytes(gained));
            }
            else if (previewFreedBytes > 0)
            {
                deltaStr = string.Format("  |  Предпросмотр (Dry-Run): +{0}", FormatHelper.FormatBytes(previewFreedBytes));
            }

            _lblDriveSummary.Text = string.Format(
                "Диск {0}  |  Всего {1}  |  Занято {2} ({3:N1}%)  |  Свободно {4}{5}",
                usage.DriveRoot,
                FormatHelper.FormatBytes(usage.TotalBytes),
                FormatHelper.FormatBytes(usage.UsedBytes),
                usage.UsedPercent,
                FormatHelper.FormatBytes(usage.FreeBytes),
                deltaStr);

            double barUsedPct = (gained <= 1024 * 1024 && previewFreedBytes > 0)
                ? Math.Max(0.0, usage.UsedPercent - freedPct)
                : usage.UsedPercent;
            _diskBar.SetUsage(barUsedPct, freedPct);
        }

        private void SetBusy(bool busy, bool cancellable)
        {
            _isBusy = busy;
            _btnQuickAudit.Enabled = !busy;
            _btnFullInspect.Enabled = !busy;
            _cmbDrives.Enabled = !busy;
            _btnCancel.Enabled = busy && cancellable;
            _btnElevate.Enabled = !busy;
            _btnUpdateWinapp2.Enabled = !busy;
            if (_cmbCleanupProfile != null) _cmbCleanupProfile.Enabled = !busy;
            _sliderTempProtection.Enabled = !busy;
            _btnDupScan.Enabled = !busy;
            _btnDupStop.Enabled = busy && _isDupScanning && cancellable;
            _cmbDupScope.Enabled = !busy;
            _sliderDupMinSize.Enabled = !busy;
            _btnDupBrowse.Enabled = !busy && _cmbDupScope.SelectedIndex == 2;
            _btnExpressTriage.Enabled = !busy;
            _btnDefenderQuickScan.Enabled = !busy;
            if (_btnSecRestoreExcl != null) _btnSecRestoreExcl.Enabled = !busy;
            if (_btnSecReputation != null) _btnSecReputation.Enabled = !busy;
            if (_chkSecShowTrusted != null) _chkSecShowTrusted.Enabled = !busy;
            if (_btnDiskInsights != null) _btnDiskInsights.Enabled = !busy;
            _btnGenerateOpenReport.Enabled = !busy;
            _btnSaveReportAs.Enabled = !busy;
            if (_btnScanApps != null) _btnScanApps.Enabled = !busy;
            if (_cmbAppKindFilter != null) _cmbAppKindFilter.Enabled = !busy;
            UpdateAppActionCard();

            if (busy)
            {
                _btnDryRun.Enabled = false;
                _btnCleanSelected.Enabled = false;
                _btnSelectGreen.Enabled = false;
                _btnUnselectAll.Enabled = false;
                _btnShowCategoryFiles.Enabled = false;
                _btnOpenCleanupPath.Enabled = false;
                _btnDupSelectCopies.Enabled = false;
                _btnDupUnselect.Enabled = false;
                _btnDupOpen.Enabled = false;
                if (_btnDupHardlink != null) _btnDupHardlink.Enabled = false;
                _btnDupRecycle.Enabled = false;
                _btnWinDirStat.Enabled = false;
                _btnHollowsHunter.Enabled = false;
                _btnSecSelectAlertWarn.Enabled = false;
                _btnSecUnselectAll.Enabled = false;
                _btnSecOpenPath.Enabled = false;
                _btnSecRemediate.Enabled = false;
                if (_btnSecTrust != null) _btnSecTrust.Enabled = false;
                if (_btnSecUntrust != null) _btnSecUntrust.Enabled = false;
            }
            else
            {
                UpdateActionButtonsEnabled();
                UpdateOptionalToolsState();
            }
        }

        private void SetBusy(bool busy)
        {
            SetBusy(busy, true);
        }

        private void SafeUiInvoke(Action action)
        {
            if (action == null || this.IsDisposed || !this.IsHandleCreated) return;
            try
            {
                if (this.InvokeRequired)
                {
                    this.BeginInvoke(new Action(delegate
                    {
                        if (!this.IsDisposed && this.IsHandleCreated)
                        {
                            action();
                        }
                    }));
                }
                else
                {
                    action();
                }
            }
            catch
            {
            }
        }

        private void SetStatus(string text, int percent)
        {
            if (this.InvokeRequired)
            {
                SafeUiInvoke(delegate { SetStatus(text, percent); });
                return;
            }
            if (this.IsDisposed) return;
            _statusBar.StatusLabel.Text = text ?? "";
            _statusBar.ProgressBar.Value = Math.Max(0, Math.Min(100, percent));
        }

        private void UpdateTotalFreedStatus()
        {
            long freed = 0;
            if (_lastRealCleanSummary != null)
            {
                freed = _lastRealCleanSummary.TotalFreedBytes + _lastRealCleanSummary.DuplicatesFreedBytes;
            }
            _statusBar.SetFreedText("Освобождено: " + FormatHelper.FormatBytes(freed), freed > 0);
        }

        private void OnCancelClick(object sender, EventArgs e)
        {
            if (_cts != null)
            {
                try { _cts.Cancel(); } catch { }
                SetStatus("Отмена операции...", 0);
            }
        }

        private void OnElevateClick(object sender, EventArgs e)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = Application.ExecutablePath;
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                Application.Exit();
            }
            catch
            {
                DarkMessageBox.Show(this, "Не удалось получить права Администратора (отменено пользователем).", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        // =========================================================================
        // Quick Audit & Disk Overview Population
        // =========================================================================
        private void OnQuickAuditClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            string driveRoot = GetSelectedDriveRoot();
            _lastRealCleanSummary = null;
            _lastDryRunSummary = null;
            UpdateTotalFreedStatus();
            RefreshDriveBar(driveRoot, true);
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;

            SetStatus("Запуск быстрого аудита диска " + driveRoot + "...", 2);
            CleanupProfile activeProfile = _currentCleanupProfile;

            Task.Run(delegate
            {
                ScanResult scan = null;
                SecurityReport sec = null;
                Exception error = null;

                try
                {
                    Task<SecurityReport> secTask = Task.Run(delegate
                    {
                        return SecurityTriage.RunExpressTriage(null, ct);
                    });

                    FastScanner scanner = new FastScanner();
                    scan = scanner.ScanDrive(driveRoot, ct, delegate(string msg, int pct)
                    {
                        SetStatus(msg, pct);
                    });

                    if (scan != null && scan.CleanupItems != null)
                    {
                        CleanupCatalog.ApplyProfile(scan.CleanupItems, activeProfile);
                    }

                    if (scan != null && scan.CleanupItems != null && _tempProtectionHours != 24 && !ct.IsCancellationRequested)
                    {
                        string hLabel = FormatTempHoursLabel(_tempProtectionHours);
                        for (int i = 0; i < scan.CleanupItems.Count; i++)
                        {
                            CleanupItem ci = scan.CleanupItems[i];
                            if (string.Equals(ci.Id, "green_temp", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(ci.Id, "green_ps_scratch", StringComparison.OrdinalIgnoreCase))
                            {
                                ApplyTempHoursToItem(ci, _tempProtectionHours, hLabel);
                                FastScanner.EstimateSingleItem(ci, scan.SystemInfo, scan.TopLargeFiles, ct);
                            }
                        }
                    }

                    sec = secTask.Result;
                }
                catch (Exception ex)
                {
                    error = ex;
                }

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    if (error != null)
                    {
                        SetBusy(false);
                        SetStatus("Ошибка аудита: " + error.Message, 0);
                        DarkMessageBox.Show(this, "Ошибка при аудите:\r\n" + error.Message, "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }

                    _scanResult = scan;
                    _securityReport = sec;
                    if (scan != null && scan.InstalledPrograms != null && scan.InstalledPrograms.Count > 0)
                    {
                        _allPrograms = scan.InstalledPrograms;
                    }
                    SetBusy(false);
                    PopulateDiskUsageUi(scan);
                    RebuildCleanupList();
                    RefreshWinapp2StatusLabel();
                    PopulateSecurityUi(sec);
                    UpdateReportPreviewText();
                    RefreshDriveBar(driveRoot, false);

                    string mftTag = (scan != null && scan.UsedMftScanner) ? " (MFT)" : "";
                    string doneMsg = scan.Cancelled
                        ? "Аудит остановлен пользователем (показаны частичные данные)."
                        : string.Format("Аудит завершён за {0:N1} с{1}. Перейдите во вкладку «Очистка» для выбора категорий.", scan.DurationSeconds, mftTag);
                    SetStatus(doneMsg, 100);
                });
            });
        }

        private void OnFullInspectionClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            string driveRoot = GetSelectedDriveRoot();
            long dupMinBytes = GetSelectedDupMinSizeBytes();

            _lastRealCleanSummary = null;
            _lastDryRunSummary = null;
            UpdateTotalFreedStatus();
            RefreshDriveBar(driveRoot, true);
            DriveUsageInfo baselineInit = _initialDriveUsage ?? NativeWin32.GetDriveUsage(driveRoot);
            long totalDriveBytes = baselineInit != null ? baselineInit.TotalBytes : 0L;
            double initUsedPct = baselineInit != null ? baselineInit.UsedPercent : 0.0;

            _isDupScanning = true;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;

            SetStatus("Этап 1/5: Полный анализ диска " + driveRoot + "...", 2);
            CleanupProfile activeProfile = _currentCleanupProfile;

            Task.Run(delegate
            {
                ScanResult scan = null;
                CleanSummary drySummary = null;
                DuplicateScanResult dupRes = null;
                SecurityReport sec = null;
                Exception error = null;

                try
                {
                    // Этап 1/5: Полный анализ выбранного диска (папки, крупные файлы, системные зоны, ПО, BuiltIn + Winapp2)
                    FastScanner scanner = new FastScanner();
                    scan = scanner.ScanDrive(driveRoot, ct, delegate(string msg, int pct)
                    {
                        int mapped = Math.Max(1, Math.Min(30, (int)(pct * 0.30)));
                        SetStatus("Этап 1/5: " + msg, mapped);
                    });

                    if (scan != null && scan.CleanupItems != null)
                    {
                        CleanupCatalog.ApplyProfile(scan.CleanupItems, activeProfile);
                    }

                    if (scan != null && scan.CleanupItems != null && _tempProtectionHours != 24 && !ct.IsCancellationRequested)
                    {
                        string hLabel = FormatTempHoursLabel(_tempProtectionHours);
                        for (int i = 0; i < scan.CleanupItems.Count; i++)
                        {
                            CleanupItem ci = scan.CleanupItems[i];
                            if (string.Equals(ci.Id, "green_temp", StringComparison.OrdinalIgnoreCase) ||
                                string.Equals(ci.Id, "green_ps_scratch", StringComparison.OrdinalIgnoreCase))
                            {
                                ApplyTempHoursToItem(ci, _tempProtectionHours, hLabel);
                                FastScanner.EstimateSingleItem(ci, scan.SystemInfo, scan.TopLargeFiles, ct);
                            }
                        }
                    }

                    if (scan != null)
                    {
                        ScanResult snapScan = scan;
                        SafeUiInvoke(delegate
                        {
                            _scanResult = snapScan;
                            if (snapScan.InstalledPrograms != null && snapScan.InstalledPrograms.Count > 0)
                            {
                                _allPrograms = snapScan.InstalledPrograms;
                            }
                            PopulateDiskUsageUi(snapScan);
                            RebuildCleanupList();
                            RefreshWinapp2StatusLabel();
                        });
                    }

                    // Этап 2/5: Автоматический Dry-Run предпросмотр безопасных категорий (строго без удаления!)
                    if (!ct.IsCancellationRequested && scan != null && scan.CleanupItems != null)
                    {
                        List<CleanupItem> safeGreen = new List<CleanupItem>();
                        long totalEst = 0;
                        for (int i = 0; i < scan.CleanupItems.Count; i++)
                        {
                            CleanupItem ci = scan.CleanupItems[i];
                            bool hasData = ci.EstimatedBytes > 0 || ci.EstimatedFiles > 0;
                            if (ci.Source == CleanupSource.BuiltIn && ci.Zone == RiskZone.Green && ci.DefaultChecked && !ci.InspectOnly && hasData)
                            {
                                safeGreen.Add(ci);
                                totalEst += ci.EstimatedBytes;
                            }
                        }

                        if (safeGreen.Count > 0)
                        {
                            SetStatus("Этап 2/5: Предпросмотр (Dry-Run) безопасных категорий кэша...", 31);
                            SafeUiInvoke(delegate { _cleanTelemetry.StartRun(true, totalEst); });

                            drySummary = SafeDeleter.Execute(
                                driveRoot,
                                safeGreen,
                                true, // Строго Dry-Run, 0 удалений!
                                ct,
                                delegate(string msg, int pct)
                                {
                                    int mapped = 30 + Math.Max(0, Math.Min(15, (int)(pct * 0.15)));
                                    SetStatus("Этап 2/5: " + msg, mapped);
                                },
                                delegate(CleanLiveProgress lp)
                                {
                                    SafeUiInvoke(delegate
                                    {
                                        _cleanTelemetry.UpdateLive(lp);
                                        if (totalDriveBytes > 0 && lp != null)
                                        {
                                            double freedPct = (double)Math.Max(0L, lp.ProcessedBytes) * 100.0 / (double)totalDriveBytes;
                                            double liveUsedPct = Math.Max(0.0, initUsedPct - freedPct);
                                            _diskBar.SetUsage(liveUsedPct, freedPct);
                                        }
                                    });
                                });

                            CleanSummary snapDry = drySummary;
                            bool dryCancelled = ct.IsCancellationRequested;
                            SafeUiInvoke(delegate
                            {
                                _lastDryRunSummary = snapDry;
                                if (snapDry != null)
                                {
                                    long prot = snapDry.TotalSkippedRecent + snapDry.TotalBlockedRedZone + snapDry.TotalSkippedReparse;
                                    _cleanTelemetry.FinishRun(true, snapDry.TotalFreedBytes, snapDry.TotalDeletedFiles, prot, snapDry.DurationSeconds, dryCancelled);
                                    RefreshDriveBar(driveRoot, false, snapDry.TotalFreedBytes);
                                }
                            });
                        }
                        else
                        {
                            SafeUiInvoke(delegate { _cleanTelemetry.FinishRun(true, 0, 0, 0, 0, false); });
                        }
                    }

                    // Этап 3/5: Поиск точных дубликатов на выбранном диске по текущему порогу слайдера
                    if (!ct.IsCancellationRequested)
                    {
                        SetStatus("Этап 3/5: Поиск точных дубликатов на диске " + driveRoot + "...", 46);
                        dupRes = DuplicateFinder.FindDuplicates(
                            driveRoot,
                            dupMinBytes,
                            DuplicateScanScope.WholeDriveNoSystem,
                            ct,
                            delegate(string msg, int pct)
                            {
                                int mapped = 45 + Math.Max(0, Math.Min(25, (int)(pct * 0.25)));
                                SetStatus("Этап 3/5: " + msg, mapped);
                            });

                        DuplicateScanResult snapDup = dupRes;
                        SafeUiInvoke(delegate
                        {
                            _dupScanResult = snapDup;
                            PopulateDuplicatesUi(snapDup);
                        });
                    }

                    // Этап 4/5: Экспресс-триаж безопасности
                    if (!ct.IsCancellationRequested)
                    {
                        SetStatus("Этап 4/5: Экспресс-триаж безопасности...", 72);
                        sec = SecurityTriage.RunExpressTriage(delegate(string msg)
                        {
                            SetStatus("Этап 4/5: " + msg, 76);
                        }, ct);

                        SecurityReport snapSec = sec;
                        SafeUiInvoke(delegate
                        {
                            _securityReport = snapSec;
                            PopulateSecurityUi(snapSec);
                        });
                    }

                    // Этап 5/5: Антивирусная проверка Defender Quick Scan + hollows_hunter (если доступен)
                    if (!ct.IsCancellationRequested)
                    {
                        if (sec == null) sec = new SecurityReport();
                        if (!string.IsNullOrEmpty(SecurityTriage.FindMpCmdRunPath()))
                        {
                            SetStatus("Этап 5/5: Запуск Microsoft Defender Quick Scan...", 84);
                            SecurityTriage.RunDefenderQuickScan(sec, delegate(string msg)
                            {
                                SetStatus("Этап 5/5: " + msg, 88);
                            }, ct);
                        }
                        else
                        {
                            sec.QuickScanRun = false;
                            sec.QuickScanSummary = "MpCmdRun.exe не найден (Defender недоступен).";
                        }

                        if (!ct.IsCancellationRequested && !string.IsNullOrEmpty(SecurityTriage.FindHollowsHunterPath()))
                        {
                            SetStatus("Этап 5/5: Проверка памяти процессов (hollows_hunter)...", 94);
                            SecurityTriage.RunHollowsHunter(sec, delegate(string msg)
                            {
                                SetStatus("Этап 5/5: " + msg, 96);
                            }, ct);
                        }
                    }
                }
                catch (Exception ex)
                {
                    error = ex;
                }

                bool wasCancelled = ct.IsCancellationRequested;
                SafeUiInvoke(delegate
                {
                    _isDupScanning = false;
                    DisposeCts();
                    SetBusy(false);

                    if (error != null)
                    {
                        SetStatus("Ошибка полного осмотра: " + error.Message, 0);
                        DarkMessageBox.Show(this, "Ошибка при выполнении полного осмотра:\r\n" + error.Message, "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }

                    if (sec != null)
                    {
                        _securityReport = sec;
                        PopulateSecurityUi(sec);
                    }
                    UpdateReportPreviewText();
                    RefreshDriveBar(driveRoot, false, drySummary != null ? drySummary.TotalFreedBytes : 0L);

                    if (wasCancelled)
                    {
                        SetStatus("Полный осмотр остановлен пользователем (показаны собранные данные) — автоудаление отключено.", 0);
                    }
                    else
                    {
                        long cacheBytes = drySummary != null ? drySummary.TotalFreedBytes : 0L;
                        long dupBytes = dupRes != null ? dupRes.TotalWastedBytes : 0L;
                        int secFindings = 0;
                        if (sec != null)
                        {
                            lock (sec.SyncRoot)
                            {
                                for (int i = 0; i < sec.Findings.Count; i++)
                                {
                                    string sv = sec.Findings[i].Severity;
                                    if (sv == "ALERT" || sv == "WARN") secFindings++;
                                }
                            }
                        }
                        string mftTag = (scan != null && scan.UsedMftScanner) ? " (MFT)" : "";
                        SetStatus(string.Format(
                            "Полный осмотр завершён{0}: кэши {1}, дубликаты {2}, находок безопасности: {3} — автоудаление отключено.",
                            mftTag,
                            FormatHelper.FormatBytes(cacheBytes),
                            FormatHelper.FormatBytes(dupBytes),
                            secFindings), 100);
                    }
                });
            });
        }

        private static string StripTargetDisplaySuffix(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return string.Empty;
            if (NativeWin32.ExistsSafe(raw)) return raw;
            if (raw.EndsWith(")", StringComparison.Ordinal))
            {
                int paren = raw.LastIndexOf(" (", StringComparison.Ordinal);
                if (paren > 0)
                {
                    string candidate = raw.Substring(0, paren);
                    if (NativeWin32.ExistsSafe(candidate)) return candidate;
                    string suffix = raw.Substring(paren);
                    if (suffix.IndexOf('*') >= 0 || suffix.IndexOf('?') >= 0) return candidate;
                }
            }
            return raw;
        }

        private static void OpenPathInExplorer(string path, bool selectFile)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                if (path.StartsWith("shell:", StringComparison.OrdinalIgnoreCase))
                {
                    Process.Start("explorer.exe", path);
                    return;
                }
                if (selectFile)
                {
                    Process.Start("explorer.exe", "/select,\"" + path + "\"");
                }
                else
                {
                    Process.Start("explorer.exe", "\"" + path + "\"");
                }
            }
            catch
            {
            }
        }
    }
}
