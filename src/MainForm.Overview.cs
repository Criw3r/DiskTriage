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
    public partial class MainForm
    {
        private const long RecycleBinLimitHintBytes = 4L * 1024L * 1024L * 1024L;

        // =========================================================================
        // TAB 1: Обзор диска
        // =========================================================================
        private void BuildTab1DiskOverview(Panel page)
        {
            // Row 1: 6 system zone metric cards
            TableLayoutPanel cards = new TableLayoutPanel();
            cards.Dock = DockStyle.Top;
            cards.Height = 72;
            cards.ColumnCount = 6;
            cards.RowCount = 1;
            cards.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            cards.BackColor = Theme.BgBase;
            cards.Margin = new Padding(0);
            for (int i = 0; i < 6; i++)
            {
                cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 16.666f));
            }

            _cardVss = new DarkMetricCard("VSS (Теневые копии)");
            _cardHiber = new DarkMetricCard("Гибернация (hiberfil)");
            _cardPage = new DarkMetricCard("Подкачка (pagefile)");
            _cardWinSxS = new DarkMetricCard("WinSxS (hardlinks)");
            _cardWinOld = new DarkMetricCard("Windows.old / ~BT");
            _cardRecycle = new DarkMetricCard("Корзина ($Recycle.Bin)");
            _cardRecycle.Margin = new Padding(0);

            cards.Controls.Add(_cardVss, 0, 0);
            cards.Controls.Add(_cardHiber, 1, 0);
            cards.Controls.Add(_cardPage, 2, 0);
            cards.Controls.Add(_cardWinSxS, 3, 0);
            cards.Controls.Add(_cardWinOld, 4, 0);
            cards.Controls.Add(_cardRecycle, 5, 0);

            // Row 2: Sub-tabs + Contextual Actions
            Panel subHeader = new Panel();
            subHeader.Dock = DockStyle.Top;
            subHeader.Height = 44;
            subHeader.BackColor = Theme.BgBase;
            subHeader.Padding = new Padding(0, 10, 0, 4);

            _subTabsDisk = new DarkSubTabBar();
            _subTabsDisk.Dock = DockStyle.Fill;
            _subTabsDisk.AddTab("folders", "Тяжёлые папки");
            _subTabsDisk.AddTab("files", "Крупные файлы");
            _subTabsDisk.AddTab("programs", "Игры и ПО");
            _subTabsDisk.AddTab("leftovers", "Хвосты");
            _subTabsDisk.AddTab("treemap", "Карта диска");
            _subTabsDisk.SelectedIndexChanged += delegate { SwitchDiskSubView(_subTabsDisk.SelectedIndex); };

            _pnlDiskActions = new Panel();
            _pnlDiskActions.Dock = DockStyle.Right;
            _pnlDiskActions.Width = 408;
            _pnlDiskActions.BackColor = Theme.BgBase;

            _btnDiskInsights = new DarkButton("Аналитика / Diff…", ButtonVariant.Secondary, 150, 28);
            _btnDiskInsights.Dock = DockStyle.Right;
            _btnDiskInsights.Click += OnOpenDiskInsightsClick;

            Panel spDisk0 = new Panel();
            spDisk0.Dock = DockStyle.Right;
            spDisk0.Width = 6;

            _btnWinDirStat = new DarkButton("WinDirStat", ButtonVariant.Ghost, 124, 28);
            _btnWinDirStat.Dock = DockStyle.Right;
            _btnWinDirStat.Click += OnLaunchWinDirStatClick;

            Panel spDisk = new Panel();
            spDisk.Dock = DockStyle.Right;
            spDisk.Width = 6;

            _btnOpenDiskItem = new DarkButton("В Проводнике", ButtonVariant.Secondary, 116, 28);
            _btnOpenDiskItem.Dock = DockStyle.Right;
            _btnOpenDiskItem.Click += OnOpenSelectedDiskItemClick;

            _pnlDiskActions.Controls.Add(_btnOpenDiskItem);
            _pnlDiskActions.Controls.Add(spDisk);
            _pnlDiskActions.Controls.Add(_btnWinDirStat);
            _pnlDiskActions.Controls.Add(spDisk0);
            _pnlDiskActions.Controls.Add(_btnDiskInsights);

            subHeader.Controls.Add(_subTabsDisk);
            subHeader.Controls.Add(_pnlDiskActions);

            // Row 3: Views host
            _pnlDiskViewHost = new Panel();
            _pnlDiskViewHost.Dock = DockStyle.Fill;
            _pnlDiskViewHost.BackColor = Theme.BgBase;

            // View A: Top Folders
            _viewTopFolders = new Panel();
            _viewTopFolders.Dock = DockStyle.Fill;
            _viewTopFolders.BackColor = Theme.BgBase;

            _lvTopFolders = new DarkListView();
            _lvTopFolders.Columns.Add("#", 42, HorizontalAlignment.Right);
            _lvTopFolders.Columns.Add("Папка (двойной клик — открыть в Проводнике)", 620);
            _lvTopFolders.Columns.Add("Размер", 115, HorizontalAlignment.Right);
            _lvTopFolders.Columns.Add("Доля диска", 125, HorizontalAlignment.Right);
            _lvTopFolders.Columns.Add("Файлов", 95, HorizontalAlignment.Right);
            _lvTopFolders.FillColumnIndex = 1;
            _lvTopFolders.PercentBarColumnIndex = 3;
            _lvTopFolders.ContextMenuStrip = BuildTopFoldersContextMenu();
            _lvTopFolders.DoubleClick += delegate
            {
                if (_lvTopFolders.SelectedItems.Count > 0)
                {
                    OpenPathInExplorer(_lvTopFolders.SelectedItems[0].SubItems[1].Text, false);
                }
            };
            _viewTopFolders.Controls.Add(DarkListView.WrapInBorder(_lvTopFolders));

            // View B: Large Files
            _viewLargeFiles = new Panel();
            _viewLargeFiles.Dock = DockStyle.Fill;
            _viewLargeFiles.BackColor = Theme.BgBase;

            _lvLargeFiles = new DarkListView();
            _lvLargeFiles.Columns.Add("#", 42, HorizontalAlignment.Right);
            _lvLargeFiles.Columns.Add("Путь к крупному файлу (> 500 МБ)", 680);
            _lvLargeFiles.Columns.Add("Размер", 115, HorizontalAlignment.Right);
            _lvLargeFiles.Columns.Add("Изменён", 132);
            _lvLargeFiles.FillColumnIndex = 1;
            _lvLargeFiles.ContextMenuStrip = BuildPathContextMenu(delegate
            {
                return _lvLargeFiles.SelectedItems.Count > 0 ? _lvLargeFiles.SelectedItems[0].SubItems[1].Text : null;
            }, true);
            _lvLargeFiles.DoubleClick += delegate
            {
                if (_lvLargeFiles.SelectedItems.Count > 0)
                {
                    OpenPathInExplorer(_lvLargeFiles.SelectedItems[0].SubItems[1].Text, true);
                }
            };
            _viewLargeFiles.Controls.Add(DarkListView.WrapInBorder(_lvLargeFiles));

            // View C: Interactive Games & Programs Manager
            BuildAppsAndGamesSubView();

            // View D: Orphaned Leftovers (LeftoverHunter)
            BuildLeftoversSubView();

            // View E: Interactive Squarified Treemap
            _viewTreemap = new Panel();
            _viewTreemap.Dock = DockStyle.Fill;
            _viewTreemap.BackColor = Theme.BgBase;

            _treemapControl = new DarkTreemapControl();
            _treemapControl.Dock = DockStyle.Fill;
            _treemapControl.OpenPathRequested += delegate(string path)
            {
                if (!string.IsNullOrEmpty(path))
                {
                    OpenPathInExplorer(path, File.Exists(path));
                }
            };
            _viewTreemap.Controls.Add(_treemapControl);

            _pnlDiskViewHost.Controls.Add(_viewTopFolders);
            _pnlDiskViewHost.Controls.Add(_viewLargeFiles);
            _pnlDiskViewHost.Controls.Add(_viewPrograms);
            _pnlDiskViewHost.Controls.Add(_viewLeftovers);
            _pnlDiskViewHost.Controls.Add(_viewTreemap);

            // Row 4: Telemetry strip
            Panel statsBar = new Panel();
            statsBar.Dock = DockStyle.Bottom;
            statsBar.Height = 26;
            statsBar.BackColor = Theme.BgBase;
            statsBar.Padding = new Padding(0, 6, 0, 0);

            _lblScanStats = new Label();
            _lblScanStats.Dock = DockStyle.Fill;
            _lblScanStats.Font = Theme.FontSmall;
            _lblScanStats.ForeColor = Theme.TextSecondary;
            _lblScanStats.AutoEllipsis = true;
            _lblScanStats.Text = "Двойной клик по папке или файлу открывает его в Проводнике Windows.";
            statsBar.Controls.Add(_lblScanStats);

            page.Controls.Add(_pnlDiskViewHost);
            page.Controls.Add(statsBar);
            page.Controls.Add(subHeader);
            page.Controls.Add(cards);

            SwitchDiskSubView(0);
        }

        private void BuildAppsAndGamesSubView()
        {
            _appToolTip = new ToolTip();
            _appToolTip.AutoPopDelay = 7000;
            _appToolTip.InitialDelay = 250;

            _viewPrograms = new Panel();
            _viewPrograms.Dock = DockStyle.Fill;
            _viewPrograms.BackColor = Theme.BgBase;

            // Top mini-bar (Height = 38)
            Panel progBar = new Panel();
            progBar.Dock = DockStyle.Top;
            progBar.Height = 38;
            progBar.BackColor = Theme.BgSurface;
            progBar.Padding = new Padding(8, 5, 8, 5);
            progBar.Paint += DrawBoxBorderPaint;

            _cmbAppKindFilter = new DarkComboBox();
            _cmbAppKindFilter.Location = new Point(8, 5);
            _cmbAppKindFilter.Width = 200;
            _cmbAppKindFilter.Items.Add("Все");
            _cmbAppKindFilter.Items.Add("Игры");
            _cmbAppKindFilter.Items.Add("Программы");
            _cmbAppKindFilter.Items.Add("Портативные / без реестра");
            _cmbAppKindFilter.Items.Add("Несколько версий");
            _cmbAppKindFilter.SelectedIndex = 0;
            _cmbAppKindFilter.SelectedIndexChanged += delegate { RenderProgramsList(); };

            _txtProgramSearch = new DarkTextBox();
            _txtProgramSearch.Location = new Point(216, 5);
            _txtProgramSearch.Size = new Size(240, 28);
            _txtProgramSearch.PlaceholderText = "Поиск игры, программы или пути...";
            _txtProgramSearch.TextChanged += delegate { RenderProgramsList(); };

            _btnScanApps = new DarkButton("Сканировать игры и программы", ButtonVariant.Primary, 248, 28);
            _btnScanApps.Dock = DockStyle.Right;
            _btnScanApps.Click += delegate { LoadInstalledProgramsAsync(true); };

            progBar.Controls.Add(_cmbAppKindFilter);
            progBar.Controls.Add(_txtProgramSearch);
            progBar.Controls.Add(_btnScanApps);

            Panel progGapTop = new Panel();
            progGapTop.Dock = DockStyle.Top;
            progGapTop.Height = 6;
            progGapTop.BackColor = Theme.BgBase;

            // Bottom interactive action card (Height = 94)
            Panel progGapBottom = new Panel();
            progGapBottom.Dock = DockStyle.Bottom;
            progGapBottom.Height = 6;
            progGapBottom.BackColor = Theme.BgBase;

            _pnlAppActionCard = new Panel();
            _pnlAppActionCard.Dock = DockStyle.Bottom;
            _pnlAppActionCard.Height = 94;
            _pnlAppActionCard.BackColor = Theme.BgSurface;
            _pnlAppActionCard.Paint += DrawBoxBorderPaint;

            _lblAppCardTitle = new Label();
            _lblAppCardTitle.Location = new Point(12, 8);
            _lblAppCardTitle.Size = new Size(940, 20);
            _lblAppCardTitle.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblAppCardTitle.Font = Theme.FontBold;
            _lblAppCardTitle.ForeColor = Theme.TextPrimary;
            _lblAppCardTitle.AutoEllipsis = true;
            _lblAppCardTitle.Text = "Выберите игру или программу в списке выше";

            _lblAppCardPath = new Label();
            _lblAppCardPath.Location = new Point(12, 30);
            _lblAppCardPath.Size = new Size(940, 18);
            _lblAppCardPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblAppCardPath.Font = Theme.FontMono;
            _lblAppCardPath.ForeColor = Theme.TextSecondary;
            _lblAppCardPath.AutoEllipsis = true;
            _lblAppCardPath.Text = "Доступны просмотр файлов, штатный деинсталлятор, безопасное удаление папки и ярлыков.";

            _btnAppInspectFiles = new DarkButton("Файлы внутри", ButtonVariant.Ghost, 122, 28);
            _btnAppInspectFiles.Location = new Point(12, 56);
            _btnAppInspectFiles.Click += OnAppInspectFilesClick;

            _btnAppOpenFolder = new DarkButton("Открыть папку", ButtonVariant.Secondary, 124, 28);
            _btnAppOpenFolder.Location = new Point(142, 56);
            _btnAppOpenFolder.Click += OnOpenProgramFolderClick;

            _btnAppStandardUninstall = new DarkButton("Удалить штатно", ButtonVariant.Caution, 136, 28);
            _btnAppStandardUninstall.Location = new Point(274, 56);
            _btnAppStandardUninstall.Click += OnUninstallProgramClick;

            _btnAppRemoveFolder = new DarkButton("Удалить папку…", ButtonVariant.Danger, 138, 28);
            _btnAppRemoveFolder.Location = new Point(418, 56);
            _btnAppRemoveFolder.Click += OnRemoveAppFolderClick;

            _btnAppRemoveShortcuts = new DarkButton("Убрать ярлыки", ButtonVariant.Ghost, 156, 28);
            _btnAppRemoveShortcuts.Location = new Point(564, 56);
            _btnAppRemoveShortcuts.Click += OnRemoveAppShortcutsClick;

            _btnAppCompress = new DarkButton("Сжать (LZX)…", ButtonVariant.Secondary, 126, 28);
            _btnAppCompress.Location = new Point(728, 56);
            _btnAppCompress.Click += OnCompressAppFolderClick;

            _pnlAppActionCard.Controls.Add(_lblAppCardTitle);
            _pnlAppActionCard.Controls.Add(_lblAppCardPath);
            _pnlAppActionCard.Controls.Add(_btnAppInspectFiles);
            _pnlAppActionCard.Controls.Add(_btnAppOpenFolder);
            _pnlAppActionCard.Controls.Add(_btnAppStandardUninstall);
            _pnlAppActionCard.Controls.Add(_btnAppRemoveFolder);
            _pnlAppActionCard.Controls.Add(_btnAppRemoveShortcuts);
            _pnlAppActionCard.Controls.Add(_btnAppCompress);

            // ListView
            _lvPrograms = new DarkListView();
            _lvPrograms.Columns.Add("Название", 250);
            _lvPrograms.Columns.Add("Тип / Источник", 150);
            _lvPrograms.Columns.Add("Размер", 95, HorizontalAlignment.Right);
            _lvPrograms.Columns.Add("Способ удаления", 155);
            _lvPrograms.Columns.Add("Путь", 280);
            _lvPrograms.FillColumnIndex = 4;
            _lvPrograms.ContextMenuStrip = BuildAppsContextMenu();
            _lvPrograms.SelectedIndexChanged += delegate { UpdateAppActionCard(); };
            _lvPrograms.DoubleClick += OnAppInspectFilesClick;

            _viewPrograms.Controls.Add(DarkListView.WrapInBorder(_lvPrograms));
            _viewPrograms.Controls.Add(progGapBottom);
            _viewPrograms.Controls.Add(_pnlAppActionCard);
            _viewPrograms.Controls.Add(progGapTop);
            _viewPrograms.Controls.Add(progBar);

            UpdateAppActionCard();
        }

        private ContextMenuStrip BuildAppsContextMenu()
        {
            ContextMenuStrip cms = new ContextMenuStrip();
            cms.Renderer = Theme.CreateDarkMenuRenderer();
            cms.BackColor = Theme.BgSurface;
            cms.ForeColor = Theme.TextPrimary;

            ToolStripMenuItem miFiles = new ToolStripMenuItem("Файлы внутри…");
            miFiles.Click += OnAppInspectFilesClick;

            ToolStripMenuItem miOpen = new ToolStripMenuItem("Открыть папку");
            miOpen.Click += OnOpenProgramFolderClick;

            ToolStripMenuItem miStdUninst = new ToolStripMenuItem("Удалить штатно");
            miStdUninst.Click += OnUninstallProgramClick;

            ToolStripMenuItem miRemoveFolder = new ToolStripMenuItem("Удалить папку…");
            miRemoveFolder.Click += OnRemoveAppFolderClick;

            ToolStripMenuItem miShortcuts = new ToolStripMenuItem("Убрать ярлыки");
            miShortcuts.Click += OnRemoveAppShortcutsClick;

            ToolStripMenuItem miCompress = new ToolStripMenuItem("Сжать (LZX)…");
            miCompress.Click += OnCompressAppFolderClick;

            ToolStripMenuItem miCopyPath = new ToolStripMenuItem("Копировать путь");
            miCopyPath.Click += delegate
            {
                DetectedAppEntry app = GetSelectedDetectedApp();
                if (app != null && !string.IsNullOrEmpty(app.InstallPath))
                {
                    try { Clipboard.SetText(app.InstallPath); } catch { }
                }
            };

            cms.Items.Add(miFiles);
            cms.Items.Add(miOpen);
            cms.Items.Add(miCompress);
            cms.Items.Add(new ToolStripSeparator());
            cms.Items.Add(miStdUninst);
            cms.Items.Add(miRemoveFolder);
            cms.Items.Add(miShortcuts);
            cms.Items.Add(new ToolStripSeparator());
            cms.Items.Add(miCopyPath);

            cms.Opening += delegate
            {
                DetectedAppEntry app = GetSelectedDetectedApp();
                bool hasApp = app != null && !_isBusy;
                bool hasPath = hasApp && !string.IsNullOrEmpty(app.InstallPath) && NativeWin32.IsDirectorySafe(app.InstallPath);
                miFiles.Enabled = hasPath;
                miOpen.Enabled = hasPath;
                miCompress.Enabled = hasPath;
                miStdUninst.Enabled = hasApp && app.HasStandardUninstaller;
                miRemoveFolder.Enabled = hasApp && app.CanSafeRemoveFolder;
                miShortcuts.Enabled = hasApp && app.RelatedShortcuts != null && app.RelatedShortcuts.Count > 0;
                miCopyPath.Enabled = app != null && !string.IsNullOrEmpty(app.InstallPath);
            };

            return cms;
        }

        private ContextMenuStrip BuildTopFoldersContextMenu()
        {
            ContextMenuStrip menu = BuildPathContextMenu(delegate
            {
                return _lvTopFolders.SelectedItems.Count > 0 ? _lvTopFolders.SelectedItems[0].SubItems[1].Text : null;
            }, false);

            ToolStripMenuItem miCompress = new ToolStripMenuItem("Сжать (LZX)…");
            miCompress.Click += delegate
            {
                if (_isBusy || _lvTopFolders.SelectedItems.Count == 0) return;
                string folderPath = _lvTopFolders.SelectedItems[0].SubItems[1].Text;
                OpenFolderCompressDialog(folderPath);
            };
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(miCompress);

            menu.Opening += delegate
            {
                bool ok = !_isBusy && _lvTopFolders.SelectedItems.Count > 0;
                if (ok)
                {
                    string fp = _lvTopFolders.SelectedItems[0].SubItems[1].Text;
                    ok = !string.IsNullOrEmpty(fp) && NativeWin32.IsDirectorySafe(fp);
                }
                miCompress.Enabled = ok;
            };
            return menu;
        }

        private void SwitchDiskSubView(int idx)
        {
            _viewTopFolders.Visible = (idx == 0);
            _viewLargeFiles.Visible = (idx == 1);
            _viewPrograms.Visible = (idx == 2);
            _viewLeftovers.Visible = (idx == 3);
            if (_viewTreemap != null) _viewTreemap.Visible = (idx == 4);

            bool showFileActions = (idx == 0 || idx == 1);
            _btnOpenDiskItem.Visible = showFileActions;
            _btnWinDirStat.Visible = showFileActions;
            _pnlDiskActions.Width = showFileActions ? 392 : 140;

            if (idx == 0)
            {
                _viewTopFolders.BringToFront();
                _lvTopFolders.AdjustFillColumn();
            }
            else if (idx == 1)
            {
                _viewLargeFiles.BringToFront();
                _lvLargeFiles.AdjustFillColumn();
            }
            else if (idx == 2)
            {
                _viewPrograms.BringToFront();
                _lvPrograms.AdjustFillColumn();
            }
            else if (idx == 3)
            {
                _viewLeftovers.BringToFront();
                _lvLeftovers.AdjustFillColumn();
            }
            else if (_viewTreemap != null)
            {
                _viewTreemap.BringToFront();
            }
        }

        // =========================================================================
        // Orphaned Leftovers Hunter (Tab 1 -> Sub-tab 4)
        // =========================================================================
        private void BuildLeftoversSubView()
        {
            _viewLeftovers = new Panel();
            _viewLeftovers.Dock = DockStyle.Fill;
            _viewLeftovers.BackColor = Theme.BgBase;

            Panel topBar = new Panel();
            topBar.Dock = DockStyle.Top;
            topBar.Height = 38;
            topBar.BackColor = Theme.BgSurface;
            topBar.Padding = new Padding(8, 5, 8, 5);
            topBar.Paint += DrawBoxBorderPaint;

            _btnScanLeftovers = new DarkButton("Найти хвосты", ButtonVariant.Primary, 134, 28);
            _btnScanLeftovers.Dock = DockStyle.Left;
            _btnScanLeftovers.Click += OnScanLeftoversClick;

            Panel spL1 = new Panel();
            spL1.Dock = DockStyle.Left;
            spL1.Width = 8;

            _btnOpenLeftoverFolder = new DarkButton("Открыть папку", ButtonVariant.Secondary, 128, 28);
            _btnOpenLeftoverFolder.Dock = DockStyle.Left;
            _btnOpenLeftoverFolder.Enabled = false;
            _btnOpenLeftoverFolder.Click += OnOpenLeftoverFolderClick;

            _btnRecycleLeftovers = new DarkButton("В Корзину", ButtonVariant.Caution, 122, 28);
            _btnRecycleLeftovers.Dock = DockStyle.Right;
            _btnRecycleLeftovers.Enabled = false;
            _btnRecycleLeftovers.Click += OnRecycleLeftoversClick;

            _lblLeftoversSummary = new Label();
            _lblLeftoversSummary.Dock = DockStyle.Fill;
            _lblLeftoversSummary.Font = Theme.FontSmall;
            _lblLeftoversSummary.ForeColor = Theme.TextSecondary;
            _lblLeftoversSummary.TextAlign = ContentAlignment.MiddleLeft;
            _lblLeftoversSummary.Padding = new Padding(12, 0, 12, 0);
            _lblLeftoversSummary.AutoEllipsis = true;
            _lblLeftoversSummary.Text = "Нажмите «Найти хвосты» для поиска осиротевших папок удалённых программ (≥ 50 МБ, не менялись ≥ 30 дней).";

            topBar.Controls.Add(_lblLeftoversSummary);
            topBar.Controls.Add(_btnRecycleLeftovers);
            topBar.Controls.Add(_btnOpenLeftoverFolder);
            topBar.Controls.Add(spL1);
            topBar.Controls.Add(_btnScanLeftovers);

            Panel gap = new Panel();
            gap.Dock = DockStyle.Top;
            gap.Height = 6;
            gap.BackColor = Theme.BgBase;

            _lvLeftovers = new DarkListView();
            _lvLeftovers.CustomCheckBoxes = true;
            _lvLeftovers.Columns.Add("Папка", 160);
            _lvLeftovers.Columns.Add("Путь", 290);
            _lvLeftovers.Columns.Add("Размер", 96, HorizontalAlignment.Right);
            _lvLeftovers.Columns.Add("Не менялась", 104, HorizontalAlignment.Right);
            _lvLeftovers.Columns.Add("Уверенность", 96);
            _lvLeftovers.Columns.Add("Примечание", 240);
            _lvLeftovers.FillColumnIndex = 5;
            _lvLeftovers.SelectedIndexChanged += delegate { UpdateLeftoversActionButtons(); };
            _lvLeftovers.ItemCustomCheckedChanged += delegate { UpdateLeftoversActionButtons(); };
            _lvLeftovers.DoubleClick += OnOpenLeftoverFolderClick;
            _lvLeftovers.ContextMenuStrip = BuildPathContextMenu(delegate
            {
                if (_lvLeftovers.SelectedItems.Count == 0) return null;
                LeftoverEntry entry = _lvLeftovers.SelectedItems[0].Tag as LeftoverEntry;
                return entry != null ? entry.FullPath : null;
            }, false);

            _viewLeftovers.Controls.Add(DarkListView.WrapInBorder(_lvLeftovers));
            _viewLeftovers.Controls.Add(gap);
            _viewLeftovers.Controls.Add(topBar);
        }

        private void UpdateLeftoversActionButtons()
        {
            if (_btnScanLeftovers == null) return;
            _btnScanLeftovers.Enabled = !_isBusy;
            bool hasSel = !_isBusy && _lvLeftovers != null && _lvLeftovers.SelectedItems.Count > 0;
            _btnOpenLeftoverFolder.Enabled = hasSel;
            int checkedCount = _lvLeftovers != null ? _lvLeftovers.GetCheckedItems().Count : 0;
            _btnRecycleLeftovers.Enabled = !_isBusy && checkedCount > 0;
            _btnRecycleLeftovers.Text = checkedCount > 0
                ? string.Format("В Корзину ({0})", checkedCount)
                : "В Корзину";
        }

        private void OnScanLeftoversClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            string driveRoot = GetSelectedDriveRoot();
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            SetStatus("Поиск осиротевших хвостов программ на " + driveRoot + "...", 15);

            List<InstalledProgramEntry> progsCopy = new List<InstalledProgramEntry>(_allPrograms);
            List<DetectedAppEntry> appsCopy = new List<DetectedAppEntry>(_detectedApps);

            Task.Run(delegate
            {
                List<LeftoverEntry> found = LeftoverHunter.Scan(
                    driveRoot,
                    progsCopy,
                    appsCopy,
                    ct,
                    delegate(string msg) { SetStatus(msg, 55); });

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    _leftovers = found ?? new List<LeftoverEntry>();
                    if (_scanResult != null)
                    {
                        _scanResult.Leftovers = new List<LeftoverEntry>(_leftovers);
                    }
                    RenderLeftoversList();
                    UpdateReportPreviewText();
                    SetStatus(string.Format("Поиск хвостов завершён: найдено {0}.", _leftovers.Count), 100);
                });
            });
        }

        private void RenderLeftoversList()
        {
            if (_lvLeftovers == null) return;
            _lvLeftovers.BeginUpdate();
            _lvLeftovers.ClearRows();

            long totalBytes = 0;
            DateTime nowUtc = DateTime.UtcNow;
            for (int i = 0; i < _leftovers.Count; i++)
            {
                LeftoverEntry entry = _leftovers[i];
                totalBytes += entry.SizeBytes;
                int staleDays = entry.LastModifiedUtc == DateTime.MinValue
                    ? 0
                    : Math.Max(0, (int)(nowUtc - entry.LastModifiedUtc).TotalDays);

                ListViewItem lvi = new ListViewItem(entry.FolderName);
                lvi.SubItems.Add(entry.FullPath);
                lvi.SubItems.Add(FormatHelper.FormatBytes(entry.SizeBytes));
                lvi.SubItems.Add(staleDays > 0 ? (staleDays.ToString(CultureInfo.InvariantCulture) + " дн.") : "—");
                lvi.SubItems.Add(string.Equals(entry.Confidence, "High", StringComparison.OrdinalIgnoreCase) ? "Высокая" : "Средняя");
                lvi.SubItems.Add(entry.Note);
                lvi.Tag = entry;

                DarkRowStyle st = new DarkRowStyle();
                if (entry.HasSavesWarning)
                {
                    st.StripeColor = Theme.WarnAccent;
                    st.TagColumnIndex = 4;
                    st.TagText = "Сейвы?";
                    st.TagStyle = TagStyle.Warn;
                }
                else if (string.Equals(entry.Confidence, "High", StringComparison.OrdinalIgnoreCase))
                {
                    st.StripeColor = Theme.AccentBright;
                    st.TagColumnIndex = 4;
                    st.TagText = "Высокая";
                    st.TagStyle = TagStyle.Safe;
                }
                else
                {
                    st.TagColumnIndex = 4;
                    st.TagText = "Средняя";
                    st.TagStyle = TagStyle.Info;
                }
                _lvLeftovers.SetRowStyle(lvi, st);
                _lvLeftovers.Items.Add(lvi);
            }
            _lvLeftovers.EndUpdate();

            _subTabsDisk.SetTabTitle(3, _leftovers.Count > 0
                ? string.Format("Хвосты [{0}]", _leftovers.Count)
                : "Хвосты");
            _lblLeftoversSummary.Text = _leftovers.Count > 0
                ? string.Format("Найдено потенциальных хвостов: {0} на {1}. Всегда проверяйте папку перед переносом в Корзину.",
                    _leftovers.Count, FormatHelper.FormatBytes(totalBytes))
                : "Осиротевшие папки (≥ 50 МБ, без изменений ≥ 30 дней) не обнаружены.";
            UpdateLeftoversActionButtons();
        }

        private void OnOpenLeftoverFolderClick(object sender, EventArgs e)
        {
            if (_lvLeftovers == null || _lvLeftovers.SelectedItems.Count == 0) return;
            LeftoverEntry entry = _lvLeftovers.SelectedItems[0].Tag as LeftoverEntry;
            if (entry != null && !string.IsNullOrEmpty(entry.FullPath))
            {
                OpenPathInExplorer(entry.FullPath, false);
            }
        }

        private void OnRecycleLeftoversClick(object sender, EventArgs e)
        {
            if (_isBusy || _lvLeftovers == null) return;
            List<ListViewItem> checkedItems = _lvLeftovers.GetCheckedItems();
            List<LeftoverEntry> selected = new List<LeftoverEntry>();
            long totalBytes = 0;
            bool anySaves = false;

            for (int i = 0; i < checkedItems.Count; i++)
            {
                LeftoverEntry entry = checkedItems[i].Tag as LeftoverEntry;
                if (entry != null)
                {
                    selected.Add(entry);
                    totalBytes += entry.SizeBytes;
                    if (entry.HasSavesWarning) anySaves = true;
                }
            }
            if (selected.Count == 0) return;

            if (!ShowLeftoversConfirmDialog(selected, totalBytes, anySaves))
            {
                return;
            }

            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            SetStatus("Перемещение выбранных хвостов в Корзину...", 25);

            Task.Run(delegate
            {
                long freed;
                int moved;
                List<string> errors;
                string journalPath;
                LeftoverHunter.MoveToRecycleBin(selected, ct, out freed, out moved, out errors, out journalPath);

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);

                    HashSet<string> removedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < selected.Count; i++)
                    {
                        if (!Directory.Exists(selected[i].FullPath))
                        {
                            removedPaths.Add(selected[i].FullPath);
                        }
                    }
                    _leftovers.RemoveAll(delegate(LeftoverEntry item) { return removedPaths.Contains(item.FullPath); });
                    if (_scanResult != null)
                    {
                        _scanResult.Leftovers = new List<LeftoverEntry>(_leftovers);
                    }
                    RenderLeftoversList();
                    RefreshDriveBar(GetSelectedDriveRoot(), false, 0L);

                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine(string.Format("Перемещено в Корзину: {0} из {1} ({2}).",
                        moved, selected.Count, FormatHelper.FormatBytes(freed)));
                    if (!string.IsNullOrEmpty(journalPath))
                    {
                        sb.AppendLine("Журнал операций: " + journalPath);
                    }
                    if (errors != null && errors.Count > 0)
                    {
                        sb.AppendLine();
                        sb.AppendLine("Ошибки / пропуски:");
                        for (int i = 0; i < Math.Min(8, errors.Count); i++)
                        {
                            sb.AppendLine("  - " + errors[i]);
                        }
                    }

                    SetStatus(string.Format("Перенесено в Корзину: {0} папок ({1}).", moved, FormatHelper.FormatBytes(freed)), 100);
                    DarkMessageBox.Show(this, sb.ToString(), "Перенос хвостов в Корзину", MessageBoxButtons.OK,
                        errors != null && errors.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                });
            });
        }

        private bool ShowLeftoversConfirmDialog(List<LeftoverEntry> selected, long totalBytes, bool anySavesWarning)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Перенос осиротевших папок в Корзину";
                dlg.Size = new Size(780, 480);
                dlg.MinimumSize = new Size(620, 380);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 68;
                banner.BackColor = anySavesWarning ? Theme.WarnSoftBg : Theme.AccentSoftBg;
                banner.Padding = new Padding(16, 10, 14, 8);
                Color stripe = anySavesWarning ? Theme.WarnAccent : Theme.AccentBright;
                banner.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null)
                    {
                        e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                        Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, stripe, 3);
                    }
                };

                Label lblTitle = new Label();
                lblTitle.Dock = DockStyle.Top;
                lblTitle.Height = 24;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = anySavesWarning ? Theme.WarnText : Theme.AccentSoftText;
                lblTitle.Text = string.Format("Выбрано папок: {0}  |  Суммарный размер: {1}",
                    selected.Count, FormatHelper.FormatBytes(totalBytes));

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextPrimary;
                lblSub.Text = anySavesWarning
                    ? "ВНИМАНИЕ: среди выбранных папок есть пометка о возможных сохранениях/настройках! Папки переносятся строго в Корзину."
                    : "Папки будут перенесены строго в Корзину Windows (без постоянного удаления).";

                banner.Controls.Add(lblSub);
                banner.Controls.Add(lblTitle);

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.BackColor = Theme.BgBase;
                body.Padding = new Padding(12);

                DarkTextBox txt = new DarkTextBox();
                txt.Dock = DockStyle.Fill;
                txt.Multiline = true;
                txt.ReadOnly = true;
                txt.ScrollBars = ScrollBars.Both;
                txt.WordWrap = false;
                txt.TextBoxFont = Theme.FontMono;

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < selected.Count; i++)
                {
                    LeftoverEntry item = selected[i];
                    sb.AppendLine(string.Format("{0}. {1} ({2})", i + 1, item.FullPath, FormatHelper.FormatBytes(item.SizeBytes)));
                    if (item.HasSavesWarning)
                    {
                        sb.AppendLine("   [!] " + item.Note);
                    }
                }
                txt.Text = sb.ToString();
                txt.SelectTop();
                body.Controls.Add(txt);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 60;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 10, 12, 10);

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 104, 38);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel sp = new Panel();
                sp.Dock = DockStyle.Right;
                sp.Width = 10;

                DarkSlideToConfirm slide = new DarkSlideToConfirm("Потяните вправо, чтобы перенести в Корзину");
                slide.Dock = DockStyle.Fill;
                slide.Confirmed += delegate
                {
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                footer.Controls.Add(slide);
                footer.Controls.Add(sp);
                footer.Controls.Add(btnCancel);

                dlg.AcceptButton = null;
                dlg.CancelButton = btnCancel;
                dlg.Controls.Add(body);
                dlg.Controls.Add(banner);
                dlg.Controls.Add(footer);
                return dlg.ShowDialog(this) == DialogResult.OK;
            }
        }

        private void PopulateDiskUsageUi(ScanResult scan)
        {
            if (scan == null) return;
            SystemSpaceInfo sys = scan.SystemInfo;

            if (sys.VssQuerySucceeded)
            {
                Color? vssAccent = sys.VssUsedBytes > 5L * 1024 * 1024 * 1024 ? (Color?)Theme.WarnAccent : null;
                _cardVss.SetMetric(FormatHelper.FormatBytes(sys.VssUsedBytes), null, vssAccent);
            }
            else
            {
                _cardVss.SetMetric(sys.IsAdmin ? "Ошибка VSS" : "Нужен Админ", Theme.WarnText, Theme.WarnAccent);
            }

            _cardHiber.SetMetric(
                FormatHelper.FormatBytes(sys.HiberfilBytes),
                null,
                sys.HiberfilBytes > 4L * 1024 * 1024 * 1024 ? (Color?)Theme.WarnAccent : null);
            _cardPage.SetMetric(FormatHelper.FormatBytes(sys.PagefileBytes), null, null);
            _cardWinSxS.SetMetric(FormatHelper.FormatBytes(sys.WinSxSBytes), null, null);
            _cardWinOld.SetMetric(
                FormatHelper.FormatBytes(sys.WindowsOldBytes),
                null,
                sys.WindowsOldBytes > 0 ? (Color?)Theme.WarnAccent : null);
            _cardRecycle.SetMetric(
                FormatHelper.FormatBytes(sys.RecycleBinBytes),
                null,
                sys.RecycleBinBytes > 1024L * 1024 * 1024 ? (Color?)Theme.AccentBright : null);

            string mftTag = scan.UsedMftScanner ? " (MFT)" : "";
            string stats = string.Format(
                "Время: {0:N1} с{1}  |  Файлов: {2:N0}  |  Папок: {3:N0}  |  Ссылок: {4}  |  Облако: {5}  |  Нет доступа: {6}  |  VSS: {7}",
                scan.DurationSeconds, mftTag, scan.TotalFilesScanned, scan.TotalDirsScanned,
                scan.SkippedReparsePoints, scan.SkippedCloudFiles, scan.AccessDeniedCount, sys.VssDetails);
            if (scan.UnaccountedSystemBytes > 5L * 1024 * 1024 * 1024)
            {
                stats += string.Format("  |  Неучтённое системное: {0}", FormatHelper.FormatBytes(scan.UnaccountedSystemBytes));
            }
            _lblScanStats.Text = stats;

            _lvTopFolders.BeginUpdate();
            _lvTopFolders.ClearRows();
            for (int i = 0; i < scan.TopFolders.Count; i++)
            {
                FolderEntry f = scan.TopFolders[i];
                ListViewItem lvi = new ListViewItem((i + 1).ToString(CultureInfo.InvariantCulture));
                lvi.SubItems.Add(f.Path);
                lvi.SubItems.Add(FormatHelper.FormatBytes(f.SizeBytes));
                lvi.SubItems.Add(string.Format(CultureInfo.GetCultureInfo("ru-RU"), "{0:N1}%", f.PercentOfUsed));
                lvi.SubItems.Add(f.FileCount.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")));

                DarkRowStyle st = new DarkRowStyle();
                st.BarPercent = f.PercentOfUsed;
                if (f.PercentOfUsed >= 25.0) st.StripeColor = Theme.WarnAccent;
                else if (i < 5) st.StripeColor = Theme.AccentBright;
                _lvTopFolders.SetRowStyle(lvi, st);
                _lvTopFolders.Items.Add(lvi);
            }
            _lvTopFolders.EndUpdate();
            _subTabsDisk.SetTabTitle(0, string.Format("Тяжёлые папки [{0}]", scan.TopFolders.Count));

            _lvLargeFiles.BeginUpdate();
            _lvLargeFiles.ClearRows();
            for (int i = 0; i < scan.TopLargeFiles.Count; i++)
            {
                LargeFileEntry lf = scan.TopLargeFiles[i];
                ListViewItem lvi = new ListViewItem((i + 1).ToString(CultureInfo.InvariantCulture));
                lvi.SubItems.Add(lf.Path);
                lvi.SubItems.Add(FormatHelper.FormatBytes(lf.SizeBytes));
                lvi.SubItems.Add(lf.LastWriteTime == DateTime.MinValue ? "" : lf.LastWriteTime.ToString("dd.MM.yyyy HH:mm"));

                DarkRowStyle st = new DarkRowStyle();
                if (lf.SizeBytes >= 5L * 1024 * 1024 * 1024) st.StripeColor = Theme.WarnAccent;
                _lvLargeFiles.SetRowStyle(lvi, st);
                _lvLargeFiles.Items.Add(lvi);
            }
            _lvLargeFiles.EndUpdate();
            _subTabsDisk.SetTabTitle(1, string.Format("Крупные файлы [{0}]", scan.TopLargeFiles.Count));

            if (_treemapControl != null)
            {
                _treemapControl.SetRoot(scan.TreemapRoot);
            }

            RenderProgramsList();
        }

        private void OnOpenSelectedDiskItemClick(object sender, EventArgs e)
        {
            if (_subTabsDisk.SelectedIndex == 0 && _lvTopFolders.SelectedItems.Count > 0)
            {
                OpenPathInExplorer(_lvTopFolders.SelectedItems[0].SubItems[1].Text, false);
            }
            else if (_subTabsDisk.SelectedIndex == 1 && _lvLargeFiles.SelectedItems.Count > 0)
            {
                OpenPathInExplorer(_lvLargeFiles.SelectedItems[0].SubItems[1].Text, true);
            }
        }

        // =========================================================================
        // Interactive Games & Programs Manager (Tab 1 -> Sub-tab 3)
        // =========================================================================
        private DetectedAppEntry GetSelectedDetectedApp()
        {
            if (_lvPrograms == null || _lvPrograms.SelectedItems.Count == 0) return null;
            return _lvPrograms.SelectedItems[0].Tag as DetectedAppEntry;
        }

        private void LoadInstalledProgramsAsync(bool reportStatus)
        {
            string driveRoot = GetSelectedDriveRoot();
            if (reportStatus)
            {
                if (_isBusy) return;
                SetBusy(true, true);
                ResetCts();
                SetStatus("Сканирование игр, лаунчеров и программ на " + driveRoot + "...", 15);
            }

            CancellationToken ct = reportStatus && _cts != null ? _cts.Token : CancellationToken.None;

            Task.Run(delegate
            {
                List<DetectedAppEntry> detected = AppGameDetector.DetectAll(driveRoot, ct, delegate(string msg)
                {
                    if (reportStatus) SetStatus(msg, 45);
                });
                List<InstalledProgramEntry> regOnly = SystemInspectors.CollectInstalledPrograms(0);

                SafeUiInvoke(delegate
                {
                    _detectedApps = detected ?? new List<DetectedAppEntry>();
                    _allPrograms = regOnly ?? new List<InstalledProgramEntry>();
                    if (_scanResult != null)
                    {
                        _scanResult.InstalledPrograms = _allPrograms;
                        _scanResult.DetectedApps = _detectedApps;
                    }
                    if (reportStatus)
                    {
                        DisposeCts();
                        SetBusy(false);
                    }
                    RenderProgramsList();
                    if (reportStatus)
                    {
                        int gamesCount = 0;
                        int portableCount = 0;
                        for (int i = 0; i < _detectedApps.Count; i++)
                        {
                            if (_detectedApps[i].Kind == AppKind.Game) gamesCount++;
                            else if (_detectedApps[i].Kind == AppKind.Portable) portableCount++;
                        }
                        SetStatus(string.Format(
                            "Сканирование завершено: всего {0} (игр: {1}, портативных: {2}).",
                            _detectedApps.Count, gamesCount, portableCount), 100);
                    }
                });
            });
        }

        private void RenderProgramsList()
        {
            if (_lvPrograms == null) return;
            string query = (_txtProgramSearch != null && _txtProgramSearch.Text != null) ? _txtProgramSearch.Text.Trim() : "";
            int filterIdx = _cmbAppKindFilter != null ? _cmbAppKindFilter.SelectedIndex : 0;

            _lvPrograms.BeginUpdate();
            _lvPrograms.ClearRows();
            int shown = 0;

            for (int i = 0; i < _detectedApps.Count; i++)
            {
                DetectedAppEntry app = _detectedApps[i];
                if (filterIdx == 1 && app.Kind != AppKind.Game) continue;
                if (filterIdx == 2 && app.Kind != AppKind.Program) continue;
                if (filterIdx == 3 && app.Kind != AppKind.Portable && app.Source != AppDetectionSource.Standalone) continue;
                if (filterIdx == 4 && !app.HasMultipleVersions) continue;

                if (!string.IsNullOrEmpty(query))
                {
                    bool hit = app.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               app.Publisher.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               app.InstallPath.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               app.LauncherName.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!hit) continue;
                }

                string kindTag = app.Kind == AppKind.Game
                    ? "ИГРА"
                    : (app.Kind == AppKind.Portable ? "ПОРТАТИВНАЯ" : "ПРОГРАММА");
                string sourceCol = string.IsNullOrEmpty(app.LauncherName) ? kindTag : (kindTag + " · " + app.LauncherName);
                string sizeCol = app.SizeBytes > 0 ? FormatHelper.FormatBytes(app.SizeBytes) : "—";
                string removeCol = BuildRemovalMethodLabel(app);

                ListViewItem lvi = new ListViewItem(app.Name);
                lvi.Tag = app;
                lvi.SubItems.Add(sourceCol);
                lvi.SubItems.Add(sizeCol);
                lvi.SubItems.Add(app.HasMultipleVersions ? "НЕСКОЛЬКО ВЕРСИЙ" : removeCol);
                lvi.SubItems.Add(string.IsNullOrEmpty(app.InstallPath) ? "—" : app.InstallPath);

                DarkRowStyle st = new DarkRowStyle();
                st.TagColumnIndex = 1;
                st.TagText = kindTag;
                if (app.Kind == AppKind.Game)
                {
                    st.TagStyle = TagStyle.Safe;
                    st.StripeColor = Theme.AccentBright;
                }
                else if (app.Kind == AppKind.Portable)
                {
                    st.TagStyle = TagStyle.Info;
                    st.StripeColor = Theme.InfoAccent;
                }
                else
                {
                    st.TagStyle = TagStyle.Neutral;
                }

                if (app.HasMultipleVersions)
                {
                    st.SecondTagColumnIndex = 3;
                    st.SecondTagText = "НЕСКОЛЬКО ВЕРСИЙ";
                    st.SecondTagStyle = TagStyle.Warn;
                    if (st.StripeColor.IsEmpty) st.StripeColor = Theme.WarnAccent;
                }

                _lvPrograms.SetRowStyle(lvi, st);
                _lvPrograms.Items.Add(lvi);
                shown++;
            }

            _lvPrograms.EndUpdate();
            _subTabsDisk.SetTabTitle(2, string.Format("Игры и ПО [{0}]", _detectedApps.Count));

            if (shown == 0)
            {
                string emptyMsg = !string.IsNullOrEmpty(query)
                    ? ("По запросу «" + query + "» ничего не найдено")
                    : (_detectedApps.Count == 0 ? "Нажмите «Сканировать игры и программы» для поиска" : "Нет записей по выбранному фильтру");
                _lvPrograms.AddGroupHeaderRow(emptyMsg, "", Theme.BorderStrong);
            }

            UpdateAppActionCard();
        }

        private static string BuildRemovalMethodLabel(DetectedAppEntry app)
        {
            if (app == null) return "—";
            bool hasStd = app.HasStandardUninstaller;
            bool canFolder = app.CanSafeRemoveFolder;
            if (hasStd && canFolder) return "Штатный / Папка";
            if (hasStd) return app.IsQuietOnly ? "Тихий деинст." : "Штатный";
            if (canFolder) return "Удалить папку";
            return "Только обзор";
        }

        private void UpdateAppActionCard()
        {
            if (_pnlAppActionCard == null) return;

            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null)
            {
                _lblAppCardTitle.Text = "Выберите игру или программу в списке выше";
                _lblAppCardPath.Text = "Доступны просмотр файлов, штатный деинсталлятор, безопасное удаление папки и ярлыков.";
                _btnAppInspectFiles.Enabled = false;
                _btnAppOpenFolder.Enabled = false;
                _btnAppStandardUninstall.Enabled = false;
                _btnAppRemoveFolder.Enabled = false;
                _btnAppRemoveShortcuts.Enabled = false;
                _btnAppRemoveShortcuts.Text = "Убрать ярлыки";
                if (_btnAppCompress != null) _btnAppCompress.Enabled = false;
                if (_appToolTip != null) _appToolTip.SetToolTip(_btnAppRemoveFolder, "");
                return;
            }

            List<string> meta = new List<string>();
            if (app.SizeBytes > 0) meta.Add(FormatHelper.FormatBytes(app.SizeBytes));
            if (!string.IsNullOrEmpty(app.LauncherName)) meta.Add(app.LauncherName);
            if (!string.IsNullOrEmpty(app.ConfidenceReason) &&
                !string.Equals(app.ConfidenceReason, app.LauncherName, StringComparison.OrdinalIgnoreCase))
            {
                meta.Add(app.ConfidenceReason);
            }
            if (!string.IsNullOrEmpty(app.Version)) meta.Add("v" + app.Version);

            _lblAppCardTitle.Text = app.Name + (meta.Count > 0 ? ("  ·  " + string.Join("  ·  ", meta.ToArray())) : "");

            int lnkCount = app.RelatedShortcuts != null ? app.RelatedShortcuts.Count : 0;
            string pathInfo = string.IsNullOrEmpty(app.InstallPath) ? "Папка установки не указана в реестре" : app.InstallPath;
            if (lnkCount > 0)
            {
                pathInfo += string.Format("  |  Ярлыки: {0}", lnkCount);
            }
            _lblAppCardPath.Text = pathInfo;

            bool hasDir = !_isBusy && !string.IsNullOrEmpty(app.InstallPath) && NativeWin32.IsDirectorySafe(app.InstallPath);
            _btnAppInspectFiles.Enabled = hasDir;
            _btnAppOpenFolder.Enabled = hasDir;
            _btnAppStandardUninstall.Enabled = !_isBusy && app.HasStandardUninstaller;
            _btnAppRemoveFolder.Enabled = !_isBusy && app.CanSafeRemoveFolder;
            _btnAppRemoveShortcuts.Enabled = !_isBusy && lnkCount > 0;
            _btnAppRemoveShortcuts.Text = lnkCount > 0 ? string.Format("Убрать ярлыки ({0})", lnkCount) : "Убрать ярлыки";
            if (_btnAppCompress != null) _btnAppCompress.Enabled = hasDir;

            if (_appToolTip != null)
            {
                _appToolTip.SetToolTip(
                    _btnAppRemoveFolder,
                    app.CanSafeRemoveFolder
                        ? "Открыть окно безопасного удаления папки приложения"
                        : ("Заблокировано: " + (string.IsNullOrEmpty(app.SafeRemoveBlockReason) ? "системный или защищённый путь" : app.SafeRemoveBlockReason)));
            }
        }

        // =========================================================================
        // 5 действий карточки: Файлы / Открыть / Штатно / Удалить папку / Ярлыки
        // =========================================================================
        private void OnAppInspectFilesClick(object sender, EventArgs e)
        {
            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null || string.IsNullOrEmpty(app.InstallPath) || !NativeWin32.IsDirectorySafe(app.InstallPath))
            {
                DarkMessageBox.Show(this, "Папка установки для выбранной записи не найдена на диске.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            Cursor prevCursor = this.Cursor;
            this.Cursor = Cursors.WaitCursor;
            AppFolderInspection info;
            try
            {
                info = AppGameDetector.InspectAppFolder(app.InstallPath, 30, CancellationToken.None);
            }
            finally
            {
                this.Cursor = prevCursor;
            }

            if (info.TotalBytes > 0 && app.SizeBytes <= 0)
            {
                app.SizeBytes = info.TotalBytes;
                app.FileCount = info.FileCount;
                app.SizeMeasuredFromDisk = true;
                RenderProgramsList();
            }

            ShowAppFilesDialog(app, info);
        }

        private void ShowAppFilesDialog(DetectedAppEntry app, AppFolderInspection info)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Файлы внутри — " + app.Name;
                dlg.Size = new Size(880, 580);
                dlg.MinimumSize = new Size(680, 440);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel header = new Panel();
                header.Dock = DockStyle.Top;
                header.Height = 64;
                header.BackColor = Theme.BgSurface;
                header.Padding = new Padding(14, 10, 14, 8);
                header.Paint += delegate(object s, PaintEventArgs pe)
                {
                    Panel p = s as Panel;
                    if (p != null)
                    {
                        Theme.DrawLeftStripe(pe.Graphics, p.ClientRectangle, Theme.AccentBright, 4);
                        pe.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                    }
                };

                Label lblTitle = new Label();
                lblTitle.Dock = DockStyle.Top;
                lblTitle.Height = 22;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = Theme.TextPrimary;
                lblTitle.AutoEllipsis = true;
                lblTitle.Text = string.Format(
                    "{0}  —  {1} ({2:N0} файлов, {3:N0} папок){4}",
                    app.Name,
                    FormatHelper.FormatBytes(info.TotalBytes),
                    info.FileCount,
                    info.DirCount,
                    info.Truncated ? " [показаны первые 100 000 элементов]" : "");

                Label lblPath = new Label();
                lblPath.Dock = DockStyle.Fill;
                lblPath.Font = Theme.FontMono;
                lblPath.ForeColor = Theme.TextSecondary;
                lblPath.AutoEllipsis = true;
                lblPath.Text = info.FolderPath;

                header.Controls.Add(lblPath);
                header.Controls.Add(lblTitle);

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.Padding = new Padding(12, 10, 12, 8);
                body.BackColor = Theme.BgBase;

                DarkListView lv = new DarkListView();
                lv.Columns.Add("#", 38, HorizontalAlignment.Right);
                lv.Columns.Add("Крупнейшие файлы внутри папки (Топ-30)", 540);
                lv.Columns.Add("Размер", 105, HorizontalAlignment.Right);
                lv.Columns.Add("Изменён", 130);
                lv.FillColumnIndex = 1;

                for (int i = 0; i < info.TopFiles.Count; i++)
                {
                    LargeFileEntry lf = info.TopFiles[i];
                    ListViewItem lvi = new ListViewItem((i + 1).ToString(CultureInfo.InvariantCulture));
                    lvi.SubItems.Add(lf.Path);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(lf.SizeBytes));
                    lvi.SubItems.Add(lf.LastWriteTime == DateTime.MinValue ? "—" : lf.LastWriteTime.ToString("dd.MM.yyyy HH:mm"));
                    lv.Items.Add(lvi);
                }

                DarkTextBox txtExtra = new DarkTextBox();
                txtExtra.Dock = DockStyle.Bottom;
                txtExtra.Height = 110;
                txtExtra.Multiline = true;
                txtExtra.ReadOnly = true;
                txtExtra.ScrollBars = ScrollBars.Vertical;
                txtExtra.TextBoxFont = Theme.FontMono;

                StringBuilder sb = new StringBuilder();
                if (info.TopSubfolders.Count > 0)
                {
                    sb.AppendLine("Подпапки верхнего уровня (" + info.TopSubfolders.Count + "): " + string.Join(", ", info.TopSubfolders.ToArray()));
                }
                if (!string.IsNullOrEmpty(app.LocalUninstallerPath))
                {
                    sb.AppendLine("Локальный деинсталлятор: " + app.LocalUninstallerPath);
                }
                if (app.RelatedShortcuts != null && app.RelatedShortcuts.Count > 0)
                {
                    sb.AppendLine("Связанные ярлыки (.lnk, " + app.RelatedShortcuts.Count + "):");
                    for (int i = 0; i < app.RelatedShortcuts.Count; i++)
                    {
                        sb.AppendLine("  - " + app.RelatedShortcuts[i]);
                    }
                }
                if (sb.Length == 0)
                {
                    sb.AppendLine("Подпапок и связанных ярлыков не обнаружено.");
                }
                txtExtra.Text = sb.ToString();
                txtExtra.SelectTop();

                Panel midGap = new Panel();
                midGap.Dock = DockStyle.Bottom;
                midGap.Height = 8;
                midGap.BackColor = Theme.BgBase;

                body.Controls.Add(DarkListView.WrapInBorder(lv));
                body.Controls.Add(midGap);
                body.Controls.Add(txtExtra);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 48;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 8, 12, 8);
                footer.Paint += delegate(object s, PaintEventArgs pe)
                {
                    Panel p = s as Panel;
                    if (p != null) pe.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                };

                DarkButton btnOpen = new DarkButton("Открыть в Проводнике", ButtonVariant.Secondary, 176, 30);
                btnOpen.Dock = DockStyle.Left;
                btnOpen.Click += delegate { OpenPathInExplorer(app.InstallPath, false); };

                DarkButton btnClose = new DarkButton("Закрыть", ButtonVariant.Ghost, 100, 30);
                btnClose.Dock = DockStyle.Right;
                btnClose.DialogResult = DialogResult.Cancel;

                footer.Controls.Add(btnOpen);
                footer.Controls.Add(btnClose);

                dlg.CancelButton = btnClose;
                dlg.Controls.Add(body);
                dlg.Controls.Add(header);
                dlg.Controls.Add(footer);
                dlg.ShowDialog(this);
            }
        }

        private void OnOpenProgramFolderClick(object sender, EventArgs e)
        {
            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null) return;
            if (string.IsNullOrEmpty(app.InstallPath) || !NativeWin32.IsDirectorySafe(app.InstallPath))
            {
                DarkMessageBox.Show(this, "Папка установки не найдена на диске.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            OpenPathInExplorer(app.InstallPath, false);
        }

        private void OnUninstallProgramClick(object sender, EventArgs e)
        {
            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null)
            {
                DarkMessageBox.Show(this, "Выберите игру или программу в списке.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!app.HasStandardUninstaller)
            {
                DarkMessageBox.Show(this, "Штатный деинсталлятор не найден. Для автономных папок используйте «Удалить папку…».", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            bool quietOnly = string.IsNullOrEmpty(app.RegistryUninstallString) &&
                             string.IsNullOrEmpty(app.LocalUninstallerPath) &&
                             !string.IsNullOrEmpty(app.RegistryQuietUninstallString);

            string sourceHint = !string.IsNullOrEmpty(app.RegistryUninstallString)
                ? "Реестр Windows (UninstallString)"
                : (!string.IsNullOrEmpty(app.LocalUninstallerPath) ? ("Локальный файл: " + Path.GetFileName(app.LocalUninstallerPath)) : "Тихий деинсталлятор (QuietUninstallString)");

            string prompt = quietOnly
                ? string.Format(
                    "ВНИМАНИЕ: у этой программы указан ТОЛЬКО тихий деинсталлятор (QuietUninstallString) без интерактивного окна удаления!\r\n" +
                    "После подтверждения удаление начнётся сразу в фоновом режиме.\r\n\r\n" +
                    "Приложение: {0}\r\nВерсия: {1}\r\nИздатель: {2}\r\n\r\nПродолжить удаление?",
                    app.Name,
                    string.IsNullOrEmpty(app.Version) ? "—" : app.Version,
                    string.IsNullOrEmpty(app.Publisher) ? "—" : app.Publisher)
                : string.Format(
                    "Запустить штатный деинсталлятор?\r\n\r\nПриложение: {0}\r\nСпособ: {1}\r\nПапка: {2}\r\n\r\nОткроется стандартное окно удаления Windows / производителя.",
                    app.Name,
                    sourceHint,
                    string.IsNullOrEmpty(app.InstallPath) ? "—" : app.InstallPath);

            DialogResult confirm = DarkMessageBox.Show(
                this,
                prompt,
                quietOnly ? "Тихий деинсталлятор — подтверждение" : "Запуск деинсталлятора",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);

            if (confirm != DialogResult.Yes) return;

            string err;
            if (!AppGameDetector.LaunchStandardUninstaller(app, quietOnly, out err))
            {
                DarkMessageBox.Show(this, err, "DiskTriage — Деинсталляция", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            else
            {
                SetStatus("Запущен деинсталлятор: " + app.Name + ". После завершения нажмите «Сканировать игры и программы».", 100);
            }
        }

        private void OnRemoveAppFolderClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null) return;

            string blockReason;
            if (!AppGameDetector.CanSafeRemoveFolder(app.InstallPath, out blockReason))
            {
                DarkMessageBox.Show(this, "Прямое удаление папки заблокировано защитой:\r\n" + blockReason, "DiskTriage — Защита", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Cursor prev = this.Cursor;
            this.Cursor = Cursors.WaitCursor;
            AppFolderInspection inspection;
            try
            {
                inspection = AppGameDetector.InspectAppFolder(app.InstallPath, 30, CancellationToken.None);
            }
            finally
            {
                this.Cursor = prev;
            }

            if (inspection.TotalBytes > 0)
            {
                app.SizeBytes = inspection.TotalBytes;
                app.FileCount = inspection.FileCount;
                app.SizeMeasuredFromDisk = true;
            }

            bool sendToRecycleBin;
            bool removeShortcuts;
            if (!ShowAppRemoveConfirmDialog(app, inspection, out sendToRecycleBin, out removeShortcuts))
            {
                return;
            }

            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            SetStatus((sendToRecycleBin ? "Перемещение в Корзину: " : "Удаление папки: ") + app.Name + "...", 30);

            Task.Run(delegate
            {
                AppRemoveResult res;
                using (CleanJournalWriter journal = new CleanJournalWriter(null))
                {
                    res = AppGameDetector.SafeRemoveAppFolder(app, sendToRecycleBin, removeShortcuts, ct, journal);
                }

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);

                    if (res.Success || !NativeWin32.IsDirectorySafe(app.InstallPath))
                    {
                        _detectedApps.Remove(app);
                        RenderProgramsList();
                    }
                    RefreshDriveBar(GetSelectedDriveRoot(), false);

                    string summary = res.Message;
                    if (res.RecycledShortcuts > 0)
                    {
                        summary += string.Format("\r\nСвязанных ярлыков перенесено в Корзину: {0}.", res.RecycledShortcuts);
                    }
                    if (!string.IsNullOrEmpty(res.JournalPath))
                    {
                        summary += "\r\nЗаписано в журнал: " + res.JournalPath;
                    }
                    if (res.Errors.Count > 0)
                    {
                        summary += "\r\n\r\nЗамечания (" + res.Errors.Count + "):\r\n  - " + string.Join("\r\n  - ", res.Errors.GetRange(0, Math.Min(5, res.Errors.Count)).ToArray());
                    }

                    SetStatus(res.Message, res.Success ? 100 : 0);
                    DarkMessageBox.Show(
                        this,
                        summary,
                        res.Success ? "DiskTriage — Удаление завершено" : "DiskTriage — Удаление с предупреждениями",
                        MessageBoxButtons.OK,
                        res.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                });
            });
        }

        private bool ShowAppRemoveConfirmDialog(
            DetectedAppEntry app,
            AppFolderInspection inspection,
            out bool sendToRecycleBin,
            out bool removeShortcuts)
        {
            sendToRecycleBin = true;
            removeShortcuts = false;

            long sizeBytes = inspection.TotalBytes > 0 ? inspection.TotalBytes : app.SizeBytes;
            bool defaultPermanent = sizeBytes > RecycleBinLimitHintBytes;
            int lnkCount = app.RelatedShortcuts != null ? app.RelatedShortcuts.Count : 0;

            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Подтверждение удаления папки — " + app.Name;
                dlg.Size = new Size(780, 560);
                dlg.MinimumSize = new Size(640, 480);
                dlg.StartPosition = FormStartPosition.CenterParent;

                // Top warning banner
                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 84;
                banner.BackColor = Theme.BgSurface;
                banner.Padding = new Padding(16, 10, 14, 10);
                banner.Paint += delegate(object s, PaintEventArgs pe)
                {
                    Panel p = s as Panel;
                    if (p != null)
                    {
                        Theme.DrawLeftStripe(pe.Graphics, p.ClientRectangle, Theme.AlertAccent, 4);
                        pe.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                    }
                };

                Label lblHead = new Label();
                lblHead.Dock = DockStyle.Top;
                lblHead.Height = 22;
                lblHead.Font = Theme.FontTitle;
                lblHead.ForeColor = Theme.TextPrimary;
                lblHead.AutoEllipsis = true;
                lblHead.Text = string.Format(
                    "{0}  —  {1} ({2:N0} файлов, {3:N0} папок)",
                    app.Name,
                    FormatHelper.FormatBytes(sizeBytes),
                    inspection.FileCount,
                    inspection.DirCount);

                Label lblPath = new Label();
                lblPath.Dock = DockStyle.Top;
                lblPath.Height = 20;
                lblPath.Font = Theme.FontMono;
                lblPath.ForeColor = Theme.TextSecondary;
                lblPath.AutoEllipsis = true;
                lblPath.Text = app.InstallPath;

                Label lblNote = new Label();
                lblNote.Dock = DockStyle.Fill;
                lblNote.Font = Theme.FontSmallBold;
                lblNote.ForeColor = Theme.AccentSoftText;
                lblNote.Text = "Сохранения в Documents / AppData не затрагиваются. Удаляется только выбранная папка.";

                banner.Controls.Add(lblNote);
                banner.Controls.Add(lblPath);
                banner.Controls.Add(lblHead);

                // Center: exact top files inside folder
                Panel filesHost = new Panel();
                filesHost.Dock = DockStyle.Fill;
                filesHost.Padding = new Padding(12, 10, 12, 8);
                filesHost.BackColor = Theme.BgBase;

                DarkTextBox txtFiles = new DarkTextBox();
                txtFiles.Dock = DockStyle.Fill;
                txtFiles.Multiline = true;
                txtFiles.ReadOnly = true;
                txtFiles.ScrollBars = ScrollBars.Both;
                txtFiles.WordWrap = false;
                txtFiles.TextBoxFont = Theme.FontMono;

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("Содержимое папки, которое будет удалено:");
                sb.AppendLine("Путь: " + app.InstallPath);
                if (inspection.TopSubfolders.Count > 0)
                {
                    sb.AppendLine("Подпапки: " + string.Join(", ", inspection.TopSubfolders.ToArray()));
                }
                sb.AppendLine();
                sb.AppendLine("Крупнейшие файлы (" + inspection.TopFiles.Count + "):");
                for (int i = 0; i < inspection.TopFiles.Count; i++)
                {
                    LargeFileEntry lf = inspection.TopFiles[i];
                    sb.AppendLine(string.Format("  {0,2}. [{1,11}]  {2}", i + 1, FormatHelper.FormatBytes(lf.SizeBytes), lf.Path));
                }
                if (inspection.TopFiles.Count == 0)
                {
                    sb.AppendLine("  (папка пуста или не содержит файлов)");
                }
                txtFiles.Text = sb.ToString();
                txtFiles.SelectTop();
                filesHost.Controls.Add(txtFiles);

                // Footer: Mode radios + Shortcuts toggle + DarkSlideToConfirm
                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = lnkCount > 0 ? 156 : 124;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(14, 10, 14, 10);
                footer.Paint += delegate(object s, PaintEventArgs pe)
                {
                    Panel p = s as Panel;
                    if (p != null) pe.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                };

                RadioButton rbRecycle = new RadioButton();
                rbRecycle.AutoSize = true;
                rbRecycle.Location = new Point(14, 10);
                rbRecycle.Font = Theme.FontBase;
                rbRecycle.ForeColor = Theme.TextPrimary;
                rbRecycle.BackColor = Theme.BgSurface;
                rbRecycle.Text = "В Корзину (обратимо — можно восстановить из Корзины Windows)";
                rbRecycle.Checked = !defaultPermanent;

                RadioButton rbPermanent = new RadioButton();
                rbPermanent.AutoSize = true;
                rbPermanent.Location = new Point(14, 34);
                rbPermanent.Font = Theme.FontBase;
                rbPermanent.ForeColor = Theme.WarnText;
                rbPermanent.BackColor = Theme.BgSurface;
                rbPermanent.Text = "Удалить навсегда (для игр > 4 ГБ или если Корзина не вмещает папку)";
                rbPermanent.Checked = defaultPermanent;

                DarkToggleSwitch chkShortcuts = null;
                if (lnkCount > 0)
                {
                    chkShortcuts = new DarkToggleSwitch(
                        string.Format("Убрать связанные ярлыки (.lnk) в Корзину ({0})", lnkCount),
                        380);
                    chkShortcuts.Location = new Point(14, 62);
                    chkShortcuts.Checked = true;
                }

                int slideTop = lnkCount > 0 ? 102 : 70;
                Panel actionRow = new Panel();
                actionRow.Location = new Point(14, slideTop);
                actionRow.Size = new Size(dlg.ClientSize.Width - 28, 42);
                actionRow.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
                actionRow.BackColor = Theme.BgSurface;

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 108, 40);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel spacer = new Panel();
                spacer.Dock = DockStyle.Right;
                spacer.Width = 12;

                DarkSlideToConfirm slideConfirm = new DarkSlideToConfirm(
                    defaultPermanent
                        ? ("Потяните вправо — удалить навсегда " + FormatHelper.FormatBytes(sizeBytes))
                        : ("Потяните вправо — переместить в Корзину " + FormatHelper.FormatBytes(sizeBytes)));
                slideConfirm.Dock = DockStyle.Fill;
                slideConfirm.Confirmed += delegate
                {
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                rbRecycle.CheckedChanged += delegate
                {
                    if (rbRecycle.Checked)
                    {
                        slideConfirm.PromptText = "Потяните вправо — переместить в Корзину " + FormatHelper.FormatBytes(sizeBytes);
                    }
                };
                rbPermanent.CheckedChanged += delegate
                {
                    if (rbPermanent.Checked)
                    {
                        slideConfirm.PromptText = "Потяните вправо — удалить навсегда " + FormatHelper.FormatBytes(sizeBytes);
                    }
                };

                actionRow.Controls.Add(slideConfirm);
                actionRow.Controls.Add(spacer);
                actionRow.Controls.Add(btnCancel);

                footer.Controls.Add(rbRecycle);
                footer.Controls.Add(rbPermanent);
                if (chkShortcuts != null) footer.Controls.Add(chkShortcuts);
                footer.Controls.Add(actionRow);

                // Никогда не привязываем AcceptButton — Enter не может запустить удаление
                dlg.AcceptButton = null;
                dlg.CancelButton = btnCancel;
                dlg.Controls.Add(filesHost);
                dlg.Controls.Add(banner);
                dlg.Controls.Add(footer);

                bool ok = dlg.ShowDialog(this) == DialogResult.OK;
                sendToRecycleBin = rbRecycle.Checked;
                removeShortcuts = ok && chkShortcuts != null && chkShortcuts.Checked;
                return ok;
            }
        }

        private void OnRemoveAppShortcutsClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null || app.RelatedShortcuts == null || app.RelatedShortcuts.Count == 0)
            {
                return;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine(string.Format("Переместить в Корзину связанные ярлыки (.lnk) для «{0}»?", app.Name));
            sb.AppendLine();
            for (int i = 0; i < Math.Min(10, app.RelatedShortcuts.Count); i++)
            {
                sb.AppendLine("  - " + app.RelatedShortcuts[i]);
            }
            if (app.RelatedShortcuts.Count > 10)
            {
                sb.AppendLine(string.Format("  ... и ещё {0}", app.RelatedShortcuts.Count - 10));
            }

            DialogResult confirm = DarkMessageBox.Show(
                this,
                sb.ToString(),
                "Убрать ярлыки в Корзину",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (confirm != DialogResult.Yes) return;

            List<string> errors = new List<string>();
            int moved;
            using (CleanJournalWriter journal = new CleanJournalWriter(null))
            {
                moved = AppGameDetector.RemoveShortcutsToRecycleBin(app.RelatedShortcuts, journal, errors);
            }

            // Оставляем только те, которые ещё существуют на диске
            List<string> remaining = new List<string>();
            for (int i = 0; i < app.RelatedShortcuts.Count; i++)
            {
                if (File.Exists(app.RelatedShortcuts[i])) remaining.Add(app.RelatedShortcuts[i]);
            }
            app.RelatedShortcuts = remaining;
            UpdateAppActionCard();

            string msg = string.Format("Перенесено ярлыков в Корзину: {0}.", moved);
            if (errors.Count > 0) msg += "\r\nОшибок: " + errors.Count;
            SetStatus(msg, 100);
            DarkMessageBox.Show(this, msg, "DiskTriage — Ярлыки", MessageBoxButtons.OK, errors.Count > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        private void OnOpenDiskInsightsClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            string driveRoot = GetSelectedDriveRoot();
            using (DiskInsightsDialog dlg = new DiskInsightsDialog(_scanResult, driveRoot))
            {
                dlg.ShowDialog(this);
                if (dlg.Changed)
                {
                    RefreshDriveBar(driveRoot, false);
                }
            }
        }

        private void OnCompressAppFolderClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            DetectedAppEntry app = GetSelectedDetectedApp();
            if (app == null || string.IsNullOrEmpty(app.InstallPath)) return;
            OpenFolderCompressDialog(app.InstallPath);
        }

        private void OpenFolderCompressDialog(string folderPath)
        {
            if (string.IsNullOrEmpty(folderPath) || !NativeWin32.IsDirectorySafe(folderPath))
            {
                DarkMessageBox.Show(this, "Папка не найдена на диске.", "Сжатие папки (LZX)", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (FolderCompressDialog dlg = new FolderCompressDialog(folderPath))
            {
                dlg.ShowDialog(this);
                if (dlg.Changed)
                {
                    RefreshDriveBar(GetSelectedDriveRoot(), false);
                }
            }
        }

        private void OnLaunchWinDirStatClick(object sender, EventArgs e)
        {
            string wds = SecurityTriage.FindWinDirStatPath();
            if (string.IsNullOrEmpty(wds))
            {
                DarkMessageBox.Show(this, "Файл tools\\WinDirStat-portable.exe не найден.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try
            {
                Process.Start(wds, "\"" + GetSelectedDriveRoot() + "\"");
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(this, "Не удалось запустить WinDirStat: " + ex.Message, "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
