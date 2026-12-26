using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace DiskTriage
{
    public class DiskInsightsDialog : Form
    {
        private readonly ScanResult _scanResult;
        private readonly string _driveRoot;
        private readonly bool _isAdmin;

        private CancellationTokenSource _bgCts;
        private bool _isBusy;

        private DarkSubTabBar _subTabs;
        private Panel _tabHost;
        private Panel _panelDiff;
        private Panel _panelCold;
        private Panel _panelNtfs;
        private Panel _panelVhdx;
        private DarkButton _btnClose;

        // Tab 1: Diff
        private Label _lblDiffSummary;
        private DarkListView _lvDiff;
        private DarkButton _btnDiffOpen;

        // Tab 2: Cold storage & Unpacked archives
        private DarkListView _lvColdBuckets;
        private DarkListView _lvArchives;
        private DarkButton _btnArchiveOpen;
        private DarkButton _btnArchiveSelectAll;
        private DarkButton _btnArchiveClearSel;
        private DarkSlideToConfirm _slideRecycleArchives;

        // Tab 3: Hidden NTFS (USN + Orphaned profiles)
        private Label _lblUsnStatus;
        private Label _lblUsnWarn;
        private DarkSlideToConfirm _slideResetUsn;
        private DarkListView _lvOrphans;
        private DarkButton _btnOrphanOpen;
        private DarkButton _btnOrphanRefresh;
        private DarkSlideToConfirm _slideRecycleOrphan;
        private bool _ntfsLoaded;

        // Tab 4: VHDX compaction
        private DarkListView _lvVhdx;
        private DarkButton _btnVhdxBrowse;
        private DarkButton _btnVhdxOpen;
        private DarkButton _btnVhdxCancel;
        private DarkProgressBar _pbVhdx;
        private Label _lblVhdxStatus;
        private DarkSlideToConfirm _slideCompactVhdx;
        private readonly HashSet<string> _vhdxPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public bool Changed { get; private set; }

        public DiskInsightsDialog(ScanResult scanResult, string driveRoot)
        {
            _scanResult = scanResult ?? new ScanResult();
            _driveRoot = FormatHelper.NormalizeDriveRoot(string.IsNullOrEmpty(driveRoot) ? _scanResult.DriveRoot : driveRoot);
            _isAdmin = FormatHelper.IsAdministrator();

            Theme.StyleForm(this);
            this.Text = "Глубокая аналитика диска (" + _driveRoot + ")";
            this.Size = new Size(980, 650);
            this.MinimumSize = new Size(820, 540);
            this.StartPosition = FormStartPosition.CenterParent;
            this.AcceptButton = null;

            BuildUi();
            PopulateDiffTab();
            PopulateColdTab();
            PopulateVhdxTab();
            SelectSubTab(0);
        }

        private void BuildUi()
        {
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 62;
            header.BackColor = Theme.BgSurface;
            header.Padding = new Padding(14, 10, 14, 8);
            header.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                    Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, Theme.AccentBright, 3);
                }
            };

            Label lblTitle = new Label();
            lblTitle.Dock = DockStyle.Top;
            lblTitle.Height = 24;
            lblTitle.Font = Theme.FontTitle;
            lblTitle.ForeColor = Theme.TextPrimary;
            lblTitle.Text = "Инженерная аналитика диска " + _driveRoot;

            Label lblSub = new Label();
            lblSub.Dock = DockStyle.Fill;
            lblSub.Font = Theme.FontSmall;
            lblSub.ForeColor = Theme.TextSecondary;
            lblSub.Text = "Сравнение снимков роста, холодное хранилище, скрытые зоны NTFS ($UsnJrnl / профили) и сжатие VHDX.";

            header.Controls.Add(lblSub);
            header.Controls.Add(lblTitle);

            Panel tabBarHost = new Panel();
            tabBarHost.Dock = DockStyle.Top;
            tabBarHost.Height = 40;
            tabBarHost.BackColor = Theme.BgBase;
            tabBarHost.Padding = new Padding(12, 8, 12, 2);

            _subTabs = new DarkSubTabBar();
            _subTabs.Dock = DockStyle.Fill;
            _subTabs.AddTab("diff", "Рост диска (Diff)");
            _subTabs.AddTab("cold", "Холодное хранилище");
            _subTabs.AddTab("ntfs", "Скрытые зоны NTFS");
            _subTabs.AddTab("vhdx", "Сжатие VHDX (WSL2/Docker)");
            _subTabs.SelectedIndexChanged += delegate { SelectSubTab(_subTabs.SelectedIndex); };
            tabBarHost.Controls.Add(_subTabs);

            _tabHost = new Panel();
            _tabHost.Dock = DockStyle.Fill;
            _tabHost.BackColor = Theme.BgBase;
            _tabHost.Padding = new Padding(12, 6, 12, 10);

            _panelDiff = BuildDiffTab();
            _panelCold = BuildColdTab();
            _panelNtfs = BuildNtfsTab();
            _panelVhdx = BuildVhdxTab();

            _tabHost.Controls.Add(_panelDiff);
            _tabHost.Controls.Add(_panelCold);
            _tabHost.Controls.Add(_panelNtfs);
            _tabHost.Controls.Add(_panelVhdx);

            Panel footer = new Panel();
            footer.Dock = DockStyle.Bottom;
            footer.Height = 50;
            footer.BackColor = Theme.BgSurface;
            footer.Padding = new Padding(12, 9, 12, 9);
            footer.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                }
            };

            DarkBadgeLabel adminBadge = new DarkBadgeLabel();
            adminBadge.Dock = DockStyle.Left;
            adminBadge.Width = 152;
            adminBadge.SetBadge(_isAdmin ? "АДМИНИСТРАТОР" : "БЕЗ ПРАВ АДМИНА", _isAdmin ? TagStyle.Safe : TagStyle.Warn);

            _btnClose = new DarkButton("Закрыть", ButtonVariant.Secondary, 108, 30);
            _btnClose.Dock = DockStyle.Right;
            _btnClose.DialogResult = DialogResult.OK;

            footer.Controls.Add(_btnClose);
            footer.Controls.Add(adminBadge);

            this.CancelButton = _btnClose;
            this.Controls.Add(_tabHost);
            this.Controls.Add(tabBarHost);
            this.Controls.Add(header);
            this.Controls.Add(footer);
        }

        private void SelectSubTab(int index)
        {
            _panelDiff.Visible = (index == 0);
            _panelCold.Visible = (index == 1);
            _panelNtfs.Visible = (index == 2);
            _panelVhdx.Visible = (index == 3);

            if (index == 2 && !_ntfsLoaded)
            {
                _ntfsLoaded = true;
                LoadNtfsTabAsync(false);
            }
        }

        // =====================================================================
        // Tab 1: Рост диска (Diff)
        // =====================================================================
        private Panel BuildDiffTab()
        {
            Panel p = new Panel();
            p.Dock = DockStyle.Fill;
            p.BackColor = Theme.BgBase;

            Panel infoBar = new Panel();
            infoBar.Dock = DockStyle.Top;
            infoBar.Height = 42;
            infoBar.BackColor = Theme.BgSurface;
            infoBar.Padding = new Padding(10, 6, 10, 6);
            infoBar.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel pnl = sender as Panel;
                if (pnl != null)
                {
                    e.Graphics.DrawRectangle(Theme.PenBorderSubtle, 0, 0, pnl.Width - 1, pnl.Height - 1);
                }
            };

            _lblDiffSummary = new Label();
            _lblDiffSummary.Dock = DockStyle.Fill;
            _lblDiffSummary.Font = Theme.FontSmall;
            _lblDiffSummary.ForeColor = Theme.TextSecondary;
            _lblDiffSummary.TextAlign = ContentAlignment.MiddleLeft;
            infoBar.Controls.Add(_lblDiffSummary);

            Panel listHost = new Panel();
            listHost.Dock = DockStyle.Fill;
            listHost.Padding = new Padding(0, 8, 0, 8);
            listHost.BackColor = Theme.BgBase;

            _lvDiff = new DarkListView();
            _lvDiff.Columns.Add("Папка", 360);
            _lvDiff.Columns.Add("Было", 110, HorizontalAlignment.Right);
            _lvDiff.Columns.Add("Стало", 110, HorizontalAlignment.Right);
            _lvDiff.Columns.Add("Изменение", 126, HorizontalAlignment.Right);
            _lvDiff.Columns.Add("Тренд", 110);
            _lvDiff.FillColumnIndex = 0;
            _lvDiff.SelectedIndexChanged += delegate { UpdateDiffButtons(); };
            _lvDiff.DoubleClick += delegate { OpenSelectedDiffFolder(); };

            listHost.Controls.Add(DarkListView.WrapInBorder(_lvDiff));

            Panel actions = new Panel();
            actions.Dock = DockStyle.Bottom;
            actions.Height = 36;
            actions.BackColor = Theme.BgBase;

            _btnDiffOpen = new DarkButton("Открыть папку в Проводнике", ButtonVariant.Secondary, 210, 30);
            _btnDiffOpen.Dock = DockStyle.Left;
            _btnDiffOpen.Enabled = false;
            _btnDiffOpen.Click += delegate { OpenSelectedDiffFolder(); };
            actions.Controls.Add(_btnDiffOpen);

            p.Controls.Add(listHost);
            p.Controls.Add(infoBar);
            p.Controls.Add(actions);
            return p;
        }

        private void PopulateDiffTab()
        {
            _lvDiff.BeginUpdate();
            _lvDiff.ClearRows();

            DiskDiffReport diff = _scanResult.SnapshotDiff;
            if (diff == null || diff.PreviousSnapshotUtc == DateTime.MinValue)
            {
                _lblDiffSummary.ForeColor = Theme.InfoText;
                _lblDiffSummary.Text = "Это первый сохранённый снимок для диска " + _driveRoot +
                    ". При следующем сканировании здесь отобразится точный прирост и уменьшение папок.";
                _lvDiff.EndUpdate();
                UpdateDiffButtons();
                return;
            }

            string prevTime = diff.PreviousSnapshotUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture);
            string curTime = diff.CurrentSnapshotUtc == DateTime.MinValue
                ? DateTime.Now.ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture)
                : diff.CurrentSnapshotUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture);
            string totalSign = diff.TotalDeltaBytes >= 0 ? "+" : "";
            _lblDiffSummary.ForeColor = diff.TotalDeltaBytes > 0 ? Theme.WarnText : Theme.AccentSoftText;
            _lblDiffSummary.Text = string.Format(
                "Сравнение снимков: {0} -> {1}  |  Итого дельта: {2}{3}  |  Выросло: {4}, уменьшилось: {5}",
                prevTime,
                curTime,
                totalSign,
                FormatHelper.FormatBytes(diff.TotalDeltaBytes),
                diff.GrownFolders.Count,
                diff.ShrunkFolders.Count);

            if (diff.GrownFolders.Count > 0)
            {
                _lvDiff.AddGroupHeaderRow("ВЫРОСШИЕ ПАПКИ", diff.GrownFolders.Count + " шт.", Theme.WarnAccent);
                for (int i = 0; i < diff.GrownFolders.Count; i++)
                {
                    FolderDeltaEntry e = diff.GrownFolders[i];
                    string deltaText = "+" + FormatHelper.FormatBytes(e.DeltaBytes);
                    ListViewItem lvi = new ListViewItem(e.Path);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(e.PreviousBytes));
                    lvi.SubItems.Add(FormatHelper.FormatBytes(e.CurrentBytes));
                    lvi.SubItems.Add(deltaText);
                    lvi.SubItems.Add("");
                    lvi.Tag = e.Path;

                    DarkRowStyle st = new DarkRowStyle();
                    bool huge = e.DeltaBytes >= 1024L * 1024L * 1024L;
                    st.StripeColor = huge ? Theme.WarnAccent : Theme.AccentBright;
                    st.TagColumnIndex = 4;
                    st.TagText = deltaText;
                    st.TagStyle = huge ? TagStyle.Warn : TagStyle.Safe;
                    _lvDiff.SetRowStyle(lvi, st);
                    _lvDiff.Items.Add(lvi);
                }
            }

            if (diff.ShrunkFolders.Count > 0)
            {
                _lvDiff.AddGroupHeaderRow("УМЕНЬШИВШИЕСЯ ПАПКИ", diff.ShrunkFolders.Count + " шт.", Theme.InfoAccent);
                for (int i = 0; i < diff.ShrunkFolders.Count; i++)
                {
                    FolderDeltaEntry e = diff.ShrunkFolders[i];
                    string deltaText = FormatHelper.FormatBytes(e.DeltaBytes);
                    ListViewItem lvi = new ListViewItem(e.Path);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(e.PreviousBytes));
                    lvi.SubItems.Add(FormatHelper.FormatBytes(e.CurrentBytes));
                    lvi.SubItems.Add(deltaText);
                    lvi.SubItems.Add("");
                    lvi.Tag = e.Path;

                    DarkRowStyle st = new DarkRowStyle();
                    st.StripeColor = Theme.InfoAccent;
                    st.TagColumnIndex = 4;
                    st.TagText = deltaText;
                    st.TagStyle = TagStyle.Info;
                    _lvDiff.SetRowStyle(lvi, st);
                    _lvDiff.Items.Add(lvi);
                }
            }

            if (diff.GrownFolders.Count == 0 && diff.ShrunkFolders.Count == 0)
            {
                _lblDiffSummary.Text += "  (Заметных изменений > 10 МБ не обнаружено.)";
            }

            _lvDiff.EndUpdate();
            UpdateDiffButtons();
        }

        private void UpdateDiffButtons()
        {
            string path = GetSelectedDiffPath();
            _btnDiffOpen.Enabled = !string.IsNullOrEmpty(path);
        }

        private string GetSelectedDiffPath()
        {
            if (_lvDiff.SelectedItems.Count == 0) return null;
            ListViewItem item = _lvDiff.SelectedItems[0];
            if (_lvDiff.IsGroupHeader(item)) return null;
            return item.Tag as string;
        }

        private void OpenSelectedDiffFolder()
        {
            string path = GetSelectedDiffPath();
            if (!string.IsNullOrEmpty(path))
            {
                OpenInExplorer(path, false);
            }
        }

        // =====================================================================
        // Tab 2: Холодное хранилище и распакованные архивы
        // =====================================================================
        private Panel BuildColdTab()
        {
            Panel p = new Panel();
            p.Dock = DockStyle.Fill;
            p.BackColor = Theme.BgBase;

            DarkSectionPanel secBuckets = new DarkSectionPanel(
                "Матрица холодного хранилища (давние файлы)",
                "Файлы без изменений > 1 года и > 2 лет");
            secBuckets.Dock = DockStyle.Top;
            secBuckets.Height = 192;

            _lvColdBuckets = new DarkListView();
            _lvColdBuckets.Columns.Add("Категория", 240);
            _lvColdBuckets.Columns.Add("Старше 1 года", 140, HorizontalAlignment.Right);
            _lvColdBuckets.Columns.Add("Старше 2 лет", 140, HorizontalAlignment.Right);
            _lvColdBuckets.Columns.Add("Файлов", 110, HorizontalAlignment.Right);
            _lvColdBuckets.FillColumnIndex = 0;
            secBuckets.ContentPanel.Controls.Add(_lvColdBuckets);

            Panel gap = new Panel();
            gap.Dock = DockStyle.Top;
            gap.Height = 10;
            gap.BackColor = Theme.BgBase;

            DarkSectionPanel secArchives = new DarkSectionPanel(
                "Уже распакованные архивы (кандидаты в Корзину)",
                "Архивы >= 50 МБ старше 30 дн. с соседней папкой >= 80%");
            secArchives.Dock = DockStyle.Fill;

            _lvArchives = new DarkListView();
            _lvArchives.CustomCheckBoxes = true;
            _lvArchives.Columns.Add("Архив", 260);
            _lvArchives.Columns.Add("Размер архива", 110, HorizontalAlignment.Right);
            _lvArchives.Columns.Add("Соседняя папка", 240);
            _lvArchives.Columns.Add("Размер папки", 110, HorizontalAlignment.Right);
            _lvArchives.Columns.Add("Изменён", 104);
            _lvArchives.FillColumnIndex = 0;
            _lvArchives.SelectedIndexChanged += delegate { UpdateArchiveButtons(); };
            _lvArchives.ItemCustomCheckedChanged += delegate { UpdateArchiveButtons(); };
            _lvArchives.DoubleClick += delegate { OpenSelectedArchiveFolder(); };
            secArchives.ContentPanel.Controls.Add(_lvArchives);

            Panel bottomBar = new Panel();
            bottomBar.Dock = DockStyle.Bottom;
            bottomBar.Height = 48;
            bottomBar.Padding = new Padding(0, 8, 0, 0);
            bottomBar.BackColor = Theme.BgBase;

            _btnArchiveOpen = new DarkButton("Открыть папку", ButtonVariant.Secondary, 128, 36);
            _btnArchiveOpen.Dock = DockStyle.Left;
            _btnArchiveOpen.Enabled = false;
            _btnArchiveOpen.Click += delegate { OpenSelectedArchiveFolder(); };

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 6;

            _btnArchiveSelectAll = new DarkButton("Все", ButtonVariant.Ghost, 56, 36);
            _btnArchiveSelectAll.Dock = DockStyle.Left;
            _btnArchiveSelectAll.Click += delegate { SetAllArchivesChecked(true); };

            Panel sp2 = new Panel();
            sp2.Dock = DockStyle.Left;
            sp2.Width = 6;

            _btnArchiveClearSel = new DarkButton("Снять", ButtonVariant.Ghost, 66, 36);
            _btnArchiveClearSel.Dock = DockStyle.Left;
            _btnArchiveClearSel.Click += delegate { SetAllArchivesChecked(false); };

            Panel sp3 = new Panel();
            sp3.Dock = DockStyle.Left;
            sp3.Width = 10;

            _slideRecycleArchives = new DarkSlideToConfirm("Выбранные архивы в Корзину");
            _slideRecycleArchives.Dock = DockStyle.Fill;
            _slideRecycleArchives.Enabled = false;
            _slideRecycleArchives.Confirmed += OnRecycleArchivesConfirmed;

            bottomBar.Controls.Add(_slideRecycleArchives);
            bottomBar.Controls.Add(sp3);
            bottomBar.Controls.Add(_btnArchiveClearSel);
            bottomBar.Controls.Add(sp2);
            bottomBar.Controls.Add(_btnArchiveSelectAll);
            bottomBar.Controls.Add(sp1);
            bottomBar.Controls.Add(_btnArchiveOpen);

            p.Controls.Add(secArchives);
            p.Controls.Add(gap);
            p.Controls.Add(secBuckets);
            p.Controls.Add(bottomBar);
            return p;
        }

        private void PopulateColdTab()
        {
            _lvColdBuckets.BeginUpdate();
            _lvColdBuckets.ClearRows();

            long total1y = 0L;
            long total2y = 0L;
            int totalFiles = 0;

            if (_scanResult.ColdStorageBuckets != null)
            {
                for (int i = 0; i < _scanResult.ColdStorageBuckets.Count; i++)
                {
                    ColdStorageBucket b = _scanResult.ColdStorageBuckets[i];
                    total1y += b.BytesOver1Year;
                    total2y += b.BytesOver2Years;
                    totalFiles += b.FileCount;

                    ListViewItem lvi = new ListViewItem(b.Category);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(b.BytesOver1Year));
                    lvi.SubItems.Add(FormatHelper.FormatBytes(b.BytesOver2Years));
                    lvi.SubItems.Add(b.FileCount.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")));
                    _lvColdBuckets.Items.Add(lvi);
                }
            }

            if (_lvColdBuckets.Items.Count > 0)
            {
                ListViewItem totalRow = new ListViewItem("ИТОГО ХОЛОДНЫХ ДАННЫХ");
                totalRow.SubItems.Add(FormatHelper.FormatBytes(total1y));
                totalRow.SubItems.Add(FormatHelper.FormatBytes(total2y));
                totalRow.SubItems.Add(totalFiles.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")));
                DarkRowStyle st = new DarkRowStyle();
                st.StripeColor = Theme.AccentBright;
                _lvColdBuckets.SetRowStyle(totalRow, st);
                _lvColdBuckets.Items.Add(totalRow);
            }
            _lvColdBuckets.EndUpdate();

            _lvArchives.BeginUpdate();
            _lvArchives.ClearRows();
            if (_scanResult.UnpackedArchives != null)
            {
                for (int i = 0; i < _scanResult.UnpackedArchives.Count; i++)
                {
                    UnpackedArchiveEntry a = _scanResult.UnpackedArchives[i];
                    string dt = a.LastWriteUtc == DateTime.MinValue
                        ? ""
                        : a.LastWriteUtc.ToLocalTime().ToString("dd.MM.yyyy", CultureInfo.InvariantCulture);
                    ListViewItem lvi = new ListViewItem(a.ArchivePath);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(a.ArchiveBytes));
                    lvi.SubItems.Add(a.MatchingFolderPath);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(a.FolderBytes));
                    lvi.SubItems.Add(dt);
                    lvi.Tag = a;
                    _lvArchives.Items.Add(lvi);
                }
            }
            _lvArchives.EndUpdate();
            UpdateArchiveButtons();
        }

        private void SetAllArchivesChecked(bool check)
        {
            for (int i = 0; i < _lvArchives.Items.Count; i++)
            {
                _lvArchives.SetItemChecked(_lvArchives.Items[i], check, true);
            }
            UpdateArchiveButtons();
        }

        private void UpdateArchiveButtons()
        {
            bool hasSel = _lvArchives.SelectedItems.Count > 0;
            _btnArchiveOpen.Enabled = hasSel;

            List<ListViewItem> checkedItems = _lvArchives.GetCheckedItems();
            int count = checkedItems.Count;
            long bytes = 0L;
            for (int i = 0; i < count; i++)
            {
                UnpackedArchiveEntry entry = checkedItems[i].Tag as UnpackedArchiveEntry;
                if (entry != null) bytes += entry.ArchiveBytes;
            }

            _slideRecycleArchives.Enabled = count > 0 && !_isBusy;
            _slideRecycleArchives.PromptText = count > 0
                ? string.Format("Потяните вправо: в Корзину {0} архив(ов) ({1})", count, FormatHelper.FormatBytes(bytes))
                : "Отметьте архивы для перемещения в Корзину";
        }

        private void OpenSelectedArchiveFolder()
        {
            if (_lvArchives.SelectedItems.Count == 0) return;
            UnpackedArchiveEntry entry = _lvArchives.SelectedItems[0].Tag as UnpackedArchiveEntry;
            if (entry != null && !string.IsNullOrEmpty(entry.ArchivePath))
            {
                OpenInExplorer(entry.ArchivePath, true);
            }
        }

        private void OnRecycleArchivesConfirmed(object sender, EventArgs e)
        {
            List<ListViewItem> checkedItems = _lvArchives.GetCheckedItems();
            if (checkedItems.Count == 0)
            {
                _slideRecycleArchives.Reset();
                return;
            }

            int moved = 0;
            int failed = 0;
            long freed = 0L;
            List<ListViewItem> toRemove = new List<ListViewItem>();

            for (int i = 0; i < checkedItems.Count; i++)
            {
                UnpackedArchiveEntry entry = checkedItems[i].Tag as UnpackedArchiveEntry;
                if (entry == null || string.IsNullOrEmpty(entry.ArchivePath)) continue;

                string redReason;
                if (SafeDeleter.IsRedZonePath(entry.ArchivePath, out redReason))
                {
                    failed++;
                    continue;
                }

                int errCode;
                if (NativeWin32.SendFileToRecycleBin(entry.ArchivePath, out errCode))
                {
                    moved++;
                    freed += entry.ArchiveBytes;
                    toRemove.Add(checkedItems[i]);
                    if (_scanResult.UnpackedArchives != null)
                    {
                        _scanResult.UnpackedArchives.Remove(entry);
                    }
                }
                else
                {
                    failed++;
                }
            }

            _lvArchives.BeginUpdate();
            for (int i = 0; i < toRemove.Count; i++)
            {
                _lvArchives.Items.Remove(toRemove[i]);
            }
            _lvArchives.EndUpdate();

            if (moved > 0)
            {
                Changed = true;
            }

            _slideRecycleArchives.Reset();
            UpdateArchiveButtons();

            string msg = string.Format(
                "Отправлено в Корзину: {0} ({1}).{2}",
                moved,
                FormatHelper.FormatBytes(freed),
                failed > 0 ? (" Не удалось обработать: " + failed + ".") : "");
            DarkMessageBox.Show(this, msg, "Очистка архивов", MessageBoxButtons.OK, failed > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }

        // =====================================================================
        // Tab 3: Скрытые зоны NTFS ($UsnJrnl + Осиротевшие профили)
        // =====================================================================
        private Panel BuildNtfsTab()
        {
            Panel p = new Panel();
            p.Dock = DockStyle.Fill;
            p.BackColor = Theme.BgBase;

            DarkSectionPanel secUsn = new DarkSectionPanel(
                "NTFS Change Journal ($UsnJrnl)",
                "Сброс до штатных 32 МБ (требуются права Администратора)");
            secUsn.Dock = DockStyle.Top;
            secUsn.Height = 148;
            secUsn.ContentPanel.Padding = new Padding(12, 10, 12, 10);

            _lblUsnStatus = new Label();
            _lblUsnStatus.Dock = DockStyle.Top;
            _lblUsnStatus.Height = 24;
            _lblUsnStatus.Font = Theme.FontBold;
            _lblUsnStatus.ForeColor = Theme.TextPrimary;
            _lblUsnStatus.Text = "Проверка $UsnJrnl...";

            _lblUsnWarn = new Label();
            _lblUsnWarn.Dock = DockStyle.Top;
            _lblUsnWarn.Height = 34;
            _lblUsnWarn.Font = Theme.FontSmall;
            _lblUsnWarn.ForeColor = Theme.WarnText;
            _lblUsnWarn.Text = "Внимание: сброс USN Journal заставит индексаторы (Everything, OneDrive, ПО резервного копирования) выполнить разовый перескан диска.";

            _slideResetUsn = new DarkSlideToConfirm(_isAdmin
                ? "Потяните вправо, чтобы сбросить USN до 32 МБ"
                : "Сброс USN недоступен (требуются права Администратора)");
            _slideResetUsn.Dock = DockStyle.Bottom;
            _slideResetUsn.Height = 38;
            _slideResetUsn.Enabled = _isAdmin;
            _slideResetUsn.Confirmed += OnResetUsnConfirmed;

            secUsn.ContentPanel.Controls.Add(_slideResetUsn);
            secUsn.ContentPanel.Controls.Add(_lblUsnWarn);
            secUsn.ContentPanel.Controls.Add(_lblUsnStatus);

            Panel gap = new Panel();
            gap.Dock = DockStyle.Top;
            gap.Height = 10;
            gap.BackColor = Theme.BgBase;

            DarkSectionPanel secOrphans = new DarkSectionPanel(
                "Осиротевшие профили пользователей (Users\\*)",
                "Папки в Users без записи в реестре ProfileList");
            secOrphans.Dock = DockStyle.Fill;

            _lvOrphans = new DarkListView();
            _lvOrphans.Columns.Add("Папка профиля", 160);
            _lvOrphans.Columns.Add("Размер", 104, HorizontalAlignment.Right);
            _lvOrphans.Columns.Add("Изменён", 104);
            _lvOrphans.Columns.Add("Причина", 230);
            _lvOrphans.Columns.Add("Полный путь", 260);
            _lvOrphans.FillColumnIndex = 4;
            _lvOrphans.SelectedIndexChanged += delegate { UpdateOrphanButtons(); };
            _lvOrphans.DoubleClick += delegate { OpenSelectedOrphan(); };
            secOrphans.ContentPanel.Controls.Add(_lvOrphans);

            Panel orphanBar = new Panel();
            orphanBar.Dock = DockStyle.Bottom;
            orphanBar.Height = 48;
            orphanBar.Padding = new Padding(0, 8, 0, 0);
            orphanBar.BackColor = Theme.BgBase;

            _btnOrphanOpen = new DarkButton("Открыть", ButtonVariant.Secondary, 102, 36);
            _btnOrphanOpen.Dock = DockStyle.Left;
            _btnOrphanOpen.Enabled = false;
            _btnOrphanOpen.Click += delegate { OpenSelectedOrphan(); };

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 6;

            _btnOrphanRefresh = new DarkButton("Обновить", ButtonVariant.Ghost, 96, 36);
            _btnOrphanRefresh.Dock = DockStyle.Left;
            _btnOrphanRefresh.Click += delegate { LoadNtfsTabAsync(true); };

            Panel sp2 = new Panel();
            sp2.Dock = DockStyle.Left;
            sp2.Width = 10;

            _slideRecycleOrphan = new DarkSlideToConfirm("Выберите профиль для перемещения в Корзину");
            _slideRecycleOrphan.Dock = DockStyle.Fill;
            _slideRecycleOrphan.Enabled = false;
            _slideRecycleOrphan.Confirmed += OnRecycleOrphanConfirmed;

            orphanBar.Controls.Add(_slideRecycleOrphan);
            orphanBar.Controls.Add(sp2);
            orphanBar.Controls.Add(_btnOrphanRefresh);
            orphanBar.Controls.Add(sp1);
            orphanBar.Controls.Add(_btnOrphanOpen);

            p.Controls.Add(secOrphans);
            p.Controls.Add(gap);
            p.Controls.Add(secUsn);
            p.Controls.Add(orphanBar);
            return p;
        }

        private void LoadNtfsTabAsync(bool forceRescan)
        {
            _lblUsnStatus.Text = "Чтение статуса $UsnJrnl и поиск осиротевших профилей...";
            _btnOrphanRefresh.Enabled = false;

            CancellationToken ct = ResetBgCts();
            ThreadPool.QueueUserWorkItem(delegate
            {
                UsnJournalInfo usn = HiddenSpaceHunter.InspectUsnJournal(_driveRoot);
                List<OrphanedProfileEntry> orphans;
                if (!forceRescan && _scanResult.OrphanedProfiles != null && _scanResult.OrphanedProfiles.Count > 0)
                {
                    orphans = _scanResult.OrphanedProfiles;
                }
                else
                {
                    orphans = HiddenSpaceHunter.FindOrphanedProfiles(_driveRoot, ct);
                }

                if (ct.IsCancellationRequested) return;
                SafeUi(delegate
                {
                    _scanResult.UsnInfo = usn;
                    _scanResult.OrphanedProfiles = orphans;
                    _lblUsnStatus.Text = usn != null && !string.IsNullOrEmpty(usn.StatusText)
                        ? usn.StatusText
                        : "Нет данных о $UsnJrnl";
                    _lblUsnStatus.ForeColor = (usn != null && usn.Available) ? Theme.TextPrimary : Theme.WarnText;
                    _slideResetUsn.Enabled = _isAdmin && !_isBusy && usn != null && usn.Available;

                    PopulateOrphansList(orphans);
                    _btnOrphanRefresh.Enabled = !_isBusy;
                });
            });
        }

        private void PopulateOrphansList(List<OrphanedProfileEntry> orphans)
        {
            _lvOrphans.BeginUpdate();
            _lvOrphans.ClearRows();
            if (orphans != null)
            {
                for (int i = 0; i < orphans.Count; i++)
                {
                    OrphanedProfileEntry o = orphans[i];
                    string dt = o.LastModifiedUtc == DateTime.MinValue
                        ? ""
                        : o.LastModifiedUtc.ToLocalTime().ToString("dd.MM.yyyy", CultureInfo.InvariantCulture);
                    ListViewItem lvi = new ListViewItem(o.FolderName);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(o.SizeBytes));
                    lvi.SubItems.Add(dt);
                    lvi.SubItems.Add(o.Reason);
                    lvi.SubItems.Add(o.FullPath);
                    lvi.Tag = o;
                    _lvOrphans.Items.Add(lvi);
                }
            }
            _lvOrphans.EndUpdate();
            UpdateOrphanButtons();
        }

        private OrphanedProfileEntry GetSelectedOrphan()
        {
            if (_lvOrphans.SelectedItems.Count == 0) return null;
            return _lvOrphans.SelectedItems[0].Tag as OrphanedProfileEntry;
        }

        private void UpdateOrphanButtons()
        {
            OrphanedProfileEntry o = GetSelectedOrphan();
            _btnOrphanOpen.Enabled = o != null;
            _slideRecycleOrphan.Enabled = o != null && !_isBusy;
            _slideRecycleOrphan.PromptText = o != null
                ? "Потяните вправо: профиль \"" + o.FolderName + "\" (" + FormatHelper.FormatBytes(o.SizeBytes) + ") в Корзину"
                : "Выберите профиль для перемещения в Корзину";
        }

        private void OpenSelectedOrphan()
        {
            OrphanedProfileEntry o = GetSelectedOrphan();
            if (o != null && !string.IsNullOrEmpty(o.FullPath))
            {
                OpenInExplorer(o.FullPath, false);
            }
        }

        private void OnResetUsnConfirmed(object sender, EventArgs e)
        {
            if (!_isAdmin || _isBusy)
            {
                _slideResetUsn.Reset();
                return;
            }

            _isBusy = true;
            _slideResetUsn.Enabled = false;
            _btnClose.Enabled = false;
            _lblUsnStatus.Text = "Сброс $UsnJrnl до 32 МБ (fsutil usn)...";

            CancellationToken ct = ResetBgCts();
            ThreadPool.QueueUserWorkItem(delegate
            {
                string msg;
                bool ok = HiddenSpaceHunter.ResetUsnJournal(_driveRoot, ct, out msg);
                UsnJournalInfo refreshed = HiddenSpaceHunter.InspectUsnJournal(_driveRoot);

                SafeUi(delegate
                {
                    _isBusy = false;
                    _btnClose.Enabled = true;
                    _slideResetUsn.Reset();
                    _scanResult.UsnInfo = refreshed;
                    _lblUsnStatus.Text = refreshed != null ? refreshed.StatusText : msg;
                    _slideResetUsn.Enabled = _isAdmin && refreshed != null && refreshed.Available;
                    if (ok) Changed = true;

                    DarkMessageBox.Show(
                        this,
                        msg,
                        ok ? "USN Journal сброшен" : "Ошибка сброса USN",
                        MessageBoxButtons.OK,
                        ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                });
            });
        }

        private void OnRecycleOrphanConfirmed(object sender, EventArgs e)
        {
            OrphanedProfileEntry o = GetSelectedOrphan();
            if (o == null || _isBusy)
            {
                _slideRecycleOrphan.Reset();
                return;
            }

            string redReason;
            if (SafeDeleter.IsRedZonePath(o.FullPath, out redReason))
            {
                _slideRecycleOrphan.Reset();
                DarkMessageBox.Show(this, "Путь защищён (Red-Zone): " + redReason, "Заблокировано", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            int errCode;
            bool ok = NativeWin32.SendFileToRecycleBin(o.FullPath, out errCode);
            if (ok)
            {
                Changed = true;
                if (_scanResult.OrphanedProfiles != null)
                {
                    _scanResult.OrphanedProfiles.Remove(o);
                }
                if (_lvOrphans.SelectedItems.Count > 0)
                {
                    _lvOrphans.Items.Remove(_lvOrphans.SelectedItems[0]);
                }
            }

            _slideRecycleOrphan.Reset();
            UpdateOrphanButtons();

            DarkMessageBox.Show(
                this,
                ok ? ("Профиль \"" + o.FolderName + "\" перемещён в Корзину.") : ("Не удалось переместить профиль в Корзину (код " + errCode + "). Возможно, файлы заняты или нужны права Администратора."),
                ok ? "Профиль удалён в Корзину" : "Ошибка удаления",
                MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        // =====================================================================
        // Tab 4: Сжатие VHDX (WSL2 / Docker)
        // =====================================================================
        private Panel BuildVhdxTab()
        {
            Panel p = new Panel();
            p.Dock = DockStyle.Fill;
            p.BackColor = Theme.BgBase;

            DarkSectionPanel secVhdx = new DarkSectionPanel(
                "Виртуальные диски *.vhdx (WSL2 / Docker Desktop / Hyper-V)",
                "Сжатие через diskpart compact vdisk (только Администратор)");
            secVhdx.Dock = DockStyle.Fill;

            _lvVhdx = new DarkListView();
            _lvVhdx.Columns.Add("Файл VHDX", 210);
            _lvVhdx.Columns.Add("Размер", 112, HorizontalAlignment.Right);
            _lvVhdx.Columns.Add("Полный путь", 460);
            _lvVhdx.FillColumnIndex = 2;
            _lvVhdx.SelectedIndexChanged += delegate { UpdateVhdxButtons(); };
            _lvVhdx.DoubleClick += delegate { OpenSelectedVhdx(); };
            secVhdx.ContentPanel.Controls.Add(_lvVhdx);

            Panel bottomArea = new Panel();
            bottomArea.Dock = DockStyle.Bottom;
            bottomArea.Height = 114;
            bottomArea.Padding = new Padding(0, 8, 0, 0);
            bottomArea.BackColor = Theme.BgBase;

            Panel toolRow = new Panel();
            toolRow.Dock = DockStyle.Top;
            toolRow.Height = 32;
            toolRow.BackColor = Theme.BgBase;

            _btnVhdxBrowse = new DarkButton("Выбрать .vhdx...", ButtonVariant.Secondary, 146, 30);
            _btnVhdxBrowse.Dock = DockStyle.Left;
            _btnVhdxBrowse.Click += OnBrowseVhdxClick;

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 8;

            _btnVhdxOpen = new DarkButton("Открыть папку", ButtonVariant.Ghost, 126, 30);
            _btnVhdxOpen.Dock = DockStyle.Left;
            _btnVhdxOpen.Enabled = false;
            _btnVhdxOpen.Click += delegate { OpenSelectedVhdx(); };

            Panel sp2 = new Panel();
            sp2.Dock = DockStyle.Left;
            sp2.Width = 8;

            _btnVhdxCancel = new DarkButton("Прервать diskpart", ButtonVariant.Caution, 146, 30);
            _btnVhdxCancel.Dock = DockStyle.Left;
            _btnVhdxCancel.Enabled = false;
            _btnVhdxCancel.Click += OnCancelVhdxClick;

            toolRow.Controls.Add(_btnVhdxCancel);
            toolRow.Controls.Add(sp2);
            toolRow.Controls.Add(_btnVhdxOpen);
            toolRow.Controls.Add(sp1);
            toolRow.Controls.Add(_btnVhdxBrowse);

            Panel progRow = new Panel();
            progRow.Dock = DockStyle.Top;
            progRow.Height = 32;
            progRow.Padding = new Padding(0, 6, 0, 2);
            progRow.BackColor = Theme.BgBase;

            _lblVhdxStatus = new Label();
            _lblVhdxStatus.Dock = DockStyle.Top;
            _lblVhdxStatus.Height = 16;
            _lblVhdxStatus.Font = Theme.FontSmall;
            _lblVhdxStatus.ForeColor = _isAdmin ? Theme.TextSecondary : Theme.WarnText;
            _lblVhdxStatus.Text = _isAdmin
                ? "Выберите .vhdx файл. Для WSL2 перед сжатием автоматически выполнится wsl --shutdown."
                : "Для сжатия VHDX через diskpart требуются права Администратора.";

            _pbVhdx = new DarkProgressBar();
            _pbVhdx.Dock = DockStyle.Bottom;
            _pbVhdx.Height = 6;
            _pbVhdx.Minimum = 0;
            _pbVhdx.Maximum = 100;
            _pbVhdx.Value = 0;

            progRow.Controls.Add(_pbVhdx);
            progRow.Controls.Add(_lblVhdxStatus);

            _slideCompactVhdx = new DarkSlideToConfirm("Выберите .vhdx для сжатия (diskpart)");
            _slideCompactVhdx.Dock = DockStyle.Bottom;
            _slideCompactVhdx.Height = 38;
            _slideCompactVhdx.Enabled = false;
            _slideCompactVhdx.Confirmed += OnCompactVhdxConfirmed;

            bottomArea.Controls.Add(_slideCompactVhdx);
            bottomArea.Controls.Add(progRow);
            bottomArea.Controls.Add(toolRow);

            p.Controls.Add(secVhdx);
            p.Controls.Add(bottomArea);
            return p;
        }

        private void PopulateVhdxTab()
        {
            _lvVhdx.BeginUpdate();
            _lvVhdx.ClearRows();
            _vhdxPaths.Clear();

            if (_scanResult.TopLargeFiles != null)
            {
                for (int i = 0; i < _scanResult.TopLargeFiles.Count; i++)
                {
                    LargeFileEntry f = _scanResult.TopLargeFiles[i];
                    if (f != null && !string.IsNullOrEmpty(f.Path) &&
                        f.Path.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase))
                    {
                        AddVhdxRow(f.Path, f.SizeBytes);
                    }
                }
            }

            if (_scanResult.CleanupItems != null)
            {
                for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                {
                    CleanupItem item = _scanResult.CleanupItems[i];
                    if (item == null) continue;
                    if (item.TopFiles != null)
                    {
                        for (int j = 0; j < item.TopFiles.Count; j++)
                        {
                            LargeFileEntry tf = item.TopFiles[j];
                            if (tf != null && !string.IsNullOrEmpty(tf.Path) &&
                                tf.Path.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase))
                            {
                                AddVhdxRow(tf.Path, tf.SizeBytes);
                            }
                        }
                    }
                    if (item.FoundEntries != null)
                    {
                        for (int j = 0; j < item.FoundEntries.Count; j++)
                        {
                            string fe = item.FoundEntries[j];
                            if (!string.IsNullOrEmpty(fe) &&
                                fe.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase))
                            {
                                AddVhdxRow(fe, TryGetFileSize(fe));
                            }
                        }
                    }
                }
            }

            _lvVhdx.EndUpdate();
            UpdateVhdxButtons();
        }

        private void AddVhdxRow(string path, long sizeBytes)
        {
            if (string.IsNullOrEmpty(path)) return;
            string clean = FormatHelper.StripLongPath(path.Trim());
            if (!_vhdxPaths.Add(clean)) return;

            string fileName = Path.GetFileName(clean);
            ListViewItem lvi = new ListViewItem(string.IsNullOrEmpty(fileName) ? clean : fileName);
            lvi.SubItems.Add(FormatHelper.FormatBytes(sizeBytes));
            lvi.SubItems.Add(clean);
            lvi.Tag = clean;
            _lvVhdx.Items.Add(lvi);
        }

        private static long TryGetFileSize(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    return new FileInfo(path).Length;
                }
            }
            catch
            {
            }
            return 0L;
        }

        private string GetSelectedVhdxPath()
        {
            if (_lvVhdx.SelectedItems.Count == 0) return null;
            return _lvVhdx.SelectedItems[0].Tag as string;
        }

        private void UpdateVhdxButtons()
        {
            string sel = GetSelectedVhdxPath();
            _btnVhdxOpen.Enabled = !string.IsNullOrEmpty(sel);
            _slideCompactVhdx.Enabled = _isAdmin && !_isBusy && !string.IsNullOrEmpty(sel);
            if (!_isAdmin)
            {
                _slideCompactVhdx.PromptText = "Сжатие VHDX недоступно (нужны права Администратора)";
            }
            else if (!string.IsNullOrEmpty(sel))
            {
                _slideCompactVhdx.PromptText = "Потяните вправо: сжать " + Path.GetFileName(sel) + " (diskpart)";
            }
            else
            {
                _slideCompactVhdx.PromptText = "Выберите .vhdx файл для сжатия (diskpart)";
            }
        }

        private void OnBrowseVhdxClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "Выберите виртуальный диск VHDX";
                ofd.Filter = "Виртуальные диски VHDX (*.vhdx)|*.vhdx";
                ofd.CheckFileExists = true;
                if (ofd.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(ofd.FileName))
                {
                    AddVhdxRow(ofd.FileName, TryGetFileSize(ofd.FileName));
                    for (int i = 0; i < _lvVhdx.Items.Count; i++)
                    {
                        string p = _lvVhdx.Items[i].Tag as string;
                        if (string.Equals(p, ofd.FileName, StringComparison.OrdinalIgnoreCase))
                        {
                            _lvVhdx.Items[i].Selected = true;
                            _lvVhdx.Items[i].EnsureVisible();
                            break;
                        }
                    }
                    UpdateVhdxButtons();
                }
            }
        }

        private void OpenSelectedVhdx()
        {
            string path = GetSelectedVhdxPath();
            if (!string.IsNullOrEmpty(path))
            {
                OpenInExplorer(path, true);
            }
        }

        private void OnCompactVhdxConfirmed(object sender, EventArgs e)
        {
            string vhdxPath = GetSelectedVhdxPath();
            if (!_isAdmin || _isBusy || string.IsNullOrEmpty(vhdxPath))
            {
                _slideCompactVhdx.Reset();
                return;
            }

            _isBusy = true;
            _btnVhdxBrowse.Enabled = false;
            _btnVhdxCancel.Enabled = true;
            _btnClose.Enabled = false;
            _slideCompactVhdx.Enabled = false;
            _pbVhdx.Value = 15;
            _lblVhdxStatus.ForeColor = Theme.TextPrimary;
            _lblVhdxStatus.Text = "Подготовка к сжатию VHDX...";

            CancellationToken ct = ResetBgCts();
            ThreadPool.QueueUserWorkItem(delegate
            {
                long savedBytes;
                string message;
                bool ok = HiddenSpaceHunter.CompactVhdxFile(
                    vhdxPath,
                    ct,
                    delegate(string status)
                    {
                        SafeUi(delegate
                        {
                            _lblVhdxStatus.Text = status ?? "";
                            _pbVhdx.Value = 55;
                        });
                    },
                    out savedBytes,
                    out message);

                long newSize = TryGetFileSize(vhdxPath);
                SafeUi(delegate
                {
                    _isBusy = false;
                    _btnVhdxBrowse.Enabled = true;
                    _btnVhdxCancel.Enabled = false;
                    _btnClose.Enabled = true;
                    _pbVhdx.Value = ok ? 100 : 0;
                    _lblVhdxStatus.Text = message;
                    _lblVhdxStatus.ForeColor = ok ? Theme.AccentSoftText : Theme.WarnText;
                    _slideCompactVhdx.Reset();

                    for (int i = 0; i < _lvVhdx.Items.Count; i++)
                    {
                        string p = _lvVhdx.Items[i].Tag as string;
                        if (string.Equals(p, vhdxPath, StringComparison.OrdinalIgnoreCase))
                        {
                            _lvVhdx.Items[i].SubItems[1].Text = FormatHelper.FormatBytes(newSize);
                            break;
                        }
                    }

                    if (ok && savedBytes > 0)
                    {
                        Changed = true;
                    }

                    UpdateVhdxButtons();

                    DarkMessageBox.Show(
                        this,
                        message,
                        ok ? "Сжатие VHDX завершено" : "Ошибка сжатия VHDX",
                        MessageBoxButtons.OK,
                        ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                });
            });
        }

        private void OnCancelVhdxClick(object sender, EventArgs e)
        {
            if (_bgCts != null && !_bgCts.IsCancellationRequested)
            {
                _btnVhdxCancel.Enabled = false;
                _lblVhdxStatus.Text = "Прерывание diskpart...";
                try { _bgCts.Cancel(); } catch { }
            }
        }

        // =====================================================================
        // Helpers & Disposal
        // =====================================================================
        private CancellationToken ResetBgCts()
        {
            if (_bgCts != null)
            {
                try { _bgCts.Cancel(); } catch { }
                try { _bgCts.Dispose(); } catch { }
            }
            _bgCts = new CancellationTokenSource();
            return _bgCts.Token;
        }

        private void OpenInExplorer(string path, bool selectFile)
        {
            try
            {
                string clean = FormatHelper.StripLongPath(path);
                if (selectFile)
                {
                    Process.Start("explorer.exe", "/select,\"" + clean + "\"");
                }
                else
                {
                    Process.Start("explorer.exe", "\"" + clean + "\"");
                }
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(this, "Не удалось открыть Проводник:\r\n" + ex.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void SafeUi(Action action)
        {
            if (IsDisposed || Disposing || !IsHandleCreated) return;
            try { BeginInvoke(action); } catch { }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_bgCts != null && !_bgCts.IsCancellationRequested)
            {
                try { _bgCts.Cancel(); } catch { }
            }
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_bgCts != null)
                {
                    try { _bgCts.Cancel(); } catch { }
                    try { _bgCts.Dispose(); } catch { }
                    _bgCts = null;
                }
            }
            base.Dispose(disposing);
        }
    }
}
