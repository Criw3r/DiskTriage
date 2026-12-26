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
        // =========================================================================
        // TAB 3: Дубликаты (>= 10 МБ, 3-step SHA-256, Recycle Bin only)
        // =========================================================================
        private void BuildTab3Duplicates(Panel page)
        {
            // Row 1: Scope & Scan controls
            Panel scanBar = new Panel();
            scanBar.Dock = DockStyle.Top;
            scanBar.Size = new Size(1180, 42);
            scanBar.BackColor = Theme.BgSurface;
            scanBar.Padding = new Padding(8, 6, 8, 6);
            scanBar.Paint += DrawBoxBorderPaint;

            Label lblScope = new Label();
            lblScope.Text = "Область:";
            lblScope.AutoSize = true;
            lblScope.Location = new Point(10, 12);
            lblScope.Font = Theme.FontSmall;
            lblScope.ForeColor = Theme.TextSecondary;

            _cmbDupScope = new DarkComboBox();
            _cmbDupScope.Location = new Point(70, 6);
            _cmbDupScope.Width = 205;
            _cmbDupScope.Items.Add("Весь диск (без Windows)");
            _cmbDupScope.Items.Add("Папка Users");
            _cmbDupScope.Items.Add("Выбрать папку...");
            _cmbDupScope.SelectedIndex = 0;
            _cmbDupScope.SelectedIndexChanged += OnDupScopeChanged;

            _btnDupBrowse = new DarkButton("...", ButtonVariant.Secondary, 34, 28);
            _btnDupBrowse.Location = new Point(281, 6);
            _btnDupBrowse.Enabled = false;
            _btnDupBrowse.Click += OnDupBrowseFolderClick;

            _sliderDupMinSize = new DarkStepSlider("Мин. размер:", new string[] { "10 МБ", "50 МБ", "100 МБ", "250 МБ", "500 МБ", "1 ГБ" }, 0);
            _sliderDupMinSize.Location = new Point(324, 6);
            _sliderDupMinSize.Size = new Size(258, 28);
            _sliderDupMinSize.ValueBadgeWidth = 56;

            _btnDupScan = new DarkButton("Найти дубликаты", ButtonVariant.Primary, 142, 28);
            _btnDupScan.Location = new Point(590, 6);
            _btnDupScan.Click += OnDupScanClick;

            _btnDupStop = new DarkButton("Стоп", ButtonVariant.Ghost, 64, 28);
            _btnDupStop.Location = new Point(740, 6);
            _btnDupStop.Enabled = false;
            _btnDupStop.Click += OnCancelClick;

            _lblDupScopePath = new Label();
            _lblDupScopePath.Location = new Point(814, 12);
            _lblDupScopePath.Size = new Size(scanBar.ClientSize.Width - 824, 18);
            _lblDupScopePath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblDupScopePath.Font = Theme.FontMono;
            _lblDupScopePath.ForeColor = Theme.TextMuted;
            _lblDupScopePath.AutoEllipsis = true;
            _lblDupScopePath.Text = "";

            scanBar.Controls.Add(lblScope);
            scanBar.Controls.Add(_cmbDupScope);
            scanBar.Controls.Add(_btnDupBrowse);
            scanBar.Controls.Add(_sliderDupMinSize);
            scanBar.Controls.Add(_btnDupScan);
            scanBar.Controls.Add(_btnDupStop);
            scanBar.Controls.Add(_lblDupScopePath);

            // Row 2: Summary & Selection Actions
            Panel actionRow = new Panel();
            actionRow.Dock = DockStyle.Top;
            actionRow.Height = 40;
            actionRow.BackColor = Theme.BgBase;
            actionRow.Padding = new Padding(0, 6, 0, 6);

            _lblDupSummary = new Label();
            _lblDupSummary.Dock = DockStyle.Fill;
            _lblDupSummary.Font = Theme.FontSmallBold;
            _lblDupSummary.ForeColor = Theme.TextSecondary;
            _lblDupSummary.TextAlign = ContentAlignment.MiddleLeft;
            _lblDupSummary.AutoEllipsis = true;
            _lblDupSummary.Text = "Выберите область и нажмите «Найти дубликаты». Хардлинки, OneDrive и системные файлы пропускаются.";

            _btnDupRecycle = new DarkButton("В Корзину (выбр.)", ButtonVariant.Caution, 142, 28);
            _btnDupRecycle.Dock = DockStyle.Right;
            _btnDupRecycle.Enabled = false;
            _btnDupRecycle.Click += OnDupMoveToRecycleClick;

            Panel spD0 = new Panel();
            spD0.Dock = DockStyle.Right;
            spD0.Width = 6;

            _btnDupHardlink = new DarkButton("Связать (Hardlink)", ButtonVariant.Secondary, 146, 28);
            _btnDupHardlink.Dock = DockStyle.Right;
            _btnDupHardlink.Enabled = false;
            _btnDupHardlink.Click += OnDupHardlinkClick;

            Panel spD1 = new Panel();
            spD1.Dock = DockStyle.Right;
            spD1.Width = 6;

            _btnDupOpen = new DarkButton("В Проводнике", ButtonVariant.Secondary, 118, 28);
            _btnDupOpen.Dock = DockStyle.Right;
            _btnDupOpen.Enabled = false;
            _btnDupOpen.Click += OnDupOpenSelectedClick;

            Panel spD2 = new Panel();
            spD2.Dock = DockStyle.Right;
            spD2.Width = 6;

            _btnDupUnselect = new DarkButton("Снять все", ButtonVariant.Ghost, 84, 28);
            _btnDupUnselect.Dock = DockStyle.Right;
            _btnDupUnselect.Enabled = false;
            _btnDupUnselect.Click += delegate { SetAllDuplicatesChecked(false); };

            Panel spD3 = new Panel();
            spD3.Dock = DockStyle.Right;
            spD3.Width = 6;

            _btnDupSelectCopies = new DarkButton("Отметить копии", ButtonVariant.Secondary, 124, 28);
            _btnDupSelectCopies.Dock = DockStyle.Right;
            _btnDupSelectCopies.Enabled = false;
            _btnDupSelectCopies.Click += delegate { SelectDuplicateCopiesKeepOriginals(); };

            actionRow.Controls.Add(_lblDupSummary);
            actionRow.Controls.Add(_btnDupSelectCopies);
            actionRow.Controls.Add(spD3);
            actionRow.Controls.Add(_btnDupUnselect);
            actionRow.Controls.Add(spD2);
            actionRow.Controls.Add(_btnDupOpen);
            actionRow.Controls.Add(spD1);
            actionRow.Controls.Add(_btnDupHardlink);
            actionRow.Controls.Add(spD0);
            actionRow.Controls.Add(_btnDupRecycle);

            // Row 3: Duplicates table
            _lvDuplicates = new DarkListView();
            _lvDuplicates.CustomCheckBoxes = true;
            _lvDuplicates.Columns.Add("Файл", 230);
            _lvDuplicates.Columns.Add("Роль", 96);
            _lvDuplicates.Columns.Add("Размер", 108, HorizontalAlignment.Right);
            _lvDuplicates.Columns.Add("Изменён", 132);
            _lvDuplicates.Columns.Add("Полный путь", 420);
            _lvDuplicates.FillColumnIndex = 4;
            _lvDuplicates.SelectedIndexChanged += OnDupSelectionChanged;
            _lvDuplicates.ItemCustomCheckedChanged += OnDupItemCheckedChanged;
            _lvDuplicates.ContextMenuStrip = BuildPathContextMenu(delegate
            {
                if (_lvDuplicates.SelectedItems.Count == 0) return null;
                DuplicateFileEntry de = _lvDuplicates.SelectedItems[0].Tag as DuplicateFileEntry;
                return de != null ? de.Path : null;
            }, true);
            _lvDuplicates.DoubleClick += OnDupOpenSelectedClick;

            // Row 4: Selected duplicate path + SHA-256 footer
            Panel dupFooterGap = new Panel();
            dupFooterGap.Dock = DockStyle.Bottom;
            dupFooterGap.Height = 6;
            dupFooterGap.BackColor = Theme.BgBase;

            _txtDupSelectedInfo = new DarkTextBox();
            _txtDupSelectedInfo.Dock = DockStyle.Bottom;
            _txtDupSelectedInfo.Height = 52;
            _txtDupSelectedInfo.Multiline = true;
            _txtDupSelectedInfo.ReadOnly = true;
            _txtDupSelectedInfo.TextBoxFont = Theme.FontMono;
            _txtDupSelectedInfo.Text = "Выбранный файл: —\r\nSHA-256: —  (удаление возможно только в Корзину Windows; минимум 1 оригинал в каждой группе защищён)";

            page.Controls.Add(DarkListView.WrapInBorder(_lvDuplicates));
            page.Controls.Add(dupFooterGap);
            page.Controls.Add(_txtDupSelectedInfo);
            page.Controls.Add(actionRow);
            page.Controls.Add(scanBar);
        }

        // =========================================================================
        // TAB 3: Duplicates Logic (Find, Select Copies, Move to Recycle Bin)
        // =========================================================================
        private void OnDupScopeChanged(object sender, EventArgs e)
        {
            bool isCustom = (_cmbDupScope.SelectedIndex == 2);
            _btnDupBrowse.Enabled = !_isBusy && isCustom;
            if (isCustom && string.IsNullOrEmpty(_dupCustomFolder))
            {
                OnDupBrowseFolderClick(sender, e);
            }
            UpdateDupScopeLabel();
        }

        private void OnDupBrowseFolderClick(object sender, EventArgs e)
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "Выберите папку для поиска точных дубликатов файлов";
                fbd.SelectedPath = string.IsNullOrEmpty(_dupCustomFolder) ? GetSelectedDriveRoot() : _dupCustomFolder;
                if (fbd.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(fbd.SelectedPath))
                {
                    _dupCustomFolder = fbd.SelectedPath;
                    UpdateDupScopeLabel();
                }
            }
        }

        private void UpdateDupScopeLabel()
        {
            if (_cmbDupScope.SelectedIndex == 2)
            {
                _lblDupScopePath.Text = string.IsNullOrEmpty(_dupCustomFolder) ? "(папка не выбрана)" : _dupCustomFolder;
            }
            else if (_cmbDupScope.SelectedIndex == 1)
            {
                _lblDupScopePath.Text = Path.Combine(GetSelectedDriveRoot(), "Users");
            }
            else
            {
                _lblDupScopePath.Text = GetSelectedDriveRoot() + " (без Windows)";
            }
        }

        private long GetSelectedDupMinSizeBytes()
        {
            switch (_sliderDupMinSize.SelectedIndex)
            {
                case 1: return 50L * 1024L * 1024L;
                case 2: return 100L * 1024L * 1024L;
                case 3: return 250L * 1024L * 1024L;
                case 4: return 500L * 1024L * 1024L;
                case 5: return 1024L * 1024L * 1024L;
                default: return 10L * 1024L * 1024L;
            }
        }

        private void OnDupScanClick(object sender, EventArgs e)
        {
            if (_isBusy) return;

            DuplicateScanScope scope = DuplicateScanScope.WholeDriveNoSystem;
            string rootPath = GetSelectedDriveRoot();
            if (_cmbDupScope.SelectedIndex == 1)
            {
                scope = DuplicateScanScope.UsersOnly;
            }
            else if (_cmbDupScope.SelectedIndex == 2)
            {
                scope = DuplicateScanScope.CustomFolder;
                if (string.IsNullOrEmpty(_dupCustomFolder) || !Directory.Exists(_dupCustomFolder))
                {
                    DarkMessageBox.Show(this, "Выберите существующую папку кнопкой «...».", "Поиск дубликатов", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                rootPath = _dupCustomFolder;
            }

            long minBytes = GetSelectedDupMinSizeBytes();
            _isDupScanning = true;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;

            SetStatus("Поиск дубликатов в " + rootPath + "...", 5);

            Task.Run(delegate
            {
                DuplicateScanResult res = null;
                Exception error = null;
                try
                {
                    res = DuplicateFinder.FindDuplicates(rootPath, minBytes, scope, ct, delegate(string msg, int pct)
                    {
                        SetStatus(msg, pct);
                    });
                }
                catch (Exception ex)
                {
                    error = ex;
                }

                SafeUiInvoke(delegate
                {
                    _isDupScanning = false;
                    DisposeCts();
                    SetBusy(false);

                    if (error != null)
                    {
                        SetStatus("Ошибка поиска дубликатов: " + error.Message, 0);
                        DarkMessageBox.Show(this, "Ошибка поиска дубликатов:\r\n" + error.Message, "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }

                    _dupScanResult = res;
                    PopulateDuplicatesUi(res);
                    UpdateActionButtonsEnabled();

                    string status = res.Cancelled
                        ? "Поиск дубликатов остановлен пользователем."
                        : string.Format("Поиск дубликатов завершён за {0:N1} с: групп {1}, лишних копий {2} ({3}).",
                            res.DurationSeconds, res.Groups.Count, res.TotalDuplicateCopies, FormatHelper.FormatBytes(res.TotalWastedBytes));
                    SetStatus(status, 100);
                });
            });
        }

        private void PopulateDuplicatesUi(DuplicateScanResult res)
        {
            _updatingChecks = true;
            try
            {
                _lvDuplicates.BeginUpdate();
                _lvDuplicates.ClearRows();

                if (res == null || res.Groups == null || res.Groups.Count == 0)
                {
                    _navBar.SetTabBadge(2, "", TagStyle.Neutral);
                    _lvDuplicates.EndUpdate();
                    UpdateDuplicatesSummary();
                    return;
                }

                for (int g = 0; g < res.Groups.Count; g++)
                {
                    DuplicateGroup grp = res.Groups[g];
                    if (grp.Files == null || grp.Files.Count < 2) continue;

                    string shortHash = !string.IsNullOrEmpty(grp.FullSha256) && grp.FullSha256.Length > 12
                        ? grp.FullSha256.Substring(0, 12) + "..."
                        : grp.FullSha256;

                    string grpTitle = string.Format("Группа #{0} — {1} копий x {2}", grp.GroupId, grp.Files.Count, FormatHelper.FormatBytes(grp.SizeBytes));
                    string grpRight = string.Format("Экономия: {0}  |  SHA256: {1}", FormatHelper.FormatBytes(grp.WastedBytes), shortHash);
                    _lvDuplicates.AddGroupHeaderRow(grpTitle, grpRight, Theme.WarnAccent);

                    for (int f = 0; f < grp.Files.Count; f++)
                    {
                        DuplicateFileEntry entry = grp.Files[f];
                        string role = entry.IsRecommendedOriginal ? "ОРИГИНАЛ" : "КОПИЯ";
                        ListViewItem lvi = new ListViewItem(entry.FileName);
                        lvi.Tag = entry;
                        lvi.SubItems.Add(role);
                        lvi.SubItems.Add(FormatHelper.FormatBytes(entry.SizeBytes));
                        lvi.SubItems.Add(entry.LastWriteTime == DateTime.MinValue ? "" : entry.LastWriteTime.ToString("dd.MM.yyyy HH:mm"));
                        lvi.SubItems.Add(entry.Path);

                        DarkRowStyle st = new DarkRowStyle();
                        st.StripeColor = entry.IsRecommendedOriginal ? Theme.AccentBright : Theme.WarnAccent;
                        st.TagColumnIndex = 1;
                        st.TagText = role;
                        st.TagStyle = entry.IsRecommendedOriginal ? TagStyle.Safe : TagStyle.Warn;
                        _lvDuplicates.SetRowStyle(lvi, st);
                        _lvDuplicates.Items.Add(lvi);

                        if (entry.IsSelectedForRecycle)
                        {
                            _lvDuplicates.SetItemChecked(lvi, true, true);
                        }
                    }
                }

                _navBar.SetTabBadge(2, res.Groups.Count.ToString(CultureInfo.InvariantCulture), TagStyle.Warn);
                _lvDuplicates.EndUpdate();
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateDuplicatesSummary();
        }

        private void OnDupItemCheckedChanged(object sender, DarkItemCheckEventArgs e)
        {
            if (_updatingChecks) return;
            DuplicateFileEntry entry = e.Item.Tag as DuplicateFileEntry;
            if (entry != null)
            {
                entry.IsSelectedForRecycle = e.NewChecked;
            }
            UpdateDuplicatesSummary();
        }

        private void OnDupSelectionChanged(object sender, EventArgs e)
        {
            if (_lvDuplicates.SelectedItems.Count == 0) return;
            DuplicateFileEntry entry = _lvDuplicates.SelectedItems[0].Tag as DuplicateFileEntry;
            if (entry == null) return;

            string hash = "—";
            if (_dupScanResult != null && _dupScanResult.Groups != null)
            {
                for (int i = 0; i < _dupScanResult.Groups.Count; i++)
                {
                    if (_dupScanResult.Groups[i].GroupId == entry.GroupId)
                    {
                        hash = _dupScanResult.Groups[i].FullSha256;
                        break;
                    }
                }
            }

            _txtDupSelectedInfo.Text = string.Format("Путь: {0}\r\nГруппа #{1} ({2})  |  Размер: {3}  |  SHA-256: {4}",
                entry.Path,
                entry.GroupId,
                entry.IsRecommendedOriginal ? "ОРИГИНАЛ" : "КОПИЯ",
                FormatHelper.FormatBytes(entry.SizeBytes),
                hash);
        }

        private void SelectDuplicateCopiesKeepOriginals()
        {
            if (_isBusy || _dupScanResult == null) return;
            _updatingChecks = true;
            try
            {
                for (int i = 0; i < _lvDuplicates.Items.Count; i++)
                {
                    DuplicateFileEntry entry = _lvDuplicates.Items[i].Tag as DuplicateFileEntry;
                    if (entry != null)
                    {
                        bool check = !entry.IsRecommendedOriginal;
                        entry.IsSelectedForRecycle = check;
                        _lvDuplicates.SetItemChecked(_lvDuplicates.Items[i], check, true);
                    }
                }
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateDuplicatesSummary();
        }

        private void SetAllDuplicatesChecked(bool check)
        {
            if (_isBusy || _dupScanResult == null) return;
            _updatingChecks = true;
            try
            {
                for (int i = 0; i < _lvDuplicates.Items.Count; i++)
                {
                    DuplicateFileEntry entry = _lvDuplicates.Items[i].Tag as DuplicateFileEntry;
                    if (entry != null)
                    {
                        entry.IsSelectedForRecycle = check;
                        _lvDuplicates.SetItemChecked(_lvDuplicates.Items[i], check, true);
                    }
                }
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateDuplicatesSummary();
        }

        private void UpdateDuplicatesSummary()
        {
            if (_dupScanResult == null)
            {
                _lblDupSummary.Text = "Выберите область и нажмите «Найти дубликаты».";
                return;
            }
            if (_dupScanResult.Groups.Count == 0)
            {
                _lblDupSummary.Text = string.Format(
                    "Точных дубликатов >= {0} не найдено (проверено файлов: {1:N0}, пропущено хардлинков: {2}).",
                    FormatHelper.FormatBytes(_dupScanResult.MinSizeBytes),
                    _dupScanResult.TotalFilesScanned,
                    _dupScanResult.SkippedHardlinks);
                return;
            }

            int selectedCount = 0;
            long selectedBytes = 0;
            for (int i = 0; i < _lvDuplicates.Items.Count; i++)
            {
                if (_lvDuplicates.GetItemChecked(_lvDuplicates.Items[i]))
                {
                    DuplicateFileEntry entry = _lvDuplicates.Items[i].Tag as DuplicateFileEntry;
                    if (entry != null)
                    {
                        selectedCount++;
                        selectedBytes += entry.SizeBytes;
                    }
                }
            }

            _lblDupSummary.Text = string.Format(
                "Групп: {0}  |  Лишних копий: {1} ({2})  |  Выбрано в Корзину: {3} ({4})  |  Хардлинков пропущено: {5}",
                _dupScanResult.Groups.Count,
                _dupScanResult.TotalDuplicateCopies,
                FormatHelper.FormatBytes(_dupScanResult.TotalWastedBytes),
                selectedCount,
                FormatHelper.FormatBytes(selectedBytes),
                _dupScanResult.SkippedHardlinks);
        }

        private void OnDupOpenSelectedClick(object sender, EventArgs e)
        {
            if (_lvDuplicates.SelectedItems.Count == 0) return;
            DuplicateFileEntry entry = _lvDuplicates.SelectedItems[0].Tag as DuplicateFileEntry;
            if (entry != null && !string.IsNullOrEmpty(entry.Path))
            {
                OpenPathInExplorer(entry.Path, File.Exists(entry.Path));
            }
        }

        private void OnDupMoveToRecycleClick(object sender, EventArgs e)
        {
            if (_isBusy || _dupScanResult == null) return;

            List<string> selectedPaths = new List<string>();
            HashSet<string> selectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            long totalBytes = 0;

            for (int i = 0; i < _lvDuplicates.Items.Count; i++)
            {
                if (!_lvDuplicates.GetItemChecked(_lvDuplicates.Items[i])) continue;
                DuplicateFileEntry entry = _lvDuplicates.Items[i].Tag as DuplicateFileEntry;
                if (entry != null && !string.IsNullOrEmpty(entry.Path))
                {
                    selectedPaths.Add(entry.Path);
                    selectedSet.Add(entry.Path);
                    totalBytes += entry.SizeBytes;
                }
            }

            if (selectedPaths.Count == 0)
            {
                DarkMessageBox.Show(this, "Не выбрано ни одной копии. Нажмите «Отметить копии» или отметьте файлы вручную.", "Дубликаты", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            // Front-end safety invariant check (duplicated by backend invariant!)
            for (int g = 0; g < _dupScanResult.Groups.Count; g++)
            {
                DuplicateGroup grp = _dupScanResult.Groups[g];
                int countInGrp = 0;
                for (int f = 0; f < grp.Files.Count; f++)
                {
                    if (selectedSet.Contains(grp.Files[f].Path)) countInGrp++;
                }
                if (grp.Files.Count > 0 && countInGrp >= grp.Files.Count)
                {
                    DarkMessageBox.Show(
                        this,
                        string.Format("Удаление заблокировано: в группе #{0} выбраны ВСЕ {1} копии.\r\nОставьте минимум 1 оригинал без галочки!", grp.GroupId, grp.Files.Count),
                        "Защита оригиналов",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning);
                    return;
                }
            }

            if (!ShowDuplicateRecycleConfirmDialog(selectedPaths, totalBytes))
            {
                return;
            }

            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            DuplicateScanResult currentResult = _dupScanResult;

            Task.Run(delegate
            {
                DuplicateRecycleResult recycleRes = DuplicateFinder.MoveDuplicatesToRecycleBin(
                    currentResult,
                    selectedPaths,
                    ct,
                    delegate(string msg, int pct) { SetStatus(msg, pct); });

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);

                    if (recycleRes.MovedCount > 0)
                    {
                        HashSet<string> movedSet = new HashSet<string>(recycleRes.MovedPaths, StringComparer.OrdinalIgnoreCase);
                        List<DuplicateGroup> remainingGroups = new List<DuplicateGroup>();
                        long newWasted = 0;
                        long newCopies = 0;

                        for (int g = 0; g < currentResult.Groups.Count; g++)
                        {
                            DuplicateGroup grp = currentResult.Groups[g];
                            List<DuplicateFileEntry> kept = new List<DuplicateFileEntry>();
                            for (int f = 0; f < grp.Files.Count; f++)
                            {
                                if (!movedSet.Contains(grp.Files[f].Path))
                                {
                                    kept.Add(grp.Files[f]);
                                }
                            }
                            if (kept.Count >= 2)
                            {
                                bool hasOriginal = false;
                                for (int k = 0; k < kept.Count; k++)
                                {
                                    kept[k].IsSelectedForRecycle = false;
                                    if (kept[k].IsRecommendedOriginal)
                                    {
                                        hasOriginal = true;
                                    }
                                }
                                if (!hasOriginal)
                                {
                                    kept[0].IsRecommendedOriginal = true;
                                }
                                grp.Files = kept;
                                remainingGroups.Add(grp);
                                newWasted += grp.WastedBytes;
                                newCopies += (kept.Count - 1);
                            }
                        }
                        currentResult.Groups = remainingGroups;
                        currentResult.TotalWastedBytes = newWasted;
                        currentResult.TotalDuplicateCopies = newCopies;

                        RecordDuplicatesCleaned(recycleRes);
                        RefreshDriveBar(GetSelectedDriveRoot(), false);
                        UpdateTotalFreedStatus();
                        UpdateReportPreviewText();
                    }

                    PopulateDuplicatesUi(currentResult);
                    UpdateActionButtonsEnabled();
                    SetStatus(recycleRes.Message, 100);

                    if (recycleRes.Errors.Count > 0)
                    {
                        StringBuilder eb = new StringBuilder();
                        eb.AppendLine(recycleRes.Message);
                        eb.AppendLine();
                        for (int i = 0; i < Math.Min(8, recycleRes.Errors.Count); i++)
                        {
                            eb.AppendLine("- " + recycleRes.Errors[i]);
                        }
                        DarkMessageBox.Show(this, eb.ToString(), "Перемещение дубликатов", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                });
            });
        }

        private bool ShowDuplicateRecycleConfirmDialog(List<string> paths, long totalBytes)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Перемещение дубликатов в Корзину Windows";
                dlg.Size = new Size(820, 520);
                dlg.MinimumSize = new Size(640, 420);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 68;
                banner.BackColor = Theme.WarnSoftBg;
                banner.Padding = new Padding(16, 10, 14, 8);
                banner.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null)
                    {
                        e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                        Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, Theme.WarnAccent, 3);
                    }
                };

                Label lblTitle = new Label();
                lblTitle.Dock = DockStyle.Top;
                lblTitle.Height = 22;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = Theme.WarnText;
                lblTitle.Text = string.Format("Переместить в Корзину: {0} файлов ({1})", paths.Count, FormatHelper.FormatBytes(totalBytes));

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextPrimary;
                lblSub.Text = "Файлы будут отправлены в Корзину Windows (их можно восстановить). В каждой группе остаётся минимум 1 оригинал.";

                banner.Controls.Add(lblSub);
                banner.Controls.Add(lblTitle);

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.Padding = new Padding(12);
                body.BackColor = Theme.BgBase;

                DarkTextBox txt = new DarkTextBox();
                txt.Dock = DockStyle.Fill;
                txt.Multiline = true;
                txt.ReadOnly = true;
                txt.ScrollBars = ScrollBars.Both;
                txt.WordWrap = false;
                txt.TextBoxFont = Theme.FontMono;

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Math.Min(100, paths.Count); i++)
                {
                    sb.AppendLine(string.Format("{0,3}. {1}", i + 1, paths[i]));
                }
                if (paths.Count > 100)
                {
                    sb.AppendLine(string.Format("... и ещё {0} файлов", paths.Count - 100));
                }
                txt.Text = sb.ToString();
                txt.SelectTop();
                body.Controls.Add(txt);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 60;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 10, 12, 10);
                footer.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null) e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                };

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 108, 40);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel sp = new Panel();
                sp.Dock = DockStyle.Right;
                sp.Width = 12;

                DarkSlideToConfirm slideConfirm = new DarkSlideToConfirm(
                    "Потяните вправо, чтобы переместить в Корзину (" + FormatHelper.FormatBytes(totalBytes) + ")");
                slideConfirm.Dock = DockStyle.Fill;
                slideConfirm.Confirmed += delegate
                {
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                footer.Controls.Add(slideConfirm);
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

        private void OnDupHardlinkClick(object sender, EventArgs e)
        {
            if (_isBusy || _dupScanResult == null) return;

            List<string> selectedPaths = new List<string>();
            HashSet<int> groupIdsWithSelection = new HashSet<int>();
            long totalBytes = 0;

            for (int i = 0; i < _lvDuplicates.Items.Count; i++)
            {
                if (!_lvDuplicates.GetItemChecked(_lvDuplicates.Items[i])) continue;
                DuplicateFileEntry entry = _lvDuplicates.Items[i].Tag as DuplicateFileEntry;
                if (entry != null && !string.IsNullOrEmpty(entry.Path))
                {
                    entry.IsSelectedForRecycle = true;
                    selectedPaths.Add(entry.Path);
                    groupIdsWithSelection.Add(entry.GroupId);
                    totalBytes += entry.SizeBytes;
                }
            }

            if (selectedPaths.Count == 0)
            {
                DarkMessageBox.Show(this, "Не выбрано ни одной копии. Нажмите «Отметить копии» или отметьте файлы вручную.", "Hardlink-дедупликация", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            List<DuplicateGroup> targetGroups = new List<DuplicateGroup>();
            for (int g = 0; g < _dupScanResult.Groups.Count; g++)
            {
                DuplicateGroup grp = _dupScanResult.Groups[g];
                if (groupIdsWithSelection.Contains(grp.GroupId))
                {
                    targetGroups.Add(grp);
                }
            }
            if (targetGroups.Count == 0) return;

            if (!ShowDuplicateHardlinkConfirmDialog(selectedPaths, totalBytes))
            {
                return;
            }

            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            DuplicateScanResult currentResult = _dupScanResult;
            SetStatus("Связывание выбранных дубликатов жёсткими ссылками NTFS...", 20);

            Task.Run(delegate
            {
                HardlinkDedupeResult hlRes;
                string journalPath = "";
                using (CleanJournalWriter journal = new CleanJournalWriter(null))
                {
                    hlRes = HardlinkDeduplicator.DeduplicateSelected(targetGroups, ct, journal);
                    journalPath = journal.FilePath;
                }

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);

                    if (hlRes.LinkedCount > 0)
                    {
                        List<DuplicateGroup> remainingGroups = new List<DuplicateGroup>();
                        long newWasted = 0;
                        long newCopies = 0;

                        for (int g = 0; g < currentResult.Groups.Count; g++)
                        {
                            DuplicateGroup grp = currentResult.Groups[g];
                            if (grp.Files == null || grp.Files.Count < 2) continue;

                            DuplicateFileEntry orig = null;
                            for (int f = 0; f < grp.Files.Count; f++)
                            {
                                if (grp.Files[f].IsRecommendedOriginal)
                                {
                                    orig = grp.Files[f];
                                    break;
                                }
                            }
                            if (orig == null) orig = grp.Files[0];

                            uint origVol;
                            ulong origIdx;
                            uint origLinks;
                            bool hasOrigId = NativeWin32.TryGetFileIdentity(orig.Path, out origVol, out origIdx, out origLinks);

                            List<DuplicateFileEntry> kept = new List<DuplicateFileEntry>();
                            kept.Add(orig);
                            orig.IsSelectedForRecycle = false;

                            for (int f = 0; f < grp.Files.Count; f++)
                            {
                                DuplicateFileEntry item = grp.Files[f];
                                if (object.ReferenceEquals(item, orig)) continue;
                                item.IsSelectedForRecycle = false;

                                uint itemVol;
                                ulong itemIdx;
                                uint itemLinks;
                                if (hasOrigId && NativeWin32.TryGetFileIdentity(item.Path, out itemVol, out itemIdx, out itemLinks) &&
                                    itemVol == origVol && itemIdx == origIdx)
                                {
                                    currentResult.SkippedHardlinks++;
                                    continue;
                                }
                                kept.Add(item);
                            }

                            if (kept.Count >= 2)
                            {
                                grp.Files = kept;
                                remainingGroups.Add(grp);
                                newWasted += grp.WastedBytes;
                                newCopies += (kept.Count - 1);
                            }
                        }

                        currentResult.Groups = remainingGroups;
                        currentResult.TotalWastedBytes = newWasted;
                        currentResult.TotalDuplicateCopies = newCopies;

                        RecordDuplicatesHardlinked(hlRes);
                        RefreshDriveBar(GetSelectedDriveRoot(), false);
                        UpdateTotalFreedStatus();
                        UpdateReportPreviewText();
                    }

                    PopulateDuplicatesUi(currentResult);
                    UpdateActionButtonsEnabled();
                    SetStatus(hlRes.Message, 100);

                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine(hlRes.Message);
                    if (!string.IsNullOrEmpty(journalPath) && hlRes.LinkedCount > 0)
                    {
                        sb.AppendLine("Журнал операций: " + journalPath);
                    }
                    if (hlRes.Errors != null && hlRes.Errors.Count > 0)
                    {
                        sb.AppendLine();
                        sb.AppendLine("Ошибки / пропуски:");
                        for (int i = 0; i < Math.Min(8, hlRes.Errors.Count); i++)
                        {
                            sb.AppendLine("- " + hlRes.Errors[i]);
                        }
                    }
                    DarkMessageBox.Show(
                        this,
                        sb.ToString(),
                        "Hardlink-дедупликация",
                        MessageBoxButtons.OK,
                        (hlRes.Errors != null && hlRes.Errors.Count > 0) ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                });
            });
        }

        private bool ShowDuplicateHardlinkConfirmDialog(List<string> paths, long totalBytes)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Связать дубликаты жёсткими ссылками NTFS (Hardlink)";
                dlg.Size = new Size(820, 520);
                dlg.MinimumSize = new Size(640, 420);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 72;
                banner.BackColor = Theme.AccentSoftBg;
                banner.Padding = new Padding(16, 10, 14, 8);
                banner.Paint += delegate(object sender, PaintEventArgs e)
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
                lblTitle.Height = 22;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = Theme.AccentSoftText;
                lblTitle.Text = string.Format("Связать жёсткими ссылками: {0} файлов (оценка экономии: {1})", paths.Count, FormatHelper.FormatBytes(totalBytes));

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextPrimary;
                lblSub.Text = "Файлы останутся по обоим путям, дубликаты заменяются жёсткими ссылками NTFS (только в пределах одного тома NTFS, с повторной проверкой SHA-256).";

                banner.Controls.Add(lblSub);
                banner.Controls.Add(lblTitle);

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.Padding = new Padding(12);
                body.BackColor = Theme.BgBase;

                DarkTextBox txt = new DarkTextBox();
                txt.Dock = DockStyle.Fill;
                txt.Multiline = true;
                txt.ReadOnly = true;
                txt.ScrollBars = ScrollBars.Both;
                txt.WordWrap = false;
                txt.TextBoxFont = Theme.FontMono;

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Math.Min(100, paths.Count); i++)
                {
                    sb.AppendLine(string.Format("{0,3}. {1}", i + 1, paths[i]));
                }
                if (paths.Count > 100)
                {
                    sb.AppendLine(string.Format("... и ещё {0} файлов", paths.Count - 100));
                }
                txt.Text = sb.ToString();
                txt.SelectTop();
                body.Controls.Add(txt);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 60;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 10, 12, 10);
                footer.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null) e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                };

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 108, 40);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel sp = new Panel();
                sp.Dock = DockStyle.Right;
                sp.Width = 12;

                DarkSlideToConfirm slideConfirm = new DarkSlideToConfirm(
                    "Потяните вправо, чтобы связать (Hardlink) — " + FormatHelper.FormatBytes(totalBytes));
                slideConfirm.Dock = DockStyle.Fill;
                slideConfirm.Confirmed += delegate
                {
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                footer.Controls.Add(slideConfirm);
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

        private void RecordDuplicatesHardlinked(HardlinkDedupeResult res)
        {
            if (res == null || res.LinkedCount <= 0) return;
            string driveRoot = GetSelectedDriveRoot();
            if (_lastRealCleanSummary == null)
            {
                _lastRealCleanSummary = new CleanSummary();
                _lastRealCleanSummary.DriveRoot = driveRoot;
                _lastRealCleanSummary.DryRun = false;
                _lastRealCleanSummary.DriveBefore = _initialDriveUsage ?? NativeWin32.GetDriveUsage(driveRoot);
            }
            _lastRealCleanSummary.DriveAfter = NativeWin32.GetDriveUsage(driveRoot);
            _lastRealCleanSummary.DuplicatesFreedBytes += res.SavedBytes;
        }

        private void RecordDuplicatesCleaned(DuplicateRecycleResult res)
        {
            if (res == null || res.MovedCount <= 0) return;
            string driveRoot = GetSelectedDriveRoot();
            if (_lastRealCleanSummary == null)
            {
                _lastRealCleanSummary = new CleanSummary();
                _lastRealCleanSummary.DriveRoot = driveRoot;
                _lastRealCleanSummary.DryRun = false;
                _lastRealCleanSummary.DriveBefore = _initialDriveUsage ?? NativeWin32.GetDriveUsage(driveRoot);
            }
            _lastRealCleanSummary.DriveAfter = NativeWin32.GetDriveUsage(driveRoot);
            _lastRealCleanSummary.DuplicatesMovedCount += res.MovedCount;
            _lastRealCleanSummary.DuplicatesFreedBytes += res.FreedBytes;
            if (_lastRealCleanSummary.DuplicateCleanup == null)
            {
                _lastRealCleanSummary.DuplicateCleanup = res;
            }
            else
            {
                _lastRealCleanSummary.DuplicateCleanup.MovedCount += res.MovedCount;
                _lastRealCleanSummary.DuplicateCleanup.FreedBytes += res.FreedBytes;
                _lastRealCleanSummary.DuplicateCleanup.MovedPaths.AddRange(res.MovedPaths);
            }
        }
    }
}
