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
        // TAB 2: Очистка (встроенные категории + Winapp2.ini)
        // =========================================================================
        private void BuildTab2Cleanup(Panel page)
        {
            // Row 1: Action Toolbar
            Panel actionBar = new Panel();
            actionBar.Dock = DockStyle.Top;
            actionBar.Height = 42;
            actionBar.BackColor = Theme.BgSurface;
            actionBar.Padding = new Padding(8, 6, 8, 6);
            actionBar.Paint += DrawBoxBorderPaint;

            _btnSelectGreen = new DarkButton("Только безопасные", ButtonVariant.Secondary, 148, 28);
            _btnSelectGreen.Location = new Point(8, 6);
            _btnSelectGreen.Click += delegate { SelectGreenDefaults(); };

            _btnUnselectAll = new DarkButton("Снять все", ButtonVariant.Ghost, 92, 28);
            _btnUnselectAll.Location = new Point(164, 6);
            _btnUnselectAll.Click += delegate { SetAllChecked(false); };

            _btnShowCategoryFiles = new DarkButton("Файлы категории", ButtonVariant.Secondary, 138, 28);
            _btnShowCategoryFiles.Location = new Point(264, 6);
            _btnShowCategoryFiles.Click += OnShowCategoryFilesClick;

            _btnOpenCleanupPath = new DarkButton("Открыть папку", ButtonVariant.Ghost, 118, 28);
            _btnOpenCleanupPath.Location = new Point(410, 6);
            _btnOpenCleanupPath.Click += OnOpenSelectedCleanupFolderClick;

            _btnCleanSelected = new DarkButton("Очистить выбранное", ButtonVariant.Primary, 162, 28);
            _btnCleanSelected.Dock = DockStyle.Right;
            _btnCleanSelected.Click += delegate { RunCleanupAsync(false); };

            Panel spC1 = new Panel();
            spC1.Dock = DockStyle.Right;
            spC1.Width = 8;

            _btnDryRun = new DarkButton("Предпросмотр (Dry-Run)", ButtonVariant.Secondary, 194, 28);
            _btnDryRun.Dock = DockStyle.Right;
            _btnDryRun.Click += delegate { RunCleanupAsync(true); };

            actionBar.Controls.Add(_btnSelectGreen);
            actionBar.Controls.Add(_btnUnselectAll);
            actionBar.Controls.Add(_btnShowCategoryFiles);
            actionBar.Controls.Add(_btnOpenCleanupPath);
            actionBar.Controls.Add(_btnDryRun);
            actionBar.Controls.Add(spC1);
            actionBar.Controls.Add(_btnCleanSelected);

            // Row 2: Filters, Cleanup Profile, Temp Protection Slider & Winapp2.ini Update Bar
            Panel filterBar = new Panel();
            filterBar.Dock = DockStyle.Top;
            filterBar.Height = 72;
            filterBar.BackColor = Theme.BgBase;

            Panel filterRow1 = new Panel();
            filterRow1.Dock = DockStyle.Top;
            filterRow1.Height = 36;
            filterRow1.BackColor = Theme.BgBase;

            Label lblProfile = new Label();
            lblProfile.Text = "Профиль:";
            lblProfile.AutoSize = true;
            lblProfile.Location = new Point(0, 10);
            lblProfile.Font = Theme.FontSmall;
            lblProfile.ForeColor = Theme.TextSecondary;

            _cmbCleanupProfile = new DarkComboBox();
            _cmbCleanupProfile.Location = new Point(58, 4);
            _cmbCleanupProfile.Width = 162;
            _cmbCleanupProfile.Items.Add(AppSettings.GetProfileDisplayName(CleanupProfile.Normal));
            _cmbCleanupProfile.Items.Add(AppSettings.GetProfileDisplayName(CleanupProfile.Gaming));
            _cmbCleanupProfile.Items.Add(AppSettings.GetProfileDisplayName(CleanupProfile.Developer));
            _cmbCleanupProfile.Items.Add(AppSettings.GetProfileDisplayName(CleanupProfile.MediaDesign));
            _cmbCleanupProfile.SelectedIndex = AppSettings.ProfileToComboIndex(_currentCleanupProfile);
            _cmbCleanupProfile.SelectedIndexChanged += OnCleanupProfileChanged;

            Label lblSrc = new Label();
            lblSrc.Text = "Источник:";
            lblSrc.AutoSize = true;
            lblSrc.Location = new Point(230, 10);
            lblSrc.Font = Theme.FontSmall;
            lblSrc.ForeColor = Theme.TextSecondary;

            _cmbCleanupSource = new DarkComboBox();
            _cmbCleanupSource.Location = new Point(290, 4);
            _cmbCleanupSource.Width = 132;
            _cmbCleanupSource.Items.Add("Все источники");
            _cmbCleanupSource.Items.Add("Встроенные");
            _cmbCleanupSource.Items.Add("Winapp2.ini");
            _cmbCleanupSource.Items.Add("Только обзор");
            _cmbCleanupSource.SelectedIndex = 0;
            _cmbCleanupSource.SelectedIndexChanged += delegate { RebuildCleanupList(); };

            _txtCleanupSearch = new DarkTextBox();
            _txtCleanupSearch.Location = new Point(430, 4);
            _txtCleanupSearch.Size = new Size(148, 28);
            _txtCleanupSearch.PlaceholderText = "Поиск...";
            _txtCleanupSearch.TextChanged += delegate { RebuildCleanupList(); };

            _chkHideEmpty = new DarkToggleSwitch("Скрывать пустые (0 Б)", 164);
            _chkHideEmpty.Location = new Point(586, 5);
            _chkHideEmpty.CheckedChanged += delegate { RebuildCleanupList(); };

            filterRow1.Controls.Add(lblProfile);
            filterRow1.Controls.Add(_cmbCleanupProfile);
            filterRow1.Controls.Add(lblSrc);
            filterRow1.Controls.Add(_cmbCleanupSource);
            filterRow1.Controls.Add(_txtCleanupSearch);
            filterRow1.Controls.Add(_chkHideEmpty);

            Panel filterRow2 = new Panel();
            filterRow2.Dock = DockStyle.Top;
            filterRow2.Height = 36;
            filterRow2.BackColor = Theme.BgBase;
            filterRow2.Padding = new Padding(0, 4, 0, 4);

            int initTempIdx = TempHoursToSliderIndex(_tempProtectionHours);
            _sliderTempProtection = new DarkStepSlider("Защита Temp:", new string[] { "12 ч", "24 ч", "48 ч", "7 дн" }, initTempIdx);
            _sliderTempProtection.Location = new Point(0, 4);
            _sliderTempProtection.Size = new Size(210, 28);
            _sliderTempProtection.ValueBadgeWidth = 42;
            _sliderTempProtection.SelectedIndexChanged += OnTempProtectionSliderChanged;

            _btnLockedFiles = new DarkButton("Заблокированные (0)…", ButtonVariant.Caution, 198, 26);
            _btnLockedFiles.Location = new Point(222, 4);
            _btnLockedFiles.Visible = false;
            _btnLockedFiles.Click += OnOpenLockedFilesDialogClick;

            _btnUpdateWinapp2 = new DarkButton("Обновить Winapp2.ini", ButtonVariant.Ghost, 168, 26);
            _btnUpdateWinapp2.Dock = DockStyle.Right;
            _btnUpdateWinapp2.Click += OnUpdateWinapp2Click;

            _lblWinapp2Status = new Label();
            _lblWinapp2Status.Dock = DockStyle.Right;
            _lblWinapp2Status.AutoSize = true;
            _lblWinapp2Status.MaximumSize = new Size(220, 28);
            _lblWinapp2Status.AutoEllipsis = true;
            _lblWinapp2Status.Font = Theme.FontSmall;
            _lblWinapp2Status.ForeColor = Theme.TextMuted;
            _lblWinapp2Status.Padding = new Padding(0, 6, 10, 0);
            _lblWinapp2Status.Text = "Winapp2.ini: проверка...";

            filterRow2.Controls.Add(_sliderTempProtection);
            filterRow2.Controls.Add(_btnLockedFiles);
            filterRow2.Controls.Add(_lblWinapp2Status);
            filterRow2.Controls.Add(_btnUpdateWinapp2);

            filterBar.Controls.Add(filterRow2);
            filterBar.Controls.Add(filterRow1);

            // Row 3: Live Animated Cleanup Telemetry Panel
            _cleanTelemetry = new DarkCleanTelemetryPanel();
            _cleanTelemetry.Dock = DockStyle.Top;
            _cleanTelemetry.Height = 92;

            Panel spC2 = new Panel();
            spC2.Dock = DockStyle.Top;
            spC2.Height = 6;
            spC2.BackColor = Theme.BgBase;

            // Row 4: SplitContainer (Cleanup table + Details/Log)
            SplitContainer split = new SplitContainer();
            split.Dock = DockStyle.Fill;
            split.Orientation = Orientation.Horizontal;
            split.SplitterDistance = 285;
            Theme.StyleSplitContainer(split);

            _lvCleanup = new DarkListView();
            _lvCleanup.CustomCheckBoxes = true;
            _lvCleanup.Columns.Add("Категория очистки", 410);
            _lvCleanup.Columns.Add("Зона / Тип", 118);
            _lvCleanup.Columns.Add("Объём", 112, HorizontalAlignment.Right);
            _lvCleanup.Columns.Add("Статус / Детали", 320);
            _lvCleanup.Columns.Add("Админ", 64, HorizontalAlignment.Center);
            _lvCleanup.FillColumnIndex = 3;
            _lvCleanup.SelectedIndexChanged += OnCleanupSelectionChanged;
            _lvCleanup.ItemCustomCheckChanging += OnCleanupItemCheckChanging;
            _lvCleanup.ItemCustomCheckedChanged += OnCleanupItemCheckedChanged;
            _lvCleanup.DoubleClick += OnShowCategoryFilesClick;

            DarkSectionPanel secDetails = new DarkSectionPanel("Детали категории, целевые папки и журнал Dry-Run / очистки", "Двойной клик — список файлов");
            secDetails.Dock = DockStyle.Fill;

            _txtCleanupDetails = new DarkTextBox();
            _txtCleanupDetails.Dock = DockStyle.Fill;
            _txtCleanupDetails.Multiline = true;
            _txtCleanupDetails.ReadOnly = true;
            _txtCleanupDetails.ScrollBars = ScrollBars.Vertical;
            _txtCleanupDetails.TextBoxFont = Theme.FontMono;
            _txtCleanupDetails.Text = "Выполните «Быстрый аудит» — сканирование ничего не удаляет.\r\n" +
                                      "- Двойной клик или «Файлы категории» показывает точные пути папок и Топ-20 тяжёлых файлов ДО удаления.\r\n" +
                                      "- Внешние правила Winapp2.ini отключены по умолчанию (DefaultChecked = false) и защищены Red-Zone.\r\n" +
                                      "- Перед любым реальным удалением открывается окно подтверждения с перечнем диска, папок и объёмов.";
            secDetails.ContentPanel.Controls.Add(_txtCleanupDetails);

            split.Panel1.Controls.Add(DarkListView.WrapInBorder(_lvCleanup));
            split.Panel2.Controls.Add(secDetails);

            page.Controls.Add(split);
            page.Controls.Add(spC2);
            page.Controls.Add(_cleanTelemetry);
            page.Controls.Add(filterBar);
            page.Controls.Add(actionBar);
        }

        private void RefreshWinapp2StatusLabel()
        {
            Winapp2DatabaseInfo info = Winapp2Parser.GetDatabaseInfo();
            int detected = 0;
            if (_scanResult != null && _scanResult.CleanupItems != null)
            {
                for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                {
                    if (_scanResult.CleanupItems[i].Source == CleanupSource.Winapp2)
                    {
                        detected++;
                    }
                }
            }

            if (!info.Exists)
            {
                _lblWinapp2Status.Text = "Winapp2.ini: не загружен";
                _lblWinapp2Status.ForeColor = Theme.TextMuted;
            }
            else
            {
                string dbName = info.IsCommunityFallback ? "Winapp2-Community.ini" : "Winapp2.ini";
                string dateStr = info.LastWriteTime == DateTime.MinValue ? "" : info.LastWriteTime.ToString("dd.MM.yyyy");
                string detStr = _scanResult != null ? string.Format(" · найдено {0} правил", detected) : "";
                _lblWinapp2Status.Text = string.Format("{0}: {1}{2}", dbName, dateStr, detStr);
                _lblWinapp2Status.ForeColor = Theme.TextSecondary;
            }
        }

        // =========================================================================
        // TAB 2: Cleanup List, Filtering, Winapp2.ini Update & Dialogs
        // =========================================================================
        private static bool IsSystemCleanupAction(CleanupItem item)
        {
            if (item == null) return false;
            return item.ActionType == CleanupActionType.DismComponentCleanup ||
                   item.ActionType == CleanupActionType.VssResize10Percent ||
                   item.ActionType == CleanupActionType.VssDeleteAll ||
                   item.ActionType == CleanupActionType.HibernationReduced ||
                   item.ActionType == CleanupActionType.HibernationOff;
        }

        private static bool IsEmptyCleanupItem(CleanupItem item)
        {
            return item != null && item.EstimatedBytes <= 0 && item.EstimatedFiles <= 0 && !IsSystemCleanupAction(item);
        }

        private void RebuildCleanupList()
        {
            _updatingChecks = true;
            try
            {
                _lvCleanup.BeginUpdate();
                _lvCleanup.ClearRows();

                if (_scanResult == null || _scanResult.CleanupItems == null)
                {
                    _lvCleanup.EndUpdate();
                    UpdateCleanupSelectionSummary();
                    return;
                }

                int srcFilter = _cmbCleanupSource.SelectedIndex; // 0=All, 1=BuiltIn, 2=Winapp2, 3=InspectOnly
                string search = (_txtCleanupSearch.Text ?? "").Trim();
                bool hideEmpty = _chkHideEmpty.Checked;

                List<CleanupItem> grpGreen = new List<CleanupItem>();
                List<CleanupItem> grpYellow = new List<CleanupItem>();
                List<CleanupItem> grpWinapp2 = new List<CleanupItem>();
                List<CleanupItem> grpInspect = new List<CleanupItem>();
                List<CleanupItem> grpEmpty = new List<CleanupItem>();

                int nonEmptyCount = 0;
                for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                {
                    CleanupItem item = _scanResult.CleanupItems[i];
                    bool isEmpty = IsEmptyCleanupItem(item);
                    if (!isEmpty) nonEmptyCount++;
                    if (isEmpty && !item.InspectOnly)
                    {
                        item.IsChecked = false;
                    }

                    // Apply source filter
                    if (srcFilter == 1 && (item.Source != CleanupSource.BuiltIn || item.InspectOnly)) continue;
                    if (srcFilter == 2 && item.Source != CleanupSource.Winapp2) continue;
                    if (srcFilter == 3 && !item.InspectOnly) continue;

                    if (hideEmpty && isEmpty) continue;

                    if (!string.IsNullOrEmpty(search) && !MatchesCleanupSearch(item, search)) continue;

                    if (isEmpty) grpEmpty.Add(item);
                    else if (item.InspectOnly) grpInspect.Add(item);
                    else if (item.Source == CleanupSource.Winapp2) grpWinapp2.Add(item);
                    else if (item.Zone == RiskZone.Green) grpGreen.Add(item);
                    else grpYellow.Add(item);
                }

                AddCleanupGroupSection("Безопасные кэши — Зелёная зона", grpGreen, Theme.AccentBright);
                AddCleanupGroupSection("Требует подтверждения — Жёлтая зона", grpYellow, Theme.WarnAccent);
                AddCleanupGroupSection("Winapp2.ini — внешняя база GitHub (ручной выбор)", grpWinapp2, Theme.InfoAccent);
                AddCleanupGroupSection("Только обзор — автоудаление отключено", grpInspect, Theme.InspectAccent);
                AddCleanupGroupSection("Пустые категории (0 Б / не найдено)", grpEmpty, Theme.BorderStrong);

                _navBar.SetTabBadge(1, nonEmptyCount > 0 ? nonEmptyCount.ToString(CultureInfo.InvariantCulture) : "", TagStyle.Safe);
                _lvCleanup.EndUpdate();
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateCleanupSelectionSummary();
        }

        private void AddCleanupGroupSection(string title, List<CleanupItem> items, Color stripe)
        {
            if (items == null || items.Count == 0) return;

            long grpBytes = 0;
            for (int i = 0; i < items.Count; i++)
            {
                grpBytes += items[i].EstimatedBytes;
            }
            string rightSummary = string.Format("{0} кат.  |  {1}", items.Count, FormatHelper.FormatBytes(grpBytes));
            _lvCleanup.AddGroupHeaderRow(title, rightSummary, stripe);

            for (int i = 0; i < items.Count; i++)
            {
                CleanupItem item = items[i];
                bool isEmpty = IsEmptyCleanupItem(item);

                string tagText;
                TagStyle tagStyle;
                Color rowStripe;

                if (isEmpty)
                {
                    tagText = "ПУСТО";
                    tagStyle = TagStyle.Muted;
                    rowStripe = Color.Empty;
                }
                else if (item.InspectOnly)
                {
                    tagText = "ОБЗОР";
                    tagStyle = TagStyle.Inspect;
                    rowStripe = Theme.InspectAccent;
                }
                else if (item.Source == CleanupSource.Winapp2)
                {
                    tagText = "WINAPP2";
                    tagStyle = TagStyle.Info;
                    rowStripe = Theme.InfoAccent;
                }
                else if (item.Zone == RiskZone.Green)
                {
                    tagText = "БЕЗОПАСНО";
                    tagStyle = TagStyle.Safe;
                    rowStripe = Theme.AccentBright;
                }
                else
                {
                    tagText = "ВНИМАНИЕ";
                    tagStyle = TagStyle.Warn;
                    rowStripe = Theme.WarnAccent;
                }

                ListViewItem lvi = new ListViewItem(item.Name);
                lvi.Tag = item;
                lvi.SubItems.Add(tagText);
                lvi.SubItems.Add(FormatHelper.FormatBytes(item.EstimatedBytes));
                lvi.SubItems.Add(item.StatusText);
                lvi.SubItems.Add(item.RequiresAdmin ? "Да" : "—");

                DarkRowStyle st = new DarkRowStyle();
                st.StripeColor = rowStripe;
                st.IsMuted = isEmpty;
                st.CheckDisabled = item.InspectOnly || isEmpty;
                st.TagColumnIndex = 1;
                st.TagText = tagText;
                st.TagStyle = tagStyle;
                _lvCleanup.SetRowStyle(lvi, st);
                _lvCleanup.Items.Add(lvi);

                if (item.IsChecked && !st.CheckDisabled)
                {
                    _lvCleanup.SetItemChecked(lvi, true, true);
                }
            }
        }

        private static bool MatchesCleanupSearch(CleanupItem item, string query)
        {
            if (item == null || string.IsNullOrEmpty(query)) return true;
            if (!string.IsNullOrEmpty(item.Name) && item.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (!string.IsNullOrEmpty(item.Category) && item.Category.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (!string.IsNullOrEmpty(item.SubCategory) && item.SubCategory.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (!string.IsNullOrEmpty(item.Description) && item.Description.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (item.TargetSummaries != null)
            {
                for (int i = 0; i < item.TargetSummaries.Count; i++)
                {
                    if (!string.IsNullOrEmpty(item.TargetSummaries[i].Path) &&
                        item.TargetSummaries[i].Path.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static string FormatTempHoursLabel(int hours)
        {
            if (hours == 168) return "7 дн";
            return string.Format(CultureInfo.InvariantCulture, "{0} ч", hours);
        }

        private static void ApplyTempHoursToItem(CleanupItem item, int hours, string label)
        {
            if (item == null) return;
            item.MinAgeHours = hours;
            if (string.Equals(item.Id, "green_temp", StringComparison.OrdinalIgnoreCase))
            {
                item.Name = "Временные файлы Windows и пользователей (старше " + label + ")";
            }
            else if (string.Equals(item.Id, "green_ps_scratch", StringComparison.OrdinalIgnoreCase))
            {
                item.Name = "Брошенные файлы Scratch Disk Photoshop (Photoshop Temp*, >" + label + ") [снято по умолчанию]";
            }
        }

        private static int TempHoursToSliderIndex(int hours)
        {
            if (hours == 12) return 0;
            if (hours == 48) return 2;
            if (hours == 168) return 3;
            return 1;
        }

        private void OnCleanupProfileChanged(object sender, EventArgs e)
        {
            if (_loadingSettings || _cmbCleanupProfile == null) return;

            CleanupProfile selected = AppSettings.ProfileFromComboIndex(_cmbCleanupProfile.SelectedIndex);
            _currentCleanupProfile = selected;
            if (_appSettings == null) _appSettings = new AppSettings();
            _appSettings.CleanupProfile = selected;
            _appSettings.TempMinAgeHours = _tempProtectionHours;
            _appSettings.Save();

            string profileName = AppSettings.GetProfileDisplayName(selected);
            if (_scanResult != null && _scanResult.CleanupItems != null && !_isBusy)
            {
                SelectGreenDefaults();
                SetStatus("Применён профиль очистки «" + profileName + "» (выбор сохранён в settings.ini).", 0);
            }
            else
            {
                SetStatus("Выбран профиль очистки «" + profileName + "» (сохранён в settings.ini).", 0);
            }
        }

        private void OnTempProtectionSliderChanged(object sender, EventArgs e)
        {
            int[] map = new int[] { 12, 24, 48, 168 };
            int idx = _sliderTempProtection.SelectedIndex;
            int hours = (idx >= 0 && idx < map.Length) ? map[idx] : 24;
            _tempProtectionHours = hours;
            if (!_loadingSettings)
            {
                if (_appSettings == null) _appSettings = new AppSettings();
                _appSettings.CleanupProfile = _currentCleanupProfile;
                _appSettings.TempMinAgeHours = hours;
                _appSettings.Save();
            }
            string label = FormatTempHoursLabel(hours);

            if (_scanResult == null || _scanResult.CleanupItems == null)
            {
                UpdateCleanupSelectionSummary();
                SetStatus("Порог защиты свежих файлов Temp установлен: " + label + ".", 0);
                return;
            }

            List<CleanupItem> targets = new List<CleanupItem>();
            for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
            {
                CleanupItem ci = _scanResult.CleanupItems[i];
                if (string.Equals(ci.Id, "green_temp", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(ci.Id, "green_ps_scratch", StringComparison.OrdinalIgnoreCase))
                {
                    ApplyTempHoursToItem(ci, hours, label);
                    targets.Add(ci);
                }
            }

            if (targets.Count == 0 || _isBusy)
            {
                RebuildCleanupList();
                SetStatus("Защита свежих файлов Temp: " + label + ".", 0);
                return;
            }

            ScanResult activeScan = _scanResult;
            int expectedHours = hours;
            SetStatus("Пересчёт оценки Temp с порогом защиты " + label + "...", 40);

            Task.Run(delegate
            {
                for (int i = 0; i < targets.Count; i++)
                {
                    FastScanner.EstimateSingleItem(targets[i], activeScan.SystemInfo, activeScan.TopLargeFiles, CancellationToken.None);
                }

                SafeUiInvoke(delegate
                {
                    if (_scanResult == activeScan && _tempProtectionHours == expectedHours)
                    {
                        RebuildCleanupList();
                        SetStatus("Защита Temp обновлена (" + label + "): оценка пересчитана.", 100);
                    }
                });
            });
        }

        private void UpdateCleanupSelectionSummary()
        {
            if (_scanResult == null || _scanResult.CleanupItems == null)
            {
                _cleanTelemetry.SetIdleSummary(
                    "Диск " + GetSelectedDriveRoot() + " ещё не просканирован. Нажмите «Быстрый аудит».",
                    0,
                    0,
                    _tempProtectionHours,
                    false,
                    false);
                return;
            }

            int totalCount = 0;
            int greenCount = 0;
            int yellowCount = 0;
            int winapp2Count = 0;
            long totalBytes = 0;
            long totalFiles = 0;

            HashSet<string> visibleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < _lvCleanup.Items.Count; i++)
            {
                CleanupItem ci = _lvCleanup.Items[i].Tag as CleanupItem;
                if (ci != null && !string.IsNullOrEmpty(ci.Id)) visibleIds.Add(ci.Id);
            }

            int hiddenChecked = 0;
            for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
            {
                CleanupItem item = _scanResult.CleanupItems[i];
                if (!item.IsChecked || item.InspectOnly) continue;
                totalCount++;
                totalBytes += item.EstimatedBytes;
                totalFiles += item.EstimatedFiles;
                if (item.Source == CleanupSource.Winapp2) winapp2Count++;
                else if (item.Zone == RiskZone.Green) greenCount++;
                else yellowCount++;

                if (!string.IsNullOrEmpty(item.Id) && !visibleIds.Contains(item.Id))
                {
                    hiddenChecked++;
                }
            }

            string hiddenNote = hiddenChecked > 0 ? string.Format("  |  скрыто фильтром: {0}", hiddenChecked) : "";
            string winappNote = winapp2Count > 0 ? string.Format(", Winapp2: {0}", winapp2Count) : "";

            string summaryText = string.Format(
                "Диск {0}  ·  Выбрано: {1} кат.  (Безопасных: {2}, Внимание: {3}{4}){5}",
                _scanResult.DriveRoot,
                totalCount,
                greenCount,
                yellowCount,
                winappNote,
                hiddenNote);

            bool hasCaution = (yellowCount > 0 || winapp2Count > 0);
            _cleanTelemetry.SetIdleSummary(summaryText, totalBytes, totalFiles, _tempProtectionHours, hasCaution, true);
        }

        private void OnCleanupItemCheckChanging(object sender, DarkItemCheckEventArgs e)
        {
            if (_updatingChecks) return;
            if (_isBusy)
            {
                e.Cancel = true;
                return;
            }

            CleanupItem item = e.Item.Tag as CleanupItem;
            if (item == null)
            {
                e.Cancel = true;
                return;
            }

            if (item.InspectOnly && e.NewChecked)
            {
                e.Cancel = true;
                _txtCleanupDetails.Text = "Пункт «" + item.Name + "» работает ТОЛЬКО в режиме обзора.\r\n" +
                                          "Автоудаление отключено для сохранности данных. Нажмите «Файлы категории» или «Открыть папку».";
                return;
            }
        }

        private void OnCleanupItemCheckedChanged(object sender, DarkItemCheckEventArgs e)
        {
            if (_updatingChecks) return;
            CleanupItem item = e.Item.Tag as CleanupItem;
            if (item == null) return;

            item.IsChecked = e.NewChecked;

            // Mutually exclusive VSS / Hibernation options
            string exclusivePartnerId = null;
            if (e.NewChecked)
            {
                if (item.Id == "yellow_vss_resize") exclusivePartnerId = "yellow_vss_delete";
                else if (item.Id == "yellow_vss_delete") exclusivePartnerId = "yellow_vss_resize";
                else if (item.Id == "yellow_hiber_reduced") exclusivePartnerId = "yellow_hiber_off";
                else if (item.Id == "yellow_hiber_off") exclusivePartnerId = "yellow_hiber_reduced";
            }

            if (!string.IsNullOrEmpty(exclusivePartnerId) && _scanResult != null && _scanResult.CleanupItems != null)
            {
                _updatingChecks = true;
                try
                {
                    for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                    {
                        if (_scanResult.CleanupItems[i].Id == exclusivePartnerId)
                        {
                            _scanResult.CleanupItems[i].IsChecked = false;
                        }
                    }
                    for (int i = 0; i < _lvCleanup.Items.Count; i++)
                    {
                        CleanupItem other = _lvCleanup.Items[i].Tag as CleanupItem;
                        if (other != null && other.Id == exclusivePartnerId)
                        {
                            _lvCleanup.SetItemChecked(_lvCleanup.Items[i], false, true);
                        }
                    }
                }
                finally
                {
                    _updatingChecks = false;
                }
            }

            UpdateCleanupSelectionSummary();
        }

        private void OnCleanupSelectionChanged(object sender, EventArgs e)
        {
            if (_lvCleanup.SelectedItems.Count == 0) return;
            CleanupItem item = _lvCleanup.SelectedItems[0].Tag as CleanupItem;
            if (item == null) return;

            StringBuilder sb = new StringBuilder();
            sb.AppendLine(item.Name);
            string zoneLabel = item.InspectOnly
                ? "Только обзор (автоудаление отключено)"
                : (item.Source == CleanupSource.Winapp2
                    ? "Winapp2.ini (внешняя база GitHub, ручной выбор)"
                    : (item.Zone == RiskZone.Green ? "Зелёная (безопасные кэши)" : "Жёлтая (требует подтверждения)"));
            sb.AppendLine("Зона: " + zoneLabel);
            if (!string.IsNullOrEmpty(item.SubCategory))
            {
                sb.AppendLine("Раздел: " + item.SubCategory);
            }
            sb.AppendLine("Описание: " + item.Description);
            if (!string.IsNullOrEmpty(item.Warning))
            {
                sb.AppendLine("ВНИМАНИЕ: " + item.Warning);
            }

            if (item.TargetSummaries != null && item.TargetSummaries.Count > 0)
            {
                sb.AppendLine(string.Format("\r\nНайденные папки / цели ({0}):", item.TargetSummaries.Count));
                for (int i = 0; i < item.TargetSummaries.Count; i++)
                {
                    TargetSummary ts = item.TargetSummaries[i];
                    sb.AppendLine(string.Format("  - {0} — {1} ({2:N0} файлов)", ts.Path, FormatHelper.FormatBytes(ts.SizeBytes), ts.FileCount));
                }
            }
            else if (!string.IsNullOrEmpty(item.PrimaryOpenPath))
            {
                sb.AppendLine("Папка для просмотра: " + item.PrimaryOpenPath);
            }

            if (item.TopFiles != null && item.TopFiles.Count > 0)
            {
                sb.AppendLine(string.Format("\r\nТоп тяжёлых файлов категории ({0}):", item.TopFiles.Count));
                for (int i = 0; i < Math.Min(15, item.TopFiles.Count); i++)
                {
                    LargeFileEntry lf = item.TopFiles[i];
                    sb.AppendLine(string.Format("  * {0}  [{1}]", lf.Path, FormatHelper.FormatBytes(lf.SizeBytes)));
                }
            }

            _txtCleanupDetails.Text = sb.ToString();
            _txtCleanupDetails.SelectTop();
        }

        private void OnUpdateWinapp2Click(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            string driveRoot = GetSelectedDriveRoot();
            bool hasScan = _scanResult != null && string.Equals(_scanResult.DriveRoot, driveRoot, StringComparison.OrdinalIgnoreCase);

            SetStatus("Загрузка свежей базы Winapp2.ini с GitHub (HTTPS)...", 20);

            Task.Run(delegate
            {
                string statusMsg;
                bool ok = Winapp2Parser.UpdateFromGitHub(out statusMsg, ct);

                List<CleanupItem> refreshedWinapp2 = null;
                if (ok && hasScan && !ct.IsCancellationRequested)
                {
                    SetStatus("Применение обновлённой базы Winapp2.ini для диска " + driveRoot + "...", 65);
                    List<CleanupItem> freshCatalog = CleanupCatalog.BuildCatalog(driveRoot, true, _currentCleanupProfile);
                    refreshedWinapp2 = new List<CleanupItem>();
                    for (int i = 0; i < freshCatalog.Count; i++)
                    {
                        if (freshCatalog[i].Source == CleanupSource.Winapp2)
                        {
                            FastScanner.EstimateSingleItem(freshCatalog[i], _scanResult.SystemInfo, _scanResult.TopLargeFiles, ct);
                            refreshedWinapp2.Add(freshCatalog[i]);
                        }
                    }
                }

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);

                    if (ok && refreshedWinapp2 != null && _scanResult != null && _scanResult.CleanupItems != null)
                    {
                        List<CleanupItem> keptBuiltIn = new List<CleanupItem>();
                        for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                        {
                            if (_scanResult.CleanupItems[i].Source != CleanupSource.Winapp2)
                            {
                                keptBuiltIn.Add(_scanResult.CleanupItems[i]);
                            }
                        }
                        keptBuiltIn.AddRange(refreshedWinapp2);
                        _scanResult.CleanupItems = keptBuiltIn;
                        RebuildCleanupList();
                        statusMsg += string.Format(" Обнаружено правил для {0}: {1}.", driveRoot, refreshedWinapp2.Count);
                    }

                    RefreshWinapp2StatusLabel();
                    SetStatus(statusMsg, ok ? 100 : 0);
                    DarkMessageBox.Show(
                        this,
                        statusMsg,
                        "Обновление Winapp2.ini",
                        MessageBoxButtons.OK,
                        ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                });
            });
        }

        private void SelectGreenDefaults()
        {
            if (_isBusy || _scanResult == null || _scanResult.CleanupItems == null) return;
            _updatingChecks = true;
            try
            {
                CleanupCatalog.ApplyProfile(_scanResult.CleanupItems, _currentCleanupProfile);
                for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                {
                    CleanupItem item = _scanResult.CleanupItems[i];
                    bool hasData = item.EstimatedBytes > 0 || item.EstimatedFiles > 0;
                    if (!hasData)
                    {
                        item.IsChecked = false;
                    }
                }
                for (int i = 0; i < _lvCleanup.Items.Count; i++)
                {
                    CleanupItem item = _lvCleanup.Items[i].Tag as CleanupItem;
                    if (item != null)
                    {
                        _lvCleanup.SetItemChecked(_lvCleanup.Items[i], item.IsChecked, true);
                    }
                }
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateCleanupSelectionSummary();
        }

        private void SetAllChecked(bool check)
        {
            if (_isBusy || _scanResult == null || _scanResult.CleanupItems == null) return;
            _updatingChecks = true;
            try
            {
                for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                {
                    CleanupItem item = _scanResult.CleanupItems[i];
                    if (!item.InspectOnly)
                    {
                        item.IsChecked = check && !IsEmptyCleanupItem(item);
                    }
                }
                for (int i = 0; i < _lvCleanup.Items.Count; i++)
                {
                    CleanupItem item = _lvCleanup.Items[i].Tag as CleanupItem;
                    if (item != null && !item.InspectOnly)
                    {
                        _lvCleanup.SetItemChecked(_lvCleanup.Items[i], item.IsChecked, true);
                    }
                }
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateCleanupSelectionSummary();
        }

        private List<CleanupItem> GetCheckedCleanupItems()
        {
            List<CleanupItem> selected = new List<CleanupItem>();
            if (_scanResult == null || _scanResult.CleanupItems == null) return selected;

            for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
            {
                CleanupItem item = _scanResult.CleanupItems[i];
                if (item.IsChecked && !item.InspectOnly)
                {
                    selected.Add(item);
                }
            }
            return selected;
        }

        private void OnShowCategoryFilesClick(object sender, EventArgs e)
        {
            if (_lvCleanup.SelectedItems.Count == 0)
            {
                DarkMessageBox.Show(this, "Выберите категорию в списке очистки.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            CleanupItem item = _lvCleanup.SelectedItems[0].Tag as CleanupItem;
            if (item == null) return;
            ShowCategoryFilesDialog(item);
        }

        private void ShowCategoryFilesDialog(CleanupItem item)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Содержимое категории — " + item.Name;
                dlg.Size = new Size(940, 630);
                dlg.MinimumSize = new Size(740, 480);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel header = new Panel();
                header.Dock = DockStyle.Top;
                header.Height = 58;
                header.BackColor = Theme.BgSurface;
                header.Padding = new Padding(14, 10, 14, 8);
                Color hStripe = item.InspectOnly
                    ? Theme.InspectAccent
                    : (item.Source == CleanupSource.Winapp2 ? Theme.InfoAccent : (item.Zone == RiskZone.Green ? Theme.AccentBright : Theme.WarnAccent));
                header.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null)
                    {
                        e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                        Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, hStripe, 3);
                    }
                };

                Label lblTitle = new Label();
                lblTitle.Dock = DockStyle.Top;
                lblTitle.Height = 22;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = Theme.TextPrimary;
                lblTitle.AutoEllipsis = true;
                lblTitle.Text = item.Name;

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextSecondary;
                lblSub.Text = string.Format(
                    "Оценка: {0} ({1:N0} файлов)  |  Источник: {2}  |  Зона: {3}",
                    FormatHelper.FormatBytes(item.EstimatedBytes),
                    item.EstimatedFiles,
                    item.Source == CleanupSource.Winapp2 ? "Winapp2.ini" : "Встроенная",
                    item.InspectOnly ? "Только обзор" : (item.Zone == RiskZone.Green ? "Зелёная" : "Жёлтая"));

                header.Controls.Add(lblSub);
                header.Controls.Add(lblTitle);

                SplitContainer split = new SplitContainer();
                split.Dock = DockStyle.Fill;
                split.Orientation = Orientation.Horizontal;
                split.SplitterDistance = 210;
                split.Padding = new Padding(12);
                Theme.StyleSplitContainer(split);

                DarkSectionPanel secTargets = new DarkSectionPanel(
                    string.Format("Найденные папки / цели ({0})", item.TargetSummaries.Count),
                    "Двойной клик открывает в Проводнике");
                secTargets.Dock = DockStyle.Fill;

                DarkListView lvTargets = new DarkListView();
                lvTargets.Columns.Add("Путь", 540);
                lvTargets.Columns.Add("Размер", 115, HorizontalAlignment.Right);
                lvTargets.Columns.Add("Файлов", 88, HorizontalAlignment.Right);
                lvTargets.Columns.Add("Защищено (свеж./Red)", 132, HorizontalAlignment.Right);
                lvTargets.FillColumnIndex = 0;

                for (int i = 0; i < item.TargetSummaries.Count; i++)
                {
                    TargetSummary ts = item.TargetSummaries[i];
                    ListViewItem lvi = new ListViewItem(ts.Path);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(ts.SizeBytes));
                    lvi.SubItems.Add(ts.FileCount.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")));
                    lvi.SubItems.Add(string.Format("{0} / {1}", ts.SkippedRecent, ts.SkippedRedZone));
                    lvTargets.Items.Add(lvi);
                }
                lvTargets.DoubleClick += delegate
                {
                    if (lvTargets.SelectedItems.Count > 0)
                    {
                        string cleanPath = StripTargetDisplaySuffix(lvTargets.SelectedItems[0].Text);
                        OpenPathInExplorer(cleanPath, File.Exists(cleanPath));
                    }
                };
                secTargets.ContentPanel.Controls.Add(lvTargets);

                DarkSectionPanel secFiles = new DarkSectionPanel(
                    string.Format("Топ-{0} самых тяжёлых файлов категории", item.TopFiles.Count),
                    "Двойной клик выделяет файл в Проводнике");
                secFiles.Dock = DockStyle.Fill;

                DarkListView lvFiles = new DarkListView();
                lvFiles.Columns.Add("#", 40, HorizontalAlignment.Right);
                lvFiles.Columns.Add("Путь к файлу", 580);
                lvFiles.Columns.Add("Размер", 115, HorizontalAlignment.Right);
                lvFiles.Columns.Add("Изменён", 130);
                lvFiles.FillColumnIndex = 1;

                for (int i = 0; i < item.TopFiles.Count; i++)
                {
                    LargeFileEntry lf = item.TopFiles[i];
                    ListViewItem lvi = new ListViewItem((i + 1).ToString(CultureInfo.InvariantCulture));
                    lvi.SubItems.Add(lf.Path);
                    lvi.SubItems.Add(FormatHelper.FormatBytes(lf.SizeBytes));
                    lvi.SubItems.Add(lf.LastWriteTime == DateTime.MinValue ? "" : lf.LastWriteTime.ToString("dd.MM.yyyy HH:mm"));
                    lvFiles.Items.Add(lvi);
                }
                lvFiles.DoubleClick += delegate
                {
                    if (lvFiles.SelectedItems.Count > 0)
                    {
                        OpenPathInExplorer(lvFiles.SelectedItems[0].SubItems[1].Text, true);
                    }
                };
                secFiles.ContentPanel.Controls.Add(lvFiles);

                split.Panel1.Controls.Add(secTargets);
                split.Panel2.Controls.Add(secFiles);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 48;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 8, 12, 8);
                footer.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null) e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                };

                if (string.Equals(item.Id, "yellow_vdisks", StringComparison.OrdinalIgnoreCase))
                {
                    DarkButton btnCopyVhdx = new DarkButton("Копировать команду сжатия VHDX", ButtonVariant.Secondary, 248, 30);
                    btnCopyVhdx.Dock = DockStyle.Left;
                    btnCopyVhdx.Click += delegate
                    {
                        string vhdxPath = "<путь_к_ext4.vhdx>";
                        if (lvFiles.SelectedItems.Count > 0)
                        {
                            vhdxPath = lvFiles.SelectedItems[0].SubItems[1].Text;
                        }
                        else if (item.TopFiles != null && item.TopFiles.Count > 0)
                        {
                            vhdxPath = item.TopFiles[0].Path;
                        }
                        string cmd = "wsl --shutdown\r\n" +
                                     "# Вариант 1 (Windows 10/11 Home и Pro, через diskpart от Администратора):\r\n" +
                                     "diskpart\r\n" +
                                     "select vdisk file=\"" + vhdxPath + "\"\r\n" +
                                     "attach vdisk readonly\r\n" +
                                     "compact vdisk\r\n" +
                                     "detach vdisk\r\n" +
                                     "exit\r\n" +
                                     "# Вариант 2 (WSL2 с поддержкой sparse):\r\n" +
                                     "# wsl --manage <ИмяДистрибутива> --set-sparse true";
                        try
                        {
                            Clipboard.SetText(cmd);
                            DarkMessageBox.Show(dlg, "Команда сжатия VHDX скопирована в буфер обмена.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        }
                        catch
                        {
                        }
                    };
                    footer.Controls.Add(btnCopyVhdx);
                }

                DarkButton btnClose = new DarkButton("Закрыть", ButtonVariant.Secondary, 110, 30);
                btnClose.Dock = DockStyle.Right;
                btnClose.DialogResult = DialogResult.OK;
                footer.Controls.Add(btnClose);

                dlg.AcceptButton = btnClose;
                dlg.CancelButton = btnClose;
                dlg.Controls.Add(split);
                dlg.Controls.Add(header);
                dlg.Controls.Add(footer);
                dlg.ShowDialog(this);
            }
        }

        private bool ShowCleanupConfirmDialog(string driveRoot, List<CleanupItem> selected, out bool createRestorePoint)
        {
            createRestorePoint = false;
            long totalEstBytes = 0;
            long totalEstFiles = 0;
            bool hasCaution = false;

            for (int i = 0; i < selected.Count; i++)
            {
                totalEstBytes += selected[i].EstimatedBytes;
                totalEstFiles += selected[i].EstimatedFiles;
                if (selected[i].Zone == RiskZone.Yellow || selected[i].Source == CleanupSource.Winapp2 || selected[i].Id == "green_recycle")
                {
                    hasCaution = true;
                }
            }

            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Подтверждение удаления — Диск " + driveRoot;
                dlg.Size = new Size(900, 620);
                dlg.MinimumSize = new Size(720, 480);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 76;
                banner.Padding = new Padding(16, 10, 14, 8);
                banner.BackColor = hasCaution ? Theme.WarnSoftBg : Theme.AccentSoftBg;
                Color stripe = hasCaution ? Theme.WarnAccent : Theme.AccentBright;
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
                lblTitle.ForeColor = hasCaution ? Theme.WarnText : Theme.AccentSoftText;
                lblTitle.Text = string.Format("Целевой диск: {0}  |  Выбрано категорий: {1}  |  Оценка: {2} ({3:N0} файлов)",
                    driveRoot, selected.Count, FormatHelper.FormatBytes(totalEstBytes), totalEstFiles);

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextPrimary;
                lblSub.Text = hasCaution
                    ? "ВНИМАНИЕ: выбраны пункты Жёлтой зоны, Winapp2.ini или Корзина. Внимательно проверьте перечень папок и примеров файлов ниже."
                    : "Проверьте перечень категорий Зелёной зоны, конкретные папки и примеры файлов ниже. Личные файлы, проекты и пароли защищены Red-Zone.";

                banner.Controls.Add(lblSub);
                banner.Controls.Add(lblTitle);

                Panel planHost = new Panel();
                planHost.Dock = DockStyle.Fill;
                planHost.Padding = new Padding(12);
                planHost.BackColor = Theme.BgBase;

                DarkTextBox txtPlan = new DarkTextBox();
                txtPlan.Dock = DockStyle.Fill;
                txtPlan.Multiline = true;
                txtPlan.ReadOnly = true;
                txtPlan.ScrollBars = ScrollBars.Both;
                txtPlan.WordWrap = false;
                txtPlan.TextBoxFont = Theme.FontMono;

                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < selected.Count; i++)
                {
                    CleanupItem item = selected[i];
                    string tag = item.Source == CleanupSource.Winapp2
                        ? "WINAPP2"
                        : (item.Zone == RiskZone.Green ? "БЕЗОПАСНО" : "ВНИМАНИЕ");
                    sb.AppendLine(string.Format("{0}. [{1}] {2}", i + 1, tag, item.Name));
                    sb.AppendLine(string.Format("   Оценка: {0} ({1:N0} файлов)", FormatHelper.FormatBytes(item.EstimatedBytes), item.EstimatedFiles));
                    if (!string.IsNullOrEmpty(item.Warning))
                    {
                        sb.AppendLine("   ! " + item.Warning);
                    }
                    if (item.TargetSummaries != null && item.TargetSummaries.Count > 0)
                    {
                        sb.AppendLine("   Папки / цели к очистке:");
                        for (int t = 0; t < Math.Min(10, item.TargetSummaries.Count); t++)
                        {
                            TargetSummary ts = item.TargetSummaries[t];
                            sb.AppendLine(string.Format("     - {0} ({1}, {2:N0} ф.)", ts.Path, FormatHelper.FormatBytes(ts.SizeBytes), ts.FileCount));
                        }
                        if (item.TargetSummaries.Count > 10)
                        {
                            sb.AppendLine(string.Format("     ... и ещё {0} папок", item.TargetSummaries.Count - 10));
                        }
                    }
                    if (item.TopFiles != null && item.TopFiles.Count > 0)
                    {
                        sb.AppendLine("   Примеры самых тяжёлых файлов:");
                        for (int f = 0; f < Math.Min(5, item.TopFiles.Count); f++)
                        {
                            sb.AppendLine(string.Format("     * {0} ({1})", item.TopFiles[f].Path, FormatHelper.FormatBytes(item.TopFiles[f].SizeBytes)));
                        }
                    }
                    sb.AppendLine();
                }
                txtPlan.Text = sb.ToString();
                txtPlan.SelectTop();
                planHost.Controls.Add(txtPlan);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 96;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 8, 12, 10);
                footer.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null) e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                };

                bool isAdmin = FormatHelper.IsAdministrator();
                Panel optsRow = new Panel();
                optsRow.Dock = DockStyle.Top;
                optsRow.Height = 32;
                optsRow.BackColor = Theme.BgSurface;

                DarkToggleSwitch chkRestorePoint = new DarkToggleSwitch("Создать точку восстановления Windows", 286);
                chkRestorePoint.Location = new Point(0, 2);
                chkRestorePoint.Checked = isAdmin;
                chkRestorePoint.Enabled = isAdmin;
                optsRow.Controls.Add(chkRestorePoint);

                if (!isAdmin)
                {
                    Label lblAdminHint = new Label();
                    lblAdminHint.AutoSize = true;
                    lblAdminHint.Font = Theme.FontSmall;
                    lblAdminHint.ForeColor = Theme.TextMuted;
                    lblAdminHint.Text = "(требуются права администратора)";
                    lblAdminHint.Location = new Point(292, 7);
                    optsRow.Controls.Add(lblAdminHint);
                }

                Panel actionRow = new Panel();
                actionRow.Dock = DockStyle.Fill;
                actionRow.Padding = new Padding(0, 6, 0, 0);
                actionRow.BackColor = Theme.BgSurface;

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 112, 40);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel spacer = new Panel();
                spacer.Dock = DockStyle.Right;
                spacer.Width = 12;

                DarkSlideToConfirm slideConfirm = new DarkSlideToConfirm(
                    "Потяните вправо, чтобы очистить " + FormatHelper.FormatBytes(totalEstBytes));
                slideConfirm.Dock = DockStyle.Fill;
                slideConfirm.Confirmed += delegate
                {
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                actionRow.Controls.Add(slideConfirm);
                actionRow.Controls.Add(spacer);
                actionRow.Controls.Add(btnCancel);

                footer.Controls.Add(actionRow);
                footer.Controls.Add(optsRow);

                // Never bind AcceptButton to destructive delete (prevents accidental Enter)
                dlg.AcceptButton = null;
                dlg.CancelButton = btnCancel;
                dlg.Controls.Add(planHost);
                dlg.Controls.Add(banner);
                dlg.Controls.Add(footer);

                bool confirmed = dlg.ShowDialog(this) == DialogResult.OK;
                createRestorePoint = confirmed && isAdmin && chkRestorePoint.Checked;
                return confirmed;
            }
        }

        private void RunCleanupAsync(bool dryRun)
        {
            if (_isBusy) return;
            if (_scanResult == null || !string.Equals(_scanResult.DriveRoot, GetSelectedDriveRoot(), StringComparison.OrdinalIgnoreCase))
            {
                DarkMessageBox.Show(this, "Сначала выполните «Быстрый аудит» для выбранного диска.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            List<CleanupItem> selected = GetCheckedCleanupItems();
            if (selected.Count == 0)
            {
                DarkMessageBox.Show(this, "Не выбрано ни одной категории для " + (dryRun ? "предпросмотра." : "очистки."), "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            string driveRoot = _scanResult.DriveRoot;
            bool createRestorePoint = false;
            if (!dryRun)
            {
                if (!ShowCleanupConfirmDialog(driveRoot, selected, out createRestorePoint))
                {
                    return;
                }
            }

            long totalSelectedEstBytes = 0;
            for (int i = 0; i < selected.Count; i++)
            {
                if (selected[i].EstimatedBytes > 0) totalSelectedEstBytes += selected[i].EstimatedBytes;
            }

            DriveUsageInfo baselineInit = _initialDriveUsage ?? NativeWin32.GetDriveUsage(driveRoot);
            DriveUsageInfo baselineCur = _currentDriveUsage ?? baselineInit;
            long totalDriveBytes = baselineInit != null ? baselineInit.TotalBytes : 0L;
            double initUsedPct = baselineInit != null ? baselineInit.UsedPercent : 0.0;
            long alreadyGained = (baselineInit != null && baselineCur != null && baselineCur.FreeBytes > baselineInit.FreeBytes)
                ? (baselineCur.FreeBytes - baselineInit.FreeBytes)
                : 0L;

            _isCleaningActive = !dryRun;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            _cleanTelemetry.StartRun(dryRun, totalSelectedEstBytes);

            Task.Run(delegate
            {
                CleanSummary summary = null;
                string restorePointLog = "";
                try
                {
                    if (!dryRun && createRestorePoint && !ct.IsCancellationRequested)
                    {
                        SetStatus("Создание точки восстановления Windows...", 2);
                        string rpMsg;
                        bool rpOk = SystemInspectors.TryCreateRestorePoint("DiskTriage Cleanup", ct, out rpMsg);
                        restorePointLog = rpOk
                            ? ("[OK] " + rpMsg)
                            : ("[!] Предупреждение (точка восстановления): " + rpMsg);
                    }

                    if (!ct.IsCancellationRequested)
                    {
                        summary = SafeDeleter.Execute(
                            driveRoot,
                            selected,
                            dryRun,
                            ct,
                            delegate(string msg, int pct)
                            {
                                SetStatus(msg, pct);
                            },
                            delegate(CleanLiveProgress lp)
                            {
                                SafeUiInvoke(delegate
                                {
                                    _cleanTelemetry.UpdateLive(lp);
                                    if (totalDriveBytes > 0 && lp != null)
                                    {
                                        long totalLiveReclaimed = alreadyGained + Math.Max(0L, lp.ProcessedBytes);
                                        double freedPct = (double)totalLiveReclaimed * 100.0 / (double)totalDriveBytes;
                                        double liveUsedPct = Math.Max(0.0, initUsedPct - freedPct);
                                        _diskBar.SetUsage(liveUsedPct, freedPct);
                                    }
                                });
                            });
                    }

                    if (!dryRun && summary != null && _scanResult != null)
                    {
                        bool touchedSys = false;
                        for (int i = 0; i < selected.Count; i++)
                        {
                            CleanupActionType at = selected[i].ActionType;
                            if (at == CleanupActionType.EmptyRecycleBin ||
                                at == CleanupActionType.VssResize10Percent ||
                                at == CleanupActionType.VssDeleteAll ||
                                at == CleanupActionType.HibernationReduced ||
                                at == CleanupActionType.HibernationOff)
                            {
                                touchedSys = true;
                                break;
                            }
                        }

                        if (touchedSys)
                        {
                            long prevWinSxS = _scanResult.SystemInfo != null ? _scanResult.SystemInfo.WinSxSBytes : 0;
                            long prevWinOld = _scanResult.SystemInfo != null ? _scanResult.SystemInfo.WindowsOldBytes : 0;
                            _scanResult.SystemInfo = SystemInspectors.Inspect(driveRoot, CancellationToken.None, null);
                            _scanResult.SystemInfo.WinSxSBytes = prevWinSxS;
                            _scanResult.SystemInfo.WindowsOldBytes = prevWinOld;
                        }

                        for (int i = 0; i < selected.Count; i++)
                        {
                            selected[i].IsChecked = false;
                            FastScanner.EstimateSingleItem(selected[i], _scanResult.SystemInfo, _scanResult.TopLargeFiles, CancellationToken.None);
                        }

                        if (touchedSys && _scanResult.CleanupItems != null)
                        {
                            for (int i = 0; i < _scanResult.CleanupItems.Count; i++)
                            {
                                CleanupItem ci = _scanResult.CleanupItems[i];
                                if (selected.Contains(ci)) continue;
                                CleanupActionType at = ci.ActionType;
                                if (at == CleanupActionType.EmptyRecycleBin ||
                                    at == CleanupActionType.VssResize10Percent ||
                                    at == CleanupActionType.VssDeleteAll ||
                                    at == CleanupActionType.HibernationReduced ||
                                    at == CleanupActionType.HibernationOff)
                                {
                                    FastScanner.EstimateSingleItem(ci, _scanResult.SystemInfo, _scanResult.TopLargeFiles, CancellationToken.None);
                                }
                            }
                        }
                    }
                }
                finally
                {
                    _isCleaningActive = false;
                }

                bool wasCancelled = ct.IsCancellationRequested;
                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    if (summary == null)
                    {
                        if (!string.IsNullOrEmpty(restorePointLog))
                        {
                            _txtCleanupDetails.Text = restorePointLog + "\r\nОперация отменена пользователем.";
                            _txtCleanupDetails.SelectTop();
                        }
                        _cleanTelemetry.FinishRun(dryRun, 0, 0, 0, 0, wasCancelled);
                        SetStatus("Операция отменена пользователем.", 0);
                        return;
                    }

                    if (dryRun)
                    {
                        _lastDryRunSummary = summary;
                    }
                    else
                    {
                        MergeRealCleanSummary(summary);
                        if (_scanResult != null)
                        {
                            PopulateDiskUsageUi(_scanResult);
                            RebuildCleanupList();
                        }
                    }

                    long protectedTotal = summary.TotalSkippedRecent + summary.TotalBlockedRedZone + summary.TotalSkippedReparse;
                    _cleanTelemetry.FinishRun(
                        dryRun,
                        summary.TotalFreedBytes,
                        summary.TotalDeletedFiles,
                        protectedTotal,
                        summary.DurationSeconds,
                        wasCancelled);

                    RefreshDriveBar(driveRoot, false, dryRun ? summary.TotalFreedBytes : 0L);

                    StringBuilder log = new StringBuilder();
                    log.AppendLine(dryRun
                        ? "=== ПРЕДПРОСМОТР (DRY-RUN, НИЧЕГО НЕ УДАЛЕНО) ==="
                        : "=== РЕЗУЛЬТАТЫ ОЧИСТКИ ===");
                    log.AppendLine(string.Format("Диск: {0} | Объём: {1} | Файлов: {2} | Занятых пропущено: {3} | Свежих Temp (<{7}): {4} | Ссылок: {5} | Red-Zone: {6}",
                        driveRoot,
                        FormatHelper.FormatBytes(summary.TotalFreedBytes),
                        summary.TotalDeletedFiles,
                        summary.TotalSkippedLocked,
                        summary.TotalSkippedRecent,
                        summary.TotalSkippedReparse,
                        summary.TotalBlockedRedZone,
                        FormatTempHoursLabel(_tempProtectionHours)));
                    if (!string.IsNullOrEmpty(restorePointLog))
                    {
                        log.AppendLine(restorePointLog);
                    }
                    if (!dryRun && !string.IsNullOrEmpty(summary.JournalPath))
                    {
                        log.AppendLine(string.Format("Журнал удалённых файлов: {0} ({1} записей)", summary.JournalPath, summary.JournalEntryCount));
                    }
                    log.AppendLine();

                    for (int i = 0; i < summary.Items.Count; i++)
                    {
                        CleanItemResult r = summary.Items[i];
                        log.AppendLine(string.Format("[{0}] {1} — {2}", r.Success ? "OK" : "!", r.ItemName, r.Message));
                    }

                    _txtCleanupDetails.Text = log.ToString();
                    _txtCleanupDetails.SelectTop();
                    UpdateLockedFilesButton(dryRun ? null : _lastRealCleanSummary);
                    UpdateTotalFreedStatus();
                    UpdateReportPreviewText();
                    SetStatus(dryRun
                        ? "Dry-Run завершён: можно освободить " + FormatHelper.FormatBytes(summary.TotalFreedBytes)
                        : "Очистка завершена: освобождено " + FormatHelper.FormatBytes(summary.TotalFreedBytes), 100);
                });
            });
        }

        private void OnOpenSelectedCleanupFolderClick(object sender, EventArgs e)
        {
            if (_lvCleanup.SelectedItems.Count == 0) return;
            CleanupItem item = _lvCleanup.SelectedItems[0].Tag as CleanupItem;
            if (item == null) return;

            string path = item.PrimaryOpenPath;
            if (string.IsNullOrEmpty(path) && item.TargetSummaries != null && item.TargetSummaries.Count > 0)
            {
                path = StripTargetDisplaySuffix(item.TargetSummaries[0].Path);
            }
            if (string.IsNullOrEmpty(path) && item.Targets.Count > 0)
            {
                for (int i = 0; i < item.Targets.Count; i++)
                {
                    if (NativeWin32.ExistsSafe(item.Targets[i].Path))
                    {
                        path = item.Targets[i].Path;
                        break;
                    }
                }
            }

            if (string.IsNullOrEmpty(path))
            {
                DarkMessageBox.Show(this, "На диске не найдена существующая папка для этой категории.", "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            OpenPathInExplorer(path, File.Exists(path));
        }

        private void MergeRealCleanSummary(CleanSummary latest)
        {
            if (latest == null) return;
            if (_lastRealCleanSummary == null ||
                !string.Equals(_lastRealCleanSummary.DriveRoot, latest.DriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                _lastRealCleanSummary = latest;
                if (_initialDriveUsage != null && string.Equals(_initialDriveUsage.DriveRoot, latest.DriveRoot, StringComparison.OrdinalIgnoreCase))
                {
                    _lastRealCleanSummary.DriveBefore = _initialDriveUsage;
                }
                return;
            }

            _lastRealCleanSummary.ExecutedAt = latest.ExecutedAt;
            _lastRealCleanSummary.DurationSeconds += latest.DurationSeconds;
            _lastRealCleanSummary.TotalFreedBytes += latest.TotalFreedBytes;
            _lastRealCleanSummary.TotalDeletedFiles += latest.TotalDeletedFiles;
            _lastRealCleanSummary.TotalDeletedDirs += latest.TotalDeletedDirs;
            _lastRealCleanSummary.TotalSkippedLocked += latest.TotalSkippedLocked;
            _lastRealCleanSummary.TotalSkippedRecent += latest.TotalSkippedRecent;
            _lastRealCleanSummary.TotalBlockedRedZone += latest.TotalBlockedRedZone;
            _lastRealCleanSummary.TotalSkippedReparse += latest.TotalSkippedReparse;
            _lastRealCleanSummary.DriveAfter = latest.DriveAfter;
            if (!string.IsNullOrEmpty(latest.JournalPath))
            {
                _lastRealCleanSummary.JournalPath = latest.JournalPath;
                _lastRealCleanSummary.JournalEntryCount = latest.JournalEntryCount;
            }
            if (latest.LockedFilePaths != null && latest.LockedFilePaths.Count > 0)
            {
                HashSet<string> seenLocked = new HashSet<string>(_lastRealCleanSummary.LockedFilePaths, StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < latest.LockedFilePaths.Count && _lastRealCleanSummary.LockedFilePaths.Count < 200; i++)
                {
                    if (seenLocked.Add(latest.LockedFilePaths[i]))
                    {
                        _lastRealCleanSummary.LockedFilePaths.Add(latest.LockedFilePaths[i]);
                    }
                }
            }

            for (int i = 0; i < latest.Items.Count; i++)
            {
                CleanItemResult incoming = latest.Items[i];
                CleanItemResult existing = null;
                for (int j = 0; j < _lastRealCleanSummary.Items.Count; j++)
                {
                    if (string.Equals(_lastRealCleanSummary.Items[j].ItemId, incoming.ItemId, StringComparison.OrdinalIgnoreCase))
                    {
                        existing = _lastRealCleanSummary.Items[j];
                        break;
                    }
                }
                if (existing != null)
                {
                    existing.FreedBytes += incoming.FreedBytes;
                    existing.DeletedFiles += incoming.DeletedFiles;
                    existing.DeletedDirs += incoming.DeletedDirs;
                    existing.SkippedLocked += incoming.SkippedLocked;
                    existing.SkippedRecent += incoming.SkippedRecent;
                    existing.BlockedRedZone += incoming.BlockedRedZone;
                    existing.SkippedReparse += incoming.SkippedReparse;
                    existing.Success = existing.Success && incoming.Success;
                    existing.Message = string.Format("Освобождено всего {0} ({1} файлов)",
                        FormatHelper.FormatBytes(existing.FreedBytes), existing.DeletedFiles);
                }
                else
                {
                    _lastRealCleanSummary.Items.Add(incoming);
                }
            }
        }

        private void UpdateLockedFilesButton(CleanSummary summary)
        {
            if (_btnLockedFiles == null) return;
            int count = (summary != null && summary.LockedFilePaths != null) ? summary.LockedFilePaths.Count : 0;
            _btnLockedFiles.Visible = count > 0;
            _btnLockedFiles.Text = string.Format("Заблокированные ({0})…", count);
        }

        private void OnOpenLockedFilesDialogClick(object sender, EventArgs e)
        {
            List<string> paths = (_lastRealCleanSummary != null && _lastRealCleanSummary.LockedFilePaths != null)
                ? _lastRealCleanSummary.LockedFilePaths
                : new List<string>();
            using (FileUnlockerDialog dlg = new FileUnlockerDialog(paths))
            {
                dlg.ShowDialog(this);
                if (dlg.Changed)
                {
                    RefreshDriveBar(GetSelectedDriveRoot(), false, 0L);
                    RefreshQuarantineButtonCount();
                }
            }
        }
    }
}
