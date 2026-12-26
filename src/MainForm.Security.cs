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
        // TAB 4: Безопасность
        // =========================================================================
        private void BuildTab4Security(Panel page)
        {
            // Row 1: Action Toolbar + Verdict pill
            Panel secBar = new Panel();
            secBar.Dock = DockStyle.Top;
            secBar.Height = 42;
            secBar.BackColor = Theme.BgSurface;
            secBar.Padding = new Padding(8, 6, 8, 6);
            secBar.Paint += DrawBoxBorderPaint;

            _btnExpressTriage = new DarkButton("Экспресс-триаж (~5 с)", ButtonVariant.Primary, 172, 28);
            _btnExpressTriage.Location = new Point(8, 6);
            _btnExpressTriage.Click += OnExpressTriageClick;

            _btnDefenderQuickScan = new DarkButton("Defender Quick Scan (1–3 мин)", ButtonVariant.Secondary, 234, 28);
            _btnDefenderQuickScan.Location = new Point(188, 6);
            _btnDefenderQuickScan.Click += OnDefenderQuickScanClick;

            _btnHollowsHunter = new DarkButton("hollows_hunter (tools\\)", ButtonVariant.Ghost, 212, 28);
            _btnHollowsHunter.Location = new Point(430, 6);
            _btnHollowsHunter.Click += OnHollowsHunterClick;

            _badgeSecurityVerdict = new DarkBadgeLabel();
            _badgeSecurityVerdict.SetBadge("ВЕРДИКТ: НЕ ПРОВЕРЯЛОСЬ", TagStyle.Neutral);
            _badgeSecurityVerdict.Height = 26;
            _badgeSecurityVerdict.Dock = DockStyle.Right;

            secBar.Controls.Add(_btnExpressTriage);
            secBar.Controls.Add(_btnDefenderQuickScan);
            secBar.Controls.Add(_btnHollowsHunter);
            secBar.Controls.Add(_badgeSecurityVerdict);

            Panel spS1 = new Panel();
            spS1.Dock = DockStyle.Top;
            spS1.Height = 8;
            spS1.BackColor = Theme.BgBase;

            // Row 2: 4 Compact Security Metric Cards
            TableLayoutPanel secCards = new TableLayoutPanel();
            secCards.Dock = DockStyle.Top;
            secCards.Height = 72;
            secCards.ColumnCount = 4;
            secCards.RowCount = 1;
            secCards.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            secCards.BackColor = Theme.BgBase;
            for (int i = 0; i < 4; i++)
            {
                secCards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            }

            _cardSecDefender = new DarkMetricCard("Microsoft Defender");
            _cardSecExclHosts = new DarkMetricCard("Исключения / Hosts");
            _cardSecStartupTasks = new DarkMetricCard("Автозагрузка / Задачи / Службы");
            _cardSecProcScans = new DarkMetricCard("Процессы / Сеть / Сканеры");
            _cardSecProcScans.Margin = new Padding(0);

            secCards.Controls.Add(_cardSecDefender, 0, 0);
            secCards.Controls.Add(_cardSecExclHosts, 1, 0);
            secCards.Controls.Add(_cardSecStartupTasks, 2, 0);
            secCards.Controls.Add(_cardSecProcScans, 3, 0);

            // Row 3: Remediation Toolbar
            Panel secRemBar = new Panel();
            secRemBar.Dock = DockStyle.Top;
            secRemBar.Height = 40;
            secRemBar.BackColor = Theme.BgBase;
            secRemBar.Padding = new Padding(0, 6, 0, 6);

            _btnSecSelectAlertWarn = new DarkButton("Выбрать ALERT/WARN", ButtonVariant.Secondary, 172, 28);
            _btnSecSelectAlertWarn.Dock = DockStyle.Left;
            _btnSecSelectAlertWarn.Enabled = false;
            _btnSecSelectAlertWarn.Click += OnSecSelectAlertWarnClick;

            Panel spSr1 = new Panel();
            spSr1.Dock = DockStyle.Left;
            spSr1.Width = 6;

            _btnSecUnselectAll = new DarkButton("Снять все", ButtonVariant.Ghost, 88, 28);
            _btnSecUnselectAll.Dock = DockStyle.Left;
            _btnSecUnselectAll.Enabled = false;
            _btnSecUnselectAll.Click += OnSecUnselectAllClick;

            Panel spSr2 = new Panel();
            spSr2.Dock = DockStyle.Left;
            spSr2.Width = 6;

            _btnSecOpenPath = new DarkButton("Открыть папку", ButtonVariant.Ghost, 116, 28);
            _btnSecOpenPath.Dock = DockStyle.Left;
            _btnSecOpenPath.Enabled = false;
            _btnSecOpenPath.Click += OnSecOpenPathClick;

            _btnSecRemediate = new DarkButton("Исправить выбранное", ButtonVariant.Caution, 178, 28);
            _btnSecRemediate.Dock = DockStyle.Right;
            _btnSecRemediate.Enabled = false;
            _btnSecRemediate.Click += OnSecRemediateClick;

            Panel spSr3 = new Panel();
            spSr3.Dock = DockStyle.Right;
            spSr3.Width = 6;

            _btnSecQuarantine = new DarkButton("Карантин (0)…", ButtonVariant.Secondary, 136, 28);
            _btnSecQuarantine.Dock = DockStyle.Right;
            _btnSecQuarantine.Click += OnSecQuarantineClick;

            Panel spSr4 = new Panel();
            spSr4.Dock = DockStyle.Right;
            spSr4.Width = 6;

            _btnSecUnlocker = new DarkButton("Разблокировать…", ButtonVariant.Ghost, 146, 28);
            _btnSecUnlocker.Dock = DockStyle.Right;
            _btnSecUnlocker.Click += OnSecUnlockerClick;

            _lblSecSelectedCount = new Label();
            _lblSecSelectedCount.Dock = DockStyle.Fill;
            _lblSecSelectedCount.Font = Theme.FontSmall;
            _lblSecSelectedCount.ForeColor = Theme.TextSecondary;
            _lblSecSelectedCount.TextAlign = ContentAlignment.MiddleLeft;
            _lblSecSelectedCount.Padding = new Padding(10, 0, 10, 0);
            _lblSecSelectedCount.AutoEllipsis = true;
            _lblSecSelectedCount.Text = "Отметьте находки для исправления (по умолчанию все сняты).";

            secRemBar.Controls.Add(_lblSecSelectedCount);
            secRemBar.Controls.Add(_btnSecUnlocker);
            secRemBar.Controls.Add(spSr4);
            secRemBar.Controls.Add(_btnSecQuarantine);
            secRemBar.Controls.Add(spSr3);
            secRemBar.Controls.Add(_btnSecRemediate);
            secRemBar.Controls.Add(_btnSecOpenPath);
            secRemBar.Controls.Add(spSr2);
            secRemBar.Controls.Add(_btnSecUnselectAll);
            secRemBar.Controls.Add(spSr1);
            secRemBar.Controls.Add(_btnSecSelectAlertWarn);

            // Row 3b: Trusted Findings & Defender Exclusions Backup Restore Bar
            Panel secTrustBar = new Panel();
            secTrustBar.Dock = DockStyle.Top;
            secTrustBar.Height = 36;
            secTrustBar.BackColor = Theme.BgBase;
            secTrustBar.Padding = new Padding(0, 4, 0, 4);

            _btnSecTrust = new DarkButton("Доверять выбранному", ButtonVariant.Secondary, 178, 28);
            _btnSecTrust.Dock = DockStyle.Left;
            _btnSecTrust.Enabled = false;
            _btnSecTrust.Click += OnSecTrustClick;

            Panel spSt1 = new Panel();
            spSt1.Dock = DockStyle.Left;
            spSt1.Width = 6;

            _btnSecUntrust = new DarkButton("Убрать из доверенных", ButtonVariant.Ghost, 180, 28);
            _btnSecUntrust.Dock = DockStyle.Left;
            _btnSecUntrust.Enabled = false;
            _btnSecUntrust.Click += OnSecUntrustClick;

            Panel spSt2 = new Panel();
            spSt2.Dock = DockStyle.Left;
            spSt2.Width = 6;

            _btnSecRestoreExcl = new DarkButton("Восстановить исключения…", ButtonVariant.Secondary, 206, 28);
            _btnSecRestoreExcl.Dock = DockStyle.Left;
            _btnSecRestoreExcl.Enabled = true;
            _btnSecRestoreExcl.Click += OnSecRestoreExclClick;

            Panel spSt3 = new Panel();
            spSt3.Dock = DockStyle.Left;
            spSt3.Width = 6;

            _btnSecReputation = new DarkButton("Репутация / VT…", ButtonVariant.Secondary, 148, 28);
            _btnSecReputation.Dock = DockStyle.Left;
            _btnSecReputation.Enabled = true;
            _btnSecReputation.Click += OnSecReputationClick;

            _chkSecShowTrusted = new DarkToggleSwitch("Показывать доверенные", 196);
            _chkSecShowTrusted.Dock = DockStyle.Right;
            _chkSecShowTrusted.Checked = true;
            _chkSecShowTrusted.CheckedChanged += delegate
            {
                if (_securityReport != null)
                {
                    PopulateSecurityUi(_securityReport);
                }
            };

            secTrustBar.Controls.Add(_chkSecShowTrusted);
            secTrustBar.Controls.Add(_btnSecReputation);
            secTrustBar.Controls.Add(spSt3);
            secTrustBar.Controls.Add(_btnSecRestoreExcl);
            secTrustBar.Controls.Add(spSt2);
            secTrustBar.Controls.Add(_btnSecUntrust);
            secTrustBar.Controls.Add(spSt1);
            secTrustBar.Controls.Add(_btnSecTrust);

            // Row 4: Compact Top-CPU / Info line
            Panel cpuBar = new Panel();
            cpuBar.Dock = DockStyle.Top;
            cpuBar.Height = 24;
            cpuBar.BackColor = Theme.BgBase;
            cpuBar.Padding = new Padding(0, 2, 0, 4);

            _lblSecTopCpu = new Label();
            _lblSecTopCpu.Dock = DockStyle.Fill;
            _lblSecTopCpu.Font = Theme.FontMono;
            _lblSecTopCpu.ForeColor = Theme.TextSecondary;
            _lblSecTopCpu.AutoEllipsis = true;
            _lblSecTopCpu.Text = "Нажмите «Экспресс-триаж (~5 с)» для проверки Defender, исключений, автозагрузки, задач планировщика, hosts и процессов.";
            cpuBar.Controls.Add(_lblSecTopCpu);

            // Row 5: Security Findings Table (with selective checkboxes for remediable rows)
            _lvSecurityFindings = new DarkListView();
            _lvSecurityFindings.CustomCheckBoxes = true;
            _lvSecurityFindings.Columns.Add("Уровень", 112);
            _lvSecurityFindings.Columns.Add("Раздел", 150);
            _lvSecurityFindings.Columns.Add("Событие / Находка", 295);
            _lvSecurityFindings.Columns.Add("Исправление", 260);
            _lvSecurityFindings.Columns.Add("Подробности / Путь", 280);
            _lvSecurityFindings.FillColumnIndex = 4;
            _lvSecurityFindings.ItemCustomCheckChanging += OnSecItemCheckChanging;
            _lvSecurityFindings.ItemCustomCheckedChanged += OnSecItemCheckedChanged;
            _lvSecurityFindings.SelectedIndexChanged += delegate { UpdateSecurityActionButtons(); };
            _lvSecurityFindings.ContextMenuStrip = BuildPathContextMenu(delegate
            {
                return GetSelectedFindingOpenPath();
            }, true);
            _lvSecurityFindings.DoubleClick += OnSecOpenPathClick;

            page.Controls.Add(DarkListView.WrapInBorder(_lvSecurityFindings));
            page.Controls.Add(cpuBar);
            page.Controls.Add(secTrustBar);
            page.Controls.Add(secRemBar);
            page.Controls.Add(secCards);
            page.Controls.Add(spS1);
            page.Controls.Add(secBar);
        }

        // =========================================================================
        // TAB 4: Security Triage
        // =========================================================================
        private void OnExpressTriageClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            SetStatus("Запуск экспресс-проверки безопасности...", 10);

            Task.Run(delegate
            {
                SecurityReport rep = SecurityTriage.RunExpressTriage(delegate(string msg)
                {
                    SetStatus(msg, 50);
                }, ct);

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    _securityReport = rep;
                    PopulateSecurityUi(rep);
                    UpdateReportPreviewText();
                    SetStatus("Экспресс-проверка безопасности завершена: " + rep.Verdict, 100);
                });
            });
        }

        private void OnDefenderQuickScanClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            if (_securityReport == null) _securityReport = new SecurityReport();
            SetStatus("Запуск Microsoft Defender Quick Scan (1–3 мин)...", 20);

            Task.Run(delegate
            {
                SecurityTriage.RunDefenderQuickScan(_securityReport, delegate(string msg)
                {
                    SetStatus(msg, 50);
                }, ct);

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    PopulateSecurityUi(_securityReport);
                    UpdateReportPreviewText();
                    SetStatus(_securityReport.QuickScanSummary, 100);
                });
            });
        }

        private void OnHollowsHunterClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            if (_securityReport == null) _securityReport = new SecurityReport();
            SetStatus("Запуск tools\\hollows_hunter.exe...", 20);

            Task.Run(delegate
            {
                SecurityTriage.RunHollowsHunter(_securityReport, delegate(string msg)
                {
                    SetStatus(msg, 50);
                }, ct);

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    PopulateSecurityUi(_securityReport);
                    UpdateReportPreviewText();
                    SetStatus(_securityReport.HollowsHunterSummary, 100);
                });
            });
        }

        private void PopulateSecurityUi(SecurityReport rep)
        {
            if (rep == null) return;

            TagStyle verdictStyle = TagStyle.Safe;
            if (rep.Verdict.IndexOf("риск", StringComparison.OrdinalIgnoreCase) >= 0) verdictStyle = TagStyle.Alert;
            else if (rep.Verdict.IndexOf("вниман", StringComparison.OrdinalIgnoreCase) >= 0) verdictStyle = TagStyle.Warn;

            _badgeSecurityVerdict.SetBadge("ВЕРДИКТ: " + rep.Verdict.ToUpperInvariant(), verdictStyle);

            // 4 Summary Cards
            string defShort = rep.DefenderKnown
                ? (rep.RealTimeProtectionEnabled ? "Активен (RTP)" : "RTP отключён")
                : "Нет данных";
            Color? defColor = rep.DefenderKnown ? (rep.RealTimeProtectionEnabled ? (Color?)Theme.AccentSoftText : (Color?)Theme.AlertText) : null;
            Color? defAccent = rep.DefenderKnown ? (rep.RealTimeProtectionEnabled ? (Color?)Theme.AccentBright : (Color?)Theme.AlertAccent) : null;
            _cardSecDefender.SetMetric(defShort, defColor, defAccent);
            _cardSecDefender.Subtitle = rep.DefenderStatusText;

            _cardSecExclHosts.SetMetric(
                string.Format("{0} / {1}", rep.DefenderExclusions.Count, rep.HostsEntries.Count),
                null,
                (rep.DefenderExclusions.Count > 0 || rep.HostsEntries.Count > 0) ? (Color?)Theme.WarnAccent : null);
            _cardSecExclHosts.Subtitle = "исключения / записи hosts";

            _cardSecStartupTasks.SetMetric(
                string.Format("{0} / {1}", rep.StartupItems.Count, rep.SuspiciousTasks.Count),
                null,
                rep.SuspiciousTasks.Count > 0 ? (Color?)Theme.AlertAccent : null);
            _cardSecStartupTasks.Subtitle = "автозагрузка / подозр. задачи";

            int suspProc = rep.SuspiciousProcesses != null ? rep.SuspiciousProcesses.Count : 0;
            int suspNet = rep.SuspiciousConnections != null ? rep.SuspiciousConnections.Count : 0;
            bool hasProcOrNet = suspProc > 0 || suspNet > 0;
            _cardSecProcScans.SetMetric(
                hasProcOrNet ? string.Format("Проц.: {0} / Сеть: {1}", suspProc, suspNet) : "Чисто (0 / 0)",
                hasProcOrNet ? (Color?)Theme.AlertText : (Color?)Theme.AccentSoftText,
                hasProcOrNet ? (Color?)Theme.AlertAccent : (Color?)Theme.AccentBright);
            _cardSecProcScans.Subtitle = string.Format("Внеш. TCP: {0}  ·  {1}", suspNet, rep.QuickScanSummary);

            List<SecurityFinding> snapshot = new List<SecurityFinding>();
            string topCpuLine = "";
            lock (rep.SyncRoot)
            {
                snapshot.AddRange(rep.Findings);
                if (rep.TopCpuProcesses.Count > 0)
                {
                    topCpuLine = string.Join("  |  ", rep.TopCpuProcesses.ToArray());
                }
            }
            snapshot.Sort(delegate(SecurityFinding a, SecurityFinding b)
            {
                int cmp = SecurityTriage.SeverityRank(a.Severity).CompareTo(SecurityTriage.SeverityRank(b.Severity));
                if (cmp != 0) return cmp;
                return a.IsTrusted.CompareTo(b.IsTrusted);
            });

            _lblSecTopCpu.Text = string.IsNullOrEmpty(topCpuLine)
                ? ("Defender: " + rep.DefenderStatusText + "  |  Двойной клик по строке открывает путь в Проводнике.")
                : ("Топ CPU: " + topCpuLine);

            bool showTrusted = _chkSecShowTrusted == null || _chkSecShowTrusted.Checked;
            int alertWarnCount = 0;
            _updatingChecks = true;
            try
            {
                _lvSecurityFindings.BeginUpdate();
                _lvSecurityFindings.ClearRows();
                for (int i = 0; i < snapshot.Count; i++)
                {
                    SecurityFinding f = snapshot[i];
                    f.IsSelectedForFix = false;

                    if (!f.IsTrusted && (f.Severity == "ALERT" || f.Severity == "WARN"))
                    {
                        alertWarnCount++;
                    }

                    if (f.IsTrusted && !showTrusted)
                    {
                        continue;
                    }

                    string tagText = f.IsTrusted ? "ДОВЕРЕНО" : f.Severity;
                    ListViewItem lvi = new ListViewItem(tagText);
                    lvi.Tag = f;
                    lvi.SubItems.Add(f.Category);
                    lvi.SubItems.Add(f.Title);
                    string actionText;
                    if (f.IsTrusted)
                    {
                        actionText = "Уровень OK · доверено";
                    }
                    else if (f.CanRemediate)
                    {
                        actionText = f.RemediationLabel + (f.RequiresAdmin ? " [Админ]" : "");
                    }
                    else
                    {
                        actionText = "—";
                    }
                    lvi.SubItems.Add(actionText);
                    lvi.SubItems.Add(string.IsNullOrEmpty(f.Detail) ? f.Path : f.Detail);

                    TagStyle sevStyle = TagStyle.Info;
                    Color stripe = Theme.InfoAccent;
                    if (f.IsTrusted)
                    {
                        sevStyle = TagStyle.Safe;
                        stripe = Theme.AccentBright;
                    }
                    else if (f.Severity == "ALERT")
                    {
                        sevStyle = TagStyle.Alert;
                        stripe = Theme.AlertAccent;
                    }
                    else if (f.Severity == "WARN")
                    {
                        sevStyle = TagStyle.Warn;
                        stripe = Theme.WarnAccent;
                    }
                    else if (f.Severity == "OK")
                    {
                        sevStyle = TagStyle.Safe;
                        stripe = Theme.AccentBright;
                    }

                    DarkRowStyle st = new DarkRowStyle();
                    st.StripeColor = stripe;
                    st.TagColumnIndex = 0;
                    st.TagText = tagText;
                    st.TagStyle = sevStyle;
                    st.HideCheckBox = !f.CanRemediate;
                    st.CheckDisabled = !f.CanRemediate;
                    _lvSecurityFindings.SetRowStyle(lvi, st);
                    _lvSecurityFindings.Items.Add(lvi);
                }
                _lvSecurityFindings.EndUpdate();
            }
            finally
            {
                _updatingChecks = false;
            }

            if (alertWarnCount > 0)
            {
                _navBar.SetTabBadge(3, alertWarnCount.ToString(CultureInfo.InvariantCulture), verdictStyle);
            }
            else
            {
                _navBar.SetTabBadge(3, "OK", TagStyle.Safe);
            }

            UpdateSecurityActionButtons();
        }

        private void OnSecItemCheckChanging(object sender, DarkItemCheckEventArgs e)
        {
            if (_updatingChecks) return;
            if (_isBusy)
            {
                e.Cancel = true;
                return;
            }
            SecurityFinding f = e.Item.Tag as SecurityFinding;
            if (f == null || !f.CanRemediate)
            {
                e.Cancel = true;
            }
        }

        private void OnSecItemCheckedChanged(object sender, DarkItemCheckEventArgs e)
        {
            if (_updatingChecks) return;
            SecurityFinding f = e.Item.Tag as SecurityFinding;
            if (f != null)
            {
                f.IsSelectedForFix = e.NewChecked;
            }
            UpdateSecurityActionButtons();
        }

        private void OnSecSelectAlertWarnClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            _updatingChecks = true;
            try
            {
                for (int i = 0; i < _lvSecurityFindings.Items.Count; i++)
                {
                    ListViewItem lvi = _lvSecurityFindings.Items[i];
                    SecurityFinding f = lvi.Tag as SecurityFinding;
                    if (f != null && f.CanRemediate && (f.Severity == "ALERT" || f.Severity == "WARN"))
                    {
                        f.IsSelectedForFix = true;
                        _lvSecurityFindings.SetItemChecked(lvi, true, true);
                    }
                }
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateSecurityActionButtons();
        }

        private void OnSecUnselectAllClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            _updatingChecks = true;
            try
            {
                for (int i = 0; i < _lvSecurityFindings.Items.Count; i++)
                {
                    ListViewItem lvi = _lvSecurityFindings.Items[i];
                    SecurityFinding f = lvi.Tag as SecurityFinding;
                    if (f != null) f.IsSelectedForFix = false;
                    _lvSecurityFindings.SetItemChecked(lvi, false, true);
                }
            }
            finally
            {
                _updatingChecks = false;
            }
            UpdateSecurityActionButtons();
        }

        private string GetSelectedFindingOpenPath()
        {
            if (_lvSecurityFindings == null || _lvSecurityFindings.SelectedItems.Count == 0) return "";
            SecurityFinding f = _lvSecurityFindings.SelectedItems[0].Tag as SecurityFinding;
            return ResolveFindingOpenPath(f);
        }

        private static string ResolveFindingOpenPath(SecurityFinding f)
        {
            if (f == null) return "";
            string[] candidates = new string[] { f.Path, f.RemediationTarget };
            for (int i = 0; i < candidates.Length; i++)
            {
                string c = (candidates[i] ?? "").Trim().Trim('"');
                if (string.IsNullOrEmpty(c)) continue;
                try
                {
                    if (File.Exists(c) || Directory.Exists(c))
                    {
                        return c;
                    }
                    string dir = Path.GetDirectoryName(c);
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                    {
                        return dir;
                    }
                }
                catch
                {
                }
            }
            return "";
        }

        private void OnSecOpenPathClick(object sender, EventArgs e)
        {
            string openPath = GetSelectedFindingOpenPath();
            if (string.IsNullOrEmpty(openPath))
            {
                DarkMessageBox.Show(this, "Для выбранной находки нет существующего пути на диске.", "Безопасность", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            OpenPathInExplorer(openPath, File.Exists(openPath));
        }

        private void OnSecReputationClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            string targetFile = "";

            if (_lvSecurityFindings != null && _lvSecurityFindings.SelectedItems.Count > 0)
            {
                SecurityFinding f = _lvSecurityFindings.SelectedItems[0].Tag as SecurityFinding;
                if (f != null)
                {
                    if (!string.IsNullOrEmpty(f.PayloadFilePath) && File.Exists(f.PayloadFilePath))
                    {
                        targetFile = f.PayloadFilePath;
                    }
                    else
                    {
                        string candidate = ResolveFindingOpenPath(f);
                        if (!string.IsNullOrEmpty(candidate) && File.Exists(candidate))
                        {
                            targetFile = candidate;
                        }
                    }
                }
            }

            if (string.IsNullOrEmpty(targetFile))
            {
                using (OpenFileDialog ofd = new OpenFileDialog())
                {
                    ofd.Title = "Выберите файл для проверки репутации, SHA-256 и подписи";
                    ofd.Filter = "Все файлы (*.*)|*.*";
                    ofd.CheckFileExists = true;
                    if (ofd.ShowDialog(this) != DialogResult.OK || string.IsNullOrEmpty(ofd.FileName))
                    {
                        return;
                    }
                    targetFile = ofd.FileName;
                }
            }

            using (FileReputationDialog dlg = new FileReputationDialog(targetFile))
            {
                dlg.ShowDialog(this);
            }
        }

        private void UpdateSecurityActionButtons()
        {
            if (_lvSecurityFindings == null || _btnSecRemediate == null) return;

            int checkedCount = 0;
            int remediableTotal = 0;
            int alertWarnRemediable = 0;
            int checkedTrustable = 0;

            for (int i = 0; i < _lvSecurityFindings.Items.Count; i++)
            {
                ListViewItem lvi = _lvSecurityFindings.Items[i];
                SecurityFinding f = lvi.Tag as SecurityFinding;
                if (f != null && f.CanRemediate)
                {
                    remediableTotal++;
                    if (f.Severity == "ALERT" || f.Severity == "WARN")
                    {
                        alertWarnRemediable++;
                    }
                    if (_lvSecurityFindings.GetItemChecked(lvi))
                    {
                        checkedCount++;
                        if (TrustStore.IsTrustable(f) && !f.IsTrusted)
                        {
                            checkedTrustable++;
                        }
                    }
                }
            }

            bool selectedTrustable = false;
            bool selectedTrusted = false;
            for (int i = 0; i < _lvSecurityFindings.SelectedItems.Count; i++)
            {
                SecurityFinding sf = _lvSecurityFindings.SelectedItems[i].Tag as SecurityFinding;
                if (sf != null)
                {
                    if (sf.IsTrusted) selectedTrusted = true;
                    else if (TrustStore.IsTrustable(sf)) selectedTrustable = true;
                }
            }

            _btnSecRemediate.Enabled = !_isBusy && checkedCount > 0;
            _btnSecRemediate.Text = checkedCount > 0
                ? string.Format("Исправить выбранное ({0})", checkedCount)
                : "Исправить выбранное";
            _btnSecSelectAlertWarn.Enabled = !_isBusy && alertWarnRemediable > 0;
            _btnSecUnselectAll.Enabled = !_isBusy && checkedCount > 0;
            _btnSecOpenPath.Enabled = !_isBusy && !string.IsNullOrEmpty(GetSelectedFindingOpenPath());
            if (_btnSecTrust != null) _btnSecTrust.Enabled = !_isBusy && (checkedTrustable > 0 || selectedTrustable);
            if (_btnSecUntrust != null) _btnSecUntrust.Enabled = !_isBusy && selectedTrusted;
            if (_btnSecRestoreExcl != null) _btnSecRestoreExcl.Enabled = !_isBusy;
            if (_btnSecReputation != null) _btnSecReputation.Enabled = !_isBusy;

            if (remediableTotal == 0)
            {
                _lblSecSelectedCount.Text = _securityReport == null
                    ? "Отметьте находки с галочками для безопасного исправления (по умолчанию все сняты)."
                    : "Находок, требующих автоматического исправления, не обнаружено.";
            }
            else if (checkedCount == 0)
            {
                _lblSecSelectedCount.Text = string.Format("Доступно для исправления: {0}  ·  Отмечено: 0", remediableTotal);
            }
            else
            {
                _lblSecSelectedCount.Text = string.Format("Отмечено для исправления: {0} из {1}", checkedCount, remediableTotal);
            }
        }

        private void OnSecRemediateClick(object sender, EventArgs e)
        {
            if (_isBusy) return;

            List<SecurityFinding> selected = new List<SecurityFinding>();
            bool needsAdmin = false;
            List<ListViewItem> checkedItems = _lvSecurityFindings.GetCheckedItems();
            for (int i = 0; i < checkedItems.Count; i++)
            {
                SecurityFinding f = checkedItems[i].Tag as SecurityFinding;
                if (f != null && f.CanRemediate)
                {
                    selected.Add(f);
                    if (f.RequiresAdmin) needsAdmin = true;
                }
            }

            if (selected.Count == 0)
            {
                DarkMessageBox.Show(this, "Отметьте галочками хотя бы одну находку для исправления.", "Безопасность", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (needsAdmin && !FormatHelper.IsAdministrator())
            {
                DialogResult elev = DarkMessageBox.Show(
                    this,
                    "Среди выбранных пунктов есть действия, требующие прав Администратора (исключения Microsoft Defender, реестр HKLM, задачи планировщика или файл hosts).\r\n\r\n" +
                    "Перезапустить DiskTriage от имени Администратора?",
                    "Требуются права Администратора",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning);

                if (elev == DialogResult.Yes)
                {
                    OnElevateClick(sender, e);
                }
                return;
            }

            bool createRestorePoint;
            bool isolatePayloads;
            if (!ShowSecurityRemediationConfirmDialog(selected, out createRestorePoint, out isolatePayloads))
            {
                return;
            }

            SecurityReport prevReport = _securityReport;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            SetStatus("Применение выбранных исправлений безопасности...", 10);

            Task.Run(delegate
            {
                string restorePointLog = "";
                if (createRestorePoint && !ct.IsCancellationRequested)
                {
                    SetStatus("Создание точки восстановления Windows...", 5);
                    string rpMsg;
                    bool rpOk = SystemInspectors.TryCreateRestorePoint("DiskTriage Security", ct, out rpMsg);
                    restorePointLog = rpOk
                        ? ("[OK] " + rpMsg)
                        : ("[!] Предупреждение (точка восстановления): " + rpMsg);
                }

                if (ct.IsCancellationRequested)
                {
                    SafeUiInvoke(delegate
                    {
                        DisposeCts();
                        SetBusy(false);
                        SetStatus("Исправление безопасности отменено пользователем.", 0);
                    });
                    return;
                }

                SecurityRemediationSummary remSummary;
                if (isolatePayloads)
                {
                    List<SecurityFinding> standardFixes = new List<SecurityFinding>();
                    List<SecurityFinding> quarantineFixes = new List<SecurityFinding>();
                    for (int i = 0; i < selected.Count; i++)
                    {
                        SecurityFinding f = selected[i];
                        bool hasPayload = !string.IsNullOrEmpty(f.PayloadFilePath) && File.Exists(f.PayloadFilePath);
                        if (hasPayload || f.RemediationKind == SecurityRemediationKind.QuarantineFile)
                        {
                            quarantineFixes.Add(f);
                        }
                        else
                        {
                            standardFixes.Add(f);
                        }
                    }

                    remSummary = standardFixes.Count > 0
                        ? SecurityTriage.ApplyRemediations(standardFixes, ct, delegate(string msg, int pct) { SetStatus(msg, pct); })
                        : new SecurityRemediationSummary();

                    for (int i = 0; i < quarantineFixes.Count; i++)
                    {
                        if (ct.IsCancellationRequested)
                        {
                            remSummary.Cancelled = true;
                            break;
                        }
                        SecurityFinding qf = quarantineFixes[i];
                        SetStatus("Обезвреживание в Карантин: " + qf.Title, 55 + (i * 20 / Math.Max(1, quarantineFixes.Count)));
                        SecurityRemediationItemResult qRes = QuarantineManager.NeutralizeThreat(qf, ct);
                        remSummary.TotalAttempted++;
                        if (qRes.Success) remSummary.Succeeded++;
                        else remSummary.Failed++;
                        remSummary.Items.Add(qRes);
                    }
                }
                else
                {
                    remSummary = SecurityTriage.ApplyRemediations(
                        selected,
                        ct,
                        delegate(string msg, int pct) { SetStatus(msg, pct); });
                }

                SetStatus("Повторный экспресс-триаж для обновления списка находок...", 80);
                SecurityReport refreshed = SecurityTriage.RunExpressTriage(
                    delegate(string msg) { SetStatus("Обновление триажа: " + msg, 90); },
                    CancellationToken.None);

                if (prevReport != null)
                {
                    if (prevReport.QuickScanRun)
                    {
                        refreshed.QuickScanRun = true;
                        refreshed.QuickScanExitCode = prevReport.QuickScanExitCode;
                        refreshed.QuickScanSummary = prevReport.QuickScanSummary;
                    }
                    if (prevReport.HollowsHunterRun)
                    {
                        refreshed.HollowsHunterRun = true;
                        refreshed.HollowsHunterSummary = prevReport.HollowsHunterSummary;
                    }
                }

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    _securityReport = refreshed;
                    PopulateSecurityUi(refreshed);
                    RefreshQuarantineButtonCount();
                    UpdateReportPreviewText();

                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine(string.Format("Выполнено: {0} из {1} (ошибок: {2}).",
                        remSummary.Succeeded, remSummary.TotalAttempted, remSummary.Failed));
                    if (!string.IsNullOrEmpty(restorePointLog))
                    {
                        sb.AppendLine(restorePointLog);
                    }
                    if (!string.IsNullOrEmpty(remSummary.DefenderBackupPath))
                    {
                        sb.AppendLine("Снимок исключений Defender сохранён: " + remSummary.DefenderBackupPath);
                    }
                    sb.AppendLine("Экспресс-триаж автоматически перезапущен, список находок обновлён.");
                    sb.AppendLine();
                    for (int i = 0; i < Math.Min(12, remSummary.Items.Count); i++)
                    {
                        SecurityRemediationItemResult r = remSummary.Items[i];
                        sb.AppendLine(string.Format("[{0}] {1} — {2}", r.Success ? "OK" : "ОШИБКА", r.Title, r.Message));
                    }
                    if (remSummary.Items.Count > 12)
                    {
                        sb.AppendLine(string.Format("... и ещё {0} позиций", remSummary.Items.Count - 12));
                    }

                    SetStatus(string.Format("Исправление завершено: успешно {0}, ошибок {1}. Вердикт: {2}",
                        remSummary.Succeeded, remSummary.Failed, refreshed.Verdict), 100);

                    DarkMessageBox.Show(
                        this,
                        sb.ToString(),
                        "Результаты исправления безопасности",
                        MessageBoxButtons.OK,
                        remSummary.Failed > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                });
            });
        }

        private bool ShowSecurityRemediationConfirmDialog(List<SecurityFinding> selected, out bool createRestorePoint, out bool isolatePayloads)
        {
            createRestorePoint = false;
            isolatePayloads = false;
            bool anyWithPayload = false;
            for (int i = 0; i < selected.Count; i++)
            {
                if ((!string.IsNullOrEmpty(selected[i].PayloadFilePath) && File.Exists(selected[i].PayloadFilePath)) ||
                    selected[i].RemediationKind == SecurityRemediationKind.QuarantineFile)
                {
                    anyWithPayload = true;
                    break;
                }
            }

            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Подтверждение исправления находок безопасности";
                dlg.Size = new Size(860, 580);
                dlg.MinimumSize = new Size(680, 460);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 72;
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
                lblTitle.Height = 24;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = Theme.WarnText;
                lblTitle.Text = string.Format("Выбрано действий для исправления: {0}", selected.Count);

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextPrimary;
                lblSub.Text = "Проверьте список действий ниже. Задачи отключаются без удаления, файлы автозагрузки переносятся в Корзину, для hosts создаётся бэкап.";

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
                for (int i = 0; i < selected.Count; i++)
                {
                    SecurityFinding f = selected[i];
                    sb.AppendLine(string.Format("{0}. [{1}] {2} — {3}", i + 1, f.Severity, f.RemediationLabel, f.Title));
                    string targetLine = string.IsNullOrEmpty(f.RemediationSubTarget)
                        ? f.RemediationTarget
                        : (f.RemediationTarget + "  ->  " + f.RemediationSubTarget);
                    sb.AppendLine("   Цель: " + targetLine);
                    if (f.RemediationKind == SecurityRemediationKind.CommentHostsEntry)
                    {
                        sb.AppendLine("   Обратимость: будет создан hosts.disktriage.bak, строка закомментируется с пометкой # [DiskTriage disabled].");
                    }
                    else if (f.RemediationKind == SecurityRemediationKind.RecycleStartupShortcut)
                    {
                        sb.AppendLine("   Обратимость: файл перемещается в Корзину Windows.");
                    }
                    else if (f.RemediationKind == SecurityRemediationKind.DisableScheduledTask)
                    {
                        sb.AppendLine("   Обратимость: задача отключается (schtasks /DISABLE), но не удаляется.");
                    }
                    if (!string.IsNullOrEmpty(f.PayloadFilePath) && File.Exists(f.PayloadFilePath))
                    {
                        sb.AppendLine("   Файл-источник: " + f.PayloadFilePath);
                    }
                    sb.AppendLine();
                }
                txt.Text = sb.ToString();
                txt.SelectTop();
                body.Controls.Add(txt);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = anyWithPayload ? 128 : 96;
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

                DarkToggleSwitch chkQuarantinePayloads = null;
                Panel optsRow2 = null;
                if (anyWithPayload)
                {
                    optsRow2 = new Panel();
                    optsRow2.Dock = DockStyle.Top;
                    optsRow2.Height = 32;
                    optsRow2.BackColor = Theme.BgSurface;

                    chkQuarantinePayloads = new DarkToggleSwitch("Изолировать файлы-источники в Карантин (DTQ1 + SHA-256)", 410);
                    chkQuarantinePayloads.Location = new Point(0, 2);
                    chkQuarantinePayloads.Checked = true;
                    optsRow2.Controls.Add(chkQuarantinePayloads);
                }

                Panel actionRow = new Panel();
                actionRow.Dock = DockStyle.Fill;
                actionRow.Padding = new Padding(0, 6, 0, 0);
                actionRow.BackColor = Theme.BgSurface;

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 108, 40);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel sp = new Panel();
                sp.Dock = DockStyle.Right;
                sp.Width = 12;

                DarkSlideToConfirm slideConfirm = new DarkSlideToConfirm("Потяните вправо, чтобы исправить выбранное");
                slideConfirm.Dock = DockStyle.Fill;
                slideConfirm.Confirmed += delegate
                {
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                actionRow.Controls.Add(slideConfirm);
                actionRow.Controls.Add(sp);
                actionRow.Controls.Add(btnCancel);

                footer.Controls.Add(actionRow);
                if (optsRow2 != null) footer.Controls.Add(optsRow2);
                footer.Controls.Add(optsRow);

                dlg.AcceptButton = null;
                dlg.CancelButton = btnCancel;
                dlg.Controls.Add(body);
                dlg.Controls.Add(banner);
                dlg.Controls.Add(footer);
                bool confirmed = dlg.ShowDialog(this) == DialogResult.OK;
                createRestorePoint = confirmed && isAdmin && chkRestorePoint.Checked;
                isolatePayloads = confirmed && chkQuarantinePayloads != null && chkQuarantinePayloads.Checked;
                return confirmed;
            }
        }

        private void RefreshQuarantineButtonCount()
        {
            if (_btnSecQuarantine == null) return;
            try
            {
                int count = QuarantineManager.ListEntries().Count;
                _btnSecQuarantine.Text = string.Format("Карантин ({0})…", count);
            }
            catch
            {
                _btnSecQuarantine.Text = "Карантин…";
            }
        }

        private void OnSecQuarantineClick(object sender, EventArgs e)
        {
            using (QuarantineDialog dlg = new QuarantineDialog())
            {
                dlg.ShowDialog(this);
                RefreshQuarantineButtonCount();
                if (dlg.Changed)
                {
                    UpdateReportPreviewText();
                }
            }
        }

        private void OnSecUnlockerClick(object sender, EventArgs e)
        {
            List<string> initial = new List<string>();
            string selPath = GetSelectedFindingOpenPath();
            if (!string.IsNullOrEmpty(selPath) && File.Exists(selPath))
            {
                initial.Add(selPath);
            }
            using (FileUnlockerDialog dlg = new FileUnlockerDialog(initial))
            {
                dlg.ShowDialog(this);
                RefreshQuarantineButtonCount();
                if (dlg.Changed)
                {
                    UpdateReportPreviewText();
                }
            }
        }

        private void OnSecTrustClick(object sender, EventArgs e)
        {
            if (_isBusy || _securityReport == null) return;

            List<SecurityFinding> targets = new List<SecurityFinding>();
            List<ListViewItem> checkedItems = _lvSecurityFindings.GetCheckedItems();
            for (int i = 0; i < checkedItems.Count; i++)
            {
                SecurityFinding f = checkedItems[i].Tag as SecurityFinding;
                if (f != null && !f.IsTrusted && TrustStore.IsTrustable(f))
                {
                    targets.Add(f);
                }
            }

            if (targets.Count == 0)
            {
                for (int i = 0; i < _lvSecurityFindings.SelectedItems.Count; i++)
                {
                    SecurityFinding f = _lvSecurityFindings.SelectedItems[i].Tag as SecurityFinding;
                    if (f != null && !f.IsTrusted && TrustStore.IsTrustable(f))
                    {
                        targets.Add(f);
                    }
                }
            }

            if (targets.Count == 0)
            {
                DarkMessageBox.Show(
                    this,
                    "Выберите или отметьте хотя бы одну находку, которую можно добавить в доверенные (исключения Defender, автозагрузка, задачи планировщика или hosts).",
                    "Доверенные записи",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                return;
            }

            int added = 0;
            for (int i = 0; i < targets.Count; i++)
            {
                if (TrustStore.AddTrusted(targets[i]))
                {
                    added++;
                }
            }

            TrustStore.ApplyToReport(_securityReport);
            SecurityTriage.ComputeVerdict(_securityReport);
            PopulateSecurityUi(_securityReport);
            UpdateReportPreviewText();
            SetStatus(string.Format("Добавлено в доверенные: {0} (сохранено в trusted.ini).", added), 100);
        }

        private void OnSecUntrustClick(object sender, EventArgs e)
        {
            if (_isBusy || _securityReport == null) return;

            List<SecurityFinding> targets = new List<SecurityFinding>();
            for (int i = 0; i < _lvSecurityFindings.SelectedItems.Count; i++)
            {
                SecurityFinding f = _lvSecurityFindings.SelectedItems[i].Tag as SecurityFinding;
                if (f != null && f.IsTrusted)
                {
                    targets.Add(f);
                }
            }

            if (targets.Count == 0)
            {
                DarkMessageBox.Show(
                    this,
                    "Выделите хотя бы одну доверенную строку (с тегом ДОВЕРЕНО), чтобы убрать её из доверенных.",
                    "Доверенные записи",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                return;
            }

            int removed = 0;
            for (int i = 0; i < targets.Count; i++)
            {
                if (TrustStore.RemoveTrusted(targets[i]))
                {
                    removed++;
                }
            }

            TrustStore.ApplyToReport(_securityReport);
            SecurityTriage.ComputeVerdict(_securityReport);
            PopulateSecurityUi(_securityReport);
            UpdateReportPreviewText();
            SetStatus(string.Format("Убрано из доверенных: {0} (обновлён trusted.ini).", removed), 100);
        }

        private void OnSecRestoreExclClick(object sender, EventArgs e)
        {
            if (_isBusy) return;

            List<DefenderExclusionBackupEntry> chosen;
            if (!ShowRestoreDefenderExclusionsDialog(out chosen) || chosen == null || chosen.Count == 0)
            {
                return;
            }

            if (!FormatHelper.IsAdministrator())
            {
                DialogResult elev = DarkMessageBox.Show(
                    this,
                    "Для восстановления исключений Microsoft Defender требуются права Администратора.\r\n\r\n" +
                    "Перезапустить DiskTriage от имени Администратора?",
                    "Требуются права Администратора",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning);

                if (elev == DialogResult.Yes)
                {
                    OnElevateClick(sender, e);
                }
                return;
            }

            SecurityReport prevReport = _securityReport;
            SetBusy(true, true);
            ResetCts();
            CancellationToken ct = _cts.Token;
            SetStatus("Восстановление выбранных исключений Microsoft Defender...", 10);

            Task.Run(delegate
            {
                SecurityRemediationSummary restoreSummary = SecurityTriage.RestoreDefenderExclusions(
                    chosen,
                    ct,
                    delegate(string msg, int pct) { SetStatus(msg, pct); });

                SetStatus("Повторный экспресс-триаж для обновления списка находок...", 80);
                SecurityReport refreshed = SecurityTriage.RunExpressTriage(
                    delegate(string msg) { SetStatus("Обновление триажа: " + msg, 90); },
                    CancellationToken.None);

                if (prevReport != null)
                {
                    if (prevReport.QuickScanRun)
                    {
                        refreshed.QuickScanRun = true;
                        refreshed.QuickScanExitCode = prevReport.QuickScanExitCode;
                        refreshed.QuickScanSummary = prevReport.QuickScanSummary;
                    }
                    if (prevReport.HollowsHunterRun)
                    {
                        refreshed.HollowsHunterRun = true;
                        refreshed.HollowsHunterSummary = prevReport.HollowsHunterSummary;
                    }
                }

                SafeUiInvoke(delegate
                {
                    DisposeCts();
                    SetBusy(false);
                    _securityReport = refreshed;
                    PopulateSecurityUi(refreshed);
                    RefreshQuarantineButtonCount();
                    UpdateReportPreviewText();

                    StringBuilder sb = new StringBuilder();
                    sb.AppendLine(string.Format("Восстановлено: {0} из {1} (ошибок: {2}).",
                        restoreSummary.Succeeded, restoreSummary.TotalAttempted, restoreSummary.Failed));
                    sb.AppendLine("Экспресс-триаж автоматически перезапущен, список находок обновлён.");
                    sb.AppendLine();
                    for (int i = 0; i < Math.Min(12, restoreSummary.Items.Count); i++)
                    {
                        SecurityRemediationItemResult r = restoreSummary.Items[i];
                        sb.AppendLine(string.Format("[{0}] {1} — {2}", r.Success ? "OK" : "ОШИБКА", r.Title, r.Message));
                    }
                    if (restoreSummary.Items.Count > 12)
                    {
                        sb.AppendLine(string.Format("... и ещё {0} позиций", restoreSummary.Items.Count - 12));
                    }

                    SetStatus(string.Format("Восстановление исключений завершено: успешно {0}, ошибок {1}.",
                        restoreSummary.Succeeded, restoreSummary.Failed), 100);

                    DarkMessageBox.Show(
                        this,
                        sb.ToString(),
                        "Результаты восстановления исключений Defender",
                        MessageBoxButtons.OK,
                        restoreSummary.Failed > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                });
            });
        }

        private bool ShowRestoreDefenderExclusionsDialog(out List<DefenderExclusionBackupEntry> chosenEntries)
        {
            chosenEntries = new List<DefenderExclusionBackupEntry>();
            string backupsDir = FormatHelper.GetBackupsDirectory();
            string[] files = new string[0];
            if (Directory.Exists(backupsDir))
            {
                try
                {
                    files = Directory.GetFiles(backupsDir, "defender-exclusions-*.txt");
                    Array.Sort(files, delegate(string a, string b)
                    {
                        return string.Compare(Path.GetFileName(b), Path.GetFileName(a), StringComparison.OrdinalIgnoreCase);
                    });
                }
                catch
                {
                    files = new string[0];
                }
            }

            if (files.Length == 0)
            {
                DarkMessageBox.Show(
                    this,
                    "Снимки исключений Microsoft Defender ещё не создавались.\r\n\r\n" +
                    "Перед удалением любого исключения Defender снимок автоматически сохраняется в папку:\r\n" + backupsDir,
                    "Восстановление исключений Defender",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                return false;
            }

            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = "Восстановление исключений Microsoft Defender";
                dlg.Size = new Size(840, 560);
                dlg.MinimumSize = new Size(680, 440);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel banner = new Panel();
                banner.Dock = DockStyle.Top;
                banner.Height = 68;
                banner.BackColor = Theme.InfoSoftBg;
                banner.Padding = new Padding(16, 10, 14, 8);
                banner.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null)
                    {
                        e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                        Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, Theme.InfoAccent, 3);
                    }
                };

                Label lblTitle = new Label();
                lblTitle.Dock = DockStyle.Top;
                lblTitle.Height = 24;
                lblTitle.Font = Theme.FontTitle;
                lblTitle.ForeColor = Theme.InfoText;
                lblTitle.Text = "Выберите снимок и исключения для возврата в Microsoft Defender";

                Label lblSub = new Label();
                lblSub.Dock = DockStyle.Fill;
                lblSub.Font = Theme.FontSmall;
                lblSub.ForeColor = Theme.TextPrimary;
                lblSub.Text = "Значения передаются в Add-MpPreference через переменную окружения ($env:DT_EXCL_VALUE). Требуются права Администратора.";

                banner.Controls.Add(lblSub);
                banner.Controls.Add(lblTitle);

                Panel topRow = new Panel();
                topRow.Dock = DockStyle.Top;
                topRow.Height = 42;
                topRow.BackColor = Theme.BgBase;
                topRow.Padding = new Padding(12, 8, 12, 6);

                Label lblSnap = new Label();
                lblSnap.Text = "Снимок:";
                lblSnap.Font = Theme.FontSmall;
                lblSnap.ForeColor = Theme.TextSecondary;
                lblSnap.AutoSize = false;
                lblSnap.Width = 58;
                lblSnap.Dock = DockStyle.Left;
                lblSnap.TextAlign = ContentAlignment.MiddleLeft;

                DarkComboBox cmbSnapshots = new DarkComboBox();
                cmbSnapshots.Dock = DockStyle.Left;
                cmbSnapshots.Width = 340;
                for (int i = 0; i < files.Length; i++)
                {
                    cmbSnapshots.Items.Add(Path.GetFileName(files[i]));
                }

                Panel spTop1 = new Panel();
                spTop1.Dock = DockStyle.Left;
                spTop1.Width = 10;

                DarkButton btnCheckAll = new DarkButton("Выбрать все", ButtonVariant.Secondary, 114, 28);
                btnCheckAll.Dock = DockStyle.Left;

                Panel spTop2 = new Panel();
                spTop2.Dock = DockStyle.Left;
                spTop2.Width = 6;

                DarkButton btnUncheckAll = new DarkButton("Снять все", ButtonVariant.Ghost, 96, 28);
                btnUncheckAll.Dock = DockStyle.Left;

                topRow.Controls.Add(btnUncheckAll);
                topRow.Controls.Add(spTop2);
                topRow.Controls.Add(btnCheckAll);
                topRow.Controls.Add(spTop1);
                topRow.Controls.Add(cmbSnapshots);
                topRow.Controls.Add(lblSnap);

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.Padding = new Padding(12, 4, 12, 12);
                body.BackColor = Theme.BgBase;

                DarkListView lvExcl = new DarkListView();
                lvExcl.CustomCheckBoxes = true;
                lvExcl.Columns.Add("Тип", 130);
                lvExcl.Columns.Add("Значение исключения", 640);
                lvExcl.FillColumnIndex = 1;
                body.Controls.Add(DarkListView.WrapInBorder(lvExcl));

                Action loadSelectedSnapshot = delegate
                {
                    int idx = cmbSnapshots.SelectedIndex;
                    if (idx < 0 || idx >= files.Length) return;
                    List<DefenderExclusionBackupEntry> parsed = SecurityTriage.ParseDefenderExclusionsBackup(files[idx]);
                    lvExcl.BeginUpdate();
                    lvExcl.ClearRows();
                    for (int i = 0; i < parsed.Count; i++)
                    {
                        DefenderExclusionBackupEntry entry = parsed[i];
                        string tag = SecurityTriage.GetDefenderExclusionTypeTag(entry.Kind);
                        ListViewItem lvi = new ListViewItem(tag);
                        lvi.Tag = entry;
                        lvi.SubItems.Add(entry.Value);

                        DarkRowStyle st = new DarkRowStyle();
                        st.StripeColor = Theme.InfoAccent;
                        st.TagColumnIndex = 0;
                        st.TagText = tag;
                        st.TagStyle = TagStyle.Info;
                        lvExcl.SetRowStyle(lvi, st);
                        lvExcl.Items.Add(lvi);
                        lvExcl.SetItemChecked(lvi, true, true);
                    }
                    lvExcl.EndUpdate();
                    lvExcl.AdjustFillColumn();
                };

                cmbSnapshots.SelectedIndexChanged += delegate { loadSelectedSnapshot(); };
                btnCheckAll.Click += delegate
                {
                    for (int i = 0; i < lvExcl.Items.Count; i++)
                    {
                        lvExcl.SetItemChecked(lvExcl.Items[i], true, true);
                    }
                };
                btnUncheckAll.Click += delegate
                {
                    for (int i = 0; i < lvExcl.Items.Count; i++)
                    {
                        lvExcl.SetItemChecked(lvExcl.Items[i], false, true);
                    }
                };

                cmbSnapshots.SelectedIndex = 0;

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

                List<DefenderExclusionBackupEntry> collected = new List<DefenderExclusionBackupEntry>();
                DarkSlideToConfirm slideConfirm = new DarkSlideToConfirm("Потяните вправо, чтобы восстановить выбранные исключения");
                slideConfirm.Dock = DockStyle.Fill;
                slideConfirm.Confirmed += delegate
                {
                    collected.Clear();
                    List<ListViewItem> checkedRows = lvExcl.GetCheckedItems();
                    for (int i = 0; i < checkedRows.Count; i++)
                    {
                        DefenderExclusionBackupEntry item = checkedRows[i].Tag as DefenderExclusionBackupEntry;
                        if (item != null)
                        {
                            collected.Add(item);
                        }
                    }
                    if (collected.Count == 0)
                    {
                        DarkMessageBox.Show(dlg, "Отметьте хотя бы одно исключение для восстановления.", "Восстановление исключений", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        slideConfirm.Reset();
                        return;
                    }
                    dlg.DialogResult = DialogResult.OK;
                    dlg.Close();
                };

                footer.Controls.Add(slideConfirm);
                footer.Controls.Add(sp);
                footer.Controls.Add(btnCancel);

                dlg.AcceptButton = null;
                dlg.CancelButton = btnCancel;
                dlg.Controls.Add(body);
                dlg.Controls.Add(topRow);
                dlg.Controls.Add(banner);
                dlg.Controls.Add(footer);

                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    chosenEntries = collected;
                    return true;
                }
                return false;
            }
        }
    }
}
