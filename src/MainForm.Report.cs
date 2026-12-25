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
        // TAB 5: Отчёт
        // =========================================================================
        private void BuildTab5Report(Panel page)
        {
            Panel repBar = new Panel();
            repBar.Dock = DockStyle.Top;
            repBar.Height = 42;
            repBar.BackColor = Theme.BgSurface;
            repBar.Padding = new Padding(8, 6, 8, 6);
            repBar.Paint += DrawBoxBorderPaint;

            _btnGenerateOpenReport = new DarkButton("Сформировать и открыть HTML", ButtonVariant.Primary, 232, 28);
            _btnGenerateOpenReport.Location = new Point(8, 6);
            _btnGenerateOpenReport.Click += delegate { GenerateReport(null, true); };

            _btnSaveReportAs = new DarkButton("Сохранить как...", ButtonVariant.Secondary, 140, 28);
            _btnSaveReportAs.Location = new Point(248, 6);
            _btnSaveReportAs.Click += OnSaveReportAsClick;

            _btnOpenReportFolder = new DarkButton("Открыть папку отчёта", ButtonVariant.Ghost, 170, 28);
            _btnOpenReportFolder.Location = new Point(396, 6);
            _btnOpenReportFolder.Enabled = false;
            _btnOpenReportFolder.Click += delegate
            {
                if (!string.IsNullOrEmpty(_lastReportPath))
                {
                    OpenPathInExplorer(_lastReportPath, true);
                }
            };

            repBar.Controls.Add(_btnGenerateOpenReport);
            repBar.Controls.Add(_btnSaveReportAs);
            repBar.Controls.Add(_btnOpenReportFolder);

            Panel spR1 = new Panel();
            spR1.Dock = DockStyle.Top;
            spR1.Height = 10;
            spR1.BackColor = Theme.BgBase;

            DarkSectionPanel secPreview = new DarkSectionPanel("Сводка автономного HTML-отчёта", "Тёмная тема экрана + чистая печать A4 (@media print)");
            secPreview.Dock = DockStyle.Fill;

            _txtReportPreview = new DarkTextBox();
            _txtReportPreview.Dock = DockStyle.Fill;
            _txtReportPreview.Multiline = true;
            _txtReportPreview.ReadOnly = true;
            _txtReportPreview.ScrollBars = ScrollBars.Vertical;
            _txtReportPreview.TextBoxFont = Theme.FontMono;
            secPreview.ContentPanel.Controls.Add(_txtReportPreview);

            page.Controls.Add(secPreview);
            page.Controls.Add(spR1);
            page.Controls.Add(repBar);
        }

        // =========================================================================
        // TAB 5: Report & Tools Launch
        // =========================================================================

        private void OnSaveReportAsClick(object sender, EventArgs e)
        {
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                string defaultDir = FormatHelper.GetWritableDataDirectory();
                if (!string.IsNullOrEmpty(defaultDir) && Directory.Exists(defaultDir))
                {
                    sfd.InitialDirectory = defaultDir;
                }
                sfd.Filter = "HTML отчёт (*.html)|*.html";
                sfd.FileName = "Report_" + DateTime.Now.ToString("yyyy-MM-dd_HH-mm") + ".html";
                if (sfd.ShowDialog(this) == DialogResult.OK)
                {
                    GenerateReport(sfd.FileName, true);
                }
            }
        }

        private void GenerateReport(string path, bool openBrowser)
        {
            if (_isBusy) return;
            try
            {
                ScanResult scan = _scanResult;
                if (scan == null)
                {
                    scan = new ScanResult();
                    scan.DriveRoot = GetSelectedDriveRoot();
                    scan.DriveBefore = _initialDriveUsage ?? NativeWin32.GetDriveUsage(scan.DriveRoot);
                    scan.DriveAfter = _currentDriveUsage ?? NativeWin32.GetDriveUsage(scan.DriveRoot);
                    scan.InstalledPrograms = _allPrograms;
                }
                else
                {
                    scan.DriveAfter = NativeWin32.GetDriveUsage(scan.DriveRoot);
                }

                CleanSummary reportClean = _lastRealCleanSummary ?? _lastDryRunSummary;
                string saved = HtmlReportGenerator.SaveReport(path, scan, reportClean, _securityReport);
                _lastReportPath = saved;
                _btnOpenReportFolder.Enabled = true;
                UpdateReportPreviewText();
                SetStatus("HTML-отчёт сохранён: " + saved, 100);

                if (openBrowser)
                {
                    Process.Start(new ProcessStartInfo(saved) { UseShellExecute = true });
                }
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(this, "Ошибка генерации отчёта: " + ex.Message, "DiskTriage", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void UpdateReportPreviewText()
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("DISKTRIAGE v" + FormatHelper.AppVersion + " // СВОДКА HTML-ОТЧЁТА");
            sb.AppendLine("============================================================");
            sb.AppendLine("Компьютер:          " + Environment.MachineName);
            if (_initialDriveUsage != null)
            {
                DriveUsageInfo now = _currentDriveUsage ?? _initialDriveUsage;
                sb.AppendLine(string.Format("Диск {0,-14} Всего {1}", now.DriveRoot, FormatHelper.FormatBytes(now.TotalBytes)));
                sb.AppendLine("Свободно БЫЛО:      " + FormatHelper.FormatBytes(_initialDriveUsage.FreeBytes));
                sb.AppendLine("Свободно СТАЛО:     " + FormatHelper.FormatBytes(now.FreeBytes));
            }
            CleanSummary activeClean = _lastRealCleanSummary ?? _lastDryRunSummary;
            if (activeClean != null)
            {
                sb.AppendLine(string.Format("Очистка ({0}): {1} ({2:N0} файлов)",
                    activeClean.DryRun ? "Dry-Run" : "Выполнено",
                    FormatHelper.FormatBytes(activeClean.TotalFreedBytes),
                    activeClean.TotalDeletedFiles));
                if (activeClean.DuplicatesMovedCount > 0)
                {
                    sb.AppendLine(string.Format("Дубликаты в Корзину: {0} ({1:N0} файлов)",
                        FormatHelper.FormatBytes(activeClean.DuplicatesFreedBytes),
                        activeClean.DuplicatesMovedCount));
                }
                if (!string.IsNullOrEmpty(activeClean.JournalPath) && activeClean.JournalEntryCount > 0)
                {
                    sb.AppendLine(string.Format("Журнал удалённого:  {0} ({1} записей)",
                        activeClean.JournalPath,
                        activeClean.JournalEntryCount));
                }
            }
            sb.AppendLine(string.Format("Установлено ПО:     {0} (в отчёт пойдёт Топ-25)", _allPrograms.Count));
            if (_securityReport != null)
            {
                sb.AppendLine("Безопасность:       " + _securityReport.Verdict);
                sb.AppendLine("Microsoft Defender: " + _securityReport.DefenderStatusText);
            }
            if (!string.IsNullOrEmpty(_lastReportPath))
            {
                sb.AppendLine();
                sb.AppendLine("Последний сохранённый отчёт:");
                sb.AppendLine("  " + _lastReportPath);
            }
            sb.AppendLine();
            sb.AppendLine("Состав автономного HTML-отчёта:");
            sb.AppendLine("  1. SVG-диаграмма «Было / Стало» по заполненности диска.");
            sb.AppendLine("  2. Таблица очищенных категорий (с пометкой источника WINAPP2).");
            sb.AppendLine("  3. Секция удалённых дубликатов (если перемещались в Корзину).");
            sb.AppendLine("  4. Топ-25 крупных установленных программ с тегом НЕСКОЛЬКО ВЕРСИЙ.");
            sb.AppendLine("  5. Статус проверки безопасности (ALERT -> WARN -> INFO -> OK) и рекомендации.");
            sb.AppendLine("  6. Чистая белая печатная версия A4 (@media print) без чёрного фона.");

            _txtReportPreview.Text = sb.ToString();
            _txtReportPreview.SelectTop();
        }
    }
}
