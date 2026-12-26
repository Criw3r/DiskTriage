using System;
using System.Drawing;
using System.Globalization;
using System.Threading;
using System.Windows.Forms;

namespace DiskTriage
{
    public class FolderCompressDialog : Form
    {
        private readonly string _folderPath;
        private CancellationTokenSource _estimateCts;
        private CancellationTokenSource _opCts;
        private bool _isBusy;
        private bool _isBlocked;
        private string _blockReason = "";

        private Label _lblPath;
        private DarkMetricCard _cardCurrent;
        private DarkMetricCard _cardEstimate;
        private DarkMetricCard _cardRecommend;
        private Label _lblSummary;
        private DarkComboBox _cmbAlgorithm;
        private DarkProgressBar _progressBar;
        private Label _lblStatus;
        private DarkSlideToConfirm _slideCompress;
        private DarkButton _btnDecompress;
        private DarkButton _btnCancelOp;
        private DarkButton _btnClose;

        public bool Changed { get; private set; }

        public FolderCompressDialog(string folderPath)
        {
            _folderPath = folderPath ?? "";

            Theme.StyleForm(this);
            this.Text = "WOF-сжатие папки (NTFS CompactOS)";
            this.Size = new Size(700, 480);
            this.MinimumSize = new Size(620, 440);
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.AcceptButton = null;

            _isBlocked = WofFolderCompressor.IsFolderBlockedForCompression(_folderPath, out _blockReason);

            BuildUi();
            StartEstimateAsync();
        }

        private void BuildUi()
        {
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 68;
            header.BackColor = Theme.BgSurface;
            header.Padding = new Padding(14, 10, 14, 8);
            header.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                    Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, _isBlocked ? Theme.AlertAccent : Theme.AccentBright, 3);
                }
            };

            Label lblTitle = new Label();
            lblTitle.Dock = DockStyle.Top;
            lblTitle.Height = 24;
            lblTitle.Font = Theme.FontTitle;
            lblTitle.ForeColor = Theme.TextPrimary;
            lblTitle.Text = "Прозрачное NTFS WOF-сжатие папки (compact.exe)";

            _lblPath = new Label();
            _lblPath.Dock = DockStyle.Fill;
            _lblPath.Font = Theme.FontMono;
            _lblPath.ForeColor = Theme.TextSecondary;
            _lblPath.AutoEllipsis = true;
            _lblPath.Text = _folderPath;

            header.Controls.Add(_lblPath);
            header.Controls.Add(lblTitle);

            Panel body = new Panel();
            body.Dock = DockStyle.Fill;
            body.BackColor = Theme.BgBase;
            body.Padding = new Padding(14, 12, 14, 12);

            // Top metric cards
            TableLayoutPanel cardsGrid = new TableLayoutPanel();
            cardsGrid.Dock = DockStyle.Top;
            cardsGrid.Height = 84;
            cardsGrid.ColumnCount = 3;
            cardsGrid.RowCount = 1;
            cardsGrid.BackColor = Theme.BgBase;
            cardsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 32f));
            cardsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 34f));
            cardsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 34f));

            _cardCurrent = new DarkMetricCard("Текущий размер");
            _cardCurrent.SetMetric("Оценка...", Theme.TextSecondary, Theme.BorderStrong);

            _cardEstimate = new DarkMetricCard("Прогноз экономии");
            _cardEstimate.SetMetric("Оценка...", Theme.TextSecondary, Theme.InfoAccent);

            _cardRecommend = new DarkMetricCard("Рекомендация");
            _cardRecommend.Margin = new Padding(0);
            _cardRecommend.SetMetric(_isBlocked ? "Заблокировано" : "Анализ...", _isBlocked ? Theme.AlertText : Theme.TextSecondary, _isBlocked ? Theme.AlertAccent : Theme.BorderStrong);

            cardsGrid.Controls.Add(_cardCurrent, 0, 0);
            cardsGrid.Controls.Add(_cardEstimate, 1, 0);
            cardsGrid.Controls.Add(_cardRecommend, 2, 0);

            // Summary info panel
            Panel summaryHost = new Panel();
            summaryHost.Dock = DockStyle.Top;
            summaryHost.Height = 52;
            summaryHost.Padding = new Padding(0, 10, 0, 0);
            summaryHost.BackColor = Theme.BgBase;

            _lblSummary = new Label();
            _lblSummary.Dock = DockStyle.Fill;
            _lblSummary.Font = Theme.FontSmall;
            _lblSummary.ForeColor = _isBlocked ? Theme.AlertText : Theme.TextSecondary;
            _lblSummary.Text = _isBlocked
                ? "Операция заблокирована: " + _blockReason
                : "Выполняется быстрая оценка сжимаемости файлов выборки...";
            summaryHost.Controls.Add(_lblSummary);

            // Algorithm selection row
            Panel algoPanel = new Panel();
            algoPanel.Dock = DockStyle.Top;
            algoPanel.Height = 44;
            algoPanel.Padding = new Padding(0, 8, 0, 4);
            algoPanel.BackColor = Theme.BgBase;

            Label lblAlgo = new Label();
            lblAlgo.Dock = DockStyle.Left;
            lblAlgo.Width = 148;
            lblAlgo.Font = Theme.FontBold;
            lblAlgo.ForeColor = Theme.TextSecondary;
            lblAlgo.TextAlign = ContentAlignment.MiddleLeft;
            lblAlgo.Text = "Алгоритм WOF:";

            _cmbAlgorithm = new DarkComboBox();
            _cmbAlgorithm.Dock = DockStyle.Left;
            _cmbAlgorithm.Width = 310;
            _cmbAlgorithm.Items.Add("LZX — максимальное сжатие");
            _cmbAlgorithm.Items.Add("XPRESS16K — быстрее");
            _cmbAlgorithm.SelectedIndex = 0;
            _cmbAlgorithm.Enabled = !_isBlocked;
            _cmbAlgorithm.SelectedIndexChanged += delegate { UpdateSliderPrompt(); };

            algoPanel.Controls.Add(_cmbAlgorithm);
            algoPanel.Controls.Add(lblAlgo);

            // Progress block
            Panel progPanel = new Panel();
            progPanel.Dock = DockStyle.Top;
            progPanel.Height = 56;
            progPanel.Padding = new Padding(0, 12, 0, 4);
            progPanel.BackColor = Theme.BgBase;

            _lblStatus = new Label();
            _lblStatus.Dock = DockStyle.Top;
            _lblStatus.Height = 22;
            _lblStatus.Font = Theme.FontSmall;
            _lblStatus.ForeColor = Theme.TextSecondary;
            _lblStatus.AutoEllipsis = true;
            _lblStatus.Text = _isBlocked ? "Сжатие недоступно для данной папки." : "Готово к сжатию. Программы продолжат читать файлы прозрачно.";

            _progressBar = new DarkProgressBar();
            _progressBar.Dock = DockStyle.Bottom;
            _progressBar.Height = 10;
            _progressBar.Minimum = 0;
            _progressBar.Maximum = 100;
            _progressBar.Value = 0;

            progPanel.Controls.Add(_progressBar);
            progPanel.Controls.Add(_lblStatus);

            // Tactile slide-to-confirm
            Panel slideHost = new Panel();
            slideHost.Dock = DockStyle.Top;
            slideHost.Height = 56;
            slideHost.Padding = new Padding(0, 12, 0, 0);
            slideHost.BackColor = Theme.BgBase;

            _slideCompress = new DarkSlideToConfirm("Потяните вправо, чтобы сжать папку (LZX)");
            _slideCompress.Dock = DockStyle.Fill;
            _slideCompress.Enabled = !_isBlocked;
            _slideCompress.Confirmed += OnSlideCompressConfirmed;
            slideHost.Controls.Add(_slideCompress);

            body.Controls.Add(slideHost);
            body.Controls.Add(progPanel);
            body.Controls.Add(algoPanel);
            body.Controls.Add(summaryHost);
            body.Controls.Add(cardsGrid);

            // Footer
            Panel footer = new Panel();
            footer.Dock = DockStyle.Bottom;
            footer.Height = 52;
            footer.BackColor = Theme.BgSurface;
            footer.Padding = new Padding(12, 10, 12, 10);
            footer.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                }
            };

            _btnDecompress = new DarkButton("Распаковать (compact /u)", ButtonVariant.Secondary, 196, 30);
            _btnDecompress.Dock = DockStyle.Left;
            _btnDecompress.Enabled = !_isBlocked;
            _btnDecompress.Click += OnDecompressClick;

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 8;

            _btnCancelOp = new DarkButton("Отменить операцию", ButtonVariant.Caution, 156, 30);
            _btnCancelOp.Dock = DockStyle.Left;
            _btnCancelOp.Enabled = false;
            _btnCancelOp.Click += OnCancelOpClick;

            _btnClose = new DarkButton("Закрыть", ButtonVariant.Ghost, 104, 30);
            _btnClose.Dock = DockStyle.Right;
            _btnClose.DialogResult = DialogResult.OK;

            footer.Controls.Add(_btnClose);
            footer.Controls.Add(_btnCancelOp);
            footer.Controls.Add(sp1);
            footer.Controls.Add(_btnDecompress);

            this.CancelButton = _btnClose;
            this.AcceptButton = null;

            this.Controls.Add(body);
            this.Controls.Add(header);
            this.Controls.Add(footer);
        }

        private bool IsLzxSelected()
        {
            return _cmbAlgorithm.SelectedIndex == 0;
        }

        private void UpdateSliderPrompt()
        {
            string algo = IsLzxSelected() ? "LZX" : "XPRESS16K";
            _slideCompress.PromptText = "Потяните вправо, чтобы сжать папку (" + algo + ")";
        }

        private void StartEstimateAsync()
        {
            if (_isBlocked)
            {
                _cardCurrent.SetMetric("—", Theme.TextMuted, Theme.BorderSubtle);
                _cardEstimate.SetMetric("—", Theme.TextMuted, Theme.BorderSubtle);
                return;
            }

            _estimateCts = new CancellationTokenSource();
            CancellationToken ct = _estimateCts.Token;

            ThreadPool.QueueUserWorkItem(delegate
            {
                CompressionEstimate est = WofFolderCompressor.EstimateCompression(_folderPath, ct);
                if (ct.IsCancellationRequested)
                {
                    return;
                }
                SafeUi(delegate
                {
                    ApplyEstimate(est);
                });
            });
        }

        private void ApplyEstimate(CompressionEstimate est)
        {
            if (est == null)
            {
                return;
            }

            _cardCurrent.SetMetric(
                FormatHelper.FormatBytes(est.TotalBytes),
                Theme.TextPrimary,
                Theme.BorderStrong);

            string pct = (est.EstimatedRatio * 100.0).ToString("F1", CultureInfo.GetCultureInfo("ru-RU"));
            _cardEstimate.SetMetric(
                "~" + FormatHelper.FormatBytes(est.EstimatedSavedBytes) + " (" + pct + "%)",
                est.Recommended ? Theme.AccentBright : Theme.WarnText,
                est.Recommended ? Theme.AccentBright : Theme.WarnAccent);

            if (est.Recommended)
            {
                _cardRecommend.SetMetric("Рекомендуется", Theme.AccentSoftText, Theme.AccentBright);
                _cardRecommend.Subtitle = "Выборка: " + est.SampledFiles + " файлов";
            }
            else
            {
                _cardRecommend.SetMetric("Малоэффективно", Theme.WarnText, Theme.WarnAccent);
                _cardRecommend.Subtitle = "В папке медиа/архивы";
            }

            _lblSummary.Text = string.IsNullOrEmpty(est.Summary)
                ? (est.Recommended ? "Рекомендуется сжатие LZX." : "Малоэффективно — в папке медиа/архивы.")
                : est.Summary;
            _lblSummary.ForeColor = est.Recommended ? Theme.TextSecondary : Theme.WarnText;
        }

        private void OnSlideCompressConfirmed(object sender, EventArgs e)
        {
            if (_isBusy || _isBlocked)
            {
                return;
            }
            bool useLzx = IsLzxSelected();
            RunCompactAsync(true, useLzx);
        }

        private void OnDecompressClick(object sender, EventArgs e)
        {
            if (_isBusy || _isBlocked)
            {
                return;
            }

            DialogResult ans = DarkMessageBox.Show(
                this,
                "Распаковать все сжатые файлы в папке обратно на диск (compact /u)?\r\n\r\n" + _folderPath,
                "Распаковка WOF",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (ans != DialogResult.Yes)
            {
                return;
            }

            RunCompactAsync(false, false);
        }

        private void RunCompactAsync(bool compress, bool useLzx)
        {
            _isBusy = true;
            if (_opCts != null)
            {
                try { _opCts.Dispose(); } catch { }
            }
            _opCts = new CancellationTokenSource();
            CancellationToken ct = _opCts.Token;

            SetBusyState(true);
            _progressBar.Value = 5;
            _lblStatus.ForeColor = Theme.TextPrimary;
            _lblStatus.Text = compress
                ? "Запуск WOF-сжатия (" + (useLzx ? "LZX" : "XPRESS16K") + ")..."
                : "Запуск распаковки (compact /u)...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                Action<string, int> progress = delegate(string msg, int pct)
                {
                    SafeUi(delegate
                    {
                        _lblStatus.Text = msg ?? "";
                        _progressBar.Value = Math.Max(0, Math.Min(100, pct));
                    });
                };

                CompressionResult res = compress
                    ? WofFolderCompressor.CompressFolder(_folderPath, useLzx, ct, progress)
                    : WofFolderCompressor.DecompressFolder(_folderPath, ct, progress);

                SafeUi(delegate
                {
                    _isBusy = false;
                    SetBusyState(false);
                    _progressBar.Value = 100;
                    _lblStatus.Text = res.Message;
                    _lblStatus.ForeColor = res.Success ? Theme.AccentSoftText : Theme.WarnText;

                    if (res.Success)
                    {
                        Changed = true;
                        _cardCurrent.SetMetric(
                            FormatHelper.FormatBytes(res.BytesAfter),
                            Theme.AccentSoftText,
                            Theme.AccentBright);
                    }

                    _slideCompress.Reset();

                    DarkMessageBox.Show(
                        this,
                        res.Message,
                        res.Success ? "Операция завершена" : "Результат операции",
                        MessageBoxButtons.OK,
                        res.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                });
            });
        }

        private void OnCancelOpClick(object sender, EventArgs e)
        {
            if (_opCts != null && !_opCts.IsCancellationRequested)
            {
                _btnCancelOp.Enabled = false;
                _lblStatus.Text = "Остановка compact.exe...";
                try { _opCts.Cancel(); } catch { }
            }
        }

        private void SetBusyState(bool busy)
        {
            _cmbAlgorithm.Enabled = !busy && !_isBlocked;
            _slideCompress.Enabled = !busy && !_isBlocked;
            _btnDecompress.Enabled = !busy && !_isBlocked;
            _btnCancelOp.Enabled = busy;
            _btnClose.Enabled = !busy;
        }

        private void SafeUi(Action action)
        {
            if (IsDisposed || Disposing || !IsHandleCreated)
            {
                return;
            }
            try
            {
                BeginInvoke(action);
            }
            catch
            {
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_isBusy && _opCts != null && !_opCts.IsCancellationRequested)
            {
                try { _opCts.Cancel(); } catch { }
            }
            if (_estimateCts != null && !_estimateCts.IsCancellationRequested)
            {
                try { _estimateCts.Cancel(); } catch { }
            }
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_estimateCts != null)
                {
                    try { _estimateCts.Cancel(); } catch { }
                    try { _estimateCts.Dispose(); } catch { }
                    _estimateCts = null;
                }
                if (_opCts != null)
                {
                    try { _opCts.Cancel(); } catch { }
                    try { _opCts.Dispose(); } catch { }
                    _opCts = null;
                }
            }
            base.Dispose(disposing);
        }
    }
}
