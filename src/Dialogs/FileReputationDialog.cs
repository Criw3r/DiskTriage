using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace DiskTriage
{
    public class FileReputationDialog : Form
    {
        private readonly string _filePath;
        private FileReputationInfo _info;

        private Label _lblFileName;
        private DarkTextBox _txtPath;
        private Label _lblSizeValue;
        private DarkTextBox _txtSha256;
        private DarkButton _btnCopySha;
        private Label _lblEntropyValue;
        private DarkBadgeLabel _badgeEntropy;
        private DarkBadgeLabel _badgeSignature;
        private Label _lblSignerValue;
        private DarkButton _btnVirusTotal;
        private DarkButton _btnOpenExplorer;
        private DarkButton _btnClose;

        public FileReputationDialog(string filePath)
        {
            _filePath = filePath ?? "";

            Theme.StyleForm(this);
            this.Text = "Репутация и свойства файла";
            this.Size = new Size(680, 440);
            this.MinimumSize = new Size(600, 410);
            this.StartPosition = FormStartPosition.CenterParent;
            this.MaximizeBox = false;
            this.AcceptButton = null;

            BuildUi();
            StartInspectAsync();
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
                    Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, Theme.InfoAccent, 3);
                }
            };

            Label lblTitle = new Label();
            lblTitle.Dock = DockStyle.Top;
            lblTitle.Height = 24;
            lblTitle.Font = Theme.FontTitle;
            lblTitle.ForeColor = Theme.TextPrimary;
            lblTitle.Text = "Репутация, хеш SHA-256 и цифровая подпись";

            _lblFileName = new Label();
            _lblFileName.Dock = DockStyle.Fill;
            _lblFileName.Font = Theme.FontMono;
            _lblFileName.ForeColor = Theme.TextSecondary;
            _lblFileName.AutoEllipsis = true;
            _lblFileName.Text = Path.GetFileName(_filePath);

            header.Controls.Add(_lblFileName);
            header.Controls.Add(lblTitle);

            Panel body = new Panel();
            body.Dock = DockStyle.Fill;
            body.BackColor = Theme.BgBase;
            body.Padding = new Padding(16, 14, 16, 12);

            TableLayoutPanel grid = new TableLayoutPanel();
            grid.Dock = DockStyle.Top;
            grid.Height = 216;
            grid.ColumnCount = 2;
            grid.RowCount = 5;
            grid.BackColor = Theme.BgBase;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 148f));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 38f));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 32f));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 40f));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 36f));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 64f));

            // Row 0: Path
            grid.Controls.Add(MakeFieldLabel("Путь к файлу:"), 0, 0);
            _txtPath = new DarkTextBox();
            _txtPath.Dock = DockStyle.Fill;
            _txtPath.Margin = new Padding(0, 4, 0, 4);
            _txtPath.TextBoxFont = Theme.FontMono;
            _txtPath.ReadOnly = true;
            _txtPath.Text = _filePath;
            grid.Controls.Add(_txtPath, 1, 0);

            // Row 1: Size
            grid.Controls.Add(MakeFieldLabel("Размер:"), 0, 1);
            _lblSizeValue = new Label();
            _lblSizeValue.Dock = DockStyle.Fill;
            _lblSizeValue.Font = Theme.FontMono;
            _lblSizeValue.ForeColor = Theme.TextPrimary;
            _lblSizeValue.TextAlign = ContentAlignment.MiddleLeft;
            _lblSizeValue.Text = "Вычисление...";
            grid.Controls.Add(_lblSizeValue, 1, 1);

            // Row 2: SHA-256 + Copy button
            grid.Controls.Add(MakeFieldLabel("SHA-256:"), 0, 2);
            Panel shaHost = new Panel();
            shaHost.Dock = DockStyle.Fill;
            shaHost.Margin = new Padding(0, 4, 0, 4);
            shaHost.BackColor = Theme.BgBase;

            _btnCopySha = new DarkButton("Копировать SHA-256", ButtonVariant.Secondary, 148, 30);
            _btnCopySha.Dock = DockStyle.Right;
            _btnCopySha.Enabled = false;
            _btnCopySha.Click += OnCopyShaClick;

            Panel shaGap = new Panel();
            shaGap.Dock = DockStyle.Right;
            shaGap.Width = 8;

            _txtSha256 = new DarkTextBox();
            _txtSha256.Dock = DockStyle.Fill;
            _txtSha256.TextBoxFont = Theme.FontMono;
            _txtSha256.ReadOnly = true;
            _txtSha256.Text = "Вычисление SHA-256...";

            shaHost.Controls.Add(_txtSha256);
            shaHost.Controls.Add(shaGap);
            shaHost.Controls.Add(_btnCopySha);
            grid.Controls.Add(shaHost, 1, 2);

            // Row 3: Shannon Entropy + Packed tag
            grid.Controls.Add(MakeFieldLabel("Энтропия Шеннона:"), 0, 3);
            Panel entHost = new Panel();
            entHost.Dock = DockStyle.Fill;
            entHost.BackColor = Theme.BgBase;

            _lblEntropyValue = new Label();
            _lblEntropyValue.Dock = DockStyle.Left;
            _lblEntropyValue.Width = 104;
            _lblEntropyValue.Font = Theme.FontMonoBold;
            _lblEntropyValue.ForeColor = Theme.TextPrimary;
            _lblEntropyValue.TextAlign = ContentAlignment.MiddleLeft;
            _lblEntropyValue.Text = "— / 8.00";

            _badgeEntropy = new DarkBadgeLabel();
            _badgeEntropy.Location = new Point(110, 7);
            _badgeEntropy.Size = new Size(240, 22);
            _badgeEntropy.SetBadge("АНАЛИЗ...", TagStyle.Muted);

            entHost.Controls.Add(_badgeEntropy);
            entHost.Controls.Add(_lblEntropyValue);
            grid.Controls.Add(entHost, 1, 3);

            // Row 4: Digital signature + Publisher
            grid.Controls.Add(MakeFieldLabel("Цифровая подпись:"), 0, 4);
            Panel sigHost = new Panel();
            sigHost.Dock = DockStyle.Fill;
            sigHost.Padding = new Padding(0, 6, 0, 0);
            sigHost.BackColor = Theme.BgBase;

            _badgeSignature = new DarkBadgeLabel();
            _badgeSignature.Location = new Point(0, 6);
            _badgeSignature.Size = new Size(170, 22);
            _badgeSignature.SetBadge("ПРОВЕРКА...", TagStyle.Muted);

            _lblSignerValue = new Label();
            _lblSignerValue.Location = new Point(0, 32);
            _lblSignerValue.Size = new Size(460, 26);
            _lblSignerValue.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _lblSignerValue.Font = Theme.FontSmall;
            _lblSignerValue.ForeColor = Theme.TextSecondary;
            _lblSignerValue.AutoEllipsis = true;
            _lblSignerValue.Text = "Проверка Authenticode-подписи...";

            sigHost.Controls.Add(_lblSignerValue);
            sigHost.Controls.Add(_badgeSignature);
            grid.Controls.Add(sigHost, 1, 4);

            // Privacy notice banner
            Panel notePanel = new Panel();
            notePanel.Dock = DockStyle.Bottom;
            notePanel.Height = 46;
            notePanel.BackColor = Theme.InfoSoftBg;
            notePanel.Padding = new Padding(12, 8, 12, 8);
            notePanel.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    using (Pen pen = new Pen(Theme.InfoSoftBorder, 1f))
                    {
                        e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
                    }
                    Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, Theme.InfoAccent, 3);
                }
            };

            Label lblNote = new Label();
            lblNote.Dock = DockStyle.Fill;
            lblNote.Font = Theme.FontSmall;
            lblNote.ForeColor = Theme.InfoText;
            lblNote.TextAlign = ContentAlignment.MiddleLeft;
            lblNote.Text = "Приватность: кнопка VirusTotal открывает в браузере страницу поиска только по SHA-256 хешу — сам файл никуда не загружается.";
            notePanel.Controls.Add(lblNote);

            body.Controls.Add(notePanel);
            body.Controls.Add(grid);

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

            _btnVirusTotal = new DarkButton("Открыть на VirusTotal (по хешу)", ButtonVariant.Primary, 232, 30);
            _btnVirusTotal.Dock = DockStyle.Left;
            _btnVirusTotal.Enabled = false;
            _btnVirusTotal.Click += OnVirusTotalClick;

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 8;

            _btnOpenExplorer = new DarkButton("Открыть в Проводнике", ButtonVariant.Secondary, 174, 30);
            _btnOpenExplorer.Dock = DockStyle.Left;
            _btnOpenExplorer.Click += OnOpenExplorerClick;

            _btnClose = new DarkButton("Закрыть", ButtonVariant.Ghost, 104, 30);
            _btnClose.Dock = DockStyle.Right;
            _btnClose.DialogResult = DialogResult.OK;

            footer.Controls.Add(_btnClose);
            footer.Controls.Add(_btnOpenExplorer);
            footer.Controls.Add(sp1);
            footer.Controls.Add(_btnVirusTotal);

            this.CancelButton = _btnClose;
            this.Controls.Add(body);
            this.Controls.Add(header);
            this.Controls.Add(footer);
        }

        private static Label MakeFieldLabel(string text)
        {
            Label lbl = new Label();
            lbl.Dock = DockStyle.Fill;
            lbl.Font = Theme.FontBold;
            lbl.ForeColor = Theme.TextSecondary;
            lbl.TextAlign = ContentAlignment.MiddleLeft;
            lbl.Text = text;
            return lbl;
        }

        private void StartInspectAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                FileReputationInfo res = FileReputation.InspectFile(_filePath);
                if (IsDisposed || Disposing || !IsHandleCreated)
                {
                    return;
                }
                try
                {
                    BeginInvoke((Action)delegate
                    {
                        ApplyReputation(res);
                    });
                }
                catch
                {
                }
            });
        }

        private void ApplyReputation(FileReputationInfo info)
        {
            _info = info ?? new FileReputationInfo();
            if (!string.IsNullOrEmpty(_info.FilePath))
            {
                _txtPath.Text = _info.FilePath;
                _lblFileName.Text = Path.GetFileName(_info.FilePath);
            }

            bool exists = !string.IsNullOrEmpty(_info.Sha256) || _info.SizeBytes > 0;
            if (!exists && !File.Exists(_filePath))
            {
                _lblSizeValue.Text = "Файл не найден или недоступен для чтения";
                _lblSizeValue.ForeColor = Theme.AlertText;
                _txtSha256.Text = "—";
                _badgeEntropy.SetBadge("НЕТ ДАННЫХ", TagStyle.Muted);
                _badgeSignature.SetBadge("НЕТ ДАННЫХ", TagStyle.Muted);
                _lblSignerValue.Text = "Не удалось открыть файл.";
                return;
            }

            _lblSizeValue.Text = string.Format(
                CultureInfo.GetCultureInfo("ru-RU"),
                "{0} ({1:N0} байт)",
                FormatHelper.FormatBytes(_info.SizeBytes),
                _info.SizeBytes);

            if (!string.IsNullOrEmpty(_info.Sha256))
            {
                _txtSha256.Text = _info.Sha256;
                _btnCopySha.Enabled = true;
            }
            else
            {
                _txtSha256.Text = "Не удалось вычислить (файл заблокирован)";
            }

            _lblEntropyValue.Text = string.Format(CultureInfo.InvariantCulture, "{0:F2} / 8.00", _info.Entropy);
            if (_info.LooksPacked)
            {
                _lblEntropyValue.ForeColor = Theme.AlertText;
                _badgeEntropy.SetBadge("УПАКОВАН / ВЫСОКАЯ ЭНТРОПИЯ", TagStyle.Alert);
            }
            else if (_info.Entropy >= 7.2)
            {
                _lblEntropyValue.ForeColor = Theme.WarnText;
                _badgeEntropy.SetBadge("ВЫСОКАЯ ЭНТРОПИЯ", TagStyle.Warn);
            }
            else
            {
                _lblEntropyValue.ForeColor = Theme.AccentSoftText;
                _badgeEntropy.SetBadge("НОРМАЛЬНАЯ", TagStyle.Safe);
            }

            if (_info.HasValidSignature)
            {
                _badgeSignature.SetBadge("ПОДПИСАН (VALID)", TagStyle.Safe);
                _lblSignerValue.Text = string.IsNullOrEmpty(_info.SignerName)
                    ? "Издатель подтверждён цифровой подписью."
                    : "Издатель: " + _info.SignerName;
                _lblSignerValue.ForeColor = Theme.TextPrimary;
            }
            else
            {
                _badgeSignature.SetBadge("НЕТ ПОДПИСИ", TagStyle.Warn);
                _lblSignerValue.Text = "Действительная цифровая подпись Authenticode отсутствует.";
                _lblSignerValue.ForeColor = Theme.WarnText;
            }

            _btnVirusTotal.Enabled = !string.IsNullOrEmpty(_info.VirusTotalUrl);
        }

        private void OnCopyShaClick(object sender, EventArgs e)
        {
            if (_info == null || string.IsNullOrEmpty(_info.Sha256))
            {
                return;
            }
            try
            {
                Clipboard.SetText(_info.Sha256);
                _btnCopySha.Text = "Скопировано";
            }
            catch
            {
            }
        }

        private void OnVirusTotalClick(object sender, EventArgs e)
        {
            if (_info == null || !FileReputation.IsValidVirusTotalUrl(_info.VirusTotalUrl))
            {
                return;
            }
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(_info.VirusTotalUrl);
                psi.UseShellExecute = true;
                Process.Start(psi);
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(this, "Не удалось открыть браузер:\r\n" + ex.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void OnOpenExplorerClick(object sender, EventArgs e)
        {
            string target = (_info != null && !string.IsNullOrEmpty(_info.FilePath)) ? _info.FilePath : _filePath;
            if (string.IsNullOrEmpty(target))
            {
                return;
            }
            try
            {
                string clean = FormatHelper.StripLongPath(target);
                Process.Start("explorer.exe", "/select,\"" + clean + "\"");
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(this, "Не удалось открыть Проводник:\r\n" + ex.Message, "Ошибка", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }
}
