using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Windows.Forms;

namespace DiskTriage
{
    public class QuarantineDialog : Form
    {
        private DarkListView _lvEntries;
        private Label _lblSummary;
        private DarkButton _btnRestore;
        private DarkButton _btnDelete;
        private DarkButton _btnOpenDir;
        private DarkButton _btnRefresh;
        private DarkButton _btnClose;
        private List<QuarantineEntry> _entries = new List<QuarantineEntry>();

        public bool Changed { get; private set; }

        public QuarantineDialog()
        {
            Theme.StyleForm(this);
            this.Text = "Карантин DiskTriage";
            this.Size = new Size(920, 560);
            this.MinimumSize = new Size(740, 440);
            this.StartPosition = FormStartPosition.CenterParent;

            BuildUi();
            ReloadEntries();
        }

        private void BuildUi()
        {
            Panel header = new Panel();
            header.Dock = DockStyle.Top;
            header.Height = 64;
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
            lblTitle.Text = "Изолированные файлы (Карантин)";

            _lblSummary = new Label();
            _lblSummary.Dock = DockStyle.Fill;
            _lblSummary.Font = Theme.FontSmall;
            _lblSummary.ForeColor = Theme.TextSecondary;
            _lblSummary.Text = "Файлы хранятся в обратимом формате DTQ1 и не могут быть запущены. Восстановление проверяет SHA-256.";

            header.Controls.Add(_lblSummary);
            header.Controls.Add(lblTitle);

            Panel body = new Panel();
            body.Dock = DockStyle.Fill;
            body.BackColor = Theme.BgBase;
            body.Padding = new Padding(12);

            _lvEntries = new DarkListView();
            _lvEntries.Columns.Add("Дата", 132);
            _lvEntries.Columns.Add("Файл", 170);
            _lvEntries.Columns.Add("Угроза", 210);
            _lvEntries.Columns.Add("Размер", 96, HorizontalAlignment.Right);
            _lvEntries.Columns.Add("Исходный путь", 260);
            _lvEntries.FillColumnIndex = 4;
            _lvEntries.SelectedIndexChanged += delegate { UpdateButtons(); };

            body.Controls.Add(DarkListView.WrapInBorder(_lvEntries));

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

            _btnRestore = new DarkButton("Восстановить выбранное", ButtonVariant.Primary, 196, 30);
            _btnRestore.Dock = DockStyle.Left;
            _btnRestore.Click += OnRestoreClick;

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 8;

            _btnDelete = new DarkButton("Удалить навсегда", ButtonVariant.Danger, 152, 30);
            _btnDelete.Dock = DockStyle.Left;
            _btnDelete.Click += OnDeleteClick;

            Panel sp2 = new Panel();
            sp2.Dock = DockStyle.Left;
            sp2.Width = 8;

            _btnOpenDir = new DarkButton("Открыть папку карантина", ButtonVariant.Ghost, 188, 30);
            _btnOpenDir.Dock = DockStyle.Left;
            _btnOpenDir.Click += OnOpenDirClick;

            Panel sp3 = new Panel();
            sp3.Dock = DockStyle.Left;
            sp3.Width = 8;

            _btnRefresh = new DarkButton("Обновить", ButtonVariant.Ghost, 94, 30);
            _btnRefresh.Dock = DockStyle.Left;
            _btnRefresh.Click += delegate { ReloadEntries(); };

            _btnClose = new DarkButton("Закрыть", ButtonVariant.Secondary, 108, 30);
            _btnClose.Dock = DockStyle.Right;
            _btnClose.DialogResult = DialogResult.OK;

            footer.Controls.Add(_btnClose);
            footer.Controls.Add(_btnRefresh);
            footer.Controls.Add(sp3);
            footer.Controls.Add(_btnOpenDir);
            footer.Controls.Add(sp2);
            footer.Controls.Add(_btnDelete);
            footer.Controls.Add(sp1);
            footer.Controls.Add(_btnRestore);

            this.CancelButton = _btnClose;
            this.Controls.Add(body);
            this.Controls.Add(header);
            this.Controls.Add(footer);
        }

        private void ReloadEntries()
        {
            _entries = QuarantineManager.ListEntries();
            _lvEntries.BeginUpdate();
            _lvEntries.Items.Clear();

            long totalBytes = 0;
            for (int i = 0; i < _entries.Count; i++)
            {
                QuarantineEntry entry = _entries[i];
                totalBytes += entry.SizeBytes;

                string dateText = entry.QuarantinedAtUtc == DateTime.MinValue
                    ? ""
                    : entry.QuarantinedAtUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture);
                string fileName = Path.GetFileName(entry.OriginalPath);
                if (string.IsNullOrEmpty(fileName)) fileName = entry.Id;
                string threat = !string.IsNullOrEmpty(entry.ThreatTitle)
                    ? entry.ThreatTitle
                    : (!string.IsNullOrEmpty(entry.ThreatCategory) ? entry.ThreatCategory : "Ручная изоляция");

                ListViewItem lvi = new ListViewItem(dateText);
                lvi.SubItems.Add(fileName);
                lvi.SubItems.Add(threat);
                lvi.SubItems.Add(FormatHelper.FormatBytes(entry.SizeBytes));
                lvi.SubItems.Add(entry.OriginalPath);
                lvi.Tag = entry;
                _lvEntries.Items.Add(lvi);
            }
            _lvEntries.EndUpdate();

            _lblSummary.Text = string.Format(
                "Файлов в Карантине: {0}  |  Суммарный размер: {1}  |  Папка: {2}",
                _entries.Count,
                FormatHelper.FormatBytes(totalBytes),
                FormatHelper.GetQuarantineDirectory());

            UpdateButtons();
        }

        private QuarantineEntry GetSelectedEntry()
        {
            if (_lvEntries.SelectedItems.Count == 0) return null;
            return _lvEntries.SelectedItems[0].Tag as QuarantineEntry;
        }

        private void UpdateButtons()
        {
            bool hasSel = GetSelectedEntry() != null;
            _btnRestore.Enabled = hasSel;
            _btnDelete.Enabled = hasSel;
        }

        private void OnRestoreClick(object sender, EventArgs e)
        {
            QuarantineEntry entry = GetSelectedEntry();
            if (entry == null) return;

            DialogResult ans = DarkMessageBox.Show(
                this,
                "Восстановить файл по исходному пути?\r\n\r\n" +
                entry.OriginalPath + "\r\n\r\n" +
                "Перед восстановлением будет проверена контрольная сумма SHA-256.",
                "Восстановление из Карантина",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (ans != DialogResult.Yes) return;

            string msg;
            bool ok = QuarantineManager.RestoreFile(entry, out msg);
            if (ok)
            {
                Changed = true;
                ReloadEntries();
            }

            DarkMessageBox.Show(
                this,
                msg,
                ok ? "Файл восстановлен" : "Ошибка восстановления",
                MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void OnDeleteClick(object sender, EventArgs e)
        {
            QuarantineEntry entry = GetSelectedEntry();
            if (entry == null) return;

            DialogResult ans = DarkMessageBox.Show(
                this,
                "Окончательно удалить запись из Карантина? Это действие необратимо.\r\n\r\n" +
                "Файл: " + entry.OriginalPath + "\r\n" +
                "Размер: " + FormatHelper.FormatBytes(entry.SizeBytes),
                "Удаление из Карантина",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (ans != DialogResult.Yes) return;

            string msg;
            bool ok = QuarantineManager.DeleteQuarantineEntry(entry, out msg);
            if (ok)
            {
                Changed = true;
                ReloadEntries();
            }

            DarkMessageBox.Show(
                this,
                msg,
                ok ? "Удалено из Карантина" : "Ошибка удаления",
                MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void OnOpenDirClick(object sender, EventArgs e)
        {
            string dir = FormatHelper.GetQuarantineDirectory();
            try
            {
                if (!Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                Process.Start("explorer.exe", "\"" + dir + "\"");
            }
            catch (Exception ex)
            {
                DarkMessageBox.Show(
                    this,
                    "Не удалось открыть папку Карантина:\r\n" + ex.Message,
                    "Ошибка",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
            }
        }
    }
}
