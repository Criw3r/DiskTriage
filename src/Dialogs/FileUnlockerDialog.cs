using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace DiskTriage
{
    public class FileUnlockerDialog : Form
    {
        private DarkComboBox _cmbFiles;
        private DarkButton _btnBrowse;
        private DarkButton _btnRefresh;
        private Label _lblFileStatus;
        private DarkListView _lvProcesses;
        private DarkButton _btnKillAndDelete;
        private DarkButton _btnQuarantine;
        private DarkButton _btnDeleteOnReboot;
        private DarkButton _btnClose;

        private readonly List<string> _paths = new List<string>();
        private List<LockingProcessInfo> _lockers = new List<LockingProcessInfo>();
        private string _currentPath = "";

        public bool Changed { get; private set; }

        public FileUnlockerDialog(List<string> initialLockedPaths)
        {
            Theme.StyleForm(this);
            this.Text = "Разблокировка и удаление файлов";
            this.Size = new Size(880, 560);
            this.MinimumSize = new Size(720, 440);
            this.StartPosition = FormStartPosition.CenterParent;

            if (initialLockedPaths != null)
            {
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < initialLockedPaths.Count; i++)
                {
                    string p = initialLockedPaths[i];
                    if (!string.IsNullOrEmpty(p) && seen.Add(p))
                    {
                        _paths.Add(p);
                    }
                }
            }

            BuildUi();

            if (_paths.Count > 0)
            {
                _cmbFiles.SelectedIndex = 0;
            }
            else
            {
                InspectCurrentFile();
            }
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
                    Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, Theme.WarnAccent, 3);
                }
            };

            Label lblTitle = new Label();
            lblTitle.Dock = DockStyle.Top;
            lblTitle.Height = 24;
            lblTitle.Font = Theme.FontTitle;
            lblTitle.ForeColor = Theme.TextPrimary;
            lblTitle.Text = "Анализ блокировок (Windows Restart Manager)";

            Label lblSub = new Label();
            lblSub.Dock = DockStyle.Fill;
            lblSub.Font = Theme.FontSmall;
            lblSub.ForeColor = Theme.TextSecondary;
            lblSub.Text = "Показывает процессы, удерживающие файл. Критические системные процессы защищены от завершения.";

            header.Controls.Add(lblSub);
            header.Controls.Add(lblTitle);

            // File selector bar
            Panel fileBar = new Panel();
            fileBar.Dock = DockStyle.Top;
            fileBar.Height = 46;
            fileBar.BackColor = Theme.BgBase;
            fileBar.Padding = new Padding(12, 8, 12, 8);

            _btnRefresh = new DarkButton("Проверить", ButtonVariant.Secondary, 102, 28);
            _btnRefresh.Dock = DockStyle.Right;
            _btnRefresh.Click += delegate { InspectCurrentFile(); };

            Panel spF1 = new Panel();
            spF1.Dock = DockStyle.Right;
            spF1.Width = 8;

            _btnBrowse = new DarkButton("Выбрать файл…", ButtonVariant.Primary, 134, 28);
            _btnBrowse.Dock = DockStyle.Right;
            _btnBrowse.Click += OnBrowseFileClick;

            Panel spF2 = new Panel();
            spF2.Dock = DockStyle.Right;
            spF2.Width = 8;

            _cmbFiles = new DarkComboBox();
            _cmbFiles.Dock = DockStyle.Fill;
            for (int i = 0; i < _paths.Count; i++)
            {
                _cmbFiles.Items.Add(_paths[i]);
            }
            _cmbFiles.SelectedIndexChanged += delegate
            {
                _currentPath = _cmbFiles.SelectedItem as string ?? "";
                InspectCurrentFile();
            };

            fileBar.Controls.Add(_cmbFiles);
            fileBar.Controls.Add(spF2);
            fileBar.Controls.Add(_btnBrowse);
            fileBar.Controls.Add(spF1);
            fileBar.Controls.Add(_btnRefresh);

            // Status strip
            Panel statusBar = new Panel();
            statusBar.Dock = DockStyle.Top;
            statusBar.Height = 26;
            statusBar.BackColor = Theme.BgBase;
            statusBar.Padding = new Padding(12, 0, 12, 4);

            _lblFileStatus = new Label();
            _lblFileStatus.Dock = DockStyle.Fill;
            _lblFileStatus.Font = Theme.FontSmall;
            _lblFileStatus.ForeColor = Theme.TextSecondary;
            _lblFileStatus.AutoEllipsis = true;
            statusBar.Controls.Add(_lblFileStatus);

            // Process table
            Panel body = new Panel();
            body.Dock = DockStyle.Fill;
            body.BackColor = Theme.BgBase;
            body.Padding = new Padding(12, 4, 12, 12);

            _lvProcesses = new DarkListView();
            _lvProcesses.Columns.Add("PID", 76, HorizontalAlignment.Right);
            _lvProcesses.Columns.Add("Процесс", 170);
            _lvProcesses.Columns.Add("Приложение", 210);
            _lvProcesses.Columns.Add("Статус", 160);
            _lvProcesses.Columns.Add("Путь к процессу", 220);
            _lvProcesses.FillColumnIndex = 4;
            _lvProcesses.SelectedIndexChanged += delegate { UpdateActionButtons(); };

            body.Controls.Add(DarkListView.WrapInBorder(_lvProcesses));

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

            _btnKillAndDelete = new DarkButton("Завершить процесс и удалить", ButtonVariant.Danger, 218, 30);
            _btnKillAndDelete.Dock = DockStyle.Left;
            _btnKillAndDelete.Click += OnKillAndDeleteClick;

            Panel sp1 = new Panel();
            sp1.Dock = DockStyle.Left;
            sp1.Width = 8;

            _btnQuarantine = new DarkButton("В Карантин", ButtonVariant.Caution, 118, 30);
            _btnQuarantine.Dock = DockStyle.Left;
            _btnQuarantine.Click += OnQuarantineClick;

            Panel sp2 = new Panel();
            sp2.Dock = DockStyle.Left;
            sp2.Width = 8;

            _btnDeleteOnReboot = new DarkButton("Удалить при перезагрузке", ButtonVariant.Secondary, 198, 30);
            _btnDeleteOnReboot.Dock = DockStyle.Left;
            _btnDeleteOnReboot.Click += OnDeleteOnRebootClick;

            _btnClose = new DarkButton("Закрыть", ButtonVariant.Ghost, 104, 30);
            _btnClose.Dock = DockStyle.Right;
            _btnClose.DialogResult = DialogResult.OK;

            footer.Controls.Add(_btnClose);
            footer.Controls.Add(_btnDeleteOnReboot);
            footer.Controls.Add(sp2);
            footer.Controls.Add(_btnQuarantine);
            footer.Controls.Add(sp1);
            footer.Controls.Add(_btnKillAndDelete);

            this.CancelButton = _btnClose;
            this.Controls.Add(body);
            this.Controls.Add(statusBar);
            this.Controls.Add(fileBar);
            this.Controls.Add(header);
            this.Controls.Add(footer);
        }

        private void OnBrowseFileClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "Выберите файл для проверки блокировок";
                ofd.Filter = "Все файлы (*.*)|*.*";
                ofd.CheckFileExists = true;
                ofd.DereferenceLinks = false;
                if (ofd.ShowDialog(this) == DialogResult.OK && !string.IsNullOrEmpty(ofd.FileName))
                {
                    AddAndSelectPath(ofd.FileName);
                }
            }
        }

        private void AddAndSelectPath(string path)
        {
            int idx = -1;
            for (int i = 0; i < _paths.Count; i++)
            {
                if (string.Equals(_paths[i], path, StringComparison.OrdinalIgnoreCase))
                {
                    idx = i;
                    break;
                }
            }
            if (idx < 0)
            {
                _paths.Add(path);
                _cmbFiles.Items.Add(path);
                idx = _paths.Count - 1;
            }
            _cmbFiles.SelectedIndex = idx;
            _currentPath = path;
            InspectCurrentFile();
        }

        private void InspectCurrentFile()
        {
            _lvProcesses.BeginUpdate();
            _lvProcesses.Items.Clear();
            _lockers = new List<LockingProcessInfo>();

            if (string.IsNullOrEmpty(_currentPath))
            {
                _lblFileStatus.Text = "Выберите заблокированный файл из списка или нажмите «Выбрать файл…».";
                _lvProcesses.EndUpdate();
                UpdateActionButtons();
                return;
            }

            if (!File.Exists(_currentPath))
            {
                _lblFileStatus.Text = "Файл уже отсутствует на диске: " + _currentPath;
                _lvProcesses.EndUpdate();
                UpdateActionButtons();
                return;
            }

            string redReason;
            bool isRed = SafeDeleter.IsRedZonePath(_currentPath, out redReason);
            _lockers = FileUnlocker.GetLockingProcesses(_currentPath);

            for (int i = 0; i < _lockers.Count; i++)
            {
                LockingProcessInfo lp = _lockers[i];
                ListViewItem lvi = new ListViewItem(lp.Pid.ToString(CultureInfo.InvariantCulture));
                lvi.SubItems.Add(lp.ProcessName);
                lvi.SubItems.Add(lp.AppName);
                lvi.SubItems.Add(lp.IsCriticalSystem ? "Системный (защищён)" : "Можно закрыть");
                lvi.SubItems.Add(lp.ExecutablePath);
                lvi.Tag = lp;
                _lvProcesses.Items.Add(lvi);
            }
            _lvProcesses.EndUpdate();

            if (isRed)
            {
                _lblFileStatus.Text = "ЗАЩИЩЕНО RED-ZONE (" + redReason + ") — удаление и карантин запрещены.";
            }
            else if (_lockers.Count == 0)
            {
                _lblFileStatus.Text = "Блокирующие процессы не обнаружены. Можно перенести в Карантин или удалить.";
            }
            else
            {
                _lblFileStatus.Text = string.Format("Обнаружено блокирующих процессов: {0}. Выберите некритический процесс или используйте отложенное удаление.", _lockers.Count);
            }

            UpdateActionButtons();
        }

        private void UpdateActionButtons()
        {
            bool exists = !string.IsNullOrEmpty(_currentPath) && File.Exists(_currentPath);
            string qReason;
            bool canQuarantine = exists && QuarantineManager.CanQuarantineFile(_currentPath, out qReason);
            string rReason;
            bool canReboot = exists && FormatHelper.IsAdministrator() && FileUnlocker.CanScheduleDeleteOnReboot(_currentPath, out rReason);

            bool hasNonCriticalLocker = false;
            bool hasCriticalOnly = _lockers.Count > 0;
            for (int i = 0; i < _lockers.Count; i++)
            {
                if (!_lockers[i].IsCriticalSystem)
                {
                    hasNonCriticalLocker = true;
                    hasCriticalOnly = false;
                    break;
                }
            }

            if (_lvProcesses.SelectedItems.Count > 0)
            {
                LockingProcessInfo sel = _lvProcesses.SelectedItems[0].Tag as LockingProcessInfo;
                if (sel != null && sel.IsCriticalSystem)
                {
                    hasNonCriticalLocker = false;
                }
            }

            string redReason;
            bool blockedByRed = !exists ||
                SafeDeleter.IsRedZonePath(_currentPath, out redReason) ||
                NativeWin32.HasReparsePointInPath(_currentPath) ||
                FileUnlocker.IsMicrosoftWindowsBinary(_currentPath);

            _btnKillAndDelete.Enabled = !blockedByRed && (_lockers.Count == 0 || (hasNonCriticalLocker && !hasCriticalOnly));
            _btnQuarantine.Enabled = canQuarantine;
            _btnDeleteOnReboot.Enabled = canReboot;
        }

        private bool ConfirmAction(string title, string details, string slideText)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = title;
                dlg.Size = new Size(640, 290);
                dlg.MinimumSize = new Size(520, 250);
                dlg.StartPosition = FormStartPosition.CenterParent;

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.BackColor = Theme.BgBase;
                body.Padding = new Padding(14);

                DarkTextBox txt = new DarkTextBox();
                txt.Dock = DockStyle.Fill;
                txt.Multiline = true;
                txt.ReadOnly = true;
                txt.ScrollBars = ScrollBars.Vertical;
                txt.TextBoxFont = Theme.FontMono;
                txt.Text = details;
                body.Controls.Add(txt);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 60;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 10, 12, 10);

                DarkButton btnCancel = new DarkButton("Отмена", ButtonVariant.Ghost, 100, 38);
                btnCancel.Dock = DockStyle.Right;
                btnCancel.DialogResult = DialogResult.Cancel;

                Panel sp = new Panel();
                sp.Dock = DockStyle.Right;
                sp.Width = 10;

                DarkSlideToConfirm slide = new DarkSlideToConfirm(slideText);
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
                dlg.Controls.Add(footer);
                return dlg.ShowDialog(this) == DialogResult.OK;
            }
        }

        private void OnKillAndDeleteClick(object sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_currentPath) || !File.Exists(_currentPath)) return;

            string redReason;
            if (SafeDeleter.IsRedZonePath(_currentPath, out redReason) ||
                NativeWin32.HasReparsePointInPath(_currentPath) ||
                FileUnlocker.IsMicrosoftWindowsBinary(_currentPath))
            {
                DarkMessageBox.Show(this, "Удаление заблокировано: защищённый системный файл, Red-Zone или символическая ссылка.", "Заблокировано", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                InspectCurrentFile();
                return;
            }

            List<LockingProcessInfo> toKill = new List<LockingProcessInfo>();
            if (_lvProcesses.SelectedItems.Count > 0)
            {
                LockingProcessInfo sel = _lvProcesses.SelectedItems[0].Tag as LockingProcessInfo;
                if (sel != null)
                {
                    if (sel.IsCriticalSystem)
                    {
                        DarkMessageBox.Show(this, "Выбранный процесс является критическим системным и защищён от завершения.", "Заблокировано", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    toKill.Add(sel);
                }
            }
            else
            {
                for (int i = 0; i < _lockers.Count; i++)
                {
                    if (!_lockers[i].IsCriticalSystem) toKill.Add(_lockers[i]);
                }
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("Целевой файл: " + _currentPath);
            if (toKill.Count > 0)
            {
                sb.AppendLine("Будут завершены процессы:");
                for (int i = 0; i < toKill.Count; i++)
                {
                    sb.AppendLine(string.Format("  - {0} (PID {1})", toKill[i].ProcessName, toKill[i].Pid));
                }
            }
            sb.AppendLine("После разблокировки файл будет удалён с диска.");

            if (!ConfirmAction("Подтверждение разблокировки и удаления", sb.ToString(), "Потяните вправо, чтобы разблокировать и удалить"))
            {
                return;
            }

            StringBuilder log = new StringBuilder();
            for (int i = 0; i < toKill.Count; i++)
            {
                string msg;
                FileUnlocker.TerminateLockingProcess(toKill[i], out msg);
                log.AppendLine(msg);
            }

            int err;
            bool deleted = NativeWin32.TryDeleteFile(_currentPath, out err);
            if (deleted)
            {
                Changed = true;
                log.AppendLine("Файл успешно удалён.");
            }
            else
            {
                log.AppendLine(string.Format("Не удалось удалить файл (код Win32 {0}). Попробуйте «Удалить при перезагрузке».", err));
            }

            InspectCurrentFile();
            DarkMessageBox.Show(this, log.ToString(), deleted ? "Файл удалён" : "Результат операции", MessageBoxButtons.OK, deleted ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void OnQuarantineClick(object sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_currentPath) || !File.Exists(_currentPath)) return;

            string details = "Файл будет перемещён в изолированный Карантин (DTQ1 + SHA-256):\r\n" +
                             _currentPath + "\r\n\r\n" +
                             "При необходимости его можно будет восстановить в окне «Карантин…».";
            if (!ConfirmAction("Перемещение в Карантин", details, "Потяните вправо, чтобы поместить в Карантин"))
            {
                return;
            }

            for (int i = 0; i < _lockers.Count; i++)
            {
                if (!_lockers[i].IsCriticalSystem)
                {
                    string killMsg;
                    FileUnlocker.TerminateLockingProcess(_lockers[i], out killMsg);
                }
            }

            QuarantineEntry entry;
            string msg;
            bool ok = QuarantineManager.QuarantineFile(_currentPath, "Ручная изоляция", Path.GetFileName(_currentPath), "FileUnlockerDialog", out entry, out msg);
            if (ok)
            {
                Changed = true;
            }
            InspectCurrentFile();
            DarkMessageBox.Show(this, msg, ok ? "Помещено в Карантин" : "Ошибка Карантина", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void OnDeleteOnRebootClick(object sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_currentPath) || !File.Exists(_currentPath)) return;

            string details = "Файл будет поставлен в очередь удаления при следующей перезагрузке Windows (MoveFileExW / PendingFileRenameOperations):\r\n" +
                             _currentPath;
            if (!ConfirmAction("Удаление при перезагрузке", details, "Потяните вправо, чтобы запланировать удаление"))
            {
                return;
            }

            string msg;
            bool ok = FileUnlocker.ScheduleDeleteOnReboot(_currentPath, out msg);
            if (ok)
            {
                Changed = true;
            }
            DarkMessageBox.Show(this, msg, ok ? "Запланировано" : "Ошибка", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
    }
}
