using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DiskTriage
{
    // =========================================================================
    // 9. DarkTextBox — Borderless TextBox in 1px themed host with placeholder
    // =========================================================================
    public class DarkTextBox : Panel
    {
        private readonly TextBox _inner;
        private readonly Label _lblPlaceholder;
        private bool _focused;

        public TextBox InnerTextBox { get { return _inner; } }

        public new event EventHandler TextChanged;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public override string Text
        {
            get { return _inner.Text; }
            set
            {
                _inner.Text = value ?? "";
                UpdatePlaceholderVisibility();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string PlaceholderText
        {
            get { return _lblPlaceholder.Text; }
            set
            {
                _lblPlaceholder.Text = value ?? "";
                UpdatePlaceholderVisibility();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool ReadOnly
        {
            get { return _inner.ReadOnly; }
            set
            {
                _inner.ReadOnly = value;
                // WinForms resets BackColor to SystemColors.Control on ReadOnly=true — restore dark surface!
                _inner.BackColor = Theme.BgInput;
                _inner.ForeColor = Theme.TextPrimary;
                UpdatePlaceholderVisibility();
                Invalidate();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool Multiline
        {
            get { return _inner.Multiline; }
            set
            {
                _inner.Multiline = value;
                Padding = value ? new Padding(8, 6, 6, 6) : new Padding(8, 6, 8, 5);
                if (value)
                {
                    _inner.Dock = DockStyle.Fill;
                }
                else
                {
                    _inner.Dock = DockStyle.Fill;
                }
                UpdatePlaceholderVisibility();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public ScrollBars ScrollBars
        {
            get { return _inner.ScrollBars; }
            set { _inner.ScrollBars = value; }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool WordWrap
        {
            get { return _inner.WordWrap; }
            set { _inner.WordWrap = value; }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public Font TextBoxFont
        {
            get { return _inner.Font; }
            set
            {
                if (value != null)
                {
                    _inner.Font = value;
                    _lblPlaceholder.Font = value;
                }
            }
        }

        public DarkTextBox()
        {
            DoubleBuffered = true;
            BackColor = Theme.BgInput;
            Padding = new Padding(8, 6, 8, 5);
            Height = 30;

            _inner = new TextBox();
            _inner.BorderStyle = BorderStyle.None;
            _inner.Dock = DockStyle.Fill;
            _inner.BackColor = Theme.BgInput;
            _inner.ForeColor = Theme.TextPrimary;
            _inner.Font = Theme.FontBase;

            _lblPlaceholder = new Label();
            _lblPlaceholder.AutoSize = false;
            _lblPlaceholder.Dock = DockStyle.Fill;
            _lblPlaceholder.BackColor = Theme.BgInput;
            _lblPlaceholder.ForeColor = Theme.TextMuted;
            _lblPlaceholder.Font = Theme.FontBase;
            _lblPlaceholder.TextAlign = ContentAlignment.MiddleLeft;
            _lblPlaceholder.Cursor = Cursors.IBeam;
            _lblPlaceholder.Visible = false;
            _lblPlaceholder.Click += delegate { _inner.Focus(); };

            _inner.GotFocus += delegate
            {
                _focused = true;
                UpdatePlaceholderVisibility();
                Invalidate();
            };
            _inner.LostFocus += delegate
            {
                _focused = false;
                UpdatePlaceholderVisibility();
                Invalidate();
            };
            _inner.TextChanged += delegate
            {
                UpdatePlaceholderVisibility();
                EventHandler handler = TextChanged;
                if (handler != null)
                {
                    handler(this, EventArgs.Empty);
                }
            };

            Controls.Add(_lblPlaceholder);
            Controls.Add(_inner);
            _lblPlaceholder.BringToFront();

            Theme.ApplyDarkScrollbars(_inner, false);
        }

        public void SelectTop()
        {
            _inner.SelectionStart = 0;
            _inner.SelectionLength = 0;
        }

        private void UpdatePlaceholderVisibility()
        {
            _lblPlaceholder.Visible =
                !_inner.Multiline &&
                !_inner.ReadOnly &&
                !_focused &&
                string.IsNullOrEmpty(_inner.Text) &&
                !string.IsNullOrEmpty(_lblPlaceholder.Text);
        }

        protected override void OnClick(EventArgs e)
        {
            base.OnClick(e);
            _inner.Focus();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Color borderColor = (_focused && !_inner.ReadOnly) ? Theme.BorderAccent : Theme.BorderSubtle;
            using (Pen pen = new Pen(borderColor, 1f))
            {
                e.Graphics.DrawRectangle(pen, 0, 0, Width - 1, Height - 1);
            }
        }
    }

    // =========================================================================
    // 10. DarkCheckBox — Custom flat black-green checkbox (no Win32 white box)
    // =========================================================================
    public class DarkCheckBox : CheckBox
    {
        private bool _hovered;

        public DarkCheckBox()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            AutoSize = false;
            Height = 26;
            BackColor = Color.Transparent;
            ForeColor = Theme.TextSecondary;
            Font = Theme.FontSmall;
            Cursor = Cursors.Hand;
        }

        public DarkCheckBox(string text, int width)
            : this()
        {
            Text = text;
            Width = width;
        }

        protected override void OnMouseEnter(EventArgs e)
        {
            _hovered = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hovered = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnPaint(PaintEventArgs pevent)
        {
            Graphics g = pevent.Graphics;
            Rectangle r = ClientRectangle;
            Color parentBg = (Parent != null && Parent.BackColor != Color.Transparent) ? Parent.BackColor : Theme.BgBase;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                g.FillRectangle(bg, r);
            }

            int boxY = (r.Height - 15) / 2;
            Rectangle box = new Rectangle(1, boxY, 15, 15);

            if (!Enabled)
            {
                g.FillRectangle(Theme.BrushBgSurface, box);
                using (Pen p = new Pen(Theme.BorderDisabled, 1f))
                {
                    g.DrawRectangle(p, box.X, box.Y, box.Width - 1, box.Height - 1);
                }
            }
            else if (Checked)
            {
                g.FillRectangle(Theme.BrushAccentPrimary, box);
                g.DrawRectangle(Theme.PenAccentBright, box.X, box.Y, box.Width - 1, box.Height - 1);
                SmoothingMode prev = g.SmoothingMode;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                try
                {
                    using (Pen checkPen = new Pen(Theme.TextOnAccent, 1.8f))
                    {
                        checkPen.StartCap = LineCap.Round;
                        checkPen.EndCap = LineCap.Round;
                        checkPen.LineJoin = LineJoin.Round;
                        g.DrawLines(checkPen, new PointF[]
                        {
                            new PointF(box.X + 3.2f, box.Y + 7.6f),
                            new PointF(box.X + 6.3f, box.Y + 10.7f),
                            new PointF(box.X + 11.8f, box.Y + 4.4f)
                        });
                    }
                }
                finally
                {
                    g.SmoothingMode = prev;
                }
            }
            else
            {
                g.FillRectangle(Theme.BrushBgInput, box);
                using (Pen p = new Pen(_hovered ? Theme.BorderAccent : Theme.BorderStrong, 1f))
                {
                    g.DrawRectangle(p, box.X, box.Y, box.Width - 1, box.Height - 1);
                }
            }

            Color fg = !Enabled ? Theme.TextDisabled : (Checked || _hovered ? Theme.TextPrimary : ForeColor);
            Rectangle textRect = new Rectangle(22, 0, Math.Max(1, r.Width - 22), r.Height);
            TextRenderer.DrawText(
                g,
                Text,
                Font,
                textRect,
                fg,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    // =========================================================================
    // 13. DarkMessageBox — Dark themed modal alert/confirm (no bright Win32 box)
    // =========================================================================
    public static class DarkMessageBox
    {
        public static DialogResult Show(IWin32Window owner, string message, string title, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            using (Form dlg = new Form())
            {
                Theme.StyleForm(dlg);
                dlg.Text = string.IsNullOrEmpty(title) ? "DiskTriage" : title;
                dlg.FormBorderStyle = FormBorderStyle.FixedDialog;
                dlg.MaximizeBox = false;
                dlg.MinimizeBox = false;
                dlg.ShowInTaskbar = false;
                dlg.StartPosition = owner != null ? FormStartPosition.CenterParent : FormStartPosition.CenterScreen;
                dlg.ClientSize = new Size(460, 175);

                Color accent = Theme.InfoAccent;
                string tagText = "ИНФО";
                TagStyle tagStyle = TagStyle.Info;
                if (icon == MessageBoxIcon.Warning)
                {
                    accent = Theme.WarnAccent;
                    tagText = "ВНИМАНИЕ";
                    tagStyle = TagStyle.Warn;
                }
                else if (icon == MessageBoxIcon.Error)
                {
                    accent = Theme.AlertAccent;
                    tagText = "ОШИБКА";
                    tagStyle = TagStyle.Alert;
                }
                else if (icon == MessageBoxIcon.Question)
                {
                    accent = Theme.AccentBright;
                    tagText = "ПОДТВЕРЖДЕНИЕ";
                    tagStyle = TagStyle.Safe;
                }

                Panel body = new Panel();
                body.Dock = DockStyle.Fill;
                body.BackColor = Theme.BgBase;
                body.Padding = new Padding(18, 14, 18, 12);
                body.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null)
                    {
                        Theme.DrawLeftStripe(e.Graphics, p.ClientRectangle, accent, 3);
                    }
                };

                DarkBadgeLabel badge = new DarkBadgeLabel();
                badge.Location = new Point(18, 12);
                badge.SetBadge(tagText, tagStyle);
                badge.Height = 20;

                Label lblMsg = new Label();
                lblMsg.Location = new Point(18, 40);
                lblMsg.Size = new Size(422, 76);
                lblMsg.Font = Theme.FontBase;
                lblMsg.ForeColor = Theme.TextPrimary;
                lblMsg.Text = message ?? "";

                Size measured = TextRenderer.MeasureText(
                    lblMsg.Text,
                    Theme.FontBase,
                    new Size(420, 400),
                    TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                int desiredTextH = Math.Max(46, Math.Min(260, measured.Height + 12));
                lblMsg.Height = desiredTextH;
                dlg.ClientSize = new Size(460, desiredTextH + 104);

                body.Controls.Add(badge);
                body.Controls.Add(lblMsg);

                Panel footer = new Panel();
                footer.Dock = DockStyle.Bottom;
                footer.Height = 48;
                footer.BackColor = Theme.BgSurface;
                footer.Padding = new Padding(12, 8, 12, 8);
                footer.Paint += delegate(object sender, PaintEventArgs e)
                {
                    Panel p = sender as Panel;
                    if (p != null)
                    {
                        e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, p.Width, 0);
                    }
                };

                if (buttons == MessageBoxButtons.YesNo || buttons == MessageBoxButtons.OKCancel)
                {
                    string okText = buttons == MessageBoxButtons.YesNo ? "Да" : "ОК";
                    string cancelText = buttons == MessageBoxButtons.YesNo ? "Нет" : "Отмена";
                    DialogResult okRes = buttons == MessageBoxButtons.YesNo ? DialogResult.Yes : DialogResult.OK;
                    DialogResult cancelRes = buttons == MessageBoxButtons.YesNo ? DialogResult.No : DialogResult.Cancel;

                    DarkButton btnCancel = new DarkButton(cancelText, ButtonVariant.Ghost, 96, 30);
                    btnCancel.Dock = DockStyle.Right;
                    btnCancel.DialogResult = cancelRes;

                    Panel spacer = new Panel();
                    spacer.Dock = DockStyle.Right;
                    spacer.Width = 8;

                    DarkButton btnOk = new DarkButton(okText, icon == MessageBoxIcon.Warning ? ButtonVariant.Caution : ButtonVariant.Primary, 96, 30);
                    btnOk.Dock = DockStyle.Right;
                    btnOk.DialogResult = okRes;

                    footer.Controls.Add(btnOk);
                    footer.Controls.Add(spacer);
                    footer.Controls.Add(btnCancel);
                    dlg.CancelButton = btnCancel;
                }
                else
                {
                    DarkButton btnOk = new DarkButton("ОК", ButtonVariant.Secondary, 96, 30);
                    btnOk.Dock = DockStyle.Right;
                    btnOk.DialogResult = DialogResult.OK;
                    footer.Controls.Add(btnOk);
                    dlg.AcceptButton = btnOk;
                    dlg.CancelButton = btnOk;
                }

                dlg.Controls.Add(body);
                dlg.Controls.Add(footer);
                return owner != null ? dlg.ShowDialog(owner) : dlg.ShowDialog();
            }
        }

        public static DialogResult Show(IWin32Window owner, string message, string title)
        {
            return Show(owner, message, title, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
