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
    // 7. DarkMetricCard — Flat engineering stat card with optional 2px top accent
    // =========================================================================
    public class DarkMetricCard : Panel
    {
        private readonly Label _lblTitle;
        private readonly Label _lblValue;
        private readonly Label _lblSub;
        private Color _topAccentColor = Color.Empty;

        public Label ValueLabel { get { return _lblValue; } }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string Title
        {
            get { return _lblTitle.Text; }
            set { _lblTitle.Text = value ?? ""; }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string Value
        {
            get { return _lblValue.Text; }
            set
            {
                _lblValue.Text = value ?? "—";
                bool muted = string.IsNullOrEmpty(value) || value == "—" || value == "0 Б";
                _lblValue.ForeColor = muted ? Theme.TextMuted : Theme.TextPrimary;
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string Subtitle
        {
            get { return _lblSub.Text; }
            set
            {
                _lblSub.Text = value ?? "";
                _lblSub.Visible = !string.IsNullOrEmpty(_lblSub.Text);
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public Color TopAccentColor
        {
            get { return _topAccentColor; }
            set
            {
                if (_topAccentColor != value)
                {
                    _topAccentColor = value;
                    Invalidate();
                }
            }
        }

        public DarkMetricCard()
            : this("")
        {
        }

        public DarkMetricCard(string title)
        {
            DoubleBuffered = true;
            Dock = DockStyle.Fill;
            Margin = new Padding(0, 0, 8, 0);
            Padding = new Padding(10, 8, 10, 6);
            BackColor = Theme.BgSurface;

            _lblTitle = new Label();
            _lblTitle.Dock = DockStyle.Top;
            _lblTitle.Height = 18;
            _lblTitle.Font = Theme.FontSmall;
            _lblTitle.ForeColor = Theme.TextSecondary;
            _lblTitle.Text = title ?? "";
            _lblTitle.AutoEllipsis = true;

            _lblValue = new Label();
            _lblValue.Dock = DockStyle.Fill;
            _lblValue.Font = Theme.FontCardValue;
            _lblValue.ForeColor = Theme.TextMuted;
            _lblValue.Text = "—";
            _lblValue.TextAlign = ContentAlignment.MiddleLeft;
            _lblValue.AutoEllipsis = true;

            _lblSub = new Label();
            _lblSub.Dock = DockStyle.Bottom;
            _lblSub.Height = 15;
            _lblSub.Font = Theme.FontSmall;
            _lblSub.ForeColor = Theme.TextMuted;
            _lblSub.Visible = false;
            _lblSub.AutoEllipsis = true;

            Controls.Add(_lblValue);
            Controls.Add(_lblSub);
            Controls.Add(_lblTitle);
        }

        public void SetMetric(string value, Color? valueColor, Color? topAccent)
        {
            _lblValue.Text = value ?? "—";
            if (valueColor.HasValue)
            {
                _lblValue.ForeColor = valueColor.Value;
            }
            else
            {
                bool muted = string.IsNullOrEmpty(value) || value == "—" || value == "0 Б";
                _lblValue.ForeColor = muted ? Theme.TextMuted : Theme.TextPrimary;
            }
            TopAccentColor = topAccent.HasValue ? topAccent.Value : Color.Empty;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Rectangle r = ClientRectangle;
            e.Graphics.DrawRectangle(Theme.PenBorderSubtle, 0, 0, r.Width - 1, r.Height - 1);
            if (!_topAccentColor.IsEmpty)
            {
                using (SolidBrush br = new SolidBrush(_topAccentColor))
                {
                    e.Graphics.FillRectangle(br, 1, 1, Math.Max(0, r.Width - 2), 2);
                }
            }
        }
    }

    // =========================================================================
    // 8. DarkSectionPanel — Replaces light-gray WinForms GroupBox
    // =========================================================================
    public class DarkSectionPanel : Panel
    {
        private readonly Panel _header;
        private readonly Label _lblTitle;
        private readonly Label _lblHint;
        private readonly Panel _content;

        public Panel ContentPanel { get { return _content; } }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string Title
        {
            get { return _lblTitle.Text; }
            set { _lblTitle.Text = (value ?? "").ToUpperInvariant(); }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string Hint
        {
            get { return _lblHint.Text; }
            set
            {
                _lblHint.Text = value ?? "";
                _lblHint.Visible = !string.IsNullOrEmpty(_lblHint.Text);
            }
        }

        public DarkSectionPanel()
            : this("", "")
        {
        }

        public DarkSectionPanel(string title, string hint)
        {
            DoubleBuffered = true;
            BackColor = Theme.BgSurface;
            Padding = new Padding(1);

            _header = new Panel();
            _header.Dock = DockStyle.Top;
            _header.Height = 28;
            _header.BackColor = Theme.BgElevated;
            _header.Padding = new Padding(10, 0, 10, 0);
            _header.Paint += delegate(object sender, PaintEventArgs e)
            {
                Panel p = sender as Panel;
                if (p != null)
                {
                    e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, p.Height - 1, p.Width, p.Height - 1);
                }
            };

            _lblTitle = new Label();
            _lblTitle.Dock = DockStyle.Fill;
            _lblTitle.Font = Theme.FontSmallBold;
            _lblTitle.ForeColor = Theme.TextSecondary;
            _lblTitle.TextAlign = ContentAlignment.MiddleLeft;
            _lblTitle.Text = (title ?? "").ToUpperInvariant();
            _lblTitle.AutoEllipsis = true;

            _lblHint = new Label();
            _lblHint.Dock = DockStyle.Right;
            _lblHint.AutoSize = true;
            _lblHint.Font = Theme.FontSmall;
            _lblHint.ForeColor = Theme.TextMuted;
            _lblHint.TextAlign = ContentAlignment.MiddleRight;
            _lblHint.Padding = new Padding(8, 6, 0, 0);
            _lblHint.Text = hint ?? "";
            _lblHint.Visible = !string.IsNullOrEmpty(hint);

            _header.Controls.Add(_lblTitle);
            _header.Controls.Add(_lblHint);

            _content = new Panel();
            _content.Dock = DockStyle.Fill;
            _content.BackColor = Theme.BgInput;
            _content.Padding = new Padding(0);

            Controls.Add(_content);
            Controls.Add(_header);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.DrawRectangle(Theme.PenBorderSubtle, 0, 0, Width - 1, Height - 1);
        }
    }

    // =========================================================================
    // 11. DarkBadgeLabel — Crisp flat pill for verdicts and Admin badge
    // =========================================================================
    public class DarkBadgeLabel : Control
    {
        private TagStyle _badgeStyle = TagStyle.Neutral;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public TagStyle BadgeStyle
        {
            get { return _badgeStyle; }
            set
            {
                if (_badgeStyle != value)
                {
                    _badgeStyle = value;
                    Invalidate();
                }
            }
        }

        public DarkBadgeLabel()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            Height = 26;
            Width = 140;
            Font = Theme.FontTag;
            TabStop = false;
        }

        public void SetBadge(string text, TagStyle style)
        {
            Text = text ?? "";
            _badgeStyle = style;
            Size sz = TextRenderer.MeasureText(Text, Font, new Size(420, Height), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            Width = Math.Max(80, sz.Width + 20);
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width <= 2 || r.Height <= 2) return;

            Color bg;
            Color border;
            Color fg;
            Color stripe;
            Theme.GetTagColors(_badgeStyle, out bg, out border, out fg, out stripe);

            using (SolidBrush br = new SolidBrush(bg))
            {
                g.FillRectangle(br, r);
            }
            using (Pen pen = new Pen(border, 1f))
            {
                g.DrawRectangle(pen, 0, 0, r.Width - 1, r.Height - 1);
            }

            TextRenderer.DrawText(
                g,
                Text,
                Font,
                r,
                fg,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    // =========================================================================
    // 12. DarkStatusBar — Replaces bright WinForms StatusStrip
    // =========================================================================
    public class DarkStatusBar : Panel
    {
        private readonly DarkProgressBar _progressBar;
        private readonly Label _lblStatus;
        private readonly Label _lblFreed;

        public DarkProgressBar ProgressBar { get { return _progressBar; } }
        public Label StatusLabel { get { return _lblStatus; } }
        public Label FreedLabel { get { return _lblFreed; } }

        public DarkStatusBar()
        {
            DoubleBuffered = true;
            Dock = DockStyle.Bottom;
            Height = 30;
            BackColor = Theme.BgSurface;
            Padding = new Padding(12, 0, 12, 0);

            Panel progressHost = new Panel();
            progressHost.Dock = DockStyle.Left;
            progressHost.Width = 192;
            progressHost.BackColor = Theme.BgSurface;

            _progressBar = new DarkProgressBar();
            _progressBar.Location = new Point(0, 11);
            _progressBar.Size = new Size(180, 8);
            progressHost.Controls.Add(_progressBar);

            _lblFreed = new Label();
            _lblFreed.Dock = DockStyle.Right;
            _lblFreed.AutoSize = true;
            _lblFreed.Font = Theme.FontMonoBold;
            _lblFreed.ForeColor = Theme.TextMuted;
            _lblFreed.TextAlign = ContentAlignment.MiddleRight;
            _lblFreed.Padding = new Padding(12, 7, 0, 0);
            _lblFreed.Text = "Освобождено: 0 Б";

            _lblStatus = new Label();
            _lblStatus.Dock = DockStyle.Fill;
            _lblStatus.Font = Theme.FontSmall;
            _lblStatus.ForeColor = Theme.TextSecondary;
            _lblStatus.TextAlign = ContentAlignment.MiddleLeft;
            _lblStatus.AutoEllipsis = true;
            _lblStatus.Text = "Готово к работе.";

            Controls.Add(_lblStatus);
            Controls.Add(_lblFreed);
            Controls.Add(progressHost);
        }

        public void SetFreedText(string text, bool highlightGreen)
        {
            _lblFreed.Text = text ?? "";
            _lblFreed.ForeColor = highlightGreen ? Theme.AccentBright : Theme.TextMuted;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.DrawLine(Theme.PenBorderSubtle, 0, 0, Width, 0);
        }
    }
}
