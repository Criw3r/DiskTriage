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
    // 15. DarkSlideToConfirm — Tactile drag-to-confirm safety slider (>= 92%)
    // =========================================================================
    public class DarkSlideToConfirm : Control
    {
        private const float ConfirmThreshold = 0.92f;
        private const int HandleWidth = 46;
        private const int HandlePad = 3;

        private readonly Timer _springTimer;
        private readonly Timer _confirmTimer;
        private string _promptText = "Потяните вправо для подтверждения";
        private string _confirmedText = "ПОДТВЕРЖДЕНО";
        private float _progress;
        private bool _dragging;
        private bool _hovered;
        private bool _confirmed;
        private int _dragOffsetX;

        public event EventHandler Confirmed;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string PromptText
        {
            get { return _promptText; }
            set
            {
                _promptText = value ?? "";
                Invalidate();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string ConfirmedText
        {
            get { return _confirmedText; }
            set
            {
                _confirmedText = string.IsNullOrEmpty(value) ? "ПОДТВЕРЖДЕНО" : value;
                Invalidate();
            }
        }

        public bool IsConfirmed
        {
            get { return _confirmed; }
        }

        public DarkSlideToConfirm()
            : this("Потяните вправо для подтверждения")
        {
        }

        public DarkSlideToConfirm(string promptText)
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            _promptText = promptText ?? "";
            Height = 40;
            MinimumSize = new Size(220, 40);
            Cursor = Cursors.Hand;
            TabStop = true;

            _springTimer = new Timer();
            _springTimer.Interval = 16;
            _springTimer.Tick += OnSpringTick;

            _confirmTimer = new Timer();
            _confirmTimer.Interval = 130;
            _confirmTimer.Tick += OnConfirmTimerTick;
        }

        public void Reset()
        {
            _springTimer.Stop();
            _confirmTimer.Stop();
            _confirmed = false;
            _dragging = false;
            _progress = 0f;
            Invalidate();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_springTimer != null)
                {
                    _springTimer.Stop();
                    _springTimer.Tick -= OnSpringTick;
                    _springTimer.Dispose();
                }
                if (_confirmTimer != null)
                {
                    _confirmTimer.Stop();
                    _confirmTimer.Tick -= OnConfirmTimerTick;
                    _confirmTimer.Dispose();
                }
            }
            base.Dispose(disposing);
        }

        private int GetMaxTravel()
        {
            return Math.Max(1, Width - HandlePad * 2 - HandleWidth);
        }

        private Rectangle GetHandleRect()
        {
            int x = HandlePad + (int)Math.Round(_progress * GetMaxTravel());
            return new Rectangle(x, HandlePad, HandleWidth, Math.Max(10, Height - HandlePad * 2));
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

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (!Enabled || _confirmed || e.Button != MouseButtons.Left) return;

            Rectangle handle = GetHandleRect();
            Rectangle grabZone = new Rectangle(Math.Max(0, handle.Left - 8), 0, handle.Width + 24, Height);
            if (grabZone.Contains(e.Location))
            {
                _springTimer.Stop();
                _dragging = true;
                _dragOffsetX = e.X - handle.Left;
                Capture = true;
                Invalidate();
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (!_dragging || _confirmed) return;

            int maxTravel = GetMaxTravel();
            float raw = (float)(e.X - _dragOffsetX - HandlePad) / (float)maxTravel;
            _progress = Math.Max(0f, Math.Min(1f, raw));
            Invalidate();

            if (_progress >= 0.985f)
            {
                CompleteConfirmation();
            }
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (!_dragging) return;

            _dragging = false;
            Capture = false;

            if (_confirmed) return;

            if (_progress >= ConfirmThreshold)
            {
                CompleteConfirmation();
            }
            else if (_progress > 0f)
            {
                _springTimer.Start();
            }
            Invalidate();
        }

        private void CompleteConfirmation()
        {
            if (_confirmed) return;
            _dragging = false;
            Capture = false;
            _springTimer.Stop();
            _confirmed = true;
            _progress = 1f;
            Invalidate();
            _confirmTimer.Start();
        }

        private void OnSpringTick(object sender, EventArgs e)
        {
            _progress *= 0.76f;
            if (_progress <= 0.008f)
            {
                _progress = 0f;
                _springTimer.Stop();
            }
            Invalidate();
        }

        private void OnConfirmTimerTick(object sender, EventArgs e)
        {
            _confirmTimer.Stop();
            EventHandler handler = Confirmed;
            if (handler != null)
            {
                handler(this, EventArgs.Empty);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width < 40 || r.Height < 20) return;

            // Dark track base
            g.FillRectangle(Theme.BrushBgInput, r);

            Rectangle handle = GetHandleRect();

            // Emerald fill trailing behind handle
            if (_progress > 0.001f || _confirmed)
            {
                int fillRight = _confirmed ? (r.Width - 1) : Math.Min(r.Width - 1, handle.Left + handle.Width / 2);
                int fillW = Math.Max(0, fillRight - 1);
                if (fillW > 0)
                {
                    Rectangle fillRect = new Rectangle(1, 1, fillW, r.Height - 2);
                    g.FillRectangle(Theme.BrushAccentPrimary, fillRect);
                    using (Pen topLine = new Pen(Theme.AccentBright, 1f))
                    {
                        g.DrawLine(topLine, fillRect.Left, fillRect.Top, fillRect.Right - 1, fillRect.Top);
                    }
                }
            }

            // Center prompt or confirmed label
            if (_confirmed)
            {
                Rectangle confirmedRect = new Rectangle(10, 0, Math.Max(20, handle.Left - 14), r.Height);
                if (confirmedRect.Width < 120)
                {
                    confirmedRect = new Rectangle(10, 0, r.Width - 20, r.Height);
                }
                TextRenderer.DrawText(
                    g,
                    _confirmedText,
                    Theme.FontBold,
                    confirmedRect,
                    Theme.TextOnAccent,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }
            else
            {
                // Prompt to the right of handle (fades out gently as handle approaches)
                int rightTextLeft = handle.Right + 10;
                int rightTextW = r.Width - rightTextLeft - 12;
                if (rightTextW > 40 && _progress < 0.72f)
                {
                    float fade = Math.Max(0f, Math.Min(1f, 1f - (_progress / 0.72f)));
                    Color textColor = LerpColor(Theme.BgInput, Theme.TextSecondary, fade);
                    Rectangle textRect = new Rectangle(rightTextLeft, 0, rightTextW, r.Height);
                    TextRenderer.DrawText(
                        g,
                        _promptText,
                        Theme.FontBold,
                        textRect,
                        textColor,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                }

                // Active cue inside green fill once past halfway
                if (_progress >= 0.45f)
                {
                    int leftW = Math.Max(0, handle.Left - 14);
                    if (leftW > 80)
                    {
                        string cue = _progress >= ConfirmThreshold ? _confirmedText : "ПРОДОЛЖАЙТЕ ВПРАВО...";
                        Rectangle cueRect = new Rectangle(8, 0, leftW, r.Height);
                        TextRenderer.DrawText(
                            g,
                            cue,
                            Theme.FontSmallBold,
                            cueRect,
                            Theme.TextOnAccent,
                            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                    }
                }
            }

            // Outer border
            Color borderColor = (_confirmed || _dragging)
                ? Theme.AccentBright
                : (_hovered ? Theme.BorderAccent : Theme.BorderStrong);
            using (Pen borderPen = new Pen(borderColor, 1f))
            {
                g.DrawRectangle(borderPen, 0, 0, r.Width - 1, r.Height - 1);
            }

            // Tactile handle block
            Color handleFill = _confirmed
                ? Theme.AccentBright
                : (_dragging ? Theme.AccentPrimary : (_hovered ? Theme.BgRowHover : Theme.BgElevated));
            Color handleBorder = (_confirmed || _dragging || _hovered) ? Theme.AccentBright : Theme.BorderStrong;
            using (SolidBrush hBr = new SolidBrush(handleFill))
            {
                g.FillRectangle(hBr, handle);
            }
            using (Pen hPen = new Pen(handleBorder, 1f))
            {
                g.DrawRectangle(hPen, handle.X, handle.Y, handle.Width - 1, handle.Height - 1);
            }

            // Vector icon inside handle: double chevron >> or checkmark
            SmoothingMode prev = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            try
            {
                float cx = handle.Left + handle.Width / 2.0f;
                float cy = handle.Top + handle.Height / 2.0f;
                if (_confirmed)
                {
                    using (Pen chkPen = new Pen(Theme.TextOnAccent, 2.0f))
                    {
                        chkPen.StartCap = LineCap.Round;
                        chkPen.EndCap = LineCap.Round;
                        chkPen.LineJoin = LineJoin.Round;
                        g.DrawLines(chkPen, new PointF[]
                        {
                            new PointF(cx - 6.0f, cy + 0.5f),
                            new PointF(cx - 1.5f, cy + 5.0f),
                            new PointF(cx + 6.5f, cy - 4.5f)
                        });
                    }
                }
                else
                {
                    Color chevColor = _dragging ? Theme.TextOnAccent : Theme.AccentBright;
                    using (Pen chevPen = new Pen(chevColor, 1.8f))
                    {
                        chevPen.StartCap = LineCap.Round;
                        chevPen.EndCap = LineCap.Round;
                        chevPen.LineJoin = LineJoin.Round;

                        // Left chevron >
                        g.DrawLines(chevPen, new PointF[]
                        {
                            new PointF(cx - 6.0f, cy - 5.0f),
                            new PointF(cx - 1.0f, cy),
                            new PointF(cx - 6.0f, cy + 5.0f)
                        });

                        // Right chevron >
                        g.DrawLines(chevPen, new PointF[]
                        {
                            new PointF(cx + 0.5f, cy - 5.0f),
                            new PointF(cx + 5.5f, cy),
                            new PointF(cx + 0.5f, cy + 5.0f)
                        });
                    }
                }
            }
            finally
            {
                g.SmoothingMode = prev;
            }
        }

        private static Color LerpColor(Color a, Color b, float t)
        {
            float clamped = Math.Max(0f, Math.Min(1f, t));
            int r = (int)Math.Round(a.R + (b.R - a.R) * clamped);
            int gr = (int)Math.Round(a.G + (b.G - a.G) * clamped);
            int bl = (int)Math.Round(a.B + (b.B - a.B) * clamped);
            return Color.FromArgb(r, gr, bl);
        }
    }

    // =========================================================================
    // 16. DarkToggleSwitch — Smooth animated 34x18 graphite->emerald switch
    // =========================================================================
    public class DarkToggleSwitch : Control
    {
        private readonly Timer _animTimer;
        private bool _checked;
        private bool _hovered;
        private float _animPos;

        public event EventHandler CheckedChanged;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool Checked
        {
            get { return _checked; }
            set
            {
                if (_checked != value)
                {
                    _checked = value;
                    if (IsHandleCreated)
                    {
                        if (!_animTimer.Enabled) _animTimer.Start();
                    }
                    else
                    {
                        _animPos = _checked ? 1f : 0f;
                    }
                    Invalidate();
                    EventHandler handler = CheckedChanged;
                    if (handler != null)
                    {
                        handler(this, EventArgs.Empty);
                    }
                }
            }
        }

        public DarkToggleSwitch()
            : this("", 160)
        {
        }

        public DarkToggleSwitch(string text, int width)
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            Text = text ?? "";
            Width = width;
            Height = 26;
            Font = Theme.FontSmall;
            ForeColor = Theme.TextSecondary;
            Cursor = Cursors.Hand;
            TabStop = true;

            _animTimer = new Timer();
            _animTimer.Interval = 16;
            _animTimer.Tick += OnAnimTick;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_animTimer != null)
                {
                    _animTimer.Stop();
                    _animTimer.Tick -= OnAnimTick;
                    _animTimer.Dispose();
                }
            }
            base.Dispose(disposing);
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            float target = _checked ? 1f : 0f;
            float diff = target - _animPos;
            if (Math.Abs(diff) <= 0.03f)
            {
                _animPos = target;
                _animTimer.Stop();
            }
            else
            {
                _animPos += diff * 0.28f;
            }
            Invalidate();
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

        protected override void OnClick(EventArgs e)
        {
            if (Enabled)
            {
                Checked = !Checked;
            }
            base.OnClick(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (Enabled && (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter))
            {
                Checked = !Checked;
                e.Handled = true;
                e.SuppressKeyPress = true;
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            Color parentBg = (Parent != null && Parent.BackColor != Color.Transparent) ? Parent.BackColor : Theme.BgBase;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                g.FillRectangle(bg, r);
            }

            const int trackW = 34;
            const int trackH = 18;
            int ty = (r.Height - trackH) / 2;
            Rectangle trackRect = new Rectangle(1, ty, trackW, trackH);

            Color trackFill;
            Color trackBorder;
            Color knobColor;

            if (!Enabled)
            {
                trackFill = Theme.BgDisabled;
                trackBorder = Theme.BorderDisabled;
                knobColor = Theme.TextDisabled;
            }
            else
            {
                trackFill = LerpColor(Theme.BgElevated, Theme.AccentPrimary, _animPos);
                Color offBorder = _hovered ? Theme.BorderAccent : Theme.BorderStrong;
                trackBorder = LerpColor(offBorder, Theme.AccentBright, _animPos);
                knobColor = LerpColor(_hovered ? Theme.TextPrimary : Theme.TextSecondary, Theme.TextOnAccent, _animPos);
            }

            SmoothingMode prev = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            try
            {
                using (GraphicsPath path = CreateRoundedPill(trackRect))
                {
                    using (SolidBrush fillBr = new SolidBrush(trackFill))
                    {
                        g.FillPath(fillBr, path);
                    }
                    using (Pen borderPen = new Pen(trackBorder, 1f))
                    {
                        g.DrawPath(borderPen, path);
                    }
                }

                float knobSize = 12f;
                float minX = trackRect.Left + 3f;
                float maxX = trackRect.Right - knobSize - 3f;
                float knobX = minX + (maxX - minX) * _animPos;
                float knobY = trackRect.Top + (trackH - knobSize) / 2f;

                using (SolidBrush knobBr = new SolidBrush(knobColor))
                {
                    g.FillEllipse(knobBr, knobX, knobY, knobSize, knobSize);
                }
            }
            finally
            {
                g.SmoothingMode = prev;
            }

            if (!string.IsNullOrEmpty(Text))
            {
                Color fg = !Enabled ? Theme.TextDisabled : (_checked || _hovered ? Theme.TextPrimary : ForeColor);
                Rectangle textRect = new Rectangle(trackRect.Right + 8, 0, Math.Max(1, r.Width - trackRect.Right - 8), r.Height);
                TextRenderer.DrawText(
                    g,
                    Text,
                    Font,
                    textRect,
                    fg,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            }
        }

        private static GraphicsPath CreateRoundedPill(Rectangle rect)
        {
            GraphicsPath path = new GraphicsPath();
            int d = rect.Height;
            path.AddArc(rect.X, rect.Y, d, d, 90, 180);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 180);
            path.CloseFigure();
            return path;
        }

        private static Color LerpColor(Color a, Color b, float t)
        {
            float clamped = Math.Max(0f, Math.Min(1f, t));
            int r = (int)Math.Round(a.R + (b.R - a.R) * clamped);
            int gr = (int)Math.Round(a.G + (b.G - a.G) * clamped);
            int bl = (int)Math.Round(a.B + (b.B - a.B) * clamped);
            return Color.FromArgb(r, gr, bl);
        }
    }

    // =========================================================================
    // 17. DarkStepSlider — Tactile discrete engineering slider with tick marks
    // =========================================================================
    public class DarkStepSlider : Control
    {
        private readonly Timer _animTimer;
        private string _labelPrefix = "";
        private string[] _stepLabels = new string[] { "0" };
        private int _selectedIndex;
        private float _displayPos;
        private bool _dragging;
        private bool _hovered;
        private int _trackWidth = 104;
        private int _valueBadgeWidth = 52;

        public event EventHandler SelectedIndexChanged;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string LabelPrefix
        {
            get { return _labelPrefix; }
            set
            {
                _labelPrefix = value ?? "";
                Invalidate();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public string[] StepLabels
        {
            get { return _stepLabels; }
            set
            {
                _stepLabels = (value != null && value.Length > 0) ? value : new string[] { "0" };
                if (_selectedIndex >= _stepLabels.Length)
                {
                    _selectedIndex = _stepLabels.Length - 1;
                }
                _displayPos = (float)_selectedIndex;
                Invalidate();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int SelectedIndex
        {
            get { return _selectedIndex; }
            set
            {
                int clamped = Math.Max(0, Math.Min(_stepLabels.Length - 1, value));
                if (_selectedIndex != clamped)
                {
                    _selectedIndex = clamped;
                    if (IsHandleCreated && !_dragging)
                    {
                        if (!_animTimer.Enabled) _animTimer.Start();
                    }
                    else
                    {
                        _displayPos = (float)_selectedIndex;
                    }
                    Invalidate();
                    EventHandler handler = SelectedIndexChanged;
                    if (handler != null)
                    {
                        handler(this, EventArgs.Empty);
                    }
                }
            }
        }

        public string SelectedLabel
        {
            get
            {
                if (_stepLabels != null && _selectedIndex >= 0 && _selectedIndex < _stepLabels.Length)
                {
                    return _stepLabels[_selectedIndex];
                }
                return "";
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int TrackWidth
        {
            get { return _trackWidth; }
            set
            {
                _trackWidth = Math.Max(56, value);
                Invalidate();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int ValueBadgeWidth
        {
            get { return _valueBadgeWidth; }
            set
            {
                _valueBadgeWidth = Math.Max(40, value);
                Invalidate();
            }
        }

        public DarkStepSlider()
            : this("", new string[] { "1", "2" }, 0)
        {
        }

        public DarkStepSlider(string labelPrefix, string[] stepLabels, int defaultIndex)
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            _labelPrefix = labelPrefix ?? "";
            _stepLabels = (stepLabels != null && stepLabels.Length > 0) ? stepLabels : new string[] { "0" };
            _selectedIndex = Math.Max(0, Math.Min(_stepLabels.Length - 1, defaultIndex));
            _displayPos = (float)_selectedIndex;
            Height = 28;
            Width = 250;
            Font = Theme.FontSmall;
            ForeColor = Theme.TextSecondary;
            Cursor = Cursors.Hand;
            TabStop = true;

            _animTimer = new Timer();
            _animTimer.Interval = 16;
            _animTimer.Tick += OnAnimTick;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_animTimer != null)
                {
                    _animTimer.Stop();
                    _animTimer.Tick -= OnAnimTick;
                    _animTimer.Dispose();
                }
            }
            base.Dispose(disposing);
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            float target = (float)_selectedIndex;
            float diff = target - _displayPos;
            if (Math.Abs(diff) <= 0.02f)
            {
                _displayPos = target;
                _animTimer.Stop();
            }
            else
            {
                _displayPos += diff * 0.30f;
            }
            Invalidate();
        }

        private void ComputeLayout(out Rectangle labelRect, out Rectangle trackRect, out Rectangle badgeRect)
        {
            int labelW = 0;
            if (!string.IsNullOrEmpty(_labelPrefix))
            {
                Size sz = TextRenderer.MeasureText(_labelPrefix, Font, new Size(200, Height), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                labelW = sz.Width + 8;
            }
            labelRect = new Rectangle(0, 0, labelW, Height);

            int badgeW = _valueBadgeWidth;
            badgeRect = new Rectangle(Math.Max(labelW + 64, Width - badgeW), (Height - 20) / 2, badgeW, 20);

            int trackLeft = labelW + 6;
            int trackRight = badgeRect.Left - 10;
            int tw = Math.Max(40, trackRight - trackLeft);
            trackRect = new Rectangle(trackLeft, Height / 2 - 2, tw, 4);
        }

        private void UpdateIndexFromX(int mouseX, bool snapDisplay)
        {
            Rectangle labelRect;
            Rectangle trackRect;
            Rectangle badgeRect;
            ComputeLayout(out labelRect, out trackRect, out badgeRect);

            int steps = Math.Max(2, _stepLabels.Length);
            float ratio = (float)(mouseX - trackRect.Left) / (float)Math.Max(1, trackRect.Width);
            ratio = Math.Max(0f, Math.Min(1f, ratio));
            float exactPos = ratio * (steps - 1);
            int nearest = (int)Math.Round(exactPos);
            nearest = Math.Max(0, Math.Min(_stepLabels.Length - 1, nearest));

            if (snapDisplay)
            {
                _displayPos = exactPos;
            }
            if (nearest != _selectedIndex)
            {
                SelectedIndex = nearest;
            }
            else
            {
                Invalidate();
            }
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

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (!Enabled || e.Button != MouseButtons.Left) return;
            Focus();
            _animTimer.Stop();
            _dragging = true;
            Capture = true;
            UpdateIndexFromX(e.X, true);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (!_dragging || !Enabled) return;
            UpdateIndexFromX(e.X, true);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (!_dragging) return;
            _dragging = false;
            Capture = false;
            if (!_animTimer.Enabled) _animTimer.Start();
            Invalidate();
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            if (!Enabled) return;
            if (e.Delta > 0 && _selectedIndex < _stepLabels.Length - 1)
            {
                SelectedIndex = _selectedIndex + 1;
            }
            else if (e.Delta < 0 && _selectedIndex > 0)
            {
                SelectedIndex = _selectedIndex - 1;
            }
        }

        protected override bool IsInputKey(Keys keyData)
        {
            if (keyData == Keys.Left || keyData == Keys.Right) return true;
            return base.IsInputKey(keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (Enabled)
            {
                if (e.KeyCode == Keys.Left && _selectedIndex > 0)
                {
                    SelectedIndex = _selectedIndex - 1;
                    e.Handled = true;
                }
                else if (e.KeyCode == Keys.Right && _selectedIndex < _stepLabels.Length - 1)
                {
                    SelectedIndex = _selectedIndex + 1;
                    e.Handled = true;
                }
            }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width < 80 || r.Height < 18) return;

            Color parentBg = (Parent != null && Parent.BackColor != Color.Transparent) ? Parent.BackColor : Theme.BgBase;
            using (SolidBrush bg = new SolidBrush(parentBg))
            {
                g.FillRectangle(bg, r);
            }

            Rectangle labelRect;
            Rectangle trackRect;
            Rectangle badgeRect;
            ComputeLayout(out labelRect, out trackRect, out badgeRect);

            if (!string.IsNullOrEmpty(_labelPrefix))
            {
                Color lblFg = Enabled ? (_hovered || _dragging ? Theme.TextPrimary : Theme.TextSecondary) : Theme.TextDisabled;
                TextRenderer.DrawText(
                    g,
                    _labelPrefix,
                    Font,
                    labelRect,
                    lblFg,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
            }

            int count = Math.Max(2, _stepLabels.Length);
            float thumbRatio = Math.Max(0f, Math.Min(1f, _displayPos / (float)(count - 1)));
            int thumbCenterX = trackRect.Left + (int)Math.Round(thumbRatio * trackRect.Width);
            int cy = trackRect.Top + trackRect.Height / 2;

            // Track base
            g.FillRectangle(Theme.BrushBgElevated, trackRect);
            g.DrawRectangle(Theme.PenBorderSubtle, trackRect.X, trackRect.Y, trackRect.Width - 1, trackRect.Height - 1);

            // Active fill left of thumb
            int activeW = Math.Max(0, thumbCenterX - trackRect.Left);
            if (activeW > 0)
            {
                using (SolidBrush activeBr = new SolidBrush(Enabled ? Theme.AccentPrimary : Theme.BorderDisabled))
                {
                    g.FillRectangle(activeBr, trackRect.Left, trackRect.Top, activeW, trackRect.Height);
                }
            }

            // Discrete tick marks
            for (int i = 0; i < count; i++)
            {
                int tx = trackRect.Left + (int)Math.Round((float)i * trackRect.Width / (float)(count - 1));
                bool activeTick = Enabled && i <= _selectedIndex;
                using (Pen tickPen = new Pen(activeTick ? Theme.AccentBright : Theme.BorderStrong, 1f))
                {
                    g.DrawLine(tickPen, tx, cy - 5, tx, cy + 5);
                }
            }

            // Engineering tactile thumb (10x16)
            Rectangle thumbRect = new Rectangle(thumbCenterX - 5, cy - 8, 10, 16);
            Color thumbFill = !Enabled
                ? Theme.BgDisabled
                : (_dragging ? Theme.AccentPrimary : (_hovered ? Theme.BgRowHover : Theme.BgElevated));
            Color thumbBorder = !Enabled
                ? Theme.BorderDisabled
                : ((_dragging || _hovered || Focused) ? Theme.AccentBright : Theme.TextSecondary);

            using (SolidBrush tBr = new SolidBrush(thumbFill))
            {
                g.FillRectangle(tBr, thumbRect);
            }
            using (Pen tPen = new Pen(thumbBorder, 1f))
            {
                g.DrawRectangle(tPen, thumbRect.X, thumbRect.Y, thumbRect.Width - 1, thumbRect.Height - 1);
            }

            // Center vertical indicator inside thumb
            if (Enabled)
            {
                using (Pen corePen = new Pen(_dragging ? Theme.TextOnAccent : Theme.AccentBright, 1f))
                {
                    g.DrawLine(corePen, thumbCenterX, thumbRect.Top + 3, thumbCenterX, thumbRect.Bottom - 4);
                }
            }

            // Monospace value readout badge on right
            Color badgeBg = Enabled ? Theme.AccentSoftBg : Theme.BgDisabled;
            Color badgeBorder = Enabled ? ((_hovered || _dragging) ? Theme.AccentBright : Theme.AccentSoftBorder) : Theme.BorderDisabled;
            Color badgeFg = Enabled ? Theme.AccentSoftText : Theme.TextDisabled;

            using (SolidBrush bBr = new SolidBrush(badgeBg))
            {
                g.FillRectangle(bBr, badgeRect);
            }
            using (Pen bPen = new Pen(badgeBorder, 1f))
            {
                g.DrawRectangle(bPen, badgeRect.X, badgeRect.Y, badgeRect.Width - 1, badgeRect.Height - 1);
            }

            TextRenderer.DrawText(
                g,
                SelectedLabel,
                Theme.FontMonoBold,
                badgeRect,
                badgeFg,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
        }
    }
}
