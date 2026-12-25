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
    // 5. DarkProgressBar — Flat graphite track + solid emerald fill (no Aero pulse)
    // =========================================================================
    public class DarkProgressBar : Control
    {
        private int _minimum;
        private int _maximum = 100;
        private int _value;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int Minimum
        {
            get { return _minimum; }
            set { _minimum = value; Invalidate(); }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int Maximum
        {
            get { return _maximum; }
            set { _maximum = Math.Max(_minimum + 1, value); Invalidate(); }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int Value
        {
            get { return _value; }
            set
            {
                int clamped = Math.Max(_minimum, Math.Min(_maximum, value));
                if (_value != clamped)
                {
                    _value = clamped;
                    Invalidate();
                }
            }
        }

        public DarkProgressBar()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            Size = new Size(180, 8);
            TabStop = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width <= 2 || r.Height <= 2) return;

            g.FillRectangle(Theme.BrushBgElevated, r);
            g.DrawRectangle(Theme.PenBorderSubtle, 0, 0, r.Width - 1, r.Height - 1);

            double ratio = (_maximum > _minimum) ? (double)(_value - _minimum) / (double)(_maximum - _minimum) : 0.0;
            int innerW = r.Width - 2;
            int fillW = (int)Math.Round(innerW * ratio);
            if (fillW > 0)
            {
                g.FillRectangle(Theme.BrushAccentBright, 1, 1, fillW, Math.Max(1, r.Height - 2));
            }
        }
    }

    // =========================================================================
    // 6. DarkDiskBar — Flat disk utilization bar + optional reclaimed delta slice
    // =========================================================================
    public class DarkDiskBar : Control
    {
        private double _usedPercent;
        private double _freedPercent;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public double UsedPercent
        {
            get { return _usedPercent; }
            set
            {
                double clamped = Math.Max(0.0, Math.Min(100.0, value));
                if (Math.Abs(_usedPercent - clamped) > 0.01)
                {
                    _usedPercent = clamped;
                    Invalidate();
                }
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public double FreedPercent
        {
            get { return _freedPercent; }
            set
            {
                double clamped = Math.Max(0.0, Math.Min(100.0, value));
                if (Math.Abs(_freedPercent - clamped) > 0.01)
                {
                    _freedPercent = clamped;
                    Invalidate();
                }
            }
        }

        public DarkDiskBar()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            Height = 10;
            TabStop = false;
        }

        public void SetUsage(double usedPercent, double freedPercent)
        {
            _usedPercent = Math.Max(0.0, Math.Min(100.0, usedPercent));
            _freedPercent = Math.Max(0.0, Math.Min(100.0 - _usedPercent, freedPercent));
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width <= 2 || r.Height <= 2) return;

            g.FillRectangle(Theme.BrushBgElevated, r);
            g.DrawRectangle(Theme.PenBorderSubtle, 0, 0, r.Width - 1, r.Height - 1);

            int innerW = r.Width - 2;
            int innerH = Math.Max(1, r.Height - 2);
            int usedW = (int)Math.Round(innerW * _usedPercent / 100.0);
            if (usedW == 0 && _usedPercent > 0.1) usedW = 1;

            if (usedW > 0)
            {
                Color barColor = _usedPercent > 88.0
                    ? Theme.AlertAccent
                    : (_usedPercent > 75.0 ? Theme.WarnAccent : Theme.AccentBright);
                using (SolidBrush br = new SolidBrush(barColor))
                {
                    g.FillRectangle(br, 1, 1, usedW, innerH);
                }
            }

            if (_freedPercent > 0.001)
            {
                int freedW = Math.Max(4, (int)Math.Round(innerW * _freedPercent / 100.0));
                int maxFreedW = Math.Max(0, innerW - usedW);
                freedW = Math.Min(freedW, maxFreedW);
                if (freedW > 0)
                {
                    Rectangle freedRect = new Rectangle(1 + usedW, 1, freedW, innerH);
                    g.FillRectangle(Theme.BrushAccentPrimary, freedRect);
                    g.DrawRectangle(Theme.PenAccentBright, freedRect.X, freedRect.Y, Math.Max(0, freedRect.Width - 1), Math.Max(0, freedRect.Height - 1));
                }
            }
        }
    }
}
