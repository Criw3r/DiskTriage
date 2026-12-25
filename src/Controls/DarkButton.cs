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
    public enum ButtonVariant
    {
        Primary,
        Secondary,
        Caution,
        Danger,
        Ghost
    }

    // =========================================================================
    // 1. DarkButton — Flat engineering button with clean disabled state
    // =========================================================================
    public class DarkButton : Button
    {
        private ButtonVariant _variant = ButtonVariant.Secondary;
        private bool _hovered;
        private bool _pressed;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public ButtonVariant Variant
        {
            get { return _variant; }
            set
            {
                if (_variant != value)
                {
                    _variant = value;
                    Invalidate();
                }
            }
        }

        public DarkButton()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            Font = Theme.FontBold;
            Cursor = Cursors.Hand;
            Height = 32;
            TabStop = true;
        }

        public DarkButton(string text, ButtonVariant variant, int width, int height)
            : this()
        {
            Text = text;
            _variant = variant;
            Size = new Size(width, height);
            Margin = new Padding(0, 0, 8, 0);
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
            _pressed = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs mevent)
        {
            if (mevent.Button == MouseButtons.Left)
            {
                _pressed = true;
                Invalidate();
            }
            base.OnMouseDown(mevent);
        }

        protected override void OnMouseUp(MouseEventArgs mevent)
        {
            if (_pressed)
            {
                _pressed = false;
                Invalidate();
            }
            base.OnMouseUp(mevent);
        }

        protected override void OnEnabledChanged(EventArgs e)
        {
            if (!Enabled)
            {
                _hovered = false;
                _pressed = false;
            }
            Invalidate();
            base.OnEnabledChanged(e);
        }

        protected override void OnPaint(PaintEventArgs pevent)
        {
            Graphics g = pevent.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width <= 0 || r.Height <= 0) return;

            Color bg;
            Color border;
            Color fg;

            if (!Enabled)
            {
                bg = Theme.BgDisabled;
                border = Theme.BorderDisabled;
                fg = Theme.TextDisabled;
            }
            else
            {
                switch (_variant)
                {
                    case ButtonVariant.Primary:
                        bg = _pressed ? Theme.AccentPressed : (_hovered ? Theme.AccentHover : Theme.AccentPrimary);
                        border = Theme.BorderAccent;
                        fg = Theme.TextOnAccent;
                        break;
                    case ButtonVariant.Caution:
                        bg = _pressed ? Theme.CautionPressed : (_hovered ? Theme.CautionHover : Theme.CautionBg);
                        border = Theme.CautionBorder;
                        fg = Theme.WarnText;
                        break;
                    case ButtonVariant.Danger:
                        bg = _pressed ? Theme.DangerPressed : (_hovered ? Theme.DangerHover : Theme.DangerBg);
                        border = Theme.DangerBorder;
                        fg = Theme.AlertText;
                        break;
                    case ButtonVariant.Ghost:
                        bg = _pressed ? Theme.BgInput : (_hovered ? Theme.BgElevated : Theme.BgSurface);
                        border = _hovered ? Theme.BorderStrong : Theme.BorderSubtle;
                        fg = _hovered ? Theme.TextPrimary : Theme.TextSecondary;
                        break;
                    default: // Secondary
                        bg = _pressed ? Theme.BgInput : (_hovered ? Theme.BgRowHover : Theme.BgElevated);
                        border = _hovered ? Theme.BorderAccent : Theme.BorderStrong;
                        fg = Theme.TextPrimary;
                        break;
                }
            }

            using (SolidBrush br = new SolidBrush(bg))
            {
                g.FillRectangle(br, r);
            }
            using (Pen pen = new Pen(border, 1f))
            {
                g.DrawRectangle(pen, 0, 0, r.Width - 1, r.Height - 1);
            }

            if (Focused && ShowFocusCues && Enabled)
            {
                g.DrawRectangle(Theme.PenBorderAccent, 2, 2, r.Width - 5, r.Height - 5);
            }

            Rectangle textRect = new Rectangle(6, 0, Math.Max(1, r.Width - 12), r.Height);
            TextRenderer.DrawText(
                g,
                Text,
                Font,
                textRect,
                fg,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }
}
