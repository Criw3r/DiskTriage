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
    // 4. DarkComboBox — OwnerDrawFixed + WM_PAINT dark border & chevron button
    // =========================================================================
    public class DarkComboBox : ComboBox
    {
        private const int WM_PAINT = 0x000F;

        public DarkComboBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            DropDownStyle = ComboBoxStyle.DropDownList;
            FlatStyle = FlatStyle.Flat;
            BackColor = Theme.BgInput;
            ForeColor = Theme.TextPrimary;
            Font = Theme.FontBase;
            ItemHeight = 24;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.ApplyDarkScrollbars(this, true);
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = e.Bounds;
            if (r.Width <= 0 || r.Height <= 0) return;

            bool isSelected = (e.State & DrawItemState.Selected) != 0;
            bool isComboEdit = (e.State & DrawItemState.ComboBoxEdit) != 0;

            Color bg = !Enabled
                ? Theme.BgDisabled
                : (isComboEdit ? Theme.BgInput : (isSelected ? Theme.BgRowSelected : Theme.BgSurface));
            Color fg = !Enabled ? Theme.TextDisabled : Theme.TextPrimary;

            using (SolidBrush br = new SolidBrush(bg))
            {
                g.FillRectangle(br, r);
            }

            if (e.Index >= 0 && e.Index < Items.Count)
            {
                string text = GetItemText(Items[e.Index]);
                Rectangle textRect = new Rectangle(r.Left + 6, r.Top, Math.Max(1, r.Width - 10), r.Height);
                TextRenderer.DrawText(
                    g,
                    text,
                    Font,
                    textRect,
                    fg,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            }
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == WM_PAINT)
            {
                PaintChrome();
            }
        }

        private void PaintChrome()
        {
            if (Width <= 4 || Height <= 4) return;
            using (Graphics g = Graphics.FromHwnd(Handle))
            {
                int btnW = Math.Max(20, SystemInformation.VerticalScrollBarWidth + 4);
                Rectangle btnRect = new Rectangle(Width - btnW - 1, 1, btnW, Height - 2);

                // Clean inner edge around text box so standard white border never peeks through
                int innerW = Width - btnW - 4;
                if (innerW > 2 && Height > 6)
                {
                    using (Pen innerPen = new Pen(Enabled ? Theme.BgInput : Theme.BgDisabled, 2f))
                    {
                        g.DrawRectangle(innerPen, 2, 2, innerW, Height - 4);
                    }
                }

                // Custom dark dropdown button
                using (SolidBrush btnBr = new SolidBrush(Enabled ? Theme.BgElevated : Theme.BgDisabled))
                {
                    g.FillRectangle(btnBr, btnRect);
                }
                g.DrawLine(Theme.PenBorderSubtle, btnRect.Left, 1, btnRect.Left, Height - 2);

                // Crisp chevron arrow
                SmoothingMode prev = g.SmoothingMode;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                try
                {
                    int cx = btnRect.Left + btnRect.Width / 2;
                    int cy = btnRect.Top + btnRect.Height / 2 + 1;
                    Color arrowColor = Enabled ? (Focused ? Theme.TextPrimary : Theme.TextSecondary) : Theme.TextDisabled;
                    using (Pen arrowPen = new Pen(arrowColor, 1.5f))
                    {
                        arrowPen.StartCap = LineCap.Round;
                        arrowPen.EndCap = LineCap.Round;
                        g.DrawLines(arrowPen, new Point[]
                        {
                            new Point(cx - 4, cy - 2),
                            new Point(cx, cy + 2),
                            new Point(cx + 4, cy - 2)
                        });
                    }
                }
                finally
                {
                    g.SmoothingMode = prev;
                }

                // Outer 1px border
                Color borderColor = !Enabled ? Theme.BorderDisabled : (Focused || DroppedDown ? Theme.BorderAccent : Theme.BorderStrong);
                using (Pen borderPen = new Pen(borderColor, 1f))
                {
                    g.DrawRectangle(borderPen, 0, 0, Width - 1, Height - 1);
                }
            }
        }
    }
}
