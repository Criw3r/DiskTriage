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
    // 2. DarkNavBar & DarkSubTabBar — Replaces standard white-bordered TabControl
    // =========================================================================
    public sealed class NavTabItem
    {
        public string Key { get; set; }
        public string Title { get; set; }
        public string BadgeText { get; set; }
        public TagStyle BadgeStyle { get; set; }
        internal Rectangle Bounds;

        public NavTabItem(string key, string title)
        {
            Key = key ?? "";
            Title = title ?? "";
            BadgeText = "";
            BadgeStyle = TagStyle.Neutral;
        }
    }

    public class DarkNavBar : Control
    {
        private readonly List<NavTabItem> _tabs = new List<NavTabItem>();
        private int _selectedIndex = -1;
        private int _hoverIndex = -1;
        private bool _compactMode;

        public event EventHandler SelectedIndexChanged;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool CompactMode
        {
            get { return _compactMode; }
            set
            {
                if (_compactMode != value)
                {
                    _compactMode = value;
                    Height = _compactMode ? 30 : 38;
                    RecalculateLayout();
                    Invalidate();
                }
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int SelectedIndex
        {
            get { return _selectedIndex; }
            set
            {
                if (value < -1 || value >= _tabs.Count) return;
                if (_selectedIndex != value)
                {
                    _selectedIndex = value;
                    Invalidate();
                    EventHandler handler = SelectedIndexChanged;
                    if (handler != null)
                    {
                        handler(this, EventArgs.Empty);
                    }
                }
            }
        }

        public string SelectedKey
        {
            get
            {
                if (_selectedIndex >= 0 && _selectedIndex < _tabs.Count)
                {
                    return _tabs[_selectedIndex].Key;
                }
                return string.Empty;
            }
        }

        public int TabCount
        {
            get { return _tabs.Count; }
        }

        public DarkNavBar()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            BackColor = Theme.BgSurface;
            ForeColor = Theme.TextPrimary;
            Font = Theme.FontBase;
            Height = 38;
            Cursor = Cursors.Hand;
            TabStop = true;
        }

        public int AddTab(string key, string title)
        {
            NavTabItem item = new NavTabItem(key, title);
            _tabs.Add(item);
            if (_selectedIndex < 0)
            {
                _selectedIndex = 0;
            }
            RecalculateLayout();
            Invalidate();
            return _tabs.Count - 1;
        }

        public void SetTabTitle(int index, string title)
        {
            if (index < 0 || index >= _tabs.Count) return;
            _tabs[index].Title = title ?? "";
            RecalculateLayout();
            Invalidate();
        }

        public void SetTabBadge(int index, string badgeText, TagStyle style)
        {
            if (index < 0 || index >= _tabs.Count) return;
            _tabs[index].BadgeText = badgeText ?? "";
            _tabs[index].BadgeStyle = style;
            RecalculateLayout();
            Invalidate();
        }

        public void SelectByKey(string key)
        {
            for (int i = 0; i < _tabs.Count; i++)
            {
                if (string.Equals(_tabs[i].Key, key, StringComparison.OrdinalIgnoreCase))
                {
                    SelectedIndex = i;
                    return;
                }
            }
        }

        private void RecalculateLayout()
        {
            int x = _compactMode ? 0 : 14;
            int padH = _compactMode ? 12 : 16;
            Font measureFont = _compactMode ? Theme.FontSmallBold : Theme.FontBold;

            for (int i = 0; i < _tabs.Count; i++)
            {
                NavTabItem tab = _tabs[i];
                Size sz = TextRenderer.MeasureText(tab.Title, measureFont, new Size(400, Height), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                int w = sz.Width + padH * 2;
                if (!string.IsNullOrEmpty(tab.BadgeText))
                {
                    Size bsz = TextRenderer.MeasureText(tab.BadgeText, Theme.FontTag, new Size(120, Height), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                    w += bsz.Width + 16;
                }
                tab.Bounds = new Rectangle(x, 0, w, Height);
                x += w + (_compactMode ? 4 : 2);
            }
        }

        protected override void OnResize(EventArgs e)
        {
            RecalculateLayout();
            base.OnResize(e);
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            int hit = HitTest(e.Location);
            if (hit != _hoverIndex)
            {
                _hoverIndex = hit;
                Cursor = hit >= 0 ? Cursors.Hand : Cursors.Default;
                Invalidate();
            }
            base.OnMouseMove(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            if (_hoverIndex != -1)
            {
                _hoverIndex = -1;
                Invalidate();
            }
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                int hit = HitTest(e.Location);
                if (hit >= 0)
                {
                    SelectedIndex = hit;
                }
            }
            base.OnMouseDown(e);
        }

        protected override bool IsInputKey(Keys keyData)
        {
            if (keyData == Keys.Left || keyData == Keys.Right) return true;
            return base.IsInputKey(keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Left && _selectedIndex > 0)
            {
                SelectedIndex = _selectedIndex - 1;
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Right && _selectedIndex >= 0 && _selectedIndex < _tabs.Count - 1)
            {
                SelectedIndex = _selectedIndex + 1;
                e.Handled = true;
            }
            base.OnKeyDown(e);
        }

        private int HitTest(Point pt)
        {
            for (int i = 0; i < _tabs.Count; i++)
            {
                if (_tabs[i].Bounds.Contains(pt))
                {
                    return i;
                }
            }
            return -1;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            using (SolidBrush bgBr = new SolidBrush(BackColor))
            {
                g.FillRectangle(bgBr, r);
            }

            if (!_compactMode)
            {
                g.DrawLine(Theme.PenBorderSubtle, 0, r.Height - 1, r.Width, r.Height - 1);
            }

            for (int i = 0; i < _tabs.Count; i++)
            {
                NavTabItem tab = _tabs[i];
                bool active = (i == _selectedIndex);
                bool hover = (i == _hoverIndex);
                Rectangle tr = tab.Bounds;

                if (_compactMode)
                {
                    Color fill = active ? Theme.BgElevated : (hover ? Theme.BgRowHover : Theme.BgSurface);
                    Color border = active ? Theme.BorderStrong : Theme.BorderSubtle;
                    using (SolidBrush br = new SolidBrush(fill))
                    {
                        g.FillRectangle(br, tr.X, 1, tr.Width, tr.Height - 2);
                    }
                    using (Pen pen = new Pen(border, 1f))
                    {
                        g.DrawRectangle(pen, tr.X, 1, tr.Width - 1, tr.Height - 3);
                    }
                    if (active)
                    {
                        g.FillRectangle(Theme.BrushAccentBright, tr.X + 1, tr.Height - 4, tr.Width - 2, 2);
                    }
                }
                else
                {
                    if (active)
                    {
                        g.FillRectangle(Theme.BrushAccentBright, tr.X + 8, r.Height - 2, Math.Max(8, tr.Width - 16), 2);
                    }
                    else if (hover)
                    {
                        g.FillRectangle(Theme.BrushBgElevated, tr.X + 4, 4, Math.Max(4, tr.Width - 8), r.Height - 8);
                    }
                }

                Font font = _compactMode
                    ? (active ? Theme.FontSmallBold : Theme.FontSmall)
                    : (active ? Theme.FontBold : Theme.FontBase);
                Color fg = active ? Theme.TextPrimary : (hover ? Theme.TextPrimary : Theme.TextSecondary);

                bool hasBadge = !string.IsNullOrEmpty(tab.BadgeText);
                int padH = _compactMode ? 12 : 16;

                if (!hasBadge)
                {
                    TextRenderer.DrawText(
                        g,
                        tab.Title,
                        font,
                        tr,
                        fg,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                }
                else
                {
                    Size textSz = TextRenderer.MeasureText(g, tab.Title, font, new Size(tr.Width, tr.Height), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                    Rectangle textRect = new Rectangle(tr.X + padH, tr.Y, textSz.Width + 2, tr.Height);
                    TextRenderer.DrawText(
                        g,
                        tab.Title,
                        font,
                        textRect,
                        fg,
                        TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);

                    Rectangle badgeArea = new Rectangle(textRect.Right + 2, tr.Y, Math.Max(16, tr.Right - textRect.Right - 4), tr.Height);
                    Theme.DrawTagBadge(g, badgeArea, tab.BadgeText, tab.BadgeStyle, false);
                }
            }
        }
    }

    public class DarkSubTabBar : DarkNavBar
    {
        public DarkSubTabBar()
        {
            CompactMode = true;
            BackColor = Theme.BgBase;
        }
    }
}
