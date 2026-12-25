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
    // 3. DarkListView — DoubleBuffered OwnerDraw with dark header, custom
    //    checkboxes (no double-click glitch), 3px stripes, virtual group rows
    // =========================================================================
    public sealed class DarkRowStyle
    {
        public bool IsGroupHeader { get; set; }
        public string GroupRightText { get; set; }
        public Color StripeColor { get; set; }
        public bool IsMuted { get; set; }
        public bool CheckDisabled { get; set; }
        public bool HideCheckBox { get; set; }
        public int TagColumnIndex { get; set; }
        public string TagText { get; set; }
        public TagStyle TagStyle { get; set; }
        public int SecondTagColumnIndex { get; set; }
        public string SecondTagText { get; set; }
        public TagStyle SecondTagStyle { get; set; }
        public double BarPercent { get; set; }

        public DarkRowStyle()
        {
            StripeColor = Color.Empty;
            TagColumnIndex = -1;
            SecondTagColumnIndex = -1;
            BarPercent = -1.0;
            GroupRightText = "";
            TagText = "";
            SecondTagText = "";
        }

        public static DarkRowStyle GroupHeader(string rightSummary, Color accentStripe)
        {
            DarkRowStyle s = new DarkRowStyle();
            s.IsGroupHeader = true;
            s.CheckDisabled = true;
            s.GroupRightText = rightSummary ?? "";
            s.StripeColor = accentStripe;
            return s;
        }
    }

    public sealed class DarkItemCheckEventArgs : EventArgs
    {
        public ListViewItem Item { get; private set; }
        public bool CurrentChecked { get; private set; }
        public bool NewChecked { get; set; }
        public bool Cancel { get; set; }

        public DarkItemCheckEventArgs(ListViewItem item, bool currentChecked, bool newChecked)
        {
            Item = item;
            CurrentChecked = currentChecked;
            NewChecked = newChecked;
        }
    }

    public class DarkListView : ListView
    {
        private const int LVM_GETHEADER = 0x101F;
        private const int WM_ERASEBKGND = 0x0014;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private sealed class HeaderNativeWindow : NativeWindow
        {
            private const int WM_PAINT = 0x000F;
            private readonly DarkListView _owner;

            public HeaderNativeWindow(DarkListView owner)
            {
                _owner = owner;
            }

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == WM_ERASEBKGND && m.WParam != IntPtr.Zero)
                {
                    try
                    {
                        using (Graphics g = Graphics.FromHdc(m.WParam))
                        {
                            RECT rc;
                            if (GetClientRect(Handle, out rc))
                            {
                                Rectangle rect = new Rectangle(0, 0, rc.Right - rc.Left, rc.Bottom - rc.Top);
                                g.FillRectangle(Theme.BrushBgElevated, rect);
                                g.DrawLine(Theme.PenBorderSubtle, 0, rect.Height - 1, rect.Width, rect.Height - 1);
                            }
                        }
                        m.Result = new IntPtr(1);
                        return;
                    }
                    catch
                    {
                    }
                }

                base.WndProc(ref m);

                if (m.Msg == WM_PAINT)
                {
                    try
                    {
                        RECT rc;
                        if (GetClientRect(Handle, out rc))
                        {
                            int headerW = rc.Right - rc.Left;
                            int headerH = rc.Bottom - rc.Top;
                            int colsW = 0;
                            if (_owner != null && !_owner.IsDisposed)
                            {
                                for (int i = 0; i < _owner.Columns.Count; i++)
                                {
                                    colsW += _owner.Columns[i].Width;
                                }
                            }
                            if (colsW < headerW && headerH > 0)
                            {
                                using (Graphics g = Graphics.FromHwnd(Handle))
                                {
                                    Rectangle tail = new Rectangle(Math.Max(0, colsW - 1), 0, headerW - Math.Max(0, colsW - 1), headerH);
                                    g.FillRectangle(Theme.BrushBgElevated, tail);
                                    g.DrawLine(Theme.PenBorderSubtle, tail.Left, headerH - 1, headerW, headerH - 1);
                                }
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct RECT
            {
                public int Left;
                public int Top;
                public int Right;
                public int Bottom;
            }

            [DllImport("user32.dll")]
            [return: MarshalAs(UnmanagedType.Bool)]
            private static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);
        }

        private readonly Dictionary<ListViewItem, DarkRowStyle> _rowStyles = new Dictionary<ListViewItem, DarkRowStyle>();
        private readonly HashSet<ListViewItem> _checkedItems = new HashSet<ListViewItem>();
        private readonly ImageList _rowHeightHelper;
        private HeaderNativeWindow _headerSubclass;
        private bool _customCheckBoxes;
        private int _fillColumnIndex = -1;
        private int _percentBarColumnIndex = -1;
        private bool _resizingColumns;

        public event EventHandler<DarkItemCheckEventArgs> ItemCustomCheckChanging;
        public event EventHandler<DarkItemCheckEventArgs> ItemCustomCheckedChanged;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool CustomCheckBoxes
        {
            get { return _customCheckBoxes; }
            set
            {
                if (_customCheckBoxes != value)
                {
                    _customCheckBoxes = value;
                    Invalidate();
                }
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int FillColumnIndex
        {
            get { return _fillColumnIndex; }
            set
            {
                _fillColumnIndex = value;
                AdjustFillColumn();
            }
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public int PercentBarColumnIndex
        {
            get { return _percentBarColumnIndex; }
            set { _percentBarColumnIndex = value; }
        }

        public DarkListView()
        {
            DoubleBuffered = true;
            OwnerDraw = true;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;
            GridLines = false;
            BorderStyle = BorderStyle.None;
            ShowGroups = false;
            CheckBoxes = false;
            BackColor = Theme.BgInput;
            ForeColor = Theme.TextPrimary;
            Font = Theme.FontBase;

            _rowHeightHelper = new ImageList();
            _rowHeightHelper.ImageSize = new Size(1, 28);
            SmallImageList = _rowHeightHelper;
        }

        public static Panel WrapInBorder(DarkListView lv)
        {
            Panel host = new Panel();
            host.Dock = DockStyle.Fill;
            host.Padding = new Padding(1);
            host.BackColor = Theme.BorderSubtle;
            lv.Dock = DockStyle.Fill;
            host.Controls.Add(lv);
            return host;
        }

        public void ClearRows()
        {
            Items.Clear();
            _rowStyles.Clear();
            _checkedItems.Clear();
        }

        public void SetRowStyle(ListViewItem item, DarkRowStyle style)
        {
            if (item == null) return;
            if (style == null)
            {
                _rowStyles.Remove(item);
            }
            else
            {
                _rowStyles[item] = style;
                if (style.IsGroupHeader || style.CheckDisabled || style.HideCheckBox)
                {
                    _checkedItems.Remove(item);
                }
            }
        }

        public DarkRowStyle GetRowStyle(ListViewItem item)
        {
            if (item == null) return null;
            DarkRowStyle s;
            return _rowStyles.TryGetValue(item, out s) ? s : null;
        }

        public bool IsGroupHeader(ListViewItem item)
        {
            DarkRowStyle s = GetRowStyle(item);
            return s != null && s.IsGroupHeader;
        }

        public ListViewItem AddGroupHeaderRow(string title, string rightSummary, Color accentStripe)
        {
            ListViewItem lvi = new ListViewItem(title ?? "");
            for (int i = 1; i < Math.Max(1, Columns.Count); i++)
            {
                lvi.SubItems.Add("");
            }
            SetRowStyle(lvi, DarkRowStyle.GroupHeader(rightSummary, accentStripe));
            Items.Add(lvi);
            return lvi;
        }

        public bool GetItemChecked(ListViewItem item)
        {
            return item != null && _checkedItems.Contains(item);
        }

        public void SetItemChecked(ListViewItem item, bool isChecked, bool suppressEvent)
        {
            if (item == null) return;
            DarkRowStyle style = GetRowStyle(item);
            if (isChecked && style != null && (style.IsGroupHeader || style.CheckDisabled || style.HideCheckBox))
            {
                return;
            }

            bool current = _checkedItems.Contains(item);
            if (current == isChecked) return;

            bool target = isChecked;
            if (!suppressEvent)
            {
                EventHandler<DarkItemCheckEventArgs> changing = ItemCustomCheckChanging;
                if (changing != null)
                {
                    DarkItemCheckEventArgs args = new DarkItemCheckEventArgs(item, current, target);
                    changing(this, args);
                    if (args.Cancel) return;
                    target = args.NewChecked;
                    if (current == target) return;
                }
            }

            if (target) _checkedItems.Add(item);
            else _checkedItems.Remove(item);

            if (item.Index >= 0 && item.Index < Items.Count)
            {
                Invalidate(item.Bounds);
            }

            if (!suppressEvent)
            {
                EventHandler<DarkItemCheckEventArgs> changed = ItemCustomCheckedChanged;
                if (changed != null)
                {
                    changed(this, new DarkItemCheckEventArgs(item, current, target));
                }
            }
        }

        public void SetItemChecked(ListViewItem item, bool isChecked)
        {
            SetItemChecked(item, isChecked, false);
        }

        public List<ListViewItem> GetCheckedItems()
        {
            List<ListViewItem> result = new List<ListViewItem>();
            for (int i = 0; i < Items.Count; i++)
            {
                ListViewItem lvi = Items[i];
                if (_checkedItems.Contains(lvi))
                {
                    result.Add(lvi);
                }
            }
            return result;
        }

        public void AdjustFillColumn()
        {
            if (_resizingColumns || _fillColumnIndex < 0 || _fillColumnIndex >= Columns.Count || !IsHandleCreated)
            {
                return;
            }

            int available = ClientSize.Width - 2;
            if (available <= 120) return;

            int otherWidth = 0;
            for (int i = 0; i < Columns.Count; i++)
            {
                if (i != _fillColumnIndex)
                {
                    otherWidth += Columns[i].Width;
                }
            }

            int desired = Math.Max(140, available - otherWidth);
            if (Math.Abs(Columns[_fillColumnIndex].Width - desired) > 2)
            {
                _resizingColumns = true;
                try
                {
                    Columns[_fillColumnIndex].Width = desired;
                }
                finally
                {
                    _resizingColumns = false;
                }
            }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.ApplyDarkScrollbars(this, false);
            AttachHeaderSubclass();
            AdjustFillColumn();
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            DetachHeaderSubclass();
            base.OnHandleDestroyed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                DetachHeaderSubclass();
                if (_rowHeightHelper != null)
                {
                    _rowHeightHelper.Dispose();
                }
            }
            base.Dispose(disposing);
        }

        private void AttachHeaderSubclass()
        {
            DetachHeaderSubclass();
            try
            {
                IntPtr headerHwnd = SendMessage(Handle, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
                if (headerHwnd != IntPtr.Zero)
                {
                    _headerSubclass = new HeaderNativeWindow(this);
                    _headerSubclass.AssignHandle(headerHwnd);
                }
            }
            catch
            {
            }
        }

        private void DetachHeaderSubclass()
        {
            if (_headerSubclass != null)
            {
                try
                {
                    if (_headerSubclass.Handle != IntPtr.Zero)
                    {
                        _headerSubclass.ReleaseHandle();
                    }
                }
                catch
                {
                }
                _headerSubclass = null;
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            AdjustFillColumn();
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            ListViewHitTestInfo hit = HitTest(e.Location);
            if (hit.Item != null)
            {
                DarkRowStyle style = GetRowStyle(hit.Item);
                if (style != null && style.IsGroupHeader)
                {
                    // Prevent selecting virtual group header rows
                    return;
                }

                // Only single-click inside checkbox hitbox toggles check (double-click never toggles!)
                if (_customCheckBoxes && e.Button == MouseButtons.Left && e.Clicks == 1)
                {
                    int col0Right = Columns.Count > 0 ? Columns[0].Width : 40;
                    if (e.X >= 4 && e.X <= Math.Min(32, col0Right))
                    {
                        if (style == null || (!style.CheckDisabled && !style.HideCheckBox))
                        {
                            bool cur = GetItemChecked(hit.Item);
                            SetItemChecked(hit.Item, !cur, false);
                        }
                        hit.Item.Selected = true;
                        hit.Item.Focused = true;
                        return;
                    }
                }
            }
            base.OnMouseDown(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (_customCheckBoxes && e.KeyCode == Keys.Space && SelectedItems.Count > 0)
            {
                ListViewItem sel = SelectedItems[0];
                DarkRowStyle style = GetRowStyle(sel);
                if (style == null || (!style.IsGroupHeader && !style.CheckDisabled && !style.HideCheckBox))
                {
                    SetItemChecked(sel, !GetItemChecked(sel), false);
                }
                e.Handled = true;
                e.SuppressKeyPress = true;
                return;
            }

            if ((e.KeyCode == Keys.Down || e.KeyCode == Keys.Up) && SelectedItems.Count > 0)
            {
                int dir = e.KeyCode == Keys.Down ? 1 : -1;
                int nextIdx = SelectedItems[0].Index + dir;
                while (nextIdx >= 0 && nextIdx < Items.Count && IsGroupHeader(Items[nextIdx]))
                {
                    nextIdx += dir;
                }
                if (nextIdx >= 0 && nextIdx < Items.Count && nextIdx != SelectedItems[0].Index + dir)
                {
                    SelectedItems.Clear();
                    Items[nextIdx].Selected = true;
                    Items[nextIdx].Focused = true;
                    Items[nextIdx].EnsureVisible();
                    e.Handled = true;
                    return;
                }
            }

            base.OnKeyDown(e);
        }

        protected override void OnItemSelectionChanged(ListViewItemSelectionChangedEventArgs e)
        {
            if (e.IsSelected && IsGroupHeader(e.Item))
            {
                e.Item.Selected = false;
                return;
            }
            base.OnItemSelectionChanged(e);
        }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = e.Bounds;
            g.FillRectangle(Theme.BrushBgElevated, r);
            g.DrawLine(Theme.PenBorderSubtle, r.Left, r.Bottom - 1, r.Right, r.Bottom - 1);
            g.DrawLine(Theme.PenBorderSubtle, r.Right - 1, r.Top + 5, r.Right - 1, r.Bottom - 6);

            HorizontalAlignment align = e.Header != null ? e.Header.TextAlign : HorizontalAlignment.Left;
            TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
            if (align == HorizontalAlignment.Right) flags |= TextFormatFlags.Right;
            else if (align == HorizontalAlignment.Center) flags |= TextFormatFlags.HorizontalCenter;
            else flags |= TextFormatFlags.Left;

            int leftPad = (e.ColumnIndex == 0 && _customCheckBoxes) ? 32 : 8;
            Rectangle textRect = new Rectangle(r.Left + leftPad, r.Top, Math.Max(1, r.Width - leftPad - 8), r.Height);
            TextRenderer.DrawText(g, e.Header != null ? e.Header.Text : "", Theme.FontSmallBold, textRect, Theme.TextSecondary, flags);
        }

        protected override void OnDrawItem(DrawListViewItemEventArgs e)
        {
            // SubItem drawing handles all painting in Details view.
            if (View != View.Details)
            {
                e.DrawDefault = true;
            }
        }

        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            Graphics g = e.Graphics;
            DarkRowStyle style = GetRowStyle(e.Item);

            // Virtual dark group header spans full width on Column 0
            if (style != null && style.IsGroupHeader)
            {
                if (e.ColumnIndex != 0) return;

                Rectangle fullRow = new Rectangle(0, e.Item.Bounds.Top, Math.Max(ClientSize.Width, e.Item.Bounds.Width), e.Item.Bounds.Height);
                g.FillRectangle(Theme.BrushBgElevated, fullRow);
                g.DrawLine(Theme.PenBorderSubtle, fullRow.Left, fullRow.Top, fullRow.Right, fullRow.Top);
                g.DrawLine(Theme.PenBorderSubtle, fullRow.Left, fullRow.Bottom - 1, fullRow.Right, fullRow.Bottom - 1);

                Color stripe = style.StripeColor.IsEmpty ? Theme.AccentBright : style.StripeColor;
                Theme.DrawLeftStripe(g, fullRow, stripe, 3);

                int rightReserve = 0;
                if (!string.IsNullOrEmpty(style.GroupRightText))
                {
                    Size rsz = TextRenderer.MeasureText(g, style.GroupRightText, Theme.FontMono, new Size(320, fullRow.Height), TextFormatFlags.NoPrefix);
                    rightReserve = rsz.Width + 20;
                    Rectangle rightRect = new Rectangle(fullRow.Right - rightReserve, fullRow.Top, rightReserve - 10, fullRow.Height);
                    TextRenderer.DrawText(
                        g,
                        style.GroupRightText,
                        Theme.FontMono,
                        rightRect,
                        Theme.TextSecondary,
                        TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                }

                Rectangle titleRect = new Rectangle(fullRow.Left + 10, fullRow.Top, Math.Max(20, fullRow.Width - 20 - rightReserve), fullRow.Height);
                TextRenderer.DrawText(
                    g,
                    (e.Item.Text ?? "").ToUpperInvariant(),
                    Theme.FontSmallBold,
                    titleRect,
                    Theme.TextSecondary,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                return;
            }

            Rectangle cell = e.Bounds;
            bool selected = e.Item.Selected;
            SolidBrush rowBg;
            if (selected)
            {
                rowBg = Focused ? Theme.BrushBgRowSelected : Theme.BrushBgRowSelectedBlur;
            }
            else
            {
                rowBg = (e.ItemIndex % 2 == 1) ? Theme.BrushBgRowAlt : Theme.BrushBgInput;
            }

            g.FillRectangle(rowBg, cell);
            g.DrawLine(Theme.PenBorderRow, cell.Left, cell.Bottom - 1, cell.Right, cell.Bottom - 1);

            // Column 0: 3px left status stripe + optional custom checkbox
            int contentLeft = cell.Left + 8;
            if (e.ColumnIndex == 0)
            {
                if (style != null && !style.StripeColor.IsEmpty)
                {
                    Theme.DrawLeftStripe(g, cell, style.StripeColor, 3);
                }
                if (_customCheckBoxes)
                {
                    bool hideBox = style != null && style.HideCheckBox;
                    if (!hideBox)
                    {
                        bool disabled = style != null && style.CheckDisabled;
                        bool isChecked = !disabled && _checkedItems.Contains(e.Item);
                        DrawCustomCheckBox(g, cell.Left + 10, cell.Top + (cell.Height - 15) / 2, isChecked, disabled);
                    }
                    contentLeft = cell.Left + 32;
                }
            }

            // Tag badge column(s)
            if (style != null && style.TagColumnIndex == e.ColumnIndex && !string.IsNullOrEmpty(style.TagText))
            {
                Rectangle tagCell = (e.ColumnIndex == 0 && _customCheckBoxes)
                    ? new Rectangle(cell.Left + 26, cell.Top, Math.Max(1, cell.Right - (cell.Left + 26)), cell.Height)
                    : cell;
                Theme.DrawTagBadge(g, tagCell, style.TagText, style.TagStyle, false);
                return;
            }
            if (style != null && style.SecondTagColumnIndex == e.ColumnIndex && !string.IsNullOrEmpty(style.SecondTagText))
            {
                Theme.DrawTagBadge(g, cell, style.SecondTagText, style.SecondTagStyle, false);
                return;
            }

            // Optional inline percentage bar column
            if (_percentBarColumnIndex == e.ColumnIndex)
            {
                double pct = (style != null && style.BarPercent >= 0.0) ? style.BarPercent : ParsePercentFallback(e.SubItem.Text);
                Theme.DrawUsageBarMini(g, cell, pct, e.SubItem.Text);
                return;
            }

            HorizontalAlignment colAlign = (e.Header != null) ? e.Header.TextAlign : HorizontalAlignment.Left;
            Font textFont = (colAlign == HorizontalAlignment.Right) ? Theme.FontMono : Font;
            Color textColor = (style != null && style.IsMuted) ? Theme.TextMuted : Theme.TextPrimary;

            TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
            if (colAlign == HorizontalAlignment.Right) flags |= TextFormatFlags.Right;
            else if (colAlign == HorizontalAlignment.Center) flags |= TextFormatFlags.HorizontalCenter;
            else flags |= TextFormatFlags.Left;

            Rectangle textRect = new Rectangle(contentLeft, cell.Top, Math.Max(1, cell.Right - contentLeft - 8), cell.Height);
            TextRenderer.DrawText(g, e.SubItem.Text ?? "", textFont, textRect, textColor, flags);
        }

        private static double ParsePercentFallback(string text)
        {
            if (string.IsNullOrEmpty(text)) return 0.0;
            string cleaned = text.Replace("%", "").Replace(",", ".").Trim();
            double val;
            if (double.TryParse(cleaned, NumberStyles.Float, CultureInfo.InvariantCulture, out val))
            {
                return val;
            }
            return 0.0;
        }

        private static void DrawCustomCheckBox(Graphics g, int x, int y, bool isChecked, bool disabled)
        {
            Rectangle box = new Rectangle(x, y, 15, 15);
            if (disabled)
            {
                g.FillRectangle(Theme.BrushBgSurface, box);
                using (Pen p = new Pen(Theme.BorderDisabled, 1f))
                {
                    g.DrawRectangle(p, box.X, box.Y, box.Width - 1, box.Height - 1);
                }
                return;
            }

            if (isChecked)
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
                            new PointF(x + 3.2f, y + 7.6f),
                            new PointF(x + 6.3f, y + 10.7f),
                            new PointF(x + 11.8f, y + 4.4f)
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
                g.DrawRectangle(Theme.PenBorderStrong, box.X, box.Y, box.Width - 1, box.Height - 1);
            }
        }
    }
}
