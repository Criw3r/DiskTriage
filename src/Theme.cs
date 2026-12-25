using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DiskTriage
{
    public enum TagStyle
    {
        Safe,
        Warn,
        Alert,
        Info,
        Inspect,
        Neutral,
        Muted
    }

    public static class Theme
    {
        // ============================================================
        // Graphite & Forest Emerald Palette (Sysinternals / Linear Dark)
        // Zero acid neon, zero gradients, zero emoji.
        // ============================================================

        // Surfaces
        public static readonly Color BgBase = Color.FromArgb(11, 14, 13);              // #0B0E0D
        public static readonly Color BgSurface = Color.FromArgb(17, 22, 20);           // #111614
        public static readonly Color BgElevated = Color.FromArgb(23, 29, 27);          // #171D1B
        public static readonly Color BgInput = Color.FromArgb(14, 18, 16);             // #0E1210
        public static readonly Color BgRowAlt = Color.FromArgb(18, 23, 21);            // #121715
        public static readonly Color BgRowHover = Color.FromArgb(25, 34, 30);          // #19221E
        public static readonly Color BgRowSelected = Color.FromArgb(23, 42, 34);       // #172A22
        public static readonly Color BgRowSelectedBlur = Color.FromArgb(21, 33, 28);   // #15211C
        public static readonly Color BgDisabled = Color.FromArgb(17, 21, 19);          // #111513

        // Borders
        public static readonly Color BorderSubtle = Color.FromArgb(32, 41, 37);        // #202925
        public static readonly Color BorderRow = Color.FromArgb(22, 29, 26);           // #161D1A
        public static readonly Color BorderStrong = Color.FromArgb(46, 59, 53);        // #2E3B35
        public static readonly Color BorderAccent = Color.FromArgb(46, 160, 67);       // #2EA043
        public static readonly Color BorderDisabled = Color.FromArgb(28, 35, 32);      // #1C2320

        // Typography Ink
        public static readonly Color TextPrimary = Color.FromArgb(230, 236, 233);      // #E6ECE9
        public static readonly Color TextSecondary = Color.FromArgb(148, 163, 155);    // #94A39B
        public static readonly Color TextMuted = Color.FromArgb(95, 110, 102);         // #5F6E66
        public static readonly Color TextDisabled = Color.FromArgb(74, 87, 80);        // #4A5750
        public static readonly Color TextOnAccent = Color.FromArgb(242, 251, 245);     // #F2FBF5

        // Forest Emerald Accent
        public static readonly Color AccentPrimary = Color.FromArgb(31, 122, 71);      // #1F7A47
        public static readonly Color AccentHover = Color.FromArgb(38, 144, 84);        // #269054
        public static readonly Color AccentPressed = Color.FromArgb(24, 96, 56);       // #186038
        public static readonly Color AccentBright = Color.FromArgb(52, 179, 104);      // #34B368
        public static readonly Color AccentSoftBg = Color.FromArgb(16, 36, 26);        // #10241A
        public static readonly Color AccentSoftBorder = Color.FromArgb(30, 70, 48);    // #1E4630
        public static readonly Color AccentSoftText = Color.FromArgb(95, 212, 142);    // #5FD48E

        // Warning / Yellow Zone / Caution
        public static readonly Color WarnAccent = Color.FromArgb(210, 153, 34);        // #D29922
        public static readonly Color WarnText = Color.FromArgb(227, 179, 65);          // #E3B341
        public static readonly Color WarnSoftBg = Color.FromArgb(36, 29, 15);          // #241D0F
        public static readonly Color WarnSoftBorder = Color.FromArgb(74, 58, 25);      // #4A3A19
        public static readonly Color CautionBg = Color.FromArgb(42, 32, 14);           // #2A200E
        public static readonly Color CautionHover = Color.FromArgb(58, 44, 19);        // #3A2C13
        public static readonly Color CautionPressed = Color.FromArgb(32, 24, 10);      // #20180A
        public static readonly Color CautionBorder = Color.FromArgb(125, 90, 22);      // #7D5A16

        // Alert / Risk / Danger
        public static readonly Color AlertAccent = Color.FromArgb(217, 74, 74);        // #D94A4A
        public static readonly Color AlertText = Color.FromArgb(240, 117, 117);        // #F07575
        public static readonly Color AlertSoftBg = Color.FromArgb(38, 19, 21);         // #261315
        public static readonly Color AlertSoftBorder = Color.FromArgb(78, 34, 38);     // #4E2226
        public static readonly Color DangerBg = Color.FromArgb(42, 20, 23);            // #2A1417
        public static readonly Color DangerHover = Color.FromArgb(59, 27, 31);         // #3B1B1F
        public static readonly Color DangerPressed = Color.FromArgb(33, 15, 18);       // #210F12
        public static readonly Color DangerBorder = Color.FromArgb(122, 46, 52);       // #7A2E34

        // Info / External Winapp2 / Dry-Run
        public static readonly Color InfoPrimary = Color.FromArgb(46, 107, 122);       // #2E6B7A
        public static readonly Color InfoAccent = Color.FromArgb(77, 150, 169);        // #4D96A9
        public static readonly Color InfoText = Color.FromArgb(124, 192, 209);         // #7CC0D1
        public static readonly Color InfoSoftBg = Color.FromArgb(19, 32, 36);          // #132024
        public static readonly Color InfoSoftBorder = Color.FromArgb(36, 62, 70);      // #243E46

        // Inspect / Neutral
        public static readonly Color InspectAccent = Color.FromArgb(115, 133, 124);    // #73857C
        public static readonly Color InspectSoftBg = Color.FromArgb(22, 28, 25);       // #161C19
        public static readonly Color InspectSoftBorder = Color.FromArgb(44, 55, 50);   // #2C3732

        // ============================================================
        // Cached Fonts (never allocate new Font inside Paint/DrawItem)
        // ============================================================
        public static readonly Font FontBrand = CreateFont("Segoe UI Semibold", 11.25f, FontStyle.Regular, "Segoe UI", FontStyle.Bold);
        public static readonly Font FontTitle = CreateFont("Segoe UI Semibold", 10.5f, FontStyle.Regular, "Segoe UI", FontStyle.Bold);
        public static readonly Font FontBase = CreateFont("Segoe UI", 9.25f, FontStyle.Regular, "Tahoma", FontStyle.Regular);
        public static readonly Font FontBold = CreateFont("Segoe UI", 9.25f, FontStyle.Bold, "Tahoma", FontStyle.Bold);
        public static readonly Font FontSmall = CreateFont("Segoe UI", 8.25f, FontStyle.Regular, "Tahoma", FontStyle.Regular);
        public static readonly Font FontSmallBold = CreateFont("Segoe UI", 8.25f, FontStyle.Bold, "Tahoma", FontStyle.Bold);
        public static readonly Font FontCardValue = CreateFont("Segoe UI Semibold", 12.25f, FontStyle.Regular, "Segoe UI", FontStyle.Bold);
        public static readonly Font FontMono = CreateFont("Consolas", 9.0f, FontStyle.Regular, "Courier New", FontStyle.Regular);
        public static readonly Font FontMonoBold = CreateFont("Consolas", 9.0f, FontStyle.Bold, "Courier New", FontStyle.Bold);
        public static readonly Font FontMonoLarge = CreateFont("Consolas", 16.5f, FontStyle.Bold, "Courier New", FontStyle.Bold);
        public static readonly Font FontTag = CreateFont("Consolas", 7.75f, FontStyle.Bold, "Courier New", FontStyle.Bold);

        // ============================================================
        // Cached Brushes & Pens for hot rendering paths
        // ============================================================
        public static readonly SolidBrush BrushBgBase = new SolidBrush(BgBase);
        public static readonly SolidBrush BrushBgSurface = new SolidBrush(BgSurface);
        public static readonly SolidBrush BrushBgElevated = new SolidBrush(BgElevated);
        public static readonly SolidBrush BrushBgInput = new SolidBrush(BgInput);
        public static readonly SolidBrush BrushBgRowAlt = new SolidBrush(BgRowAlt);
        public static readonly SolidBrush BrushBgRowHover = new SolidBrush(BgRowHover);
        public static readonly SolidBrush BrushBgRowSelected = new SolidBrush(BgRowSelected);
        public static readonly SolidBrush BrushBgRowSelectedBlur = new SolidBrush(BgRowSelectedBlur);
        public static readonly SolidBrush BrushAccentPrimary = new SolidBrush(AccentPrimary);
        public static readonly SolidBrush BrushAccentBright = new SolidBrush(AccentBright);
        public static readonly SolidBrush BrushInfoPrimary = new SolidBrush(InfoPrimary);
        public static readonly SolidBrush BrushInfoAccent = new SolidBrush(InfoAccent);
        public static readonly SolidBrush BrushTextMuted = new SolidBrush(TextMuted);

        public static readonly Pen PenBorderSubtle = new Pen(BorderSubtle, 1f);
        public static readonly Pen PenBorderRow = new Pen(BorderRow, 1f);
        public static readonly Pen PenBorderStrong = new Pen(BorderStrong, 1f);
        public static readonly Pen PenBorderAccent = new Pen(BorderAccent, 1f);
        public static readonly Pen PenAccentBright = new Pen(AccentBright, 1f);
        public static readonly Pen PenInfoAccent = new Pen(InfoAccent, 1f);

        // ============================================================
        // Local Win32 P/Invoke for Dark Chrome & Scrollbars (Win 10/11)
        // ============================================================
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        private const int DWMWA_BORDER_COLOR = 34;
        private const int DWMWA_CAPTION_COLOR = 35;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string pszSubAppName, string pszSubIdList);

        private static Font CreateFont(string preferredFamily, float size, FontStyle style, string fallbackFamily, FontStyle fallbackStyle)
        {
            try
            {
                Font f = new Font(preferredFamily, size, style);
                if (string.Equals(f.Name, preferredFamily, StringComparison.OrdinalIgnoreCase))
                {
                    return f;
                }
                f.Dispose();
            }
            catch
            {
            }

            try
            {
                return new Font(fallbackFamily, size, fallbackStyle);
            }
            catch
            {
                return SystemFonts.DefaultFont;
            }
        }

        private static int ToColorRef(Color c)
        {
            return c.R | (c.G << 8) | (c.B << 16);
        }

        /// <summary>
        /// Applies Win10/11 immersive dark title bar (attribute 20 with fallback to 19)
        /// and blends Win11 caption/border colors with BgSurface.
        /// </summary>
        public static void ApplyDarkTitleBar(Form form)
        {
            if (form == null) return;

            if (form.IsHandleCreated)
            {
                ApplyDarkTitleBarCore(form.Handle);
            }
            else
            {
                form.HandleCreated += delegate(object sender, EventArgs e)
                {
                    Form f = sender as Form;
                    if (f != null && f.IsHandleCreated)
                    {
                        ApplyDarkTitleBarCore(f.Handle);
                    }
                };
            }
        }

        private static void ApplyDarkTitleBarCore(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int useDark = 1;
                int hr = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, Marshal.SizeOf(typeof(int)));
                if (hr != 0)
                {
                    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref useDark, Marshal.SizeOf(typeof(int)));
                }

                // Windows 11 optional caption/border color match (gracefully ignored on Windows 10)
                int captionColor = ToColorRef(BgSurface);
                DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref captionColor, Marshal.SizeOf(typeof(int)));

                int borderColor = ToColorRef(BorderSubtle);
                DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, ref borderColor, Marshal.SizeOf(typeof(int)));
            }
            catch
            {
            }
        }

        /// <summary>
        /// Enables native dark scrollbars on Win10 1903+ and Win11 via uxtheme.
        /// </summary>
        public static void ApplyDarkScrollbars(Control control, bool isComboBox)
        {
            if (control == null) return;

            if (control.IsHandleCreated)
            {
                ApplyDarkScrollbarsCore(control.Handle, isComboBox);
            }
            else
            {
                control.HandleCreated += delegate(object sender, EventArgs e)
                {
                    Control c = sender as Control;
                    if (c != null && c.IsHandleCreated)
                    {
                        ApplyDarkScrollbarsCore(c.Handle, isComboBox);
                    }
                };
            }
        }

        public static void ApplyDarkScrollbars(Control control)
        {
            ApplyDarkScrollbars(control, false);
        }

        private static void ApplyDarkScrollbarsCore(IntPtr hwnd, bool isComboBox)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                string themeName = isComboBox ? "DarkMode_CFD" : "DarkMode_Explorer";
                int hr = SetWindowTheme(hwnd, themeName, null);
                if (hr != 0 && isComboBox)
                {
                    SetWindowTheme(hwnd, "DarkMode_Explorer", null);
                }
            }
            catch
            {
            }
        }

        /// <summary>
        /// Base dark styling for main and modal forms.
        /// </summary>
        public static void StyleForm(Form form)
        {
            if (form == null) return;
            form.BackColor = BgBase;
            form.ForeColor = TextPrimary;
            form.Font = FontBase;
            ApplyDarkTitleBar(form);
        }

        /// <summary>
        /// Styles a SplitContainer to eliminate the bright WinForms splitter bar.
        /// </summary>
        public static void StyleSplitContainer(SplitContainer split)
        {
            if (split == null) return;
            split.BackColor = BorderSubtle;
            split.SplitterWidth = 4;
            split.Panel1.BackColor = BgBase;
            split.Panel2.BackColor = BgBase;
            split.Paint += delegate(object sender, PaintEventArgs e)
            {
                SplitContainer sc = sender as SplitContainer;
                if (sc == null) return;
                Rectangle sr = sc.SplitterRectangle;
                e.Graphics.FillRectangle(BrushBgBase, sr);
                if (sc.Orientation == Orientation.Horizontal)
                {
                    int cy = sr.Top + sr.Height / 2;
                    e.Graphics.DrawLine(PenBorderSubtle, sr.Left, cy, sr.Right, cy);
                    int cx = sr.Left + sr.Width / 2;
                    e.Graphics.DrawLine(PenBorderStrong, cx - 18, cy, cx + 18, cy);
                }
                else
                {
                    int cx = sr.Left + sr.Width / 2;
                    e.Graphics.DrawLine(PenBorderSubtle, cx, sr.Top, cx, sr.Bottom);
                    int cy = sr.Top + sr.Height / 2;
                    e.Graphics.DrawLine(PenBorderStrong, cx, cy - 18, cx, cy + 18);
                }
            };
        }

        // ============================================================
        // Drawing Helpers (Flat Badges, 3px Status Stripes, Mini Bars)
        // ============================================================

        public static void GetTagColors(TagStyle style, out Color bg, out Color border, out Color text, out Color stripe)
        {
            switch (style)
            {
                case TagStyle.Safe:
                    bg = AccentSoftBg;
                    border = AccentSoftBorder;
                    text = AccentSoftText;
                    stripe = AccentBright;
                    break;
                case TagStyle.Warn:
                    bg = WarnSoftBg;
                    border = WarnSoftBorder;
                    text = WarnText;
                    stripe = WarnAccent;
                    break;
                case TagStyle.Alert:
                    bg = AlertSoftBg;
                    border = AlertSoftBorder;
                    text = AlertText;
                    stripe = AlertAccent;
                    break;
                case TagStyle.Info:
                    bg = InfoSoftBg;
                    border = InfoSoftBorder;
                    text = InfoText;
                    stripe = InfoAccent;
                    break;
                case TagStyle.Inspect:
                    bg = InspectSoftBg;
                    border = InspectSoftBorder;
                    text = TextSecondary;
                    stripe = InspectAccent;
                    break;
                case TagStyle.Muted:
                    bg = BgElevated;
                    border = BorderSubtle;
                    text = TextMuted;
                    stripe = BorderStrong;
                    break;
                default:
                    bg = BgElevated;
                    border = BorderStrong;
                    text = TextPrimary;
                    stripe = TextSecondary;
                    break;
            }
        }

        public static void DrawLeftStripe(Graphics g, Rectangle rowBounds, Color stripeColor, int width)
        {
            if (g == null || stripeColor.IsEmpty || stripeColor.A == 0 || width <= 0) return;
            using (SolidBrush br = new SolidBrush(stripeColor))
            {
                g.FillRectangle(br, rowBounds.Left, rowBounds.Top + 1, width, Math.Max(1, rowBounds.Height - 2));
            }
        }

        public static void DrawLeftStripe(Graphics g, Rectangle rowBounds, Color stripeColor)
        {
            DrawLeftStripe(g, rowBounds, stripeColor, 3);
        }

        /// <summary>
        /// Draws a flat, sharp 1px-bordered uppercase status tag (no rounded bubbles, no emoji).
        /// </summary>
        public static void DrawTagBadge(Graphics g, Rectangle cellBounds, string text, TagStyle style, bool rightAlign)
        {
            if (g == null || string.IsNullOrEmpty(text)) return;

            Color bg;
            Color border;
            Color fg;
            Color stripe;
            GetTagColors(style, out bg, out border, out fg, out stripe);

            Size textSize = TextRenderer.MeasureText(
                g,
                text,
                FontTag,
                new Size(Math.Max(16, cellBounds.Width - 10), cellBounds.Height),
                TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);

            int badgeH = Math.Min(18, Math.Max(14, cellBounds.Height - 6));
            int maxBadgeW = Math.Max(16, cellBounds.Width - 8);
            int badgeW = Math.Min(maxBadgeW, textSize.Width + 10);
            int y = cellBounds.Top + (cellBounds.Height - badgeH) / 2;
            int x = rightAlign
                ? Math.Max(cellBounds.Left + 4, cellBounds.Right - badgeW - 6)
                : cellBounds.Left + 6;

            Rectangle badgeRect = new Rectangle(x, y, badgeW, badgeH);
            using (SolidBrush br = new SolidBrush(bg))
            {
                g.FillRectangle(br, badgeRect);
            }
            using (Pen pen = new Pen(border, 1f))
            {
                g.DrawRectangle(pen, badgeRect.X, badgeRect.Y, badgeRect.Width - 1, badgeRect.Height - 1);
            }

            Rectangle textRect = new Rectangle(badgeRect.X + 2, badgeRect.Y, Math.Max(1, badgeRect.Width - 4), badgeRect.Height);
            TextRenderer.DrawText(
                g,
                text,
                FontTag,
                textRect,
                fg,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
        }

        public static void DrawTagBadge(Graphics g, Rectangle cellBounds, string text, TagStyle style)
        {
            DrawTagBadge(g, cellBounds, text, style, false);
        }

        /// <summary>
        /// Draws a flat inline percentage bar + right-aligned mono percentage label.
        /// </summary>
        public static void DrawUsageBarMini(Graphics g, Rectangle cellBounds, double percent, string text)
        {
            if (g == null) return;
            double clamped = Math.Max(0.0, Math.Min(100.0, percent));

            int barW = Math.Min(42, Math.Max(0, cellBounds.Width - 58));
            if (barW >= 18)
            {
                int barH = 5;
                int bx = cellBounds.Left + 6;
                int by = cellBounds.Top + (cellBounds.Height - barH) / 2;

                g.FillRectangle(BrushBgElevated, bx, by, barW, barH);
                int fillW = (int)Math.Round(barW * clamped / 100.0);
                if (fillW == 0 && clamped > 0.2) fillW = 1;
                if (fillW > 0)
                {
                    Color fillColor = clamped > 60.0 ? WarnAccent : AccentBright;
                    using (SolidBrush br = new SolidBrush(fillColor))
                    {
                        g.FillRectangle(br, bx, by, fillW, barH);
                    }
                }
            }

            Rectangle textRect = new Rectangle(
                cellBounds.Left + (barW >= 18 ? barW + 10 : 4),
                cellBounds.Top,
                Math.Max(10, cellBounds.Width - (barW >= 18 ? barW + 16 : 10)),
                cellBounds.Height);

            TextRenderer.DrawText(
                g,
                text ?? "",
                FontMono,
                textRect,
                TextPrimary,
                TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        /// <summary>
        /// Crisp geometric emblem for DISKTRIAGE top bar (replaces emoji/icons).
        /// </summary>
        public static void DrawBrandEmblem(Graphics g, Rectangle rect)
        {
            if (g == null || rect.Width < 6 || rect.Height < 6) return;
            SmoothingMode prev = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.None;
            try
            {
                g.FillRectangle(BrushAccentBright, rect);
                Rectangle inner = new Rectangle(rect.X + 2, rect.Y + 2, rect.Width - 4, rect.Height - 4);
                g.FillRectangle(BrushBgSurface, inner);
                if (rect.Width >= 10 && rect.Height >= 10)
                {
                    Rectangle core = new Rectangle(rect.X + 4, rect.Y + 4, rect.Width - 8, rect.Height - 8);
                    g.FillRectangle(BrushAccentBright, core);
                }
            }
            finally
            {
                g.SmoothingMode = prev;
            }
        }

        /// <summary>
        /// Returns a dark ToolStripProfessionalRenderer for ContextMenuStrip / menus.
        /// </summary>
        public static ToolStripRenderer CreateDarkMenuRenderer()
        {
            return new DarkMenuRenderer();
        }
    }

    internal sealed class DarkColorTable : ProfessionalColorTable
    {
        public override Color MenuBorder { get { return Theme.BorderStrong; } }
        public override Color MenuItemBorder { get { return Theme.AccentSoftBorder; } }
        public override Color MenuItemSelected { get { return Theme.BgRowSelected; } }
        public override Color MenuItemSelectedGradientBegin { get { return Theme.BgRowSelected; } }
        public override Color MenuItemSelectedGradientEnd { get { return Theme.BgRowSelected; } }
        public override Color ToolStripDropDownBackground { get { return Theme.BgSurface; } }
        public override Color ImageMarginGradientBegin { get { return Theme.BgElevated; } }
        public override Color ImageMarginGradientMiddle { get { return Theme.BgElevated; } }
        public override Color ImageMarginGradientEnd { get { return Theme.BgElevated; } }
        public override Color SeparatorDark { get { return Theme.BorderSubtle; } }
        public override Color SeparatorLight { get { return Theme.BorderSubtle; } }
        public override Color CheckBackground { get { return Theme.AccentSoftBg; } }
        public override Color CheckSelectedBackground { get { return Theme.AccentPrimary; } }
    }

    public sealed class DarkMenuRenderer : ToolStripProfessionalRenderer
    {
        public DarkMenuRenderer()
            : base(new DarkColorTable())
        {
            this.RoundedEdges = false;
        }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = e.Item.Enabled ? Theme.TextPrimary : Theme.TextDisabled;
            base.OnRenderItemText(e);
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            int y = e.Item.Height / 2;
            e.Graphics.DrawLine(Theme.PenBorderSubtle, 4, y, e.Item.Width - 4, y);
        }
    }
}
