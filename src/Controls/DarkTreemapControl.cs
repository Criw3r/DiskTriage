using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace DiskTriage
{
    // =========================================================================
    // DarkTreemapControl — Interactive Squarified Treemap (Graphite & Emerald)
    // =========================================================================
    public class DarkTreemapControl : Control
    {
        private const int HeaderHeight = 30;
        private const int FooterHeight = 24;
        private const int TileGap = 1;

        private sealed class TileRect
        {
            public TreemapNode Node;
            public RectangleF Rect;
            public double ShareOfCurrent;
            public Color FillColor;
            public Color BorderColor;
            public bool IsMajor;
        }

        private sealed class BreadcrumbSegment
        {
            public TreemapNode Node;
            public string Label;
            public Rectangle Bounds;
        }

        // Restrained Graphite / Forest Emerald / Muted Steel palette (no acid neon)
        private static readonly Color[] DirPalette = new Color[]
        {
            Color.FromArgb(21, 51, 38),   // #153326 deep emerald
            Color.FromArgb(28, 69, 50),   // #1C4532 forest emerald
            Color.FromArgb(26, 43, 48),   // #1A2B30 muted steel
            Color.FromArgb(27, 38, 34),   // #1B2622 slate graphite
            Color.FromArgb(24, 44, 38),   // #182C26 dark pine
            Color.FromArgb(32, 42, 46)    // #202A2E cool graphite
        };

        private static readonly Color MajorTileFill = Color.FromArgb(46, 38, 22);     // #2E2616 muted amber (>20%)
        private static readonly Color MajorTileBorder = Color.FromArgb(92, 74, 38);   // #5C4A26
        private static readonly Color FileTileFill = Color.FromArgb(22, 28, 25);      // #161C19
        private static readonly Color FileTileBorder = Color.FromArgb(36, 46, 41);    // #242E29
        private static readonly Color DirTileBorder = Color.FromArgb(40, 62, 52);     // #283E34

        private TreemapNode _rootNode;
        private readonly List<TreemapNode> _navStack = new List<TreemapNode>();
        private readonly List<TileRect> _tiles = new List<TileRect>();
        private readonly List<BreadcrumbSegment> _breadcrumbs = new List<BreadcrumbSegment>();

        private Rectangle _backButtonRect;
        private bool _hoverBack;
        private int _hoverBreadcrumbIndex = -1;
        private TileRect _hoveredTile;

        // Smooth zoom-in animation state
        private readonly Timer _animTimer;
        private float _animProgress = 1f;
        private RectangleF _animOriginRect;

        // Double-click disambiguation for instant drill-down + Explorer open
        private TreemapNode _lastDrilledNode;
        private int _lastDrillTick;
        private Point _lastDrillPoint;

        private readonly ToolTip _toolTip;
        private TreemapNode _lastTooltipNode;

        public event Action<string> OpenPathRequested;

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public TreemapNode RootNode
        {
            get { return _rootNode; }
            set { SetRoot(value); }
        }

        public TreemapNode CurrentNode
        {
            get
            {
                if (_navStack.Count > 0)
                {
                    return _navStack[_navStack.Count - 1];
                }
                return _rootNode;
            }
        }

        public DarkTreemapControl()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw |
                ControlStyles.Selectable,
                true);

            DoubleBuffered = true;
            BackColor = Theme.BgBase;
            ForeColor = Theme.TextPrimary;
            Font = Theme.FontBase;
            TabStop = true;

            _animTimer = new Timer();
            _animTimer.Interval = 16;
            _animTimer.Tick += OnAnimTick;

            _toolTip = new ToolTip();
            _toolTip.InitialDelay = 350;
            _toolTip.ReshowDelay = 150;
            _toolTip.AutoPopDelay = 8000;
            _toolTip.ShowAlways = true;
        }

        public void SetRoot(TreemapNode root)
        {
            _animTimer.Stop();
            _animProgress = 1f;
            _rootNode = root;
            _navStack.Clear();
            if (_rootNode != null)
            {
                _navStack.Add(_rootNode);
            }
            _hoveredTile = null;
            _lastTooltipNode = null;
            _lastDrilledNode = null;
            HideTooltipSafe();
            RebuildLayout();
            Invalidate();
        }

        public bool NavigateUp()
        {
            if (_navStack.Count <= 1)
            {
                return false;
            }
            _animTimer.Stop();
            _animProgress = 1f;
            _navStack.RemoveAt(_navStack.Count - 1);
            _hoveredTile = null;
            _lastTooltipNode = null;
            HideTooltipSafe();
            RebuildLayout();
            Invalidate();
            return true;
        }

        public void NavigateToLevel(int stackIndex)
        {
            if (stackIndex < 0 || stackIndex >= _navStack.Count)
            {
                return;
            }
            if (stackIndex == _navStack.Count - 1)
            {
                return;
            }
            _animTimer.Stop();
            _animProgress = 1f;
            while (_navStack.Count - 1 > stackIndex)
            {
                _navStack.RemoveAt(_navStack.Count - 1);
            }
            _hoveredTile = null;
            _lastTooltipNode = null;
            HideTooltipSafe();
            RebuildLayout();
            Invalidate();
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
                if (_toolTip != null)
                {
                    _toolTip.Dispose();
                }
            }
            base.Dispose(disposing);
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            _animProgress += 0.16f;
            if (_animProgress >= 1f)
            {
                _animProgress = 1f;
                _animTimer.Stop();
            }
            Invalidate();
        }

        private Rectangle GetCanvasRect()
        {
            int top = HeaderHeight + 2;
            int h = Math.Max(0, Height - HeaderHeight - FooterHeight - 4);
            int w = Math.Max(0, Width - 4);
            return new Rectangle(2, top, w, h);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            RebuildLayout();
        }

        private void RebuildLayout()
        {
            RebuildBreadcrumbs();
            RebuildTiles();
        }

        private void RebuildBreadcrumbs()
        {
            _breadcrumbs.Clear();
            _backButtonRect = new Rectangle(6, 4, 68, HeaderHeight - 8);

            int x = _backButtonRect.Right + 10;
            int maxRight = Math.Max(x + 40, Width - 8);

            for (int i = 0; i < _navStack.Count; i++)
            {
                TreemapNode node = _navStack[i];
                string label = string.IsNullOrEmpty(node.Name) ? node.FullPath : node.Name;
                if (string.IsNullOrEmpty(label))
                {
                    label = "(Корень)";
                }

                Size sz = TextRenderer.MeasureText(
                    label,
                    i == _navStack.Count - 1 ? Theme.FontSmallBold : Theme.FontSmall,
                    new Size(260, HeaderHeight),
                    TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);

                int w = Math.Min(220, sz.Width + 10);
                if (x + w > maxRight && i < _navStack.Count - 1)
                {
                    w = Math.Max(32, Math.Min(w, maxRight - x - 20));
                }

                BreadcrumbSegment seg = new BreadcrumbSegment();
                seg.Node = node;
                seg.Label = label;
                seg.Bounds = new Rectangle(x, 4, Math.Max(20, w), HeaderHeight - 8);
                _breadcrumbs.Add(seg);

                x = seg.Bounds.Right + 14;
                if (x >= maxRight)
                {
                    break;
                }
            }
        }

        private void RebuildTiles()
        {
            _tiles.Clear();
            TreemapNode current = CurrentNode;
            Rectangle canvas = GetCanvasRect();
            if (current == null || canvas.Width < 8 || canvas.Height < 8)
            {
                return;
            }

            List<TreemapNode> children = new List<TreemapNode>();
            if (current.Children != null)
            {
                for (int i = 0; i < current.Children.Count; i++)
                {
                    TreemapNode c = current.Children[i];
                    if (c != null && c.SizeBytes > 0)
                    {
                        children.Add(c);
                    }
                }
            }

            if (children.Count == 0)
            {
                return;
            }

            children.Sort(delegate(TreemapNode a, TreemapNode b)
            {
                return b.SizeBytes.CompareTo(a.SizeBytes);
            });

            long totalBytes = 0L;
            for (int i = 0; i < children.Count; i++)
            {
                totalBytes += children[i].SizeBytes;
            }
            if (totalBytes <= 0L)
            {
                return;
            }

            double totalArea = (double)canvas.Width * (double)canvas.Height;
            List<double> areas = new List<double>(children.Count);
            for (int i = 0; i < children.Count; i++)
            {
                areas.Add(totalArea * ((double)children[i].SizeBytes / (double)totalBytes));
            }

            RectangleF remaining = new RectangleF(canvas.X, canvas.Y, canvas.Width, canvas.Height);
            Squarify(children, areas, 0, remaining, totalBytes);
        }

        private void Squarify(
            List<TreemapNode> nodes,
            List<double> areas,
            int startIndex,
            RectangleF rect,
            long totalBytes)
        {
            int idx = startIndex;
            int count = nodes.Count;

            while (idx < count && rect.Width >= 1f && rect.Height >= 1f)
            {
                double shortSide = Math.Min(rect.Width, rect.Height);
                if (shortSide <= 0.5)
                {
                    break;
                }

                List<int> row = new List<int>();
                double rowSum = 0.0;
                double bestWorst = double.MaxValue;

                while (idx < count)
                {
                    double nextArea = areas[idx];
                    if (nextArea <= 0.0)
                    {
                        idx++;
                        continue;
                    }

                    double candidateSum = rowSum + nextArea;
                    double candidateWorst = ComputeWorstAspect(areas, row, nextArea, candidateSum, shortSide);
                    if (row.Count == 0 || candidateWorst <= bestWorst)
                    {
                        row.Add(idx);
                        rowSum = candidateSum;
                        bestWorst = candidateWorst;
                        idx++;
                    }
                    else
                    {
                        break;
                    }
                }

                if (row.Count == 0)
                {
                    break;
                }

                rect = LayoutRow(nodes, areas, row, rowSum, rect, totalBytes);
            }
        }

        private static double ComputeWorstAspect(
            List<double> areas,
            List<int> rowIndices,
            double extraArea,
            double sumArea,
            double side)
        {
            if (sumArea <= 0.0 || side <= 0.0)
            {
                return double.MaxValue;
            }

            double minA = extraArea;
            double maxA = extraArea;
            for (int i = 0; i < rowIndices.Count; i++)
            {
                double a = areas[rowIndices[i]];
                if (a < minA) minA = a;
                if (a > maxA) maxA = a;
            }

            if (minA <= 0.0)
            {
                return double.MaxValue;
            }

            double s2 = side * side;
            double sum2 = sumArea * sumArea;
            double r1 = (s2 * maxA) / sum2;
            double r2 = sum2 / (s2 * minA);
            return Math.Max(r1, r2);
        }

        private RectangleF LayoutRow(
            List<TreemapNode> nodes,
            List<double> areas,
            List<int> rowIndices,
            double rowSum,
            RectangleF rect,
            long totalBytes)
        {
            bool horizontalStrip = rect.Width >= rect.Height;
            if (horizontalStrip)
            {
                // Lay out a vertical column on the left side of rect
                float stripW = rect.Height > 0f ? (float)(rowSum / rect.Height) : 0f;
                if (stripW > rect.Width) stripW = rect.Width;
                float y = rect.Y;

                for (int i = 0; i < rowIndices.Count; i++)
                {
                    int nodeIdx = rowIndices[i];
                    float h = stripW > 0.001f ? (float)(areas[nodeIdx] / stripW) : 0f;
                    if (i == rowIndices.Count - 1)
                    {
                        h = Math.Max(0f, rect.Bottom - y);
                    }
                    AddTile(nodes[nodeIdx], nodeIdx, new RectangleF(rect.X, y, stripW, h), totalBytes);
                    y += h;
                }

                return new RectangleF(rect.X + stripW, rect.Y, Math.Max(0f, rect.Width - stripW), rect.Height);
            }
            else
            {
                // Lay out a horizontal row on the top side of rect
                float stripH = rect.Width > 0f ? (float)(rowSum / rect.Width) : 0f;
                if (stripH > rect.Height) stripH = rect.Height;
                float x = rect.X;

                for (int i = 0; i < rowIndices.Count; i++)
                {
                    int nodeIdx = rowIndices[i];
                    float w = stripH > 0.001f ? (float)(areas[nodeIdx] / stripH) : 0f;
                    if (i == rowIndices.Count - 1)
                    {
                        w = Math.Max(0f, rect.Right - x);
                    }
                    AddTile(nodes[nodeIdx], nodeIdx, new RectangleF(x, rect.Y, w, stripH), totalBytes);
                    x += w;
                }

                return new RectangleF(rect.X, rect.Y + stripH, rect.Width, Math.Max(0f, rect.Height - stripH));
            }
        }

        private void AddTile(TreemapNode node, int orderIndex, RectangleF rawRect, long totalBytes)
        {
            if (rawRect.Width < 1.5f || rawRect.Height < 1.5f)
            {
                return;
            }

            double share = totalBytes > 0L ? ((double)node.SizeBytes * 100.0 / (double)totalBytes) : 0.0;
            bool isMajor = share > 20.0;
            bool isOtherBucket = string.Equals(node.Name, "Прочие файлы", StringComparison.OrdinalIgnoreCase);

            Color fill;
            Color border;
            if (isMajor && !isOtherBucket)
            {
                fill = MajorTileFill;
                border = MajorTileBorder;
            }
            else if (node.IsDirectory && !isOtherBucket)
            {
                int palIdx = Math.Abs(orderIndex) % DirPalette.Length;
                fill = DirPalette[palIdx];
                border = DirTileBorder;
            }
            else
            {
                fill = FileTileFill;
                border = FileTileBorder;
            }

            TileRect tile = new TileRect();
            tile.Node = node;
            tile.Rect = rawRect;
            tile.ShareOfCurrent = share;
            tile.FillColor = fill;
            tile.BorderColor = border;
            tile.IsMajor = isMajor && !isOtherBucket;
            _tiles.Add(tile);
        }

        private TileRect HitTestTile(Point pt)
        {
            for (int i = 0; i < _tiles.Count; i++)
            {
                if (_tiles[i].Rect.Contains(pt.X, pt.Y))
                {
                    return _tiles[i];
                }
            }
            return null;
        }

        private int HitTestBreadcrumb(Point pt)
        {
            for (int i = 0; i < _breadcrumbs.Count; i++)
            {
                if (_breadcrumbs[i].Bounds.Contains(pt))
                {
                    return i;
                }
            }
            return -1;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);

            bool backNow = _navStack.Count > 1 && _backButtonRect.Contains(e.Location);
            int bcNow = HitTestBreadcrumb(e.Location);
            TileRect tileNow = e.Y > HeaderHeight && e.Y < Height - FooterHeight
                ? HitTestTile(e.Location)
                : null;

            bool changed = (backNow != _hoverBack) || (bcNow != _hoverBreadcrumbIndex) || (tileNow != _hoveredTile);
            _hoverBack = backNow;
            _hoverBreadcrumbIndex = bcNow;
            _hoveredTile = tileNow;

            if (backNow || (bcNow >= 0 && bcNow < _breadcrumbs.Count - 1) ||
                (tileNow != null && CanDrillInto(tileNow.Node)))
            {
                Cursor = Cursors.Hand;
            }
            else
            {
                Cursor = Cursors.Default;
            }

            if (tileNow != null)
            {
                if (_lastTooltipNode != tileNow.Node)
                {
                    _lastTooltipNode = tileNow.Node;
                    string tipPath = string.IsNullOrEmpty(tileNow.Node.FullPath) ? tileNow.Node.Name : tileNow.Node.FullPath;
                    string tip = string.Format(
                        CultureInfo.GetCultureInfo("ru-RU"),
                        "{0}\r\nРазмер: {1} ({2:F1}%)",
                        tipPath,
                        FormatHelper.FormatBytes(tileNow.Node.SizeBytes),
                        tileNow.ShareOfCurrent);
                    if (tileNow.Node.FileCount > 0)
                    {
                        tip += string.Format(CultureInfo.GetCultureInfo("ru-RU"), "  |  Файлов: {0:N0}", tileNow.Node.FileCount);
                    }
                    if (CanDrillInto(tileNow.Node))
                    {
                        tip += "\r\nЛКМ — открыть внутри  |  Двойной клик — в Проводнике  |  ПКМ — назад";
                    }
                    else if (!string.IsNullOrEmpty(tileNow.Node.FullPath))
                    {
                        tip += "\r\nДвойной клик — показать в Проводнике  |  ПКМ — назад";
                    }
                    try { _toolTip.SetToolTip(this, tip); } catch { }
                }
            }
            else if (_lastTooltipNode != null)
            {
                _lastTooltipNode = null;
                HideTooltipSafe();
            }

            if (changed)
            {
                Invalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverBack || _hoverBreadcrumbIndex != -1 || _hoveredTile != null)
            {
                _hoverBack = false;
                _hoverBreadcrumbIndex = -1;
                _hoveredTile = null;
                _lastTooltipNode = null;
                HideTooltipSafe();
                Invalidate();
            }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            Focus();

            if (e.Button == MouseButtons.Right)
            {
                NavigateUp();
                return;
            }

            if (e.Button != MouseButtons.Left)
            {
                return;
            }

            if (_navStack.Count > 1 && _backButtonRect.Contains(e.Location))
            {
                NavigateUp();
                return;
            }

            int bcIdx = HitTestBreadcrumb(e.Location);
            if (bcIdx >= 0 && bcIdx < _breadcrumbs.Count - 1)
            {
                NavigateToLevel(bcIdx);
                return;
            }

            if (e.Clicks == 2)
            {
                // Double-click: open in Explorer.
                // If click #1 just drilled into a directory at the same spot, undo drill-down and open THAT folder.
                int elapsed = Environment.TickCount - _lastDrillTick;
                bool sameSpot = Math.Abs(e.X - _lastDrillPoint.X) <= 6 && Math.Abs(e.Y - _lastDrillPoint.Y) <= 6;
                if (_lastDrilledNode != null && elapsed >= 0 && elapsed <= SystemInformation.DoubleClickTime + 80 && sameSpot)
                {
                    string targetPath = _lastDrilledNode.FullPath;
                    _lastDrilledNode = null;
                    NavigateUp();
                    RaiseOpenPath(targetPath);
                    return;
                }

                TileRect dblTile = HitTestTile(e.Location);
                if (dblTile != null && !string.IsNullOrEmpty(dblTile.Node.FullPath))
                {
                    RaiseOpenPath(dblTile.Node.FullPath);
                }
                return;
            }

            TileRect clicked = HitTestTile(e.Location);
            if (clicked != null && CanDrillInto(clicked.Node))
            {
                _lastDrilledNode = clicked.Node;
                _lastDrillTick = Environment.TickCount;
                _lastDrillPoint = e.Location;

                _animOriginRect = clicked.Rect;
                _navStack.Add(clicked.Node);
                _hoveredTile = null;
                _lastTooltipNode = null;
                HideTooltipSafe();
                RebuildLayout();

                _animProgress = 0.25f;
                _animTimer.Start();
                Invalidate();
            }
            else
            {
                _lastDrilledNode = null;
            }
        }

        protected override bool IsInputKey(Keys keyData)
        {
            if (keyData == Keys.Back)
            {
                return true;
            }
            return base.IsInputKey(keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Back)
            {
                if (NavigateUp())
                {
                    e.Handled = true;
                    e.SuppressKeyPress = true;
                }
            }
            base.OnKeyDown(e);
        }

        private static bool CanDrillInto(TreemapNode node)
        {
            return node != null && node.IsDirectory && node.Children != null && node.Children.Count > 0;
        }

        private void RaiseOpenPath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return;
            }
            Action<string> handler = OpenPathRequested;
            if (handler != null)
            {
                handler(path);
            }
        }

        private void HideTooltipSafe()
        {
            try
            {
                _toolTip.SetToolTip(this, "");
            }
            catch
            {
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width < 10 || r.Height < 10)
            {
                return;
            }

            g.FillRectangle(Theme.BrushBgBase, r);

            DrawHeader(g, r);
            DrawCanvas(g);
            DrawFooter(g, r);

            g.DrawRectangle(Theme.PenBorderSubtle, 0, 0, r.Width - 1, r.Height - 1);
        }

        private void DrawHeader(Graphics g, Rectangle r)
        {
            Rectangle headerRect = new Rectangle(1, 1, Math.Max(0, r.Width - 2), HeaderHeight - 1);
            g.FillRectangle(Theme.BrushBgSurface, headerRect);
            g.DrawLine(Theme.PenBorderSubtle, 1, HeaderHeight, r.Width - 2, HeaderHeight);

            bool canBack = _navStack.Count > 1;
            Color backBg = !canBack ? Theme.BgDisabled : (_hoverBack ? Theme.BgRowHover : Theme.BgElevated);
            Color backBorder = !canBack ? Theme.BorderDisabled : (_hoverBack ? Theme.BorderAccent : Theme.BorderStrong);
            Color backFg = !canBack ? Theme.TextDisabled : Theme.TextPrimary;

            using (SolidBrush br = new SolidBrush(backBg))
            {
                g.FillRectangle(br, _backButtonRect);
            }
            using (Pen pen = new Pen(backBorder, 1f))
            {
                g.DrawRectangle(pen, _backButtonRect.X, _backButtonRect.Y, _backButtonRect.Width - 1, _backButtonRect.Height - 1);
            }

            TextRenderer.DrawText(
                g,
                "< Назад",
                Theme.FontSmallBold,
                _backButtonRect,
                backFg,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);

            for (int i = 0; i < _breadcrumbs.Count; i++)
            {
                BreadcrumbSegment seg = _breadcrumbs[i];
                bool isLast = (i == _breadcrumbs.Count - 1);
                bool isHover = (!isLast && i == _hoverBreadcrumbIndex);

                if (isHover)
                {
                    g.FillRectangle(Theme.BrushBgElevated, seg.Bounds);
                }

                Color fg = isLast ? Theme.TextPrimary : (isHover ? Theme.AccentSoftText : Theme.TextSecondary);
                Font font = isLast ? Theme.FontSmallBold : Theme.FontSmall;

                TextRenderer.DrawText(
                    g,
                    seg.Label,
                    font,
                    seg.Bounds,
                    fg,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                if (!isLast)
                {
                    Rectangle sepRect = new Rectangle(seg.Bounds.Right, seg.Bounds.Y, 14, seg.Bounds.Height);
                    TextRenderer.DrawText(
                        g,
                        ">",
                        Theme.FontSmall,
                        sepRect,
                        Theme.TextMuted,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                }
            }
        }

        private void DrawCanvas(Graphics g)
        {
            Rectangle canvas = GetCanvasRect();
            if (canvas.Width <= 4 || canvas.Height <= 4)
            {
                return;
            }

            if (_tiles.Count == 0)
            {
                TextRenderer.DrawText(
                    g,
                    "Нет данных для карты диска. Выполните сканирование диска.",
                    Theme.FontBase,
                    canvas,
                    Theme.TextMuted,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                return;
            }

            Region prevClip = g.Clip;
            g.SetClip(canvas);
            try
            {
                float t = _animProgress;
                float ease = 1f - (1f - t) * (1f - t);

                for (int i = 0; i < _tiles.Count; i++)
                {
                    TileRect tile = _tiles[i];
                    RectangleF drawF = tile.Rect;

                    if (ease < 0.999f && _animOriginRect.Width > 1f && _animOriginRect.Height > 1f)
                    {
                        float relX = (tile.Rect.X - canvas.X) / (float)canvas.Width;
                        float relY = (tile.Rect.Y - canvas.Y) / (float)canvas.Height;
                        float relW = tile.Rect.Width / (float)canvas.Width;
                        float relH = tile.Rect.Height / (float)canvas.Height;

                        float startX = _animOriginRect.X + relX * _animOriginRect.Width;
                        float startY = _animOriginRect.Y + relY * _animOriginRect.Height;
                        float startW = relW * _animOriginRect.Width;
                        float startH = relH * _animOriginRect.Height;

                        drawF = new RectangleF(
                            startX + (tile.Rect.X - startX) * ease,
                            startY + (tile.Rect.Y - startY) * ease,
                            startW + (tile.Rect.Width - startW) * ease,
                            startH + (tile.Rect.Height - startH) * ease);
                    }

                    int ix = (int)Math.Round(drawF.X) + TileGap;
                    int iy = (int)Math.Round(drawF.Y) + TileGap;
                    int iw = (int)Math.Round(drawF.Right) - ix - TileGap;
                    int ih = (int)Math.Round(drawF.Bottom) - iy - TileGap;
                    if (iw < 2 || ih < 2)
                    {
                        continue;
                    }

                    Rectangle rect = new Rectangle(ix, iy, iw, ih);
                    bool hovered = (tile == _hoveredTile);

                    Color fill = hovered ? Brighten(tile.FillColor, 10) : tile.FillColor;
                    Color border = hovered
                        ? (tile.IsMajor ? Theme.WarnAccent : Theme.AccentBright)
                        : tile.BorderColor;

                    using (SolidBrush br = new SolidBrush(fill))
                    {
                        g.FillRectangle(br, rect);
                    }

                    if (tile.IsMajor && iw >= 8 && ih >= 6)
                    {
                        using (SolidBrush topBar = new SolidBrush(Theme.WarnAccent))
                        {
                            g.FillRectangle(topBar, rect.X + 1, rect.Y + 1, Math.Max(1, rect.Width - 2), 2);
                        }
                    }

                    using (Pen pen = new Pen(border, 1f))
                    {
                        g.DrawRectangle(pen, rect.X, rect.Y, rect.Width - 1, rect.Height - 1);
                    }

                    if (iw >= 48 && ih >= 22)
                    {
                        int padTop = tile.IsMajor ? 5 : 3;
                        Rectangle titleRect = new Rectangle(rect.X + 5, rect.Y + padTop, Math.Max(4, rect.Width - 10), 16);
                        TextRenderer.DrawText(
                            g,
                            tile.Node.Name,
                            Theme.FontSmallBold,
                            titleRect,
                            Theme.TextPrimary,
                            TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

                        if (ih >= 40)
                        {
                            string sizeLine = string.Format(
                                CultureInfo.GetCultureInfo("ru-RU"),
                                "{0} ({1:F1}%)",
                                FormatHelper.FormatBytes(tile.Node.SizeBytes),
                                tile.ShareOfCurrent);
                            Rectangle sizeRect = new Rectangle(rect.X + 5, rect.Y + padTop + 16, Math.Max(4, rect.Width - 10), 15);
                            TextRenderer.DrawText(
                                g,
                                sizeLine,
                                Theme.FontSmall,
                                sizeRect,
                                tile.IsMajor ? Theme.WarnText : Theme.TextSecondary,
                                TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                        }

                        if (ih >= 58 && iw >= 84 && tile.Node.FileCount > 0)
                        {
                            string countLine = string.Format(
                                CultureInfo.GetCultureInfo("ru-RU"),
                                "{0:N0} файлов",
                                tile.Node.FileCount);
                            Rectangle countRect = new Rectangle(rect.X + 5, rect.Y + padTop + 32, Math.Max(4, rect.Width - 10), 14);
                            TextRenderer.DrawText(
                                g,
                                countLine,
                                Theme.FontSmall,
                                countRect,
                                Theme.TextMuted,
                                TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                        }
                    }
                }
            }
            finally
            {
                g.Clip = prevClip;
            }
        }

        private void DrawFooter(Graphics g, Rectangle r)
        {
            int footerTop = r.Height - FooterHeight;
            Rectangle footerRect = new Rectangle(1, footerTop, Math.Max(0, r.Width - 2), FooterHeight - 1);
            g.FillRectangle(Theme.BrushBgSurface, footerRect);
            g.DrawLine(Theme.PenBorderSubtle, 1, footerTop, r.Width - 2, footerTop);

            string leftText;
            string rightText;

            if (_hoveredTile != null)
            {
                TreemapNode n = _hoveredTile.Node;
                leftText = string.IsNullOrEmpty(n.FullPath) ? n.Name : n.FullPath;
                rightText = string.Format(
                    CultureInfo.GetCultureInfo("ru-RU"),
                    "{0}  |  {1:F1}%",
                    FormatHelper.FormatBytes(n.SizeBytes),
                    _hoveredTile.ShareOfCurrent);
            }
            else if (CurrentNode != null)
            {
                leftText = string.IsNullOrEmpty(CurrentNode.FullPath) ? CurrentNode.Name : CurrentNode.FullPath;
                rightText = string.Format(
                    CultureInfo.GetCultureInfo("ru-RU"),
                    "Всего: {0}  |  ЛКМ — глубже, ПКМ/Backspace — назад, 2xЛКМ — Проводник",
                    FormatHelper.FormatBytes(CurrentNode.SizeBytes));
            }
            else
            {
                leftText = "Карта диска не построена";
                rightText = "";
            }

            Size rightSz = TextRenderer.MeasureText(rightText, Theme.FontMono, new Size(520, FooterHeight), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            int rightW = Math.Min(r.Width / 2 + 80, rightSz.Width + 16);

            Rectangle leftRect = new Rectangle(8, footerTop, Math.Max(20, r.Width - rightW - 16), FooterHeight);
            Rectangle rightRect = new Rectangle(r.Width - rightW - 8, footerTop, Math.Max(10, rightW), FooterHeight);

            TextRenderer.DrawText(
                g,
                leftText,
                Theme.FontSmall,
                leftRect,
                _hoveredTile != null ? Theme.TextPrimary : Theme.TextSecondary,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.PathEllipsis | TextFormatFlags.NoPrefix);

            if (!string.IsNullOrEmpty(rightText))
            {
                TextRenderer.DrawText(
                    g,
                    rightText,
                    Theme.FontMono,
                    rightRect,
                    _hoveredTile != null ? Theme.AccentSoftText : Theme.TextMuted,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            }
        }

        private static Color Brighten(Color c, int delta)
        {
            int r = Math.Min(255, c.R + delta);
            int gr = Math.Min(255, c.G + delta);
            int b = Math.Min(255, c.B + delta);
            return Color.FromArgb(r, gr, b);
        }
    }
}
