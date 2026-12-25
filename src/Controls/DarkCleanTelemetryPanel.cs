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
    // 14. DarkCleanTelemetryPanel — Live animated cleanup telemetry & progress
    // =========================================================================
    public class DarkCleanTelemetryPanel : Control
    {
        private enum PanelState
        {
            Idle,
            Running,
            Completed
        }

        private readonly Timer _animTimer;
        private PanelState _state = PanelState.Idle;
        private bool _isDryRun;
        private bool _cancelled;

        // Idle summary fields
        private string _idleSummary = "Выполните «Быстрый аудит» и выберите категории.";
        private long _idleEstimatedBytes;
        private long _idleEstimatedFiles;
        private int _idleTempHours = 24;
        private bool _idleHasCaution;
        private bool _idleHasScan;

        // Active / completed telemetry fields
        private double _targetPercent;
        private double _displayPercent;
        private double _targetBytes;
        private double _displayBytes;
        private long _processedFiles;
        private long _protectedCount;
        private double _speedMbPerSec;
        private double _elapsedSeconds;
        private string _currentCategory = "";
        private string _currentPath = "";

        // Micro-animation phases
        private float _stripeOffset;
        private float _sheenOffset;

        public DarkCleanTelemetryPanel()
        {
            SetStyle(
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.UserPaint |
                ControlStyles.ResizeRedraw,
                true);
            BackColor = Theme.BgSurface;
            ForeColor = Theme.TextPrimary;
            Height = 92;
            TabStop = false;

            _animTimer = new Timer();
            _animTimer.Interval = 30;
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

        public void SetIdleSummary(
            string summaryText,
            long estimatedBytes,
            long estimatedFiles,
            int tempProtectionHours,
            bool hasCaution,
            bool hasScan)
        {
            _idleSummary = summaryText ?? "";
            _idleEstimatedBytes = Math.Max(0, estimatedBytes);
            _idleEstimatedFiles = Math.Max(0, estimatedFiles);
            _idleTempHours = tempProtectionHours > 0 ? tempProtectionHours : 24;
            _idleHasCaution = hasCaution;
            _idleHasScan = hasScan;

            if (_state != PanelState.Running)
            {
                _state = PanelState.Idle;
                _targetPercent = 0.0;
                _displayPercent = 0.0;
                _targetBytes = 0.0;
                _displayBytes = 0.0;
                _animTimer.Stop();
            }
            Invalidate();
        }

        public void StartRun(bool isDryRun, long estimatedBytes)
        {
            _state = PanelState.Running;
            _isDryRun = isDryRun;
            _cancelled = false;
            _targetPercent = 2.0;
            _displayPercent = 0.0;
            _targetBytes = 0.0;
            _displayBytes = 0.0;
            _processedFiles = 0;
            _protectedCount = 0;
            _speedMbPerSec = 0.0;
            _elapsedSeconds = 0.0;
            _currentCategory = isDryRun ? "Запуск предпросмотра (Dry-Run)..." : "Запуск очистки выбранных категорий...";
            _currentPath = "";
            _stripeOffset = 0f;
            _sheenOffset = -80f;
            if (estimatedBytes > 0)
            {
                _idleEstimatedBytes = estimatedBytes;
            }
            if (!_animTimer.Enabled)
            {
                _animTimer.Start();
            }
            Invalidate();
        }

        public void UpdateLive(CleanLiveProgress progress)
        {
            if (progress == null) return;
            _state = PanelState.Running;
            _isDryRun = progress.IsDryRun;
            _targetPercent = Math.Max(0.0, Math.Min(100.0, (double)progress.Percent));
            _targetBytes = Math.Max(0.0, (double)progress.ProcessedBytes);
            _processedFiles = progress.ProcessedFiles;
            _protectedCount = progress.ProtectedCount;
            _elapsedSeconds = Math.Max(0.0, progress.ElapsedSeconds);
            _speedMbPerSec = _elapsedSeconds > 0.05
                ? ((double)progress.ProcessedBytes / (1024.0 * 1024.0)) / _elapsedSeconds
                : 0.0;
            if (!string.IsNullOrEmpty(progress.CurrentCategory))
            {
                _currentCategory = progress.CurrentCategory;
            }
            if (!string.IsNullOrEmpty(progress.CurrentPath))
            {
                _currentPath = progress.CurrentPath;
            }
            if (!_animTimer.Enabled)
            {
                _animTimer.Start();
            }
            Invalidate();
        }

        public void FinishRun(bool isDryRun, long totalBytes, long totalFiles, long protectedCount, double durationSeconds, bool cancelled)
        {
            _state = PanelState.Completed;
            _isDryRun = isDryRun;
            _cancelled = cancelled;
            _targetPercent = cancelled ? Math.Max(_displayPercent, _targetPercent) : 100.0;
            _targetBytes = Math.Max(0.0, (double)totalBytes);
            _processedFiles = totalFiles;
            _protectedCount = protectedCount;
            _elapsedSeconds = Math.Max(0.0, durationSeconds);
            _speedMbPerSec = _elapsedSeconds > 0.02
                ? ((double)totalBytes / (1024.0 * 1024.0)) / _elapsedSeconds
                : 0.0;

            if (!_animTimer.Enabled)
            {
                _animTimer.Start();
            }
            Invalidate();
        }

        public void SnapAnimation()
        {
            _displayPercent = _targetPercent;
            _displayBytes = _targetBytes;
            if (_state != PanelState.Running)
            {
                _animTimer.Stop();
            }
            Invalidate();
        }

        private void OnAnimTick(object sender, EventArgs e)
        {
            bool changed = false;

            double pDiff = _targetPercent - _displayPercent;
            if (Math.Abs(pDiff) > 0.08)
            {
                _displayPercent += pDiff * 0.24;
                changed = true;
            }
            else if (Math.Abs(pDiff) > 0.001)
            {
                _displayPercent = _targetPercent;
                changed = true;
            }

            double bDiff = _targetBytes - _displayBytes;
            if (Math.Abs(bDiff) > Math.Max(64.0, _targetBytes * 0.004))
            {
                _displayBytes += bDiff * 0.24;
                changed = true;
            }
            else if (Math.Abs(bDiff) > 0.5)
            {
                _displayBytes = _targetBytes;
                changed = true;
            }

            if (_state == PanelState.Running)
            {
                _stripeOffset = (_stripeOffset + 1.15f) % 14f;
                int trackW = Math.Max(120, Width - 26);
                _sheenOffset += 6.5f;
                if (_sheenOffset > trackW + 90f)
                {
                    _sheenOffset = -90f;
                }
                changed = true;
            }
            else if (!changed)
            {
                _animTimer.Stop();
            }

            if (changed)
            {
                Invalidate();
            }
        }

        private static string FormatRollingBytes(double currentBytes, double referenceBytes)
        {
            double basis = Math.Max(currentBytes, referenceBytes);
            if (basis < 1024.0)
            {
                return string.Format(CultureInfo.InvariantCulture, "{0} Б", (long)Math.Round(Math.Max(0.0, currentBytes)));
            }
            CultureInfo ru = CultureInfo.GetCultureInfo("ru-RU");
            if (basis >= 1024.0 * 1024.0 * 1024.0 * 1024.0)
            {
                return string.Format(ru, "{0:N2} ТБ", currentBytes / (1024.0 * 1024.0 * 1024.0 * 1024.0));
            }
            if (basis >= 1024.0 * 1024.0 * 1024.0)
            {
                return string.Format(ru, "{0:N2} ГБ", currentBytes / (1024.0 * 1024.0 * 1024.0));
            }
            if (basis >= 1024.0 * 1024.0)
            {
                return string.Format(ru, "{0:N2} МБ", currentBytes / (1024.0 * 1024.0));
            }
            return string.Format(ru, "{0:N1} КБ", currentBytes / 1024.0);
        }

        private static string FormatHoursCompact(int hours)
        {
            if (hours >= 24 && hours % 24 == 0)
            {
                int days = hours / 24;
                if (days == 7) return "7 дн";
                return days == 1 ? "24 ч" : string.Format(CultureInfo.InvariantCulture, "{0} дн", days);
            }
            return string.Format(CultureInfo.InvariantCulture, "{0} ч", hours);
        }

        private static string TruncatePathLeft(Graphics g, string path, Font font, int maxWidth)
        {
            if (string.IsNullOrEmpty(path) || maxWidth <= 24) return "";
            int safeW = Math.Max(20, maxWidth - 8);
            Size full = TextRenderer.MeasureText(g, path, font, new Size(int.MaxValue, 20), TextFormatFlags.NoPrefix);
            if (full.Width <= safeW)
            {
                return path;
            }

            const string ellipsis = "...";
            int lo = 1;
            int hi = path.Length - 1;
            string best = ellipsis;
            while (lo <= hi)
            {
                int mid = (lo + hi) / 2;
                string candidate = ellipsis + path.Substring(path.Length - mid);
                Size sz = TextRenderer.MeasureText(g, candidate, font, new Size(int.MaxValue, 20), TextFormatFlags.NoPrefix);
                if (sz.Width <= safeW)
                {
                    best = candidate;
                    lo = mid + 1;
                }
                else
                {
                    hi = mid - 1;
                }
            }
            return best;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Rectangle r = ClientRectangle;
            if (r.Width < 40 || r.Height < 40) return;

            g.FillRectangle(Theme.BrushBgSurface, r);
            g.DrawRectangle(Theme.PenBorderSubtle, 0, 0, r.Width - 1, r.Height - 1);

            // Determine theme accents for current state
            Color stripeColor;
            string badgeText;
            TagStyle badgeStyle;
            string headerText;
            string counterText;
            Color counterColor;

            if (_state == PanelState.Running)
            {
                stripeColor = _isDryRun ? Theme.InfoAccent : Theme.AccentBright;
                badgeText = _isDryRun ? "DRY-RUN" : "ОЧИСТКА";
                badgeStyle = _isDryRun ? TagStyle.Info : TagStyle.Safe;
                headerText = string.IsNullOrEmpty(_currentCategory)
                    ? (_isDryRun ? "Предпросмотр выбранных категорий..." : "Выполняется очистка...")
                    : _currentCategory;
                counterText = FormatRollingBytes(_displayBytes, Math.Max(_targetBytes, (double)_idleEstimatedBytes));
                counterColor = _isDryRun ? Theme.InfoText : Theme.AccentBright;
            }
            else if (_state == PanelState.Completed)
            {
                stripeColor = _cancelled ? Theme.WarnAccent : (_isDryRun ? Theme.InfoAccent : Theme.AccentBright);
                badgeText = _cancelled ? "ПРЕРВАНО" : (_isDryRun ? "ПРЕДПРОСМОТР" : "ГОТОВО");
                badgeStyle = _cancelled ? TagStyle.Warn : (_isDryRun ? TagStyle.Info : TagStyle.Safe);
                string finalFormatted = FormatHelper.FormatBytes((long)Math.Round(_targetBytes));
                if (_cancelled)
                {
                    headerText = "ПРЕРВАНО · ОБРАБОТАНО " + finalFormatted;
                }
                else if (_isDryRun)
                {
                    headerText = "ПРЕДПРОСМОТР · МОЖНО ОСВОБОДИТЬ " + finalFormatted;
                }
                else
                {
                    headerText = "ГОТОВО · ОСВОБОЖДЕНО " + finalFormatted;
                }
                counterText = FormatRollingBytes(_displayBytes, _targetBytes);
                counterColor = _cancelled ? Theme.WarnText : (_isDryRun ? Theme.InfoText : Theme.AccentBright);
            }
            else
            {
                if (!_idleHasScan || _idleEstimatedBytes <= 0 && _idleEstimatedFiles <= 0)
                {
                    stripeColor = Theme.BorderStrong;
                    badgeText = "ГОТОВНОСТЬ";
                    badgeStyle = TagStyle.Neutral;
                    counterText = "0 Б";
                    counterColor = Theme.TextMuted;
                }
                else if (_idleHasCaution)
                {
                    stripeColor = Theme.WarnAccent;
                    badgeText = "ВНИМАНИЕ";
                    badgeStyle = TagStyle.Warn;
                    counterText = "~" + FormatHelper.FormatBytes(_idleEstimatedBytes);
                    counterColor = Theme.WarnText;
                }
                else
                {
                    stripeColor = Theme.AccentBright;
                    badgeText = "ГОТОВНОСТЬ";
                    badgeStyle = TagStyle.Safe;
                    counterText = "~" + FormatHelper.FormatBytes(_idleEstimatedBytes);
                    counterColor = Theme.AccentSoftText;
                }
                headerText = _idleSummary;
            }

            Theme.DrawLeftStripe(g, r, stripeColor, 3);

            // Row 1: Badge + Title on left, Large rolling counter on right
            Size counterSz = TextRenderer.MeasureText(g, counterText, Theme.FontMonoLarge, new Size(280, 32), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            int counterW = Math.Max(110, counterSz.Width + 12);
            Rectangle counterRect = new Rectangle(r.Width - counterW - 12, 5, counterW, 28);
            TextRenderer.DrawText(
                g,
                counterText,
                Theme.FontMonoLarge,
                counterRect,
                counterColor,
                TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);

            Size badgeSz = TextRenderer.MeasureText(g, badgeText, Theme.FontTag, new Size(160, 20), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            int badgeAreaW = badgeSz.Width + 18;
            Rectangle badgeArea = new Rectangle(8, 8, badgeAreaW, 22);
            Theme.DrawTagBadge(g, badgeArea, badgeText, badgeStyle, false);

            int titleLeft = badgeArea.Right + 2;
            int titleWidth = Math.Max(40, counterRect.Left - titleLeft - 10);
            Rectangle titleRect = new Rectangle(titleLeft, 7, titleWidth, 24);
            Color titleColor = (_state == PanelState.Completed)
                ? (_cancelled ? Theme.WarnText : (_isDryRun ? Theme.InfoText : Theme.AccentSoftText))
                : Theme.TextPrimary;
            TextRenderer.DrawText(
                g,
                headerText,
                Theme.FontBold,
                titleRect,
                titleColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

            // Row 2: Wide Animated Engineering Progress Bar (Height = 22)
            Rectangle trackRect = new Rectangle(12, 38, Math.Max(40, r.Width - 24), 22);
            g.FillRectangle(Theme.BrushBgInput, trackRect);

            // Subtle quarter ticks on empty track
            using (Pen gridPen = new Pen(Color.FromArgb(26, 255, 255, 255), 1f))
            {
                for (int q = 1; q <= 3; q++)
                {
                    int tx = trackRect.Left + (trackRect.Width * q) / 4;
                    g.DrawLine(gridPen, tx, trackRect.Top + 2, tx, trackRect.Bottom - 3);
                }
            }

            int innerX = trackRect.Left + 1;
            int innerY = trackRect.Top + 1;
            int innerW = Math.Max(1, trackRect.Width - 2);
            int innerH = Math.Max(1, trackRect.Height - 2);
            int fillW = (int)Math.Round(innerW * Math.Max(0.0, Math.Min(100.0, _displayPercent)) / 100.0);
            if (_state == PanelState.Running && fillW < 6)
            {
                fillW = Math.Min(innerW, 6);
            }

            if (fillW > 0 && _state != PanelState.Idle)
            {
                Rectangle fillRect = new Rectangle(innerX, innerY, fillW, innerH);
                Color baseFill = _isDryRun ? Theme.InfoPrimary : Theme.AccentPrimary;
                Color brightEdge = _isDryRun ? Theme.InfoAccent : Theme.AccentBright;

                using (SolidBrush fillBr = new SolidBrush(baseFill))
                {
                    g.FillRectangle(fillBr, fillRect);
                }

                // Crisp subtle 1px top highlight inside filled bar
                using (Pen topHi = new Pen(Color.FromArgb(48, 255, 255, 255), 1f))
                {
                    g.DrawLine(topHi, fillRect.Left, fillRect.Top, fillRect.Right - 1, fillRect.Top);
                }

                // Active micro-animations: diagonal engineering hatching + soft moving sheen
                if (_state == PanelState.Running)
                {
                    GraphicsState gs = g.Save();
                    try
                    {
                        g.SetClip(fillRect);
                        SmoothingMode prevSmooth = g.SmoothingMode;
                        g.SmoothingMode = SmoothingMode.AntiAlias;

                        using (Pen hatchPen = new Pen(Color.FromArgb(34, 255, 255, 255), 1.4f))
                        {
                            float step = 14f;
                            for (float x = fillRect.Left - innerH - step + _stripeOffset; x < fillRect.Right + innerH + step; x += step)
                            {
                                g.DrawLine(hatchPen, x, fillRect.Bottom, x + innerH, fillRect.Top);
                            }
                        }

                        g.SmoothingMode = prevSmooth;

                        // Soft gliding monochrome sheen
                        Rectangle sheenRect = new Rectangle(fillRect.Left + (int)_sheenOffset, fillRect.Top, 80, fillRect.Height);
                        if (sheenRect.Right > fillRect.Left && sheenRect.Left < fillRect.Right)
                        {
                            using (LinearGradientBrush sheenBr = new LinearGradientBrush(
                                sheenRect,
                                Color.FromArgb(0, 255, 255, 255),
                                Color.FromArgb(0, 255, 255, 255),
                                LinearGradientMode.Horizontal))
                            {
                                ColorBlend cb = new ColorBlend(3);
                                cb.Colors = new Color[]
                                {
                                    Color.FromArgb(0, 255, 255, 255),
                                    Color.FromArgb(46, 255, 255, 255),
                                    Color.FromArgb(0, 255, 255, 255)
                                };
                                cb.Positions = new float[] { 0.0f, 0.5f, 1.0f };
                                sheenBr.InterpolationColors = cb;
                                g.FillRectangle(sheenBr, sheenRect);
                            }
                        }
                    }
                    finally
                    {
                        g.Restore(gs);
                    }
                }

                // Bright 2px leading edge
                int edgeW = Math.Min(2, fillRect.Width);
                using (SolidBrush edgeBr = new SolidBrush(brightEdge))
                {
                    g.FillRectangle(edgeBr, fillRect.Right - edgeW, fillRect.Top, edgeW, fillRect.Height);
                }
            }

            // Outer border of track
            Color trackBorder = (_state == PanelState.Running)
                ? (_isDryRun ? Theme.InfoSoftBorder : Theme.AccentSoftBorder)
                : Theme.BorderStrong;
            using (Pen tp = new Pen(trackBorder, 1f))
            {
                g.DrawRectangle(tp, trackRect.X, trackRect.Y, trackRect.Width - 1, trackRect.Height - 1);
            }

            // Text inside progress bar (left elapsed, right percent or idle hint)
            if (_state == PanelState.Idle)
            {
                string barHint = _idleHasScan
                    ? (_idleEstimatedBytes > 0 || _idleEstimatedFiles > 0 ? "ГОТОВО К ЗАПУСКУ" : "НЕТ ВЫБРАННЫХ КАТЕГОРИЙ")
                    : "ОЖИДАНИЕ АУДИТА";
                TextRenderer.DrawText(
                    g,
                    barHint,
                    Theme.FontTag,
                    new Rectangle(trackRect.Left + 8, trackRect.Top, trackRect.Width - 16, trackRect.Height),
                    Theme.TextMuted,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }
            else
            {
                string pctStr = string.Format(CultureInfo.InvariantCulture, "{0}%", (int)Math.Round(_displayPercent));
                string timeStr = string.Format(CultureInfo.GetCultureInfo("ru-RU"), "{0:N1} с", _elapsedSeconds);
                TextRenderer.DrawText(
                    g,
                    timeStr,
                    Theme.FontMono,
                    new Rectangle(trackRect.Left + 8, trackRect.Top, 90, trackRect.Height),
                    Theme.TextOnAccent,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                TextRenderer.DrawText(
                    g,
                    pctStr,
                    Theme.FontMonoBold,
                    new Rectangle(trackRect.Right - 64, trackRect.Top, 56, trackRect.Height),
                    Theme.TextOnAccent,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }

            // Row 3: Live telemetry stats on left + truncated path on right
            CultureInfo ruInfo = CultureInfo.GetCultureInfo("ru-RU");
            string leftTelemetry;
            if (_state == PanelState.Idle)
            {
                leftTelemetry = string.Format(
                    ruInfo,
                    "Файлов: {0:N0}   |   Защита Temp: {1}   |   Red-Zone: активна",
                    _idleEstimatedFiles,
                    FormatHoursCompact(_idleTempHours));
            }
            else
            {
                leftTelemetry = string.Format(
                    ruInfo,
                    "Файлов: {0:N0}   |   Скорость: {1:N1} МБ/с   |   Защищено (свеж./Red-Zone): {2:N0}",
                    _processedFiles,
                    _speedMbPerSec,
                    _protectedCount);
            }

            Size leftSz = TextRenderer.MeasureText(g, leftTelemetry, Theme.FontMono, new Size(r.Width - 24, 20), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            int leftW = Math.Min(r.Width - 24, leftSz.Width + 8);
            Rectangle leftRect = new Rectangle(12, 66, leftW, 19);
            TextRenderer.DrawText(
                g,
                leftTelemetry,
                Theme.FontMono,
                leftRect,
                Theme.TextSecondary,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);

            int rightX = leftRect.Right + 14;
            int rightW = r.Width - rightX - 12;
            if (rightW > 60)
            {
                string rightText;
                if (_state == PanelState.Running)
                {
                    string rawPath = !string.IsNullOrEmpty(_currentPath) ? _currentPath : _currentCategory;
                    rightText = TruncatePathLeft(g, rawPath, Theme.FontMono, rightW);
                }
                else if (_state == PanelState.Completed)
                {
                    rightText = _isDryRun
                        ? "Режим предпросмотра — файлы на диске не изменялись"
                        : "Личные файлы, проекты и пароли защищены Red-Zone";
                }
                else
                {
                    rightText = "Автоудаление отключено — сначала можно запустить Dry-Run";
                }

                Rectangle rightRect = new Rectangle(rightX, 66, rightW, 19);
                TextRenderer.DrawText(
                    g,
                    rightText,
                    Theme.FontMono,
                    rightRect,
                    Theme.TextMuted,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }
        }
    }
}
