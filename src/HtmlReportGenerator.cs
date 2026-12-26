using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace DiskTriage
{
    public static class HtmlReportGenerator
    {
        public static string BuildHtml(ScanResult scan, CleanSummary clean, SecurityReport security)
        {
            DriveUsageInfo before = (clean != null && clean.DriveBefore != null && clean.DriveBefore.TotalBytes > 0)
                ? clean.DriveBefore
                : (scan != null && scan.DriveBefore != null ? scan.DriveBefore : new DriveUsageInfo());

            DriveUsageInfo after = (clean != null && clean.DriveAfter != null && clean.DriveAfter.TotalBytes > 0)
                ? clean.DriveAfter
                : (scan != null && scan.DriveAfter != null && scan.DriveAfter.TotalBytes > 0 ? scan.DriveAfter : before);

            long freedBytes = 0;
            if (clean != null)
            {
                freedBytes = clean.TotalFreedBytes + clean.DuplicatesFreedBytes;
            }
            if (freedBytes <= 0 && after.FreeBytes > before.FreeBytes)
            {
                freedBytes = after.FreeBytes - before.FreeBytes;
            }

            string driveRoot = scan != null ? scan.DriveRoot : before.DriveRoot;
            string modeLabel = (clean != null && clean.DryRun) ? "Предпросмотр (Dry-Run)" : "Диагностика и очистка";

            double beforeUsedPct = before.TotalBytes > 0 ? (double)before.UsedBytes * 100.0 / (double)before.TotalBytes : 0.0;
            double afterUsedPct = after.TotalBytes > 0 ? (double)after.UsedBytes * 100.0 / (double)after.TotalBytes : beforeUsedPct;
            if (clean != null && !clean.DryRun && after.UsedBytes == before.UsedBytes && freedBytes > 0 && before.TotalBytes > 0)
            {
                long estAfterUsed = Math.Max(0, before.UsedBytes - freedBytes);
                afterUsedPct = (double)estAfterUsed * 100.0 / (double)before.TotalBytes;
            }

            StringBuilder sb = new StringBuilder(24576);
            sb.AppendLine("<!DOCTYPE html>");
            sb.AppendLine("<html lang=\"ru\">");
            sb.AppendLine("<head>");
            sb.AppendLine("  <meta charset=\"UTF-8\" />");
            sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />");
            sb.AppendLine("  <title>Отчёт DiskTriage — " + Escape(driveRoot) + "</title>");
            sb.AppendLine("  <style>");
            sb.AppendLine("    :root {");
            sb.AppendLine("      --bg: #0B0E0D;");
            sb.AppendLine("      --surface: #111614;");
            sb.AppendLine("      --elevated: #171D1B;");
            sb.AppendLine("      --border: #202925;");
            sb.AppendLine("      --border-strong: #2E3B35;");
            sb.AppendLine("      --text: #E6ECE9;");
            sb.AppendLine("      --muted: #94A39B;");
            sb.AppendLine("      --accent: #34B368;");
            sb.AppendLine("      --accent-soft: #10241A;");
            sb.AppendLine("      --accent-border: #1E4630;");
            sb.AppendLine("      --accent-text: #5FD48E;");
            sb.AppendLine("      --warn: #D29922;");
            sb.AppendLine("      --warn-soft: #241D0F;");
            sb.AppendLine("      --warn-border: #4A3A19;");
            sb.AppendLine("      --warn-text: #E3B341;");
            sb.AppendLine("      --alert: #D94A4A;");
            sb.AppendLine("      --alert-soft: #261315;");
            sb.AppendLine("      --alert-border: #4E2226;");
            sb.AppendLine("      --alert-text: #F07575;");
            sb.AppendLine("      --info: #4D96A9;");
            sb.AppendLine("      --info-soft: #132024;");
            sb.AppendLine("      --info-border: #243E46;");
            sb.AppendLine("      --info-text: #7CC0D1;");
            sb.AppendLine("    }");
            sb.AppendLine("    * { box-sizing: border-box; }");
            sb.AppendLine("    body { font-family: 'Segoe UI', system-ui, -apple-system, Arial, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; font-size: 13.5px; }");
            sb.AppendLine("    .page { max-width: 980px; margin: 0 auto; background: var(--surface); border: 1px solid var(--border); border-radius: 4px; padding: 28px 32px; }");
            sb.AppendLine("    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid var(--border-strong); padding-bottom: 16px; margin-bottom: 20px; gap: 16px; flex-wrap: wrap; }");
            sb.AppendLine("    .eyebrow { font-family: Consolas, 'Cascadia Mono', monospace; font-size: 11px; font-weight: 700; letter-spacing: 0.12em; color: var(--accent); text-transform: uppercase; margin-bottom: 4px; }");
            sb.AppendLine("    h1 { margin: 0 0 6px 0; font-size: 21px; font-weight: 600; color: var(--text); letter-spacing: -0.01em; }");
            sb.AppendLine("    .meta { color: var(--muted); font-size: 12.5px; }");
            sb.AppendLine("    .meta b { color: var(--text); font-weight: 600; }");
            sb.AppendLine("    .mono { font-family: Consolas, 'Cascadia Mono', monospace; font-variant-numeric: tabular-nums; }");
            sb.AppendLine("    .tag { display: inline-block; font-family: Consolas, 'Cascadia Mono', monospace; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; padding: 2px 7px; border-radius: 2px; border: 1px solid var(--border-strong); background: var(--elevated); color: var(--text); text-transform: uppercase; vertical-align: middle; }");
            sb.AppendLine("    .tag-ok { background: var(--accent-soft); border-color: var(--accent-border); color: var(--accent-text); }");
            sb.AppendLine("    .tag-warn { background: var(--warn-soft); border-color: var(--warn-border); color: var(--warn-text); }");
            sb.AppendLine("    .tag-alert { background: var(--alert-soft); border-color: var(--alert-border); color: var(--alert-text); }");
            sb.AppendLine("    .tag-info { background: var(--info-soft); border-color: var(--info-border); color: var(--info-text); }");
            sb.AppendLine("    .tag-gap { margin-left: 6px; }");
            sb.AppendLine("    .trust-banner { background: var(--accent-soft); border: 1px solid var(--accent-border); border-left: 3px solid var(--accent); border-radius: 4px; padding: 12px 16px; margin-bottom: 18px; color: var(--text); font-size: 13px; }");
            sb.AppendLine("    .info-note { background: var(--elevated); border: 1px solid var(--border); border-left: 3px solid var(--info); border-radius: 4px; padding: 10px 14px; margin-bottom: 18px; font-size: 12.5px; color: var(--muted); }");
            sb.AppendLine("    .info-note b { color: var(--text); }");
            sb.AppendLine("    .journal-link { color: var(--accent-text); text-decoration: underline; word-break: break-all; }");
            sb.AppendLine("    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 12px; margin-bottom: 22px; page-break-inside: avoid; }");
            sb.AppendLine("    .kpi { background: var(--elevated); border: 1px solid var(--border); border-radius: 4px; padding: 12px 14px; }");
            sb.AppendLine("    .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }");
            sb.AppendLine("    .kpi-value { font-family: Consolas, 'Cascadia Mono', monospace; font-size: 20px; font-weight: 700; color: var(--text); margin-top: 4px; font-variant-numeric: tabular-nums; }");
            sb.AppendLine("    .kpi-value.accent { color: var(--accent); }");
            sb.AppendLine("    h2 { font-size: 14px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin: 24px 0 10px 0; padding-bottom: 6px; border-bottom: 1px solid var(--border); }");
            sb.AppendLine("    .svg-box { background: var(--elevated); border: 1px solid var(--border); border-radius: 4px; padding: 14px 16px; margin-bottom: 18px; page-break-inside: avoid; }");
            sb.AppendLine("    .svg-track { fill: var(--bg); stroke: var(--border-strong); stroke-width: 1; }");
            sb.AppendLine("    .svg-label { fill: var(--muted); font-family: Consolas, 'Cascadia Mono', monospace; font-size: 12px; font-weight: 700; }");
            sb.AppendLine("    .svg-label-after { fill: var(--accent-text); font-family: Consolas, 'Cascadia Mono', monospace; font-size: 12px; font-weight: 700; }");
            sb.AppendLine("    .svg-sub { fill: var(--muted); font-family: Consolas, 'Cascadia Mono', monospace; font-size: 11.5px; }");
            sb.AppendLine("    .svg-sub-after { fill: var(--text); font-family: Consolas, 'Cascadia Mono', monospace; font-size: 11.5px; }");
            sb.AppendLine("    .svg-bar-ok { fill: var(--accent); }");
            sb.AppendLine("    .svg-bar-warn { fill: var(--warn); }");
            sb.AppendLine("    .svg-bar-alert { fill: var(--alert); }");
            sb.AppendLine("    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-bottom: 16px; border: 1px solid var(--border); }");
            sb.AppendLine("    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }");
            sb.AppendLine("    th { background: var(--elevated); color: var(--muted); font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; }");
            sb.AppendLine("    tbody tr { page-break-inside: avoid; }");
            sb.AppendLine("    tbody tr:nth-child(even) { background: rgba(255,255,255,0.015); }");
            sb.AppendLine("    .num { text-align: right; white-space: nowrap; font-family: Consolas, 'Cascadia Mono', monospace; font-variant-numeric: tabular-nums; }");
            sb.AppendLine("    .path-cell { font-family: Consolas, 'Cascadia Mono', monospace; font-size: 12px; word-break: break-all; color: var(--muted); }");
            sb.AppendLine("    .sec-card { background: var(--elevated); border: 1px solid var(--border); border-radius: 4px; padding: 14px 16px; margin-bottom: 14px; page-break-inside: avoid; }");
            sb.AppendLine("    .sec-card p { margin: 4px 0; font-size: 13px; }");
            sb.AppendLine("    .sec-card b { color: var(--text); }");
            sb.AppendLine("    ul.recs { margin: 8px 0 0 0; padding-left: 20px; }");
            sb.AppendLine("    ul.recs li { margin-bottom: 6px; color: var(--text); }");
            sb.AppendLine("    .empty-note { color: var(--muted); margin: 6px 0 14px 0; }");
            sb.AppendLine("    .footer { margin-top: 26px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 11.5px; color: var(--muted); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }");
            sb.AppendLine("    @media print {");
            sb.AppendLine("      :root {");
            sb.AppendLine("        --bg: #FFFFFF;");
            sb.AppendLine("        --surface: #FFFFFF;");
            sb.AppendLine("        --elevated: #F4F6F5;");
            sb.AppendLine("        --border: #CBD5D0;");
            sb.AppendLine("        --border-strong: #94A39B;");
            sb.AppendLine("        --text: #111815;");
            sb.AppendLine("        --muted: #4B5952;");
            sb.AppendLine("        --accent: #157347;");
            sb.AppendLine("        --accent-soft: #ECF7F0;");
            sb.AppendLine("        --accent-border: #A6D8BC;");
            sb.AppendLine("        --accent-text: #125E3A;");
            sb.AppendLine("        --warn: #9A6700;");
            sb.AppendLine("        --warn-soft: #FDF6E3;");
            sb.AppendLine("        --warn-border: #E5C97B;");
            sb.AppendLine("        --warn-text: #7D5200;");
            sb.AppendLine("        --alert: #B42318;");
            sb.AppendLine("        --alert-soft: #FEF2F2;");
            sb.AppendLine("        --alert-border: #F5B5B5;");
            sb.AppendLine("        --alert-text: #912018;");
            sb.AppendLine("        --info: #0E6275;");
            sb.AppendLine("        --info-soft: #EDF7FA;");
            sb.AppendLine("        --info-border: #A8D4DF;");
            sb.AppendLine("        --info-text: #0C5060;");
            sb.AppendLine("      }");
            sb.AppendLine("      * { -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }");
            sb.AppendLine("      body { background: #FFFFFF; padding: 0; font-size: 12px; }");
            sb.AppendLine("      .page { border: none; padding: 8px; max-width: none; }");
            sb.AppendLine("      tbody tr:nth-child(even) { background: #FAFBFB; }");
            sb.AppendLine("      .journal-link { color: var(--accent); text-decoration: none; }");
            sb.AppendLine("    }");
            sb.AppendLine("  </style>");
            sb.AppendLine("</head>");
            sb.AppendLine("<body>");
            sb.AppendLine("<div class=\"page\">");

            // Header
            sb.AppendLine("  <div class=\"header\">");
            sb.AppendLine("    <div>");
            sb.AppendLine("      <div class=\"eyebrow\">DISKTRIAGE v" + Escape(FormatHelper.AppVersion) + " // DIAGNOSTIC REPORT</div>");
            sb.AppendLine("      <h1>Отчёт о диагностике и очистке диска " + Escape(driveRoot) + "</h1>");
            sb.AppendLine("      <div class=\"meta\">Компьютер: <b>" + Escape(Environment.MachineName) + "</b> &bull; Дата: <b class=\"mono\">" + DateTime.Now.ToString("dd.MM.yyyy HH:mm") + "</b> &bull; Режим: <b>" + Escape(modeLabel) + "</b></div>");
            sb.AppendLine("    </div>");

            string verdictClass = "tag-ok";
            string verdictText = security != null ? security.Verdict : "Не проверялась";
            if (verdictText.IndexOf("риск", StringComparison.OrdinalIgnoreCase) >= 0) verdictClass = "tag-alert";
            else if (verdictText.IndexOf("вниман", StringComparison.OrdinalIgnoreCase) >= 0) verdictClass = "tag-warn";
            else if (security == null) verdictClass = "";
            sb.AppendLine("    <div><span class=\"tag " + verdictClass + "\">Безопасность: " + Escape(verdictText) + "</span></div>");
            sb.AppendLine("  </div>");

            // Trust banner (no emoji)
            sb.AppendLine("  <div class=\"trust-banner\">");
            sb.AppendLine("    <span class=\"tag tag-ok\">RED-ZONE</span> Личные файлы (Рабочий стол, Документы, Фото, Видео, Музыка, облачные папки), проектные файлы и автосейвы графических/CAD-редакторов, шрифты, пароли, куки, криптокошельки и сессии браузеров/мессенджеров защищены от автоудаления.");
            sb.AppendLine("  </div>");

            // KPIs
            sb.AppendLine("  <div class=\"kpi-grid\">");
            sb.AppendLine("    <div class=\"kpi\"><div class=\"kpi-label\">Объём диска</div><div class=\"kpi-value\">" + Escape(FormatHelper.FormatBytes(before.TotalBytes)) + "</div></div>");
            sb.AppendLine("    <div class=\"kpi\"><div class=\"kpi-label\">Свободно БЫЛО</div><div class=\"kpi-value\">" + Escape(FormatHelper.FormatBytes(before.FreeBytes)) + "</div></div>");
            sb.AppendLine("    <div class=\"kpi\"><div class=\"kpi-label\">Свободно СТАЛО</div><div class=\"kpi-value\">" + Escape(FormatHelper.FormatBytes(after.FreeBytes)) + "</div></div>");
            sb.AppendLine("    <div class=\"kpi\"><div class=\"kpi-label\">" + (clean != null && clean.DryRun ? "Можно освободить" : "Освобождено") + "</div><div class=\"kpi-value accent\">" + Escape(FormatHelper.FormatBytes(freedBytes)) + "</div></div>");
            sb.AppendLine("  </div>");

            // Scan diagnostics note
            if (scan != null && (scan.UsedMftScanner || scan.AccessDeniedCount > 0 || scan.UnaccountedSystemBytes > 5L * 1024 * 1024 * 1024 || (scan.SystemInfo != null && scan.SystemInfo.WinSxSBytes > 0)))
            {
                sb.AppendLine("  <div class=\"info-note\">");
                if (scan.UsedMftScanner)
                {
                    sb.AppendLine("    <span class=\"tag tag-ok\">MFT</span> Быстрое сканирование выполнено напрямую по NTFS $MFT (<span class=\"mono\">" +
                        scan.DurationSeconds.ToString("N1", CultureInfo.GetCultureInfo("ru-RU")) + " с</span>).<br/>");
                }
                if (scan.SystemInfo != null)
                {
                    string compactStr = !string.IsNullOrEmpty(scan.SystemInfo.CompactOsStatus)
                        ? (" &bull; CompactOS: " + Escape(scan.SystemInfo.CompactOsStatus))
                        : "";
                    string usnStr = (scan.UsnInfo != null && scan.UsnInfo.Available)
                        ? (" &bull; $UsnJrnl: <span class=\"mono\">" + Escape(FormatHelper.FormatBytes(scan.UsnInfo.CurrentSizeBytes)) + "</span>")
                        : "";
                    sb.AppendLine("    <b>Системные зоны:</b> VSS: " + Escape(scan.SystemInfo.VssDetails) +
                        " &bull; WinSxS (hardlinks): <span class=\"mono\">" + Escape(FormatHelper.FormatBytes(scan.SystemInfo.WinSxSBytes)) + "</span>" +
                        " &bull; hiberfil: <span class=\"mono\">" + Escape(FormatHelper.FormatBytes(scan.SystemInfo.HiberfilBytes)) + "</span>" +
                        " &bull; Корзина: <span class=\"mono\">" + Escape(FormatHelper.FormatBytes(scan.SystemInfo.RecycleBinBytes)) + "</span>" +
                        compactStr + usnStr + "<br/>");
                }
                if (scan.UnaccountedSystemBytes > 5L * 1024 * 1024 * 1024)
                {
                    sb.AppendLine("    <b>Неучтённое системное место (VSS / System Volume Information / нет доступа):</b> <span class=\"mono\">" +
                        Escape(FormatHelper.FormatBytes(scan.UnaccountedSystemBytes)) + "</span> &bull; Папок без доступа: <span class=\"mono\">" +
                        scan.AccessDeniedCount.ToString(CultureInfo.InvariantCulture) + "</span>");
                }
                else if (scan.AccessDeniedCount > 0)
                {
                    sb.AppendLine("    <b>Папок с ограниченным доступом (Access Denied):</b> <span class=\"mono\">" + scan.AccessDeniedCount.ToString(CultureInfo.InvariantCulture) + "</span>");
                }
                sb.AppendLine("  </div>");
            }

            // SVG Before / After chart
            sb.AppendLine("  <h2>Заполненность диска: Было / Стало</h2>");
            sb.AppendLine("  <div class=\"svg-box\">");
            sb.AppendLine(BuildBeforeAfterSvg(before, after, beforeUsedPct, afterUsedPct));
            sb.AppendLine("  </div>");

            // Cleaned categories table
            sb.AppendLine("  <h2>Результаты по категориям очистки</h2>");
            if (clean != null && clean.Items != null && clean.Items.Count > 0)
            {
                sb.AppendLine("  <table>");
                sb.AppendLine("    <thead><tr><th>Категория</th><th>Зона / Источник</th><th class=\"num\">Файлов</th><th class=\"num\">Объём</th><th>Статус</th></tr></thead>");
                sb.AppendLine("    <tbody>");
                for (int i = 0; i < clean.Items.Count; i++)
                {
                    CleanItemResult r = clean.Items[i];
                    string zClass = r.Zone == RiskZone.Green ? "tag-ok" : "tag-warn";
                    string zName = r.Zone == RiskZone.Green ? "БЕЗОПАСНО" : "ВНИМАНИЕ";
                    string srcTag = r.Source == CleanupSource.Winapp2
                        ? " <span class=\"tag tag-info\">WINAPP2</span>"
                        : "";

                    sb.AppendLine("      <tr>");
                    sb.AppendLine("        <td>" + Escape(r.ItemName) + "</td>");
                    sb.AppendLine("        <td><span class=\"tag " + zClass + "\">" + zName + "</span>" + srcTag + "</td>");
                    sb.AppendLine("        <td class=\"num\">" + r.DeletedFiles.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")) + "</td>");
                    sb.AppendLine("        <td class=\"num\"><b>" + Escape(FormatHelper.FormatBytes(r.FreedBytes)) + "</b></td>");
                    sb.AppendLine("        <td>" + Escape(r.Message) + "</td>");
                    sb.AppendLine("      </tr>");
                }
                sb.AppendLine("    </tbody>");
                sb.AppendLine("  </table>");
            }
            else
            {
                sb.AppendLine("  <p class=\"empty-note\">Очистка категорий ещё не выполнялась — показаны данные диагностики диска.</p>");
            }

            if (clean != null && !string.IsNullOrEmpty(clean.JournalPath) && clean.JournalEntryCount > 0)
            {
                string fileUri = BuildSafeFileUri(clean.JournalPath);
                string pathHtml = !string.IsNullOrEmpty(fileUri)
                    ? "<a class=\"journal-link mono\" href=\"" + Escape(fileUri) + "\">" + Escape(clean.JournalPath) + "</a>"
                    : "<span class=\"mono\">" + Escape(clean.JournalPath) + "</span>";
                sb.AppendLine("  <div class=\"info-note\">");
                sb.AppendLine("    <b>Журнал удалённых файлов:</b> " + pathHtml +
                    " (<span class=\"mono\">" + clean.JournalEntryCount.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")) + "</span> записей)");
                sb.AppendLine("  </div>");
            }

            // Duplicates moved to Recycle Bin (optional section)
            if (clean != null && clean.DuplicatesMovedCount > 0)
            {
                sb.AppendLine("  <h2>Удалённые дубликаты (перемещены в Корзину)</h2>");
                sb.AppendLine("  <div class=\"sec-card\">");
                sb.AppendLine("    <p><b>Перемещено копий в Корзину Windows:</b> <span class=\"mono\">" + clean.DuplicatesMovedCount.ToString(CultureInfo.InvariantCulture) + "</span> &bull; <b>Освобождено:</b> <span class=\"mono\">" + Escape(FormatHelper.FormatBytes(clean.DuplicatesFreedBytes)) + "</span> (минимум 1 оригинал в каждой группе сохранён).</p>");
                sb.AppendLine("  </div>");

                if (clean.DuplicateCleanup != null && clean.DuplicateCleanup.MovedPaths != null && clean.DuplicateCleanup.MovedPaths.Count > 0)
                {
                    int showCount = Math.Min(25, clean.DuplicateCleanup.MovedPaths.Count);
                    sb.AppendLine("  <table>");
                    sb.AppendLine("    <thead><tr><th class=\"num\" style=\"width:44px\">#</th><th>Перемещённый файл (восстановим из Корзины)</th></tr></thead>");
                    sb.AppendLine("    <tbody>");
                    for (int i = 0; i < showCount; i++)
                    {
                        sb.AppendLine("      <tr><td class=\"num\">" + (i + 1).ToString(CultureInfo.InvariantCulture) + "</td><td class=\"path-cell\">" + Escape(clean.DuplicateCleanup.MovedPaths[i]) + "</td></tr>");
                    }
                    sb.AppendLine("    </tbody>");
                    sb.AppendLine("  </table>");
                    if (clean.DuplicateCleanup.MovedPaths.Count > showCount)
                    {
                        sb.AppendLine("  <p class=\"empty-note\">Показано первых " + showCount.ToString(CultureInfo.InvariantCulture) + " из " + clean.DuplicateCleanup.MovedPaths.Count.ToString(CultureInfo.InvariantCulture) + " перемещённых файлов.</p>");
                    }
                }
            }

            // Installed heavy programs (capped to Top-25)
            if (scan != null && scan.InstalledPrograms != null && scan.InstalledPrograms.Count > 0)
            {
                int progLimit = Math.Min(25, scan.InstalledPrograms.Count);
                sb.AppendLine("  <h2>Крупные установленные программы (Топ-" + progLimit.ToString(CultureInfo.InvariantCulture) + " из " + scan.InstalledPrograms.Count.ToString(CultureInfo.InvariantCulture) + ")</h2>");
                sb.AppendLine("  <table>");
                sb.AppendLine("    <thead><tr><th>Программа</th><th>Версия</th><th>Издатель</th><th>Дата</th><th class=\"num\">Размер</th></tr></thead>");
                sb.AppendLine("    <tbody>");
                for (int i = 0; i < progLimit; i++)
                {
                    InstalledProgramEntry prog = scan.InstalledPrograms[i];
                    string multiTag = prog.HasMultipleVersions ? "<span class=\"tag tag-warn tag-gap\">НЕСКОЛЬКО ВЕРСИЙ</span>" : "";
                    string sizeText = prog.EstimatedSizeBytes > 0 ? FormatHelper.FormatBytes(prog.EstimatedSizeBytes) : "—";
                    sb.AppendLine("      <tr>");
                    sb.AppendLine("        <td>" + Escape(prog.DisplayName) + multiTag + "</td>");
                    sb.AppendLine("        <td class=\"mono\">" + Escape(prog.DisplayVersion) + "</td>");
                    sb.AppendLine("        <td>" + Escape(prog.Publisher) + "</td>");
                    sb.AppendLine("        <td class=\"mono\">" + Escape(string.IsNullOrEmpty(prog.InstallDateDisplay) ? "—" : prog.InstallDateDisplay) + "</td>");
                    sb.AppendLine("        <td class=\"num\"><b>" + Escape(sizeText) + "</b></td>");
                    sb.AppendLine("      </tr>");
                }
                sb.AppendLine("    </tbody>");
                sb.AppendLine("  </table>");
            }

            // Security status
            sb.AppendLine("  <h2>Проверка безопасности</h2>");
            if (security != null)
            {
                sb.AppendLine("  <div class=\"sec-card\">");
                sb.AppendLine("    <p><b>Вердикт:</b> " + Escape(security.Verdict) + "</p>");
                sb.AppendLine("    <p><b>Microsoft Defender:</b> " + Escape(security.DefenderStatusText) + "</p>");
                int suspNetCount = security.SuspiciousConnections != null ? security.SuspiciousConnections.Count : 0;
                sb.AppendLine("    <p><b>Исключения Defender:</b> <span class=\"mono\">" + security.DefenderExclusions.Count.ToString(CultureInfo.InvariantCulture) + "</span> &bull; <b>Записи hosts:</b> <span class=\"mono\">" + security.HostsEntries.Count.ToString(CultureInfo.InvariantCulture) + "</span> &bull; <b>Подозрительные процессы:</b> <span class=\"mono\">" + security.SuspiciousProcesses.Count.ToString(CultureInfo.InvariantCulture) + "</span> &bull; <b>Внешние TCP:</b> <span class=\"mono\">" + suspNetCount.ToString(CultureInfo.InvariantCulture) + "</span> &bull; <b>Подозрительные задачи:</b> <span class=\"mono\">" + security.SuspiciousTasks.Count.ToString(CultureInfo.InvariantCulture) + "</span></p>");
                sb.AppendLine("    <p><b>Quick Scan (MpCmdRun):</b> " + Escape(security.QuickScanSummary) + "</p>");
                if (security.HollowsHunterRun)
                {
                    sb.AppendLine("    <p><b>Hollows Hunter (память):</b> " + Escape(security.HollowsHunterSummary) + "</p>");
                }
                sb.AppendLine("  </div>");

                List<SecurityFinding> sortedFindings = new List<SecurityFinding>();
                lock (security.SyncRoot)
                {
                    if (security.Findings != null)
                    {
                        sortedFindings.AddRange(security.Findings);
                    }
                }
                sortedFindings.Sort(delegate(SecurityFinding a, SecurityFinding b)
                {
                    return SecurityTriage.SeverityRank(a.Severity).CompareTo(SecurityTriage.SeverityRank(b.Severity));
                });

                if (sortedFindings.Count > 0)
                {
                    sb.AppendLine("  <table>");
                    sb.AppendLine("    <thead><tr><th style=\"width:90px\">Уровень</th><th style=\"width:170px\">Раздел</th><th>Результат</th></tr></thead>");
                    sb.AppendLine("    <tbody>");
                    for (int i = 0; i < Math.Min(25, sortedFindings.Count); i++)
                    {
                        SecurityFinding f = sortedFindings[i];
                        string sevClass = "tag-info";
                        if (f.Severity == "ALERT") sevClass = "tag-alert";
                        else if (f.Severity == "WARN") sevClass = "tag-warn";
                        else if (f.Severity == "OK") sevClass = "tag-ok";

                        sb.AppendLine("      <tr><td><span class=\"tag " + sevClass + "\">" + Escape(f.Severity) + "</span></td><td>" + Escape(f.Category) + "</td><td>" + Escape(f.Title) + (string.IsNullOrEmpty(f.Detail) ? "" : ("<br/><span class=\"path-cell\">" + Escape(f.Detail) + "</span>")) + "</td></tr>");
                    }
                    sb.AppendLine("    </tbody>");
                    sb.AppendLine("  </table>");
                }
            }
            else
            {
                sb.AppendLine("  <p class=\"empty-note\">Проверка безопасности не запускалась.</p>");
            }

            // Quarantine summary (if any entries exist)
            List<QuarantineEntry> qEntries = QuarantineManager.ListEntries();
            if (qEntries != null && qEntries.Count > 0)
            {
                long qBytes = 0;
                for (int i = 0; i < qEntries.Count; i++) qBytes += qEntries[i].SizeBytes;
                sb.AppendLine("  <div class=\"info-note\">");
                sb.AppendLine("    <b>Карантин DiskTriage:</b> изолировано файлов — <span class=\"mono\">" + qEntries.Count.ToString(CultureInfo.InvariantCulture) +
                    "</span> (<span class=\"mono\">" + Escape(FormatHelper.FormatBytes(qBytes)) + "</span>). Восстановление доступно в окне «Карантин…» на вкладке «Безопасность».");
                sb.AppendLine("  </div>");
            }

            // Orphaned leftovers section (if scanned)
            if (scan != null && scan.Leftovers != null && scan.Leftovers.Count > 0)
            {
                sb.AppendLine("  <h2>Найденные осиротевшие хвосты программ</h2>");
                sb.AppendLine("  <table>");
                sb.AppendLine("    <thead><tr><th>Папка</th><th>Путь</th><th class=\"num\">Размер</th><th>Уверенность</th><th>Примечание</th></tr></thead>");
                sb.AppendLine("    <tbody>");
                int limit = Math.Min(20, scan.Leftovers.Count);
                for (int i = 0; i < limit; i++)
                {
                    LeftoverEntry lo = scan.Leftovers[i];
                    string cClass = lo.HasSavesWarning ? "tag-warn" : (string.Equals(lo.Confidence, "High", StringComparison.OrdinalIgnoreCase) ? "tag-ok" : "tag-info");
                    string cLabel = string.Equals(lo.Confidence, "High", StringComparison.OrdinalIgnoreCase) ? "ВЫСОКАЯ" : "СРЕДНЯЯ";
                    sb.AppendLine("      <tr><td>" + Escape(lo.FolderName) + "</td><td class=\"path-cell\">" + Escape(lo.FullPath) + "</td><td class=\"num\">" + Escape(FormatHelper.FormatBytes(lo.SizeBytes)) + "</td><td><span class=\"tag " + cClass + "\">" + cLabel + "</span></td><td>" + Escape(lo.Note) + "</td></tr>");
                }
                sb.AppendLine("    </tbody>");
                sb.AppendLine("  </table>");
            }

            // Snapshot Diff section (if previous snapshot exists and folders grew)
            if (scan != null && scan.SnapshotDiff != null && scan.SnapshotDiff.GrownFolders != null && scan.SnapshotDiff.GrownFolders.Count > 0)
            {
                sb.AppendLine("  <h2>Рост диска (сравнение со снимком " + Escape(scan.SnapshotDiff.PreviousSnapshotUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm")) + ")</h2>");
                sb.AppendLine("  <table>");
                sb.AppendLine("    <thead><tr><th>Папка</th><th class=\"num\">Было</th><th class=\"num\">Стало</th><th class=\"num\">Прирост</th></tr></thead>");
                sb.AppendLine("    <tbody>");
                int diffLimit = Math.Min(15, scan.SnapshotDiff.GrownFolders.Count);
                for (int i = 0; i < diffLimit; i++)
                {
                    FolderDeltaEntry d = scan.SnapshotDiff.GrownFolders[i];
                    sb.AppendLine("      <tr><td class=\"path-cell\">" + Escape(d.Path) + "</td><td class=\"num\">" + Escape(FormatHelper.FormatBytes(d.PreviousBytes)) + "</td><td class=\"num\">" + Escape(FormatHelper.FormatBytes(d.CurrentBytes)) + "</td><td class=\"num\"><span class=\"tag tag-warn\">+" + Escape(FormatHelper.FormatBytes(d.DeltaBytes)) + "</span></td></tr>");
                }
                sb.AppendLine("    </tbody>");
                sb.AppendLine("  </table>");
            }

            // Cold Storage & Unpacked Archives summary
            if (scan != null && scan.ColdStorageBuckets != null && scan.ColdStorageBuckets.Count > 0)
            {
                long totalOver1 = 0;
                for (int i = 0; i < scan.ColdStorageBuckets.Count; i++) totalOver1 += scan.ColdStorageBuckets[i].BytesOver1Year;
                if (totalOver1 > 100L * 1024 * 1024)
                {
                    sb.AppendLine("  <h2>Холодное хранилище (файлы старше 1–2 лет)</h2>");
                    sb.AppendLine("  <table>");
                    sb.AppendLine("    <thead><tr><th>Категория</th><th class=\"num\">Старше 1 года</th><th class=\"num\">Старше 2 лет</th><th class=\"num\">Файлов</th></tr></thead>");
                    sb.AppendLine("    <tbody>");
                    for (int i = 0; i < scan.ColdStorageBuckets.Count; i++)
                    {
                        ColdStorageBucket b = scan.ColdStorageBuckets[i];
                        if (b.BytesOver1Year <= 0 && b.BytesOver2Years <= 0) continue;
                        sb.AppendLine("      <tr><td>" + Escape(b.Category) + "</td><td class=\"num\">" + Escape(FormatHelper.FormatBytes(b.BytesOver1Year)) + "</td><td class=\"num\">" + Escape(FormatHelper.FormatBytes(b.BytesOver2Years)) + "</td><td class=\"num\">" + b.FileCount.ToString("N0", CultureInfo.GetCultureInfo("ru-RU")) + "</td></tr>");
                    }
                    sb.AppendLine("    </tbody>");
                    sb.AppendLine("  </table>");
                }
            }

            if (scan != null && scan.UnpackedArchives != null && scan.UnpackedArchives.Count > 0)
            {
                sb.AppendLine("  <h2>Потенциально уже распакованные архивы</h2>");
                sb.AppendLine("  <table>");
                sb.AppendLine("    <thead><tr><th>Архив</th><th class=\"num\">Размер архива</th><th>Соседняя папка</th></tr></thead>");
                sb.AppendLine("    <tbody>");
                int archLimit = Math.Min(15, scan.UnpackedArchives.Count);
                for (int i = 0; i < archLimit; i++)
                {
                    UnpackedArchiveEntry ua = scan.UnpackedArchives[i];
                    sb.AppendLine("      <tr><td class=\"path-cell\">" + Escape(ua.ArchivePath) + "</td><td class=\"num\">" + Escape(FormatHelper.FormatBytes(ua.ArchiveBytes)) + "</td><td class=\"path-cell\">" + Escape(ua.MatchingFolderPath) + "</td></tr>");
                }
                sb.AppendLine("    </tbody>");
                sb.AppendLine("  </table>");
            }

            // Yellow zone recommendations
            sb.AppendLine("  <h2>Рекомендации и резерв дополнительного места</h2>");
            List<string> recs = BuildRecommendations(scan);
            if (recs.Count > 0)
            {
                sb.AppendLine("  <ul class=\"recs\">");
                for (int i = 0; i < recs.Count; i++)
                {
                    sb.AppendLine("    <li>" + Escape(recs[i]) + "</li>");
                }
                sb.AppendLine("  </ul>");
            }
            else
            {
                sb.AppendLine("  <p class=\"empty-note\">Крупных неиспользованных резервов в Жёлтой и Обзорной зонах не обнаружено.</p>");
            }

            // Footer
            sb.AppendLine("  <div class=\"footer\">");
            sb.AppendLine("    <span class=\"mono\">DISKTRIAGE v" + Escape(FormatHelper.AppVersion) + " // PORTABLE DIAGNOSTIC UTILITY</span>");
            sb.AppendLine("    <span>Автономный HTML-отчёт (поддерживает чистую печать A4)</span>");
            sb.AppendLine("  </div>");
            sb.AppendLine("</div>");
            sb.AppendLine("</body>");
            sb.AppendLine("</html>");

            return sb.ToString();
        }

        private static string BuildBeforeAfterSvg(DriveUsageInfo before, DriveUsageInfo after, double beforePct, double afterPct)
        {
            double barWidth = 680.0;
            double bW = Math.Max(4.0, Math.Min(barWidth, barWidth * beforePct / 100.0));
            double aW = Math.Max(4.0, Math.Min(barWidth, barWidth * afterPct / 100.0));
            string bClass = beforePct > 88.0 ? "svg-bar-alert" : (beforePct > 75.0 ? "svg-bar-warn" : "svg-bar-ok");
            string aClass = afterPct > 88.0 ? "svg-bar-alert" : (afterPct > 75.0 ? "svg-bar-warn" : "svg-bar-ok");

            string beforeText = string.Format(CultureInfo.GetCultureInfo("ru-RU"), "Занято {0} ({1:N1}%) / Свободно {2}",
                FormatHelper.FormatBytes(before.UsedBytes), beforePct, FormatHelper.FormatBytes(before.FreeBytes));
            string afterText = string.Format(CultureInfo.GetCultureInfo("ru-RU"), "Занято {0} ({1:N1}%) / Свободно {2}",
                FormatHelper.FormatBytes(after.UsedBytes), afterPct, FormatHelper.FormatBytes(after.FreeBytes));

            StringBuilder svg = new StringBuilder();
            svg.AppendLine("    <svg viewBox=\"0 0 860 112\" width=\"100%\" height=\"112\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Заполненность диска Было и Стало\">");
            svg.AppendLine("      <text x=\"6\" y=\"26\" class=\"svg-label\">БЫЛО</text>");
            svg.AppendLine("      <rect x=\"80\" y=\"12\" width=\"680\" height=\"18\" rx=\"2\" class=\"svg-track\" />");
            svg.AppendLine(string.Format(CultureInfo.InvariantCulture, "      <rect x=\"80\" y=\"12\" width=\"{0:F1}\" height=\"18\" rx=\"2\" class=\"{1}\" />", bW, bClass));
            svg.AppendLine("      <text x=\"80\" y=\"46\" class=\"svg-sub\">" + Escape(beforeText) + "</text>");

            svg.AppendLine("      <text x=\"6\" y=\"80\" class=\"svg-label-after\">СТАЛО</text>");
            svg.AppendLine("      <rect x=\"80\" y=\"66\" width=\"680\" height=\"18\" rx=\"2\" class=\"svg-track\" />");
            svg.AppendLine(string.Format(CultureInfo.InvariantCulture, "      <rect x=\"80\" y=\"66\" width=\"{0:F1}\" height=\"18\" rx=\"2\" class=\"{1}\" />", aW, aClass));
            svg.AppendLine("      <text x=\"80\" y=\"100\" class=\"svg-sub-after\">" + Escape(afterText) + "</text>");
            svg.AppendLine("    </svg>");
            return svg.ToString();
        }

        private static List<string> BuildRecommendations(ScanResult scan)
        {
            List<string> recs = new List<string>();
            if (scan == null)
            {
                return recs;
            }

            if (scan.SystemInfo != null && scan.SystemInfo.VssUsedBytes > 5L * 1024 * 1024 * 1024)
            {
                recs.Add(string.Format("Теневые копии (VSS) занимают {0} — при необходимости можно ограничить объём до 10%.",
                    FormatHelper.FormatBytes(scan.SystemInfo.VssUsedBytes)));
            }

            if (scan.CleanupItems != null)
            {
                for (int i = 0; i < scan.CleanupItems.Count; i++)
                {
                    CleanupItem item = scan.CleanupItems[i];
                    if (item.Zone == RiskZone.Yellow && item.Source == CleanupSource.BuiltIn && item.EstimatedBytes >= 500L * 1024 * 1024)
                    {
                        recs.Add(string.Format("{0}: найдено {1} — {2}",
                            item.Name, FormatHelper.FormatBytes(item.EstimatedBytes), item.Warning));
                    }
                }
            }

            if (scan.TopLargeFiles != null && scan.TopLargeFiles.Count > 0)
            {
                LargeFileEntry biggest = scan.TopLargeFiles[0];
                recs.Add(string.Format("Самый крупный файл на диске: {0} ({1}). Рекомендуется проверить, нужен ли он.",
                    biggest.Path, FormatHelper.FormatBytes(biggest.SizeBytes)));
            }

            return recs;
        }

        public static string SaveReport(string outputPath, ScanResult scan, CleanSummary clean, SecurityReport security)
        {
            string targetPath = outputPath;
            if (string.IsNullOrEmpty(targetPath))
            {
                string fileName = "Report_" + DateTime.Now.ToString("yyyy-MM-dd_HH-mm") + ".html";
                targetPath = Path.Combine(FormatHelper.GetWritableDataDirectory(), fileName);
            }

            string dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string html = BuildHtml(scan, clean, security);
            File.WriteAllText(targetPath, html, new UTF8Encoding(false));
            return targetPath;
        }

        private static string BuildSafeFileUri(string rawPath)
        {
            if (string.IsNullOrEmpty(rawPath))
            {
                return "";
            }
            try
            {
                string cleanPath = FormatHelper.StripLongPath(rawPath.Trim());
                if (!Path.IsPathRooted(cleanPath))
                {
                    return "";
                }
                string full = Path.GetFullPath(cleanPath);
                Uri uri = new Uri(full);
                if (uri.IsFile && uri.AbsoluteUri.StartsWith("file:///", StringComparison.OrdinalIgnoreCase))
                {
                    return uri.AbsoluteUri;
                }
            }
            catch
            {
            }
            return "";
        }

        private static string Escape(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            return input
                .Replace("&", "&amp;")
                .Replace("<", "&lt;")
                .Replace(">", "&gt;")
                .Replace("\"", "&quot;")
                .Replace("'", "&#39;");
        }
    }
}
