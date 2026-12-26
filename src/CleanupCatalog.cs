using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace DiskTriage
{
    public static class CleanupCatalog
    {
        public static List<CleanupItem> BuildCatalog(string driveRoot, bool includeWinapp2 = true)
        {
            return BuildCatalog(driveRoot, includeWinapp2, CleanupProfile.Normal);
        }

        public static List<CleanupItem> BuildCatalog(string driveRoot, bool includeWinapp2, CleanupProfile profile)
        {
            string root = FormatHelper.NormalizeDriveRoot(driveRoot);
            string osRoot = FormatHelper.NormalizeDriveRoot(Path.GetPathRoot(Environment.SystemDirectory));
            bool isOsDrive = string.Equals(root, osRoot, StringComparison.OrdinalIgnoreCase);

            List<string> userProfiles = DiscoverUserProfiles(root);
            List<string> osUserProfiles = isOsDrive ? userProfiles : DiscoverUserProfiles(osRoot);
            List<string> steamLibrariesOnDrive = DiscoverSteamLibrariesOnDrive(root, osRoot);

            string redirectedDownloads = GetRedirectedUserShellFolder("{374DE290-123F-4565-9164-39C4925E467B}", root);
            string redirectedVideos = GetRedirectedUserShellFolder("My Video", root);
            string redirectedPictures = GetRedirectedUserShellFolder("My Pictures", root);
            string redirectedDocuments = GetRedirectedUserShellFolder("Personal", root);

            List<CleanupItem> items = new List<CleanupItem>();

            // =========================================================================
            // ЗЕЛЁНАЯ ЗОНА — безопасная очистка (личные файлы/пароли/автосейвы защищены Red-Zone)
            // =========================================================================

            // 1. Temp (> 24 часов, включая перенесённые %TEMP%/%TMP% на D:/E:)
            CleanupItem tempItem = new CleanupItem();
            tempItem.Id = "green_temp";
            tempItem.Name = "Временные файлы Windows и пользователей (старше 24ч)";
            tempItem.Category = "Временные файлы";
            tempItem.Zone = RiskZone.Green;
            tempItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            tempItem.Description = "Очищает %TEMP%/%TMP%, Windows\\Temp и AppData\\Local\\Temp. Свежие файлы (<24ч по дате создания и изменения), автосейвы графических и CAD-редакторов (Blender/AutoCAD/Corel) и документы защищены.";
            tempItem.DefaultChecked = true;
            tempItem.IsChecked = true;
            tempItem.MinAgeHours = 24;
            if (isOsDrive)
            {
                AddDirTarget(tempItem, Path.Combine(root, "Windows\\Temp"));
            }
            AddEnvTempIfOnDrive(tempItem, root);
            for (int i = 0; i < userProfiles.Count; i++)
            {
                AddDirTarget(tempItem, Path.Combine(userProfiles[i], "AppData\\Local\\Temp"));
            }
            items.Add(tempItem);

            // 2. Кэши браузеров (строго БЕЗ кук/паролей/профилей/криптокошельков)
            CleanupItem browserItem = new CleanupItem();
            browserItem.Id = "green_browsers";
            browserItem.Name = "Кэши браузеров (Chrome, Edge, Yandex, Brave, Opera, Vivaldi, Arc, Firefox, Waterfox, LibreWolf)";
            browserItem.Category = "Браузеры";
            browserItem.Zone = RiskZone.Green;
            browserItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            browserItem.Description = "Удаляет ТОЛЬКО кэш-папки (Cache, Code Cache, GPUCache, DawnCache, ShaderCache, Service Worker Cache). Куки, пароли, криптокошельки расширений, закладки и история не затрагиваются.";
            browserItem.DefaultChecked = true;
            browserItem.IsChecked = true;
            AddBrowserCacheTargets(browserItem, userProfiles);
            items.Add(browserItem);

            // 3. Шейдеры и кэши GPU + NVIDIA Downloader
            CleanupItem gpuItem = new CleanupItem();
            gpuItem.Id = "green_gpu";
            gpuItem.Name = "Шейдеры GPU и старые инсталляторы драйверов (DirectX, NVIDIA, AMD, Intel)";
            gpuItem.Category = "Графика / GPU";
            gpuItem.Zone = RiskZone.Green;
            gpuItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            gpuItem.Description = "Скомпилированные кэши шейдеров (D3DSCache, DXCache, GLCache, NV_Cache, VkCache) и кэш скачанных установщиков NVIDIA Downloader.";
            gpuItem.DefaultChecked = true;
            gpuItem.IsChecked = true;
            if (isOsDrive)
            {
                AddDirTarget(gpuItem, Path.Combine(root, "ProgramData\\NVIDIA Corporation\\NV_Cache"));
                AddDirTarget(gpuItem, Path.Combine(root, "ProgramData\\NVIDIA Corporation\\Downloader"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\D3DSCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\NVIDIA\\DXCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\NVIDIA\\GLCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\NVIDIA\\OptixCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\LocalLow\\NVIDIA\\DXCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\LocalLow\\NVIDIA\\PerDriverVersion\\DXCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\NVIDIA Corporation\\NV_Cache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\AMD\\DxCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\AMD\\DxcCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\AMD\\GLCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\AMD\\VkCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\LocalLow\\AMD\\DxCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\Intel\\ShaderCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\Local\\Intel\\DXCache"));
                AddDirTarget(gpuItem, Path.Combine(u, "AppData\\LocalLow\\Intel\\ShaderCache"));
            }
            items.Add(gpuItem);

            // 4-8. Системные кэши ОС (только на системном диске)
            if (isOsDrive)
            {
                CleanupItem wuItem = new CleanupItem();
                wuItem.Id = "green_wu";
                wuItem.Name = "Кэш обновлений Windows Update (SoftwareDistribution\\Download)";
                wuItem.Category = "Система Windows";
                wuItem.Zone = RiskZone.Green;
                wuItem.ActionType = CleanupActionType.WindowsUpdateCache;
                wuItem.Description = "Останавливает wuauserv и bits (с проверкой реальной остановки), очищает скачанные дистрибутивы и запускает службы обратно.";
                wuItem.DefaultChecked = true;
                wuItem.IsChecked = true;
                wuItem.RequiresAdmin = true;
                AddDirTarget(wuItem, Path.Combine(root, "Windows\\SoftwareDistribution\\Download"));
                items.Add(wuItem);

                CleanupItem doItem = new CleanupItem();
                doItem.Id = "green_do";
                doItem.Name = "Кэш оптимизации доставки Windows (Delivery Optimization)";
                doItem.Category = "Система Windows";
                doItem.Zone = RiskZone.Green;
                doItem.ActionType = CleanupActionType.DeliveryOptimizationCache;
                doItem.Description = "Очищает P2P-кэш обновлений Windows через штатный командлет Delete-DeliveryOptimizationCache и кэш-папки.";
                doItem.DefaultChecked = true;
                doItem.IsChecked = true;
                doItem.RequiresAdmin = true;
                AddDirTarget(doItem, Path.Combine(root, "Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache"));
                AddDirTarget(doItem, Path.Combine(root, "Windows\\SoftwareDistribution\\DeliveryOptimization"));
                items.Add(doItem);

                CleanupItem dumpsItem = new CleanupItem();
                dumpsItem.Id = "green_dumps";
                dumpsItem.Name = "Дампы сбоев и отчёты об ошибках (MEMORY.DMP, Minidump, CrashDumps, WER)";
                dumpsItem.Category = "Система Windows";
                dumpsItem.Zone = RiskZone.Green;
                dumpsItem.ActionType = CleanupActionType.DeleteDirectoryContents;
                dumpsItem.Description = "Удаляет аварийные дампы памяти (часто 5–50 ГБ) и архивы отчётов Windows Error Reporting.";
                dumpsItem.DefaultChecked = true;
                dumpsItem.IsChecked = true;
                AddFileTarget(dumpsItem, Path.Combine(root, "Windows\\MEMORY.DMP"));
                AddDirTarget(dumpsItem, Path.Combine(root, "Windows\\Minidump"));
                AddDirTarget(dumpsItem, Path.Combine(root, "Windows\\LiveKernelReports"));
                AddDirTarget(dumpsItem, Path.Combine(root, "ProgramData\\Microsoft\\Windows\\WER\\ReportArchive"));
                AddDirTarget(dumpsItem, Path.Combine(root, "ProgramData\\Microsoft\\Windows\\WER\\ReportQueue"));
                AddDirTarget(dumpsItem, Path.Combine(root, "ProgramData\\Microsoft\\Windows\\WER\\Temp"));
                for (int i = 0; i < userProfiles.Count; i++)
                {
                    AddDirTarget(dumpsItem, Path.Combine(userProfiles[i], "AppData\\Local\\CrashDumps"));
                    AddDirTarget(dumpsItem, Path.Combine(userProfiles[i], "AppData\\Local\\CrashReportClient"));
                }
                items.Add(dumpsItem);

                CleanupItem dismItem = new CleanupItem();
                dismItem.Id = "green_winsxs";
                dismItem.Name = "Очистка устаревших компонентов WinSxS (штатный DISM)";
                dismItem.Category = "Система Windows";
                dismItem.Zone = RiskZone.Green;
                dismItem.ActionType = CleanupActionType.DismComponentCleanup;
                dismItem.Description = "Выполняет DISM /Online /Cleanup-Image /StartComponentCleanup (без /ResetBase, откат обновлений сохраняется).";
                dismItem.DefaultChecked = false;
                dismItem.IsChecked = false;
                dismItem.RequiresAdmin = true;
                dismItem.PrimaryOpenPath = Path.Combine(root, "Windows\\WinSxS");
                items.Add(dismItem);

                CleanupItem logsItem = new CleanupItem();
                logsItem.Id = "green_winlogs";
                logsItem.Name = "Системные логи Windows (CBS, DISM, MoSetup)";
                logsItem.Category = "Система Windows";
                logsItem.Zone = RiskZone.Green;
                logsItem.ActionType = CleanupActionType.DeleteDirectoryContents;
                logsItem.Description = "Удаляет незаблокированные архивные журналы обслуживания Windows (Prefetch не затрагивается).";
                logsItem.DefaultChecked = true;
                logsItem.IsChecked = true;
                logsItem.RequiresAdmin = true;
                AddDirTarget(logsItem, Path.Combine(root, "Windows\\Logs\\CBS"));
                AddDirTarget(logsItem, Path.Combine(root, "Windows\\Logs\\DISM"));
                AddDirTarget(logsItem, Path.Combine(root, "Windows\\Logs\\MoSetup"));
                AddPatternTarget(logsItem, Path.Combine(root, "Windows\\Logs\\WindowsUpdate"), "*.etl", false);
                items.Add(logsItem);
            }

            // 9A. Игры и игровые лаунчеры
            CleanupItem gamesItem = new CleanupItem();
            gamesItem.Id = "green_games";
            gamesItem.Name = "Игровые лаунчеры и кэши (Steam, Epic, Battle.net, EA, Ubisoft, GOG, Riot, Minecraft, Roblox, Xbox, Wargaming/Lesta, EFT)";
            gamesItem.Category = "Игры и лаунчеры";
            gamesItem.Zone = RiskZone.Green;
            gamesItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            gamesItem.Description = "Удаляет только веб-кэши, кэши шейдеров и логи лаунчеров. Сейвы игр, моды (Minecraft saves/mods), аккаунты и сами игры не затрагиваются.";
            gamesItem.DefaultChecked = true;
            gamesItem.IsChecked = true;
            AddDirTarget(gamesItem, Path.Combine(root, "Program Files (x86)\\Steam\\appcache\\httpcache"));
            AddDirTarget(gamesItem, Path.Combine(root, "Program Files (x86)\\Steam\\depotcache"));
            AddDirTarget(gamesItem, Path.Combine(root, "Program Files (x86)\\Steam\\logs"));
            AddDirTarget(gamesItem, Path.Combine(root, "Program Files (x86)\\Steam\\steamapps\\shadercache"));
            AddDirTarget(gamesItem, Path.Combine(root, "Steam\\appcache\\httpcache"));
            AddDirTarget(gamesItem, Path.Combine(root, "Steam\\depotcache"));
            AddDirTarget(gamesItem, Path.Combine(root, "Steam\\logs"));
            AddDirTarget(gamesItem, Path.Combine(root, "Steam\\steamapps\\shadercache"));
            for (int s = 0; s < steamLibrariesOnDrive.Count; s++)
            {
                AddDirTarget(gamesItem, Path.Combine(steamLibrariesOnDrive[s], "steamapps\\shadercache"));
            }
            if (isOsDrive)
            {
                AddDirTarget(gamesItem, Path.Combine(root, "ProgramData\\Blizzard Entertainment\\Battle.net\\Cache"));
                AddDirTarget(gamesItem, Path.Combine(root, "ProgramData\\Origin\\DownloadCache"));
                AddDirTarget(gamesItem, Path.Combine(root, "Program Files (x86)\\Ubisoft\\Ubisoft Game Launcher\\cache"));
                AddDirTarget(gamesItem, Path.Combine(root, "ProgramData\\GOG.com\\Galaxy\\webcache"));
                AddDirTarget(gamesItem, Path.Combine(root, "ProgramData\\GOG.com\\Galaxy\\logs"));
                AddDirTarget(gamesItem, Path.Combine(root, "ProgramData\\Wargaming.net\\GameCenter\\logs"));
                AddDirTarget(gamesItem, Path.Combine(root, "ProgramData\\Lesta\\GameCenter\\logs"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Steam\\htmlcache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\EpicGamesLauncher\\Saved\\Logs"));
                AddWildcardSubdirTargets(gamesItem, Path.Combine(u, "AppData\\Local\\EpicGamesLauncher\\Saved"), "webcache*");
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Battle.net\\BrowserCache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Electronic Arts\\EA Desktop\\cache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Ubisoft Game Launcher\\cache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\GOG.com\\Galaxy\\Configuration\\logs"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Riot Games\\Riot Client\\Logs"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Riot Games\\Riot Client\\Data\\Cache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\.minecraft\\logs"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\.minecraft\\crash-reports"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\CurseForge\\Cache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\CurseForge\\GPUCache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\ModrinthApp\\caches"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Overwolf\\Log"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Roblox\\logs"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Roblox\\Downloads"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Temp\\Roblox"));
                AddWildcardSubdirTargets(gamesItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.GamingApp_*", "LocalCache");
                AddWildcardSubdirTargets(gamesItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.GamingApp_*", "TempState");
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\Wargaming.net\\WorldOfTanks\\custom_data"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Roaming\\Lesta\\MirTankov\\custom_data"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Battlestate Games\\BsgLauncher\\CefCache"));
                AddDirTarget(gamesItem, Path.Combine(u, "AppData\\Local\\Temp\\Battlestate Games"));
            }
            items.Add(gamesItem);

            // 9B. Мессенджеры и связь
            CleanupItem msgItem = new CleanupItem();
            msgItem.Id = "green_messengers";
            msgItem.Name = "Кэши мессенджеров и видеосвязи (Discord, Slack, Teams, Zoom, VK, Skype, WhatsApp Temp)";
            msgItem.Category = "Мессенджеры и связь";
            msgItem.Zone = RiskZone.Green;
            msgItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            msgItem.Description = "Удаляет только кэши браузерных движков и логи. Логины (Local Storage), чаты, контакты и записи конференций Zoom не затрагиваются.";
            msgItem.DefaultChecked = true;
            msgItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                string[] discords = new string[] { "discord", "discordptb", "discordcanary" };
                for (int d = 0; d < discords.Length; d++)
                {
                    AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\" + discords[d] + "\\Cache"));
                    AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\" + discords[d] + "\\Code Cache"));
                    AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\" + discords[d] + "\\GPUCache"));
                }
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Slack\\Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Slack\\Code Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Slack\\GPUCache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Slack\\Service Worker\\CacheStorage"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Teams\\Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Teams\\Code Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Teams\\GPUCache"));
                AddWildcardSubdirTargets(msgItem, Path.Combine(u, "AppData\\Local\\Packages"), "MSTeams_*", "LocalCache\\Microsoft\\MSTeams\\EBWebView\\Default\\Cache");
                AddWildcardSubdirTargets(msgItem, Path.Combine(u, "AppData\\Local\\Packages"), "MSTeams_*", "LocalCache\\Microsoft\\MSTeams\\EBWebView\\Default\\Code Cache");
                AddWildcardSubdirTargets(msgItem, Path.Combine(u, "AppData\\Local\\Packages"), "MSTeams_*", "LocalCache\\Microsoft\\MSTeams\\EBWebView\\Default\\GPUCache");
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Zoom\\data"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Zoom\\logs"));
                // VK / VK Teams
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\VK\\Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\VK\\Code Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\VK\\GPUCache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\VK Teams\\Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\VK Teams\\Code Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\VK Teams\\GPUCache"));
                // Skype Desktop + Store
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Skype for Desktop\\Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Skype for Desktop\\Code Cache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Skype for Desktop\\GPUCache"));
                AddDirTarget(msgItem, Path.Combine(u, "AppData\\Roaming\\Microsoft\\Skype for Desktop\\Media Cache"));
                AddWildcardSubdirTargets(msgItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.SkypeApp_*", "LocalCache\\Roaming\\Microsoft\\Skype for Store\\Cache");
                // WhatsApp TempState (LocalState строго в обзоре!)
                AddWildcardSubdirTargets(msgItem, Path.Combine(u, "AppData\\Local\\Packages"), "*WhatsApp*", "TempState");
            }
            items.Add(msgItem);

            // 9C. Офис, почта и PDF
            CleanupItem officeItem = new CleanupItem();
            officeItem.Id = "green_office";
            officeItem.Name = "Кэши офисных и почтовых программ (MS Office Wef/OTele, New Outlook, Thunderbird, Acrobat, Foxit)";
            officeItem.Category = "Офис и почта";
            officeItem.Zone = RiskZone.Green;
            officeItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            officeItem.Description = "Очищает веб-кэши Office/Outlook, локальный кэш Thunderbird (без писем в Roaming) и кэши PDF-просмотрщиков. Документы и базы почты (*.ost/*.pst) защищены.";
            officeItem.DefaultChecked = true;
            officeItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(officeItem, Path.Combine(u, "AppData\\Local\\Microsoft\\Office\\16.0\\Wef"));
                AddDirTarget(officeItem, Path.Combine(u, "AppData\\Local\\Microsoft\\Office\\OTele"));
                AddWildcardSubdirTargets(officeItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.OutlookForWindows_*", "LocalCache\\Microsoft\\Olk\\EBWebView\\Default\\Cache");
                AddWildcardSubdirTargets(officeItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.OutlookForWindows_*", "LocalCache\\Microsoft\\Olk\\EBWebView\\Default\\Code Cache");
                AddWildcardSubdirTargets(officeItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.OutlookForWindows_*", "LocalCache\\Microsoft\\Olk\\EBWebView\\Default\\GPUCache");
                // Thunderbird строго AppData\Local (Roaming защищён Red-Zone!)
                AddWildcardSubdirTargets(officeItem, Path.Combine(u, "AppData\\Local\\Thunderbird\\Profiles"), "*", "cache2");
                AddWildcardSubdirTargets(officeItem, Path.Combine(u, "AppData\\Local\\Thunderbird\\Profiles"), "*", "startupCache");
                // Acrobat / Reader / Foxit
                AddWildcardSubdirTargets(officeItem, Path.Combine(u, "AppData\\Local\\Adobe\\Acrobat"), "*", "Cache");
                AddDirTarget(officeItem, Path.Combine(u, "AppData\\Local\\Adobe\\ARM"));
                AddDirTarget(officeItem, Path.Combine(u, "AppData\\Local\\Foxit Software\\Foxit PDF Reader\\Cache"));
                AddDirTarget(officeItem, Path.Combine(u, "AppData\\Roaming\\Foxit Software\\Foxit PDF Reader\\StartPage\\Cache"));
            }
            items.Add(officeItem);

            // 9D. Медиа, стриминг и торренты
            CleanupItem mediaItem = new CleanupItem();
            mediaItem.Id = "green_media";
            mediaItem.Name = "Кэши медиа, стриминга и торрентов (Spotify, Яндекс Музыка, VLC, OBS, Medal, GeForce Exp, qBittorrent/uTorrent)";
            mediaItem.Category = "Медиа и торренты";
            mediaItem.Zone = RiskZone.Green;
            mediaItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            mediaItem.Description = "Очищает пересоздаваемые кэши и логи плееров/стриминга. Плейлисты, сцены OBS, видеозаписи и списки раздач торрентов не затрагиваются.";
            mediaItem.DefaultChecked = true;
            mediaItem.IsChecked = true;
            if (isOsDrive)
            {
                AddDirTarget(mediaItem, Path.Combine(root, "ProgramData\\NVIDIA Corporation\\GeForce Experience\\Update"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\Spotify\\Storage"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\Spotify\\Data"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\Spotify\\Browser\\Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\YandexMusic\\Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\YandexMusic\\Code Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\YandexMusic\\GPUCache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\vlc\\art"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\obs-studio\\logs"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\obs-studio\\crashes"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\obs-studio\\profiler_data"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\obs-studio\\plugin_config\\obs-browser\\Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\obs-studio\\plugin_config\\obs-browser\\Code Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\obs-studio\\plugin_config\\obs-browser\\GPUCache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\Medal\\Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\Medal\\Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\Medal\\Code Cache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\Medal\\GPUCache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\Medal\\logs"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\NVIDIA Corporation\\NVIDIA GeForce Experience\\CefCache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\NVIDIA Corporation\\NVIDIA App\\CefCache"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Local\\qBittorrent\\logs"));
                AddDirTarget(mediaItem, Path.Combine(u, "AppData\\Roaming\\uTorrent\\updates"));
            }
            items.Add(mediaItem);

            // 9E. Кэши установщиков приложений, Store, WinGet и антивирусных отчётов
            CleanupItem pkgTempItem = new CleanupItem();
            pkgTempItem.Id = "green_pkg_temp";
            pkgTempItem.Name = "Кэши установщиков и обновлений приложений (SquirrelTemp, WinGet, Windows Store, Chocolatey, Scoop, Defender History)";
            pkgTempItem.Category = "Система Windows";
            pkgTempItem.Zone = RiskZone.Green;
            pkgTempItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            pkgTempItem.Description = "Очищает остатки автообновлений Electron-приложений (SquirrelTemp), временный кэш WinGet/Store/Scoop и старую историю быстрых проверок Defender (карантин не трогается).";
            pkgTempItem.DefaultChecked = true;
            pkgTempItem.IsChecked = true;
            if (isOsDrive)
            {
                AddDirTarget(pkgTempItem, Path.Combine(root, "ProgramData\\chocolatey\\logs"));
                AddDirTarget(pkgTempItem, Path.Combine(root, "ProgramData\\Microsoft\\Windows Defender\\Scans\\History\\Results\\Quick"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(pkgTempItem, Path.Combine(u, "AppData\\Local\\SquirrelTemp"));
                AddDirTarget(pkgTempItem, Path.Combine(u, "AppData\\Local\\Temp\\WinGet"));
                AddWildcardSubdirTargets(pkgTempItem, Path.Combine(u, "AppData\\Local\\Packages"), "Microsoft.WindowsStore_*", "LocalCache");
                AddDirTarget(pkgTempItem, Path.Combine(u, "scoop\\cache"));
            }
            items.Add(pkgTempItem);

            // 10. Adobe Creative Cloud Caches (расширенный набор кэшей)
            CleanupItem adobeItem = new CleanupItem();
            adobeItem.Id = "green_adobe";
            adobeItem.Name = "Кэши Adobe Creative Cloud (Premiere, After Effects, CameraRaw, Bridge, Substance)";
            adobeItem.Category = "Дизайн / Монтаж";
            adobeItem.Zone = RiskZone.Green;
            adobeItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            adobeItem.Description = "Пересоздаваемые кэши Adobe (часто 50–300 ГБ). Проекты (.psd/.aep/.prproj), автосейвы, пресеты CameraRaw (Roaming) и InDesign Recovery защищены Red-Zone. Закройте программы Adobe перед очисткой!";
            adobeItem.Warning = "Закройте программы Adobe (Premiere Pro, After Effects, Photoshop, Bridge, Substance) перед очисткой.";
            adobeItem.DefaultChecked = true;
            adobeItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Roaming\\Adobe\\Common\\Media Cache Files"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Roaming\\Adobe\\Common\\Media Cache"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Roaming\\Adobe\\Common\\Peak Files"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Roaming\\Adobe\\Common\\Analyzer Cache Files"));
                AddWildcardSubdirTargets(adobeItem, Path.Combine(u, "AppData\\Local\\Temp\\Adobe\\After Effects"), "*");
                AddWildcardSubdirTargets(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe\\After Effects"), "*", "Disk Cache");
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe\\CameraRaw\\Cache"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe\\CameraRaw\\Cache2"));
                AddWildcardSubdirTargets(adobeItem, Path.Combine(u, "AppData\\Roaming\\Adobe"), "Bridge*", "Cache");
                AddWildcardSubdirTargets(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe"), "Bridge*", "Cache");
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe\\Adobe Substance 3D Painter\\cache"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe\\UXP\\Cache"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Local\\Adobe\\OOBE\\PDApp\\IPC\\Log"));
                AddDirTarget(adobeItem, Path.Combine(u, "AppData\\Local\\Temp\\Adobe\\OOBE"));
            }
            // Кастомный After Effects Disk Cache (строго подпапка <Folder Path>\Adobe\After Effects, никогда не родительский корень!)
            List<string> customAeCaches = DiscoverCustomAfterEffectsCachesOnDrive(osUserProfiles, root);
            for (int i = 0; i < customAeCaches.Count; i++)
            {
                AddDirTarget(adobeItem, customAeCaches[i]);
            }
            items.Add(adobeItem);

            // 11. Figma Desktop Cache
            CleanupItem figmaItem = new CleanupItem();
            figmaItem.Id = "green_figma";
            figmaItem.Name = "Кэш Figma Desktop (строго без логина и DesktopProfile)";
            figmaItem.Category = "Дизайн / Монтаж";
            figmaItem.Zone = RiskZone.Green;
            figmaItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            figmaItem.Description = "Очищает только пересоздаваемые кэши Figma. DesktopProfile, Desktop, Local Storage и IndexedDB защищены Red-Zone.";
            figmaItem.DefaultChecked = true;
            figmaItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(figmaItem, Path.Combine(u, "AppData\\Roaming\\Figma\\Cache"));
                AddDirTarget(figmaItem, Path.Combine(u, "AppData\\Roaming\\Figma\\Code Cache"));
                AddDirTarget(figmaItem, Path.Combine(u, "AppData\\Roaming\\Figma\\GPUCache"));
                AddDirTarget(figmaItem, Path.Combine(u, "AppData\\Roaming\\Figma\\DawnCache"));
                AddDirTarget(figmaItem, Path.Combine(u, "AppData\\Roaming\\Figma\\DawnWebGPUCache"));
                AddDirTarget(figmaItem, Path.Combine(u, "AppData\\Roaming\\Figma\\GrShaderCache"));
            }
            items.Add(figmaItem);

            // 12. Unity UPM / Bee Cache
            CleanupItem unityItem = new CleanupItem();
            unityItem.Id = "green_unity_cache";
            unityItem.Name = "Кэш сборки и пакетов Unity (UPM / Bee)";
            unityItem.Category = "Дизайн / 3D";
            unityItem.Zone = RiskZone.Green;
            unityItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            unityItem.Description = "Очищает кэш менеджера пакетов Unity (upm) и сборочный кэш Bee. Купленные ассеты (Asset Store-5.x) защищены и не трогаются.";
            unityItem.DefaultChecked = true;
            unityItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(unityItem, Path.Combine(u, "AppData\\Local\\Unity\\cache\\upm"));
                AddDirTarget(unityItem, Path.Combine(u, "AppData\\Local\\Unity\\Caches\\bee"));
            }
            items.Add(unityItem);

            // 13. Брошенные файлы Scratch Disk Photoshop (Photoshop Temp*)
            CleanupItem psScratchItem = new CleanupItem();
            psScratchItem.Id = "green_ps_scratch";
            psScratchItem.Name = "Брошенные файлы Scratch Disk Photoshop (Photoshop Temp*, >24ч) [снято по умолчанию]";
            psScratchItem.Category = "Дизайн / Монтаж";
            psScratchItem.Zone = RiskZone.Green;
            psScratchItem.ActionType = CleanupActionType.DeleteSinglePath;
            psScratchItem.Description = "Ищет брошенные после сбоя файлы Photoshop Temp* старше 24ч в корне выбранного диска и %TEMP%. При запущенном Photoshop очистка автоматически блокируется.";
            psScratchItem.Warning = "Закройте Adobe Photoshop перед очисткой. Если процесс Photoshop запущен, категория будет пропущена.";
            psScratchItem.DefaultChecked = false;
            psScratchItem.IsChecked = false;
            psScratchItem.MinAgeHours = 24;
            psScratchItem.CheckPhotoshopClosed = true;
            AddPhotoshopScratchTargets(psScratchItem, root, userProfiles);
            items.Add(psScratchItem);

            // 14. Dev-кэши (расширенные)
            CleanupItem devItem = new CleanupItem();
            devItem.Id = "green_dev";
            devItem.Name = "Кэши разработки (npm, pnpm, pip, uv, NuGet, Gradle, Maven, Cargo, Go, Yarn, VS Code, JetBrains)";
            devItem.Category = "Разработка";
            devItem.Zone = RiskZone.Green;
            devItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            devItem.Description = "Очищает локальные кэши пакетных менеджеров, кэши VS Code и кэши/логи JetBrains (настройки, проекты и расширения сохраняются).";
            devItem.DefaultChecked = true;
            devItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\npm-cache"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Roaming\\npm-cache"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\pnpm\\store"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\pip\\cache"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\uv\\cache"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\go-build"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\Yarn\\Cache"));
                AddDirTarget(devItem, Path.Combine(u, ".nuget\\packages"));
                AddDirTarget(devItem, Path.Combine(u, ".gradle\\caches"));
                AddDirTarget(devItem, Path.Combine(u, ".m2\\repository"));
                AddDirTarget(devItem, Path.Combine(u, ".cargo\\registry\\cache"));
                AddDirTarget(devItem, Path.Combine(u, ".bun\\install\\cache"));
                AddDirTarget(devItem, Path.Combine(u, ".conda\\pkgs"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\conda\\conda\\pkgs"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Local\\JetBrains\\Toolbox\\download"));
                AddWildcardSubdirTargets(devItem, Path.Combine(u, "AppData\\Local\\JetBrains"), "*", "caches");
                AddWildcardSubdirTargets(devItem, Path.Combine(u, "AppData\\Local\\JetBrains"), "*", "log");
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Roaming\\Code\\Cache"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Roaming\\Code\\CachedData"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Roaming\\Code\\GPUCache"));
                AddDirTarget(devItem, Path.Combine(u, "AppData\\Roaming\\Code\\Code Cache"));
            }
            items.Add(devItem);

            // 15. Кэш миниатюр Проводника
            CleanupItem thumbItem = new CleanupItem();
            thumbItem.Id = "green_thumbs";
            thumbItem.Name = "Кэш миниатюр и иконок Проводника (thumbcache / iconcache)";
            thumbItem.Category = "Система Windows";
            thumbItem.Zone = RiskZone.Green;
            thumbItem.ActionType = CleanupActionType.DeleteFilesByPattern;
            thumbItem.Description = "Удаляет незаблокированные файлы thumbcache_*.db и iconcache_*.db. Автоматически пересоздаются Проводником.";
            thumbItem.DefaultChecked = true;
            thumbItem.IsChecked = true;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string expDir = Path.Combine(userProfiles[i], "AppData\\Local\\Microsoft\\Windows\\Explorer");
                AddPatternTarget(thumbItem, expDir, "thumbcache_*.db", false);
                AddPatternTarget(thumbItem, expDir, "iconcache_*.db", false);
            }
            items.Add(thumbItem);

            // 16. Корзина (снята по умолчанию!)
            CleanupItem recycleItem = new CleanupItem();
            recycleItem.Id = "green_recycle";
            recycleItem.Name = "Корзина ($Recycle.Bin) [снято по умолчанию]";
            recycleItem.Category = "Корзина";
            recycleItem.Zone = RiskZone.Green;
            recycleItem.ActionType = CleanupActionType.EmptyRecycleBin;
            recycleItem.Description = "Очистка Корзины через SHEmptyRecycleBin. Флажок снят по умолчанию, чтобы избежать случайного удаления нужных файлов.";
            recycleItem.Warning = "В Корзине могут находиться файлы, оставленные «на всякий случай». Очищать только после проверки содержимого.";
            recycleItem.DefaultChecked = false;
            recycleItem.IsChecked = false;
            recycleItem.PrimaryOpenPath = "shell:RecycleBinFolder";
            items.Add(recycleItem);

            // =========================================================================
            // ЖЁЛТАЯ ЗОНА (РУЧНАЯ С ПОДТВЕРЖДЕНИЕМ) — галочки СНЯТЫ по умолчанию
            // =========================================================================

            CleanupItem vssResize = new CleanupItem();
            vssResize.Id = "yellow_vss_resize";
            vssResize.Name = "Теневые копии (VSS) — ограничить объём до 10% диска (мягко)";
            vssResize.Category = "Теневые копии VSS";
            vssResize.Zone = RiskZone.Yellow;
            vssResize.ActionType = CleanupActionType.VssResize10Percent;
            vssResize.Description = "Выполняет vssadmin resize shadowstorage /for=" + root.Substring(0, 2) + " /on=" + root.Substring(0, 2) + " /maxsize=10%. Удаляет старые копии, оставляя свежие.";
            vssResize.Warning = "Старые точки восстановления сверх 10% диска будут удалены.";
            vssResize.DefaultChecked = false;
            vssResize.IsChecked = false;
            vssResize.RequiresAdmin = true;
            items.Add(vssResize);

            CleanupItem vssDelete = new CleanupItem();
            vssDelete.Id = "yellow_vss_delete";
            vssDelete.Name = "Теневые копии (VSS) — удалить ВСЕ точки восстановления";
            vssDelete.Category = "Теневые копии VSS";
            vssDelete.Zone = RiskZone.Yellow;
            vssDelete.ActionType = CleanupActionType.VssDeleteAll;
            vssDelete.Description = "Выполняет vssadmin delete shadows /for=" + root.Substring(0, 2) + " /all /quiet. Мгновенно освобождает 100–400 ГБ.";
            vssDelete.Warning = "ВСЕ точки восстановления системы и предыдущие версии файлов на диске будут удалены безвозвратно!";
            vssDelete.DefaultChecked = false;
            vssDelete.IsChecked = false;
            vssDelete.RequiresAdmin = true;
            items.Add(vssDelete);

            // Telegram Desktop / UWP / мультиаккаунт user_data#2,#3 / альтернативные приложения
            CleanupItem tgItem = new CleanupItem();
            tgItem.Id = "yellow_telegram";
            tgItem.Name = "Telegram (Desktop / UWP / мультиаккаунты / AyuGram / Kotatogram / 64Gram) — медиа-кэш";
            tgItem.Category = "Мессенджеры";
            tgItem.Zone = RiskZone.Yellow;
            tgItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            tgItem.Description = "Удаляет ТОЛЬКО tdata\\user_data[#N]\\cache, media_cache, emoji и temp*. Корень tdata (D877*, key_datas, maps) защищён Red-Zone — сессия сохранится.";
            tgItem.Warning = "Медиафайлы будут заново подгружаться из облака Telegram при просмотре. Перед очисткой закрыть приложение Telegram.";
            tgItem.DefaultChecked = false;
            tgItem.IsChecked = false;
            AddTelegramCacheTargets(tgItem, root, userProfiles);
            items.Add(tgItem);

            // Unreal Engine DerivedDataCache / Epic Zen
            CleanupItem unrealItem = new CleanupItem();
            unrealItem.Id = "yellow_unreal_ddc";
            unrealItem.Name = "Unreal Engine — кэш шейдеров (DerivedDataCache / Epic Zen)";
            unrealItem.Category = "Дизайн / 3D";
            unrealItem.Zone = RiskZone.Yellow;
            unrealItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            unrealItem.Description = "Пересобираемый кэш шейдеров Unreal Engine (часто 30–150 ГБ). Проекты не затрагиваются.";
            unrealItem.Warning = "Первый запуск крупного UE5-проекта потребует 30–90 минут перекомпиляции шейдеров. Учитывать длительную перекомпиляцию при следующем запуске.";
            unrealItem.DefaultChecked = false;
            unrealItem.IsChecked = false;
            if (isOsDrive)
            {
                AddDirTarget(unrealItem, Path.Combine(root, "ProgramData\\Epic\\Zen\\Data"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                AddDirTarget(unrealItem, Path.Combine(userProfiles[i], "AppData\\Local\\UnrealEngine\\Common\\DerivedDataCache"));
            }
            items.Add(unrealItem);

            if (isOsDrive)
            {
                CleanupItem hiberRed = new CleanupItem();
                hiberRed.Id = "yellow_hiber_reduced";
                hiberRed.Name = "Гибернация (hiberfil.sys) — сжать вдвое (powercfg /h /type reduced)";
                hiberRed.Category = "Система Windows";
                hiberRed.Zone = RiskZone.Yellow;
                hiberRed.ActionType = CleanupActionType.HibernationReduced;
                hiberRed.Description = "Рекомендуется для ноутбуков: сокращает hiberfil.sys в 2 раза, сохраняя «Быстрый запуск» Windows.";
                hiberRed.Warning = "Полный режим гибернации отключится, но Fast Startup продолжит работать.";
                hiberRed.DefaultChecked = false;
                hiberRed.IsChecked = false;
                hiberRed.RequiresAdmin = true;
                items.Add(hiberRed);

                CleanupItem hiberOff = new CleanupItem();
                hiberOff.Id = "yellow_hiber_off";
                hiberOff.Name = "Гибернация (hiberfil.sys) — отключить полностью (powercfg /h off)";
                hiberOff.Category = "Система Windows";
                hiberOff.Zone = RiskZone.Yellow;
                hiberOff.ActionType = CleanupActionType.HibernationOff;
                hiberOff.Description = "Полностью удаляет hiberfil.sys (6–32 ГБ). Отлично подходит для стационарных ПК.";
                hiberOff.Warning = "Отключает гибернацию и «Быстрый запуск» Windows.";
                hiberOff.DefaultChecked = false;
                hiberOff.IsChecked = false;
                hiberOff.RequiresAdmin = true;
                items.Add(hiberOff);

                CleanupItem oldDriversItem = new CleanupItem();
                oldDriversItem.Id = "yellow_old_drivers";
                oldDriversItem.Name = "Устаревшие дубликаты драйверов (DriverStore через pnputil)";
                oldDriversItem.Category = "Система Windows";
                oldDriversItem.Zone = RiskZone.Yellow;
                oldDriversItem.ActionType = CleanupActionType.DriverStoreClean;
                oldDriversItem.Description = "Находит старые неактивные версии драйверов (NVIDIA/AMD/Intel/Realtek и др.) через pnputil и WMI Win32_PnPSignedDriver. Активные драйверы, самая новая версия каждого устройства и FIRMWARE всегда сохраняются.";
                oldDriversItem.Warning = "Удаление выполняется штатным pnputil /delete-driver строго БЕЗ /force. Рекомендуется создать точку восстановления перед очисткой.";
                oldDriversItem.DefaultChecked = false;
                oldDriversItem.IsChecked = false;
                oldDriversItem.RequiresAdmin = true;
                oldDriversItem.PrimaryOpenPath = Path.Combine(root, "Windows\\System32\\DriverStore\\FileRepository");
                items.Add(oldDriversItem);

                CleanupItem compactOsItem = new CleanupItem();
                compactOsItem.Id = "yellow_compact_os";
                compactOsItem.Name = "Сжатие системных файлов Windows (CompactOS — экономия 2–4 ГБ)";
                compactOsItem.Category = "Система Windows";
                compactOsItem.Zone = RiskZone.Yellow;
                compactOsItem.ActionType = CleanupActionType.CompactOsEnable;
                compactOsItem.Description = "Включает встроенное прозрачное NTFS-сжатие системных бинарных файлов Windows (compact.exe /CompactOS:always) без удаления файлов.";
                compactOsItem.Warning = "Операция занимает 2–5 минут и полностью обратима командой compact /CompactOS:never. Не рекомендуется для медленных HDD.";
                compactOsItem.DefaultChecked = false;
                compactOsItem.IsChecked = false;
                compactOsItem.RequiresAdmin = true;
                items.Add(compactOsItem);
            }

            // Установщики в Downloads (*.exe, *.msi, *.iso), включая перенесённые на D:/E:
            CleanupItem instItem = new CleanupItem();
            instItem.Id = "yellow_installers";
            instItem.Name = "Установщики и образы в папке Загрузки (*.exe, *.msi, *.iso)";
            instItem.Category = "Загрузки";
            instItem.Zone = RiskZone.Yellow;
            instItem.ActionType = CleanupActionType.DeleteFilesByPattern;
            instItem.Description = "Ищет только файлы *.exe, *.msi, *.iso в корне Downloads (включая перенесённую папку Загрузки). Документы, фото и архивы не затрагиваются.";
            instItem.Warning = "Удалять только после проверки содержимого — убедиться, что скачанные дистрибутивы программ и образы систем больше не нужны.";
            instItem.DefaultChecked = false;
            instItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string dl = Path.Combine(userProfiles[i], "Downloads");
                AddPatternTarget(instItem, dl, "*.exe", false);
                AddPatternTarget(instItem, dl, "*.msi", false);
                AddPatternTarget(instItem, dl, "*.iso", false);
            }
            if (!string.IsNullOrEmpty(redirectedDownloads))
            {
                AddPatternTarget(instItem, redirectedDownloads, "*.exe", false);
                AddPatternTarget(instItem, redirectedDownloads, "*.msi", false);
                AddPatternTarget(instItem, redirectedDownloads, "*.iso", false);
            }
            items.Add(instItem);

            // =========================================================================
            // ТОЛЬКО ОБЗОР (InspectOnly = true — автоудаление категорически запрещено!)
            // =========================================================================

            if (isOsDrive)
            {
                // Windows.old — строго InspectOnly (ACL TrustedInstaller + риск сломать cleanmgr)
                CleanupItem winOldItem = new CleanupItem();
                winOldItem.Id = "yellow_windows_old";
                winOldItem.Name = "Старая версия Windows (Windows.old, $WINDOWS.~BT, $WINDOWS.~WS — только обзор)";
                winOldItem.Category = "Только обзор";
                winOldItem.Zone = RiskZone.Yellow;
                winOldItem.ActionType = CleanupActionType.InspectOnly;
                winOldItem.InspectOnly = true;
                winOldItem.Description = "Остатки предыдущей установки/обновления Windows (10–35 ГБ). Автоудаление отключено для корректной работы с правами TrustedInstaller.";
                winOldItem.Warning = "Удаляйте ТОЛЬКО штатным инструментом Windows: cleanmgr («Очистка диска» → «Очистить системные файлы» → «Предыдущие установки Windows») или «Параметры → Память».";
                winOldItem.DefaultChecked = false;
                winOldItem.IsChecked = false;
                AddDirTarget(winOldItem, Path.Combine(root, "Windows.old"));
                AddDirTarget(winOldItem, Path.Combine(root, "$WINDOWS.~BT"));
                AddDirTarget(winOldItem, Path.Combine(root, "$WINDOWS.~WS"));
                AddDirTarget(winOldItem, Path.Combine(root, "$GetCurrent"));
                AddDirTarget(winOldItem, Path.Combine(root, "$SysReset"));
                items.Add(winOldItem);

                // Распакованные папки драйверов — строго на ОС-диске и InspectOnly
                CleanupItem drvItem = new CleanupItem();
                drvItem.Id = "yellow_drivers";
                drvItem.Name = "Папки распаковки драйверов на ОС-диске (NVIDIA, AMD, Intel, SWSetup, DRIVERS — только обзор)";
                drvItem.Category = "Только обзор";
                drvItem.Zone = RiskZone.Yellow;
                drvItem.ActionType = CleanupActionType.InspectOnly;
                drvItem.InspectOnly = true;
                drvItem.Description = "Показывает папки драйверов в корне системного диска. Автоудаление отключено — внутри иногда находятся утилиты или пользовательские архивы.";
                drvItem.Warning = "Перед ручным удалением открыть папку и проверить, что внутри только распакованный дистрибутив драйвера.";
                drvItem.DefaultChecked = false;
                drvItem.IsChecked = false;
                AddDirTarget(drvItem, Path.Combine(root, "NVIDIA"));
                AddDirTarget(drvItem, Path.Combine(root, "AMD"));
                AddDirTarget(drvItem, Path.Combine(root, "Intel"));
                AddDirTarget(drvItem, Path.Combine(root, "SWSetup"));
                AddDirTarget(drvItem, Path.Combine(root, "DRIVERS"));
                items.Add(drvItem);
            }

            // Облачные кэши (Google DriveFS, Яндекс.Диск, Dropbox, OneDrive, Creative Cloud Files)
            CleanupItem cloudItem = new CleanupItem();
            cloudItem.Id = "yellow_cloud_caches";
            cloudItem.Name = "Облачные кэши (Google DriveFS, Яндекс.Диск, Dropbox, OneDrive, Creative Cloud — только обзор)";
            cloudItem.Category = "Только обзор";
            cloudItem.Zone = RiskZone.Yellow;
            cloudItem.ActionType = CleanupActionType.InspectOnly;
            cloudItem.InspectOnly = true;
            cloudItem.Description = "Локальные кэши и синхронизируемые папки облачных дисков (часто 50–300 ГБ). Автоудаление строго запрещено!";
            cloudItem.Warning = "НЕ удалять вручную! Внутри могут быть несинхронизированные файлы в очереди загрузки и офлайн-проекты. Очищать или переносить только штатно в настройках облачного приложения (DriveFS: Настройки → Локальный кэш; OneDrive: Освободить место).";
            cloudItem.DefaultChecked = false;
            cloudItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddWildcardSubdirTargets(cloudItem, Path.Combine(u, "AppData\\Local\\Google\\DriveFS"), "*", "content_cache");
                AddDirTarget(cloudItem, Path.Combine(u, "AppData\\Local\\Google\\DriveFS"));
                AddWildcardSubdirTargets(cloudItem, Path.Combine(u, "AppData\\Local\\Yandex"), "YandexDisk*");
                AddDirTarget(cloudItem, Path.Combine(u, "Dropbox\\.dropbox.cache"));
                AddDirTarget(cloudItem, Path.Combine(u, "AppData\\Local\\Dropbox"));
                AddDirTarget(cloudItem, Path.Combine(u, "AppData\\Local\\Microsoft\\OneDrive"));
                AddWildcardSubdirTargets(cloudItem, u, "OneDrive*");
                AddDirTarget(cloudItem, Path.Combine(u, "Creative Cloud Files"));
            }
            if (!isOsDrive)
            {
                AddWildcardSubdirTargets(cloudItem, root, "OneDrive*");
                AddDirTarget(cloudItem, Path.Combine(root, "Яндекс.Диск"));
                AddDirTarget(cloudItem, Path.Combine(root, "YandexDisk"));
                AddDirTarget(cloudItem, Path.Combine(root, "Google Drive"));
                AddDirTarget(cloudItem, Path.Combine(root, "Creative Cloud Files"));
            }
            items.Add(cloudItem);

            // Lightroom Classic — превью и бэкапы каталогов
            CleanupItem lrItem = new CleanupItem();
            lrItem.Id = "yellow_lightroom";
            lrItem.Name = "Lightroom Classic — превью и бэкапы каталогов (только обзор)";
            lrItem.Category = "Только обзор";
            lrItem.Zone = RiskZone.Yellow;
            lrItem.ActionType = CleanupActionType.InspectOnly;
            lrItem.InspectOnly = true;
            lrItem.Description = "Показывает объём Previews.lrdata, Smart Previews.lrdata, Backups и Lightroom\\Caches (часто 30–200 ГБ).";
            lrItem.Warning = "Smart Previews могут использоваться при отключённом внешнем диске с RAW! Очищайте 1:1 превью внутри Lightroom (Библиотека → Превью), каталоги *.lrcat и Backups не трогайте.";
            lrItem.DefaultChecked = false;
            lrItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddLightroomInspectTargets(lrItem, Path.Combine(u, "Pictures\\Lightroom"));
                AddDirTarget(lrItem, Path.Combine(u, "AppData\\Local\\Adobe\\Lightroom\\Caches"));
            }
            if (!string.IsNullOrEmpty(redirectedPictures))
            {
                AddLightroomInspectTargets(lrItem, Path.Combine(redirectedPictures, "Lightroom"));
            }
            items.Add(lrItem);

            // DaVinci Resolve — CacheClip, ProxyMedia, DVIP\Cache (включая корни D:/E:)
            CleanupItem davinciItem = new CleanupItem();
            davinciItem.Id = "yellow_davinci";
            davinciItem.Name = "DaVinci Resolve — кэш рендера и прокси (CacheClip, ProxyMedia — только обзор)";
            davinciItem.Category = "Только обзор";
            davinciItem.Zone = RiskZone.Yellow;
            davinciItem.ActionType = CleanupActionType.InspectOnly;
            davinciItem.InspectOnly = true;
            davinciItem.Description = "Кэши рендера и прокси DaVinci Resolve (часто 100–500 ГБ). Resolve Disk Database и .gallery защищены Red-Zone.";
            davinciItem.Warning = "Удалять штатно внутри DaVinci Resolve (Playback → Delete Render Cache) или вручную после завершения работы над проектом.";
            davinciItem.DefaultChecked = false;
            davinciItem.IsChecked = false;
            AddDirTarget(davinciItem, Path.Combine(root, "CacheClip"));
            AddDirTarget(davinciItem, Path.Combine(root, "ProxyMedia"));
            if (isOsDrive)
            {
                AddDirTarget(davinciItem, Path.Combine(root, "ProgramData\\Blackmagic Design\\DaVinci Resolve\\Support\\CacheClip"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(davinciItem, Path.Combine(u, "Videos\\CacheClip"));
                AddDirTarget(davinciItem, Path.Combine(u, "Videos\\ProxyMedia"));
                AddDirTarget(davinciItem, Path.Combine(u, "AppData\\Roaming\\Blackmagic Design\\DaVinci Resolve\\Support\\DVIP\\Cache"));
            }
            if (!string.IsNullOrEmpty(redirectedVideos))
            {
                AddDirTarget(davinciItem, Path.Combine(redirectedVideos, "CacheClip"));
                AddDirTarget(davinciItem, Path.Combine(redirectedVideos, "ProxyMedia"));
            }
            items.Add(davinciItem);

            // CAD / BIM / 3D / Premiere Video Previews
            CleanupItem cadItem = new CleanupItem();
            cadItem.Id = "yellow_cad_bim";
            cadItem.Name = "CAD / BIM / 3D кэши и превью (Revit, ArchiCAD, 3ds Max, Redshift, Octane, Blender, Capture One, Premiere — только обзор)";
            cadItem.Category = "Только обзор";
            cadItem.Zone = RiskZone.Yellow;
            cadItem.ActionType = CleanupActionType.InspectOnly;
            cadItem.InspectOnly = true;
            cadItem.Description = "Крупные кэши Revit (CollaborationCache/PacCache), ArchiCAD (GRAPHISOFT), 3ds Max, Redshift, OctaneRender, Blender Cache, Capture One Backups и Premiere Video/Audio Previews.";
            cadItem.Warning = "В Revit CollaborationCache и ArchiCAD GRAPHISOFT хранятся локальные данные командных проектов BIM. Не удалять без предварительной проверки синхронизации всех изменений.";
            cadItem.DefaultChecked = false;
            cadItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddWildcardSubdirTargets(cadItem, Path.Combine(u, "AppData\\Local\\Autodesk\\Revit"), "*", "CollaborationCache");
                AddDirTarget(cadItem, Path.Combine(u, "AppData\\Local\\Autodesk\\Revit\\PacCache"));
                AddDirTarget(cadItem, Path.Combine(u, "AppData\\Local\\GRAPHISOFT"));
                AddDirTarget(cadItem, Path.Combine(u, "AppData\\Local\\Autodesk\\3dsMax"));
                AddDirTarget(cadItem, Path.Combine(u, "AppData\\Local\\Redshift\\Cache"));
                AddDirTarget(cadItem, Path.Combine(u, "AppData\\Local\\OctaneRender\\cache"));
                AddDirTarget(cadItem, Path.Combine(u, "AppData\\Local\\Blender Foundation\\Blender\\Cache"));
                AddDirTarget(cadItem, Path.Combine(u, "Pictures\\Capture One\\Catalog Backups"));
                AddWildcardSubdirTargets(cadItem, Path.Combine(u, "Documents\\Adobe\\Premiere Pro"), "*", "Adobe Premiere Pro Video Previews");
                AddWildcardSubdirTargets(cadItem, Path.Combine(u, "Documents\\Adobe\\Premiere Pro"), "*", "Adobe Premiere Pro Audio Previews");
            }
            if (!string.IsNullOrEmpty(redirectedPictures))
            {
                AddDirTarget(cadItem, Path.Combine(redirectedPictures, "Capture One\\Catalog Backups"));
            }
            if (!string.IsNullOrEmpty(redirectedDocuments))
            {
                AddWildcardSubdirTargets(cadItem, Path.Combine(redirectedDocuments, "Adobe\\Premiere Pro"), "*", "Adobe Premiere Pro Video Previews");
                AddWildcardSubdirTargets(cadItem, Path.Combine(redirectedDocuments, "Adobe\\Premiere Pro"), "*", "Adobe Premiere Pro Audio Previews");
            }
            // Кастомные корневые папки <root>\Adobe*Cache* показываем СТРОГО в обзоре (не в Зелёной зоне!)
            AddWildcardSubdirTargets(cadItem, root, "Adobe*Cache*");
            items.Add(cadItem);

            // Библиотеки 3D-ассетов и кэши установщиков Adobe
            CleanupItem assetsItem = new CleanupItem();
            assetsItem.Id = "yellow_creative_assets";
            assetsItem.Name = "Библиотеки 3D-ассетов и установщики Adobe (Megascans, Unreal VaultCache, Unity Asset Store — только обзор)";
            assetsItem.Category = "Только обзор";
            assetsItem.Zone = RiskZone.Yellow;
            assetsItem.ActionType = CleanupActionType.InspectOnly;
            assetsItem.InspectOnly = true;
            assetsItem.Description = "Скачанные 3D-библиотеки Quixel Megascans, Epic VaultCache, Unity Asset Store-5.x и кэши установщиков Adobe (часто 50–300 ГБ).";
            assetsItem.Warning = "Библиотеки ассетов рекомендуется переносить на второй диск или NAS, а не удалять безвозвратно.";
            assetsItem.DefaultChecked = false;
            assetsItem.IsChecked = false;
            if (isOsDrive)
            {
                AddDirTarget(assetsItem, Path.Combine(root, "ProgramData\\Adobe\\Installers"));
                AddDirTarget(assetsItem, Path.Combine(root, "Program Files (x86)\\Common Files\\Adobe\\Installers"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(assetsItem, Path.Combine(u, "Documents\\Megascans Library"));
                AddDirTarget(assetsItem, Path.Combine(u, "AppData\\Local\\Twinmotion\\Library\\Megascans"));
                AddDirTarget(assetsItem, Path.Combine(u, "AppData\\Local\\EpicGamesLauncher\\VaultCache"));
                AddDirTarget(assetsItem, Path.Combine(u, "AppData\\Roaming\\Unity\\Asset Store-5.x"));
            }
            if (!string.IsNullOrEmpty(redirectedDocuments))
            {
                AddDirTarget(assetsItem, Path.Combine(redirectedDocuments, "Megascans Library"));
            }
            items.Add(assetsItem);

            // Локальные AI-модели (Ollama, HuggingFace, PyTorch, LM Studio + *.safetensors/*.ckpt/*.gguf >= 500 MB)
            CleanupItem aiItem = new CleanupItem();
            aiItem.Id = "yellow_ai_models";
            aiItem.Name = "Локальные AI-модели (Ollama, HuggingFace, PyTorch, LM Studio, *.safetensors/*.ckpt/*.gguf — только обзор)";
            aiItem.Category = "Только обзор";
            aiItem.Zone = RiskZone.Yellow;
            aiItem.ActionType = CleanupActionType.InspectOnly;
            aiItem.InspectOnly = true;
            aiItem.Description = "Веса нейросетей и модели Stable Diffusion/ComfyUI/LLM (часто 50–300 ГБ, включая файлы >= 500 МБ на любом диске). Автоудаление строго запрещено!";
            aiItem.Warning = "Модели скачиваются длительное время. Переносить или удалять неиспользуемые модели только после проверки содержимого.";
            aiItem.DefaultChecked = false;
            aiItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(aiItem, Path.Combine(u, ".ollama\\models"));
                AddDirTarget(aiItem, Path.Combine(u, ".cache\\huggingface"));
                AddDirTarget(aiItem, Path.Combine(u, ".cache\\torch"));
                AddDirTarget(aiItem, Path.Combine(u, ".cache\\lm-studio\\models"));
            }
            items.Add(aiItem);

            // Крупные системные и dev-хранилища (Windows.edb, Installer, Package Cache, DriverStore, Android, WSL2)
            CleanupItem monstersItem = new CleanupItem();
            monstersItem.Id = "yellow_system_monsters";
            monstersItem.Name = "Крупные системные хранилища (Windows.edb, Installer, Package Cache, DriverStore, Android SDK/AVD, WSL2 — только обзор)";
            monstersItem.Category = "Только обзор";
            monstersItem.Zone = RiskZone.Yellow;
            monstersItem.ActionType = CleanupActionType.InspectOnly;
            monstersItem.InspectOnly = true;
            monstersItem.Description = "Скрытые пожиратели системного диска: индекс поиска Windows.edb/Windows.db, кэши MSI (Windows\\Installer, Package Cache), DriverStore, эмуляторы Android и WSL2 ext4.vhdx.";
            monstersItem.Warning = "НИКОГДА не удаляйте Windows\\Installer, Package Cache и DriverStore вручную (сломает Office/Adobe/драйверы)! Windows.edb лечится перестроением индекса (WSearch), DriverStore — через pnputil.";
            monstersItem.DefaultChecked = false;
            monstersItem.IsChecked = false;
            if (isOsDrive)
            {
                AddFileTarget(monstersItem, Path.Combine(root, "ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb"));
                AddFileTarget(monstersItem, Path.Combine(root, "ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.db"));
                AddDirTarget(monstersItem, Path.Combine(root, "Windows\\Installer"));
                AddDirTarget(monstersItem, Path.Combine(root, "ProgramData\\Package Cache"));
                AddDirTarget(monstersItem, Path.Combine(root, "Windows\\System32\\DriverStore\\FileRepository"));
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(monstersItem, Path.Combine(u, ".android\\avd"));
                AddDirTarget(monstersItem, Path.Combine(u, "AppData\\Local\\Android\\Sdk"));
                AddWslVhdxTargets(monstersItem, Path.Combine(u, "AppData\\Local\\Packages"));
            }
            items.Add(monstersItem);

            // WhatsApp / Viber / Zoom записи
            CleanupItem msgInspect = new CleanupItem();
            msgInspect.Id = "yellow_messengers_inspect";
            msgInspect.Name = "WhatsApp / Viber / записи Zoom — локальные медиафайлы (только обзор)";
            msgInspect.Category = "Только обзор";
            msgInspect.Zone = RiskZone.Yellow;
            msgInspect.ActionType = CleanupActionType.InspectOnly;
            msgInspect.InspectOnly = true;
            msgInspect.Description = "Показывает объём локальных файлов WhatsApp, Viber и записей конференций Zoom. Автоудаление отключено.";
            msgInspect.Warning = "Только ручной разбор содержимого через кнопку «Открыть папку пункта».";
            msgInspect.DefaultChecked = false;
            msgInspect.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddWildcardSubdirTargets(msgInspect, Path.Combine(u, "AppData\\Local\\Packages"), "*WhatsApp*", "LocalState");
                AddDirTarget(msgInspect, Path.Combine(u, "AppData\\Roaming\\ViberPC"));
                AddDirTarget(msgInspect, Path.Combine(u, "Documents\\ViberDownloads"));
                AddDirTarget(msgInspect, Path.Combine(u, "Documents\\Zoom"));
            }
            if (!string.IsNullOrEmpty(redirectedDocuments))
            {
                AddDirTarget(msgInspect, Path.Combine(redirectedDocuments, "ViberDownloads"));
                AddDirTarget(msgInspect, Path.Combine(redirectedDocuments, "Zoom"));
            }
            items.Add(msgInspect);

            // Резервные копии iPhone/iPad
            CleanupItem appleItem = new CleanupItem();
            appleItem.Id = "yellow_apple_backup";
            appleItem.Name = "Резервные копии iPhone / iPad (Apple MobileSync — только обзор)";
            appleItem.Category = "Только обзор";
            appleItem.Zone = RiskZone.Yellow;
            appleItem.ActionType = CleanupActionType.InspectOnly;
            appleItem.InspectOnly = true;
            appleItem.Description = "Локальные бэкапы iTunes / Apple Devices (часто 50–400 ГБ). Автоудаление запрещено.";
            appleItem.Warning = "Открыть папку для ручной проверки, удаления устаревших копий или переноса на внешний диск.";
            appleItem.DefaultChecked = false;
            appleItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(appleItem, Path.Combine(u, "AppData\\Roaming\\Apple Computer\\MobileSync\\Backup"));
                AddDirTarget(appleItem, Path.Combine(u, "Apple\\MobileSync\\Backup"));
            }
            items.Add(appleItem);

            // Записи экрана и игр
            CleanupItem recItem = new CleanupItem();
            recItem.Id = "yellow_recordings";
            recItem.Name = "Записи экрана и игр (Captures, NVIDIA ShadowPlay, OBS, Medal — только обзор)";
            recItem.Category = "Только обзор";
            recItem.Zone = RiskZone.Yellow;
            recItem.ActionType = CleanupActionType.InspectOnly;
            recItem.InspectOnly = true;
            recItem.Description = "Частый скрытый пожиратель 50–500 ГБ (автозапись клипов игр). Автоудаление отключено.";
            recItem.Warning = "Открыть папку и проверить видеозаписи вручную перед удалением.";
            recItem.DefaultChecked = false;
            recItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(recItem, Path.Combine(u, "Videos\\Captures"));
                AddDirTarget(recItem, Path.Combine(u, "Videos\\NVIDIA"));
                AddDirTarget(recItem, Path.Combine(u, "Videos\\OBS"));
                AddDirTarget(recItem, Path.Combine(u, "Videos\\Medal"));
            }
            if (!string.IsNullOrEmpty(redirectedVideos))
            {
                AddDirTarget(recItem, Path.Combine(redirectedVideos, "Captures"));
                AddDirTarget(recItem, Path.Combine(redirectedVideos, "NVIDIA"));
                AddDirTarget(recItem, Path.Combine(redirectedVideos, "OBS"));
                AddDirTarget(recItem, Path.Combine(redirectedVideos, "Medal"));
            }
            items.Add(recItem);

            // Виртуальные диски WSL2 / Docker / VM
            CleanupItem vdiskItem = new CleanupItem();
            vdiskItem.Id = "yellow_vdisks";
            vdiskItem.Name = "Виртуальные диски WSL2 / Docker / VM (*.vhdx, *.vmdk, *.vdi — только обзор)";
            vdiskItem.Category = "Только обзор";
            vdiskItem.Zone = RiskZone.Yellow;
            vdiskItem.ActionType = CleanupActionType.InspectOnly;
            vdiskItem.InspectOnly = true;
            vdiskItem.Description = "Показывает крупные виртуальные диски Docker Desktop, WSL2 (ext4.vhdx, включая нестандартные пути Lxss), Hyper-V, VirtualBox и VMware. Автоудаление запрещено.";
            vdiskItem.Warning = "Сжатие WSL2 (Home и Pro): wsl --shutdown, затем diskpart -> select vdisk file=\"<путь>\" -> attach vdisk readonly -> compact vdisk -> detach vdisk (или wsl --manage <Distro> --set-sparse true).";
            vdiskItem.DefaultChecked = false;
            vdiskItem.IsChecked = false;
            AddPatternTarget(vdiskItem, Path.Combine(root, "ProgramData\\DockerDesktop"), "*.vhdx", true);
            AddWslLxssVhdxTargets(vdiskItem, root);
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddPatternTarget(vdiskItem, Path.Combine(u, "AppData\\Local\\Docker"), "*.vhdx", true);
                AddWslVhdxTargets(vdiskItem, Path.Combine(u, "AppData\\Local\\Packages"));
                AddPatternTarget(vdiskItem, Path.Combine(u, "VirtualBox VMs"), "*.vdi", true);
                AddPatternTarget(vdiskItem, Path.Combine(u, "VirtualBox VMs"), "*.vmdk", true);
                AddPatternTarget(vdiskItem, Path.Combine(u, "Documents\\Virtual Machines"), "*.vmdk", true);
            }
            if (!string.IsNullOrEmpty(redirectedDocuments))
            {
                AddPatternTarget(vdiskItem, Path.Combine(redirectedDocuments, "Virtual Machines"), "*.vmdk", true);
            }
            items.Add(vdiskItem);

            // Почтовые базы Outlook (*.ost, *.pst — только обзор)
            CleanupItem outlookItem = new CleanupItem();
            outlookItem.Id = "yellow_outlook_pst";
            outlookItem.Name = "Почтовые базы Microsoft Outlook (*.ost, *.pst — только обзор)";
            outlookItem.Category = "Только обзор";
            outlookItem.Zone = RiskZone.Yellow;
            outlookItem.ActionType = CleanupActionType.InspectOnly;
            outlookItem.InspectOnly = true;
            outlookItem.Description = "Локальные хранилища и архивы почты Outlook (часто 20–100 ГБ). Автоудаление строго запрещено.";
            outlookItem.Warning = "Архивируйте и сжимайте файлы данных (.ost/.pst) только штатно внутри Microsoft Outlook.";
            outlookItem.DefaultChecked = false;
            outlookItem.IsChecked = false;
            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                AddDirTarget(outlookItem, Path.Combine(u, "AppData\\Local\\Microsoft\\Outlook"));
                AddDirTarget(outlookItem, Path.Combine(u, "Documents\\Outlook Files"));
            }
            if (!string.IsNullOrEmpty(redirectedDocuments))
            {
                AddDirTarget(outlookItem, Path.Combine(redirectedDocuments, "Outlook Files"));
            }
            items.Add(outlookItem);

            // Заброшенные артефакты разработки (node_modules / .venv / target >= 100 МБ и старше 30 дней — только обзор)
            CleanupItem devArtifactsItem = new CleanupItem();
            devArtifactsItem.Id = "inspect_dev_artifacts";
            devArtifactsItem.Name = "Заброшенные зависимости проектов (node_modules, .venv, Rust target >= 100 МБ, >30 дн — только обзор)";
            devArtifactsItem.Category = "Только обзор";
            devArtifactsItem.Zone = RiskZone.Yellow;
            devArtifactsItem.ActionType = CleanupActionType.InspectOnly;
            devArtifactsItem.InspectOnly = true;
            devArtifactsItem.Description = "Собирается во время основного сканирования без лишнего обхода диска. Проверяются маркеры проекта (package.json, pyvenv.cfg, Cargo.toml) и дата последнего изменения (>30 дней).";
            devArtifactsItem.Warning = "Откройте папку проекта перед удалением, чтобы убедиться, что окружение легко пересобирается (npm install / pip / cargo).";
            devArtifactsItem.DefaultChecked = false;
            devArtifactsItem.IsChecked = false;
            items.Add(devArtifactsItem);

            // Зависшие загрузки Steam (steamapps\downloading — только обзор)
            CleanupItem steamDlItem = new CleanupItem();
            steamDlItem.Id = "inspect_steam_downloading";
            steamDlItem.Name = "Незавершённые загрузки Steam (steamapps\\downloading — только обзор)";
            steamDlItem.Category = "Только обзор";
            steamDlItem.Zone = RiskZone.Yellow;
            steamDlItem.ActionType = CleanupActionType.InspectOnly;
            steamDlItem.InspectOnly = true;
            steamDlItem.Description = "Показывает временные файлы загрузок и обновлений Steam (часто 10–80 ГБ при прерванных скачиваниях). Автоудаление отключено.";
            steamDlItem.Warning = "Очищайте через Steam (Настройки -> Загрузки -> Очистить кэш загрузок) или вручную, когда Steam закрыт.";
            steamDlItem.DefaultChecked = false;
            steamDlItem.IsChecked = false;
            AddDirTarget(steamDlItem, Path.Combine(root, "Program Files (x86)\\Steam\\steamapps\\downloading"));
            AddDirTarget(steamDlItem, Path.Combine(root, "Steam\\steamapps\\downloading"));
            for (int s = 0; s < steamLibrariesOnDrive.Count; s++)
            {
                AddDirTarget(steamDlItem, Path.Combine(steamLibrariesOnDrive[s], "steamapps\\downloading"));
            }
            items.Add(steamDlItem);

            // Универсальный автопоиск кэшей остальных программ (Electron / CEF / WebView2 / Qt) — строго после всех встроенных категорий для полной дедупликации!
            CleanupItem autoCacheItem = new CleanupItem();
            autoCacheItem.Id = "green_autocache";
            autoCacheItem.Name = "Автопоиск кэшей остальных программ (Electron, WebView2, CEF, Qt)";
            autoCacheItem.Category = "Приложения (автопоиск)";
            autoCacheItem.Zone = RiskZone.Green;
            autoCacheItem.ActionType = CleanupActionType.DeleteDirectoryContents;
            autoCacheItem.Description = "Автоматически находит движковые кэши (GPUCache, Code Cache, DawnCache, ShaderCache, Cache_Data, Crashpad\\reports) у остальных приложений в AppData. Логины (Local Storage, Cookies, IndexedDB) и уже учтённые категории защищены.";
            autoCacheItem.DefaultChecked = true;
            autoCacheItem.IsChecked = true;
            List<CleanupTarget> autoTargets = AutoCacheHunter.Discover(userProfiles, items);
            for (int a = 0; a < autoTargets.Count; a++)
            {
                AddDirTarget(autoCacheItem, autoTargets[a].Path);
            }
            int insertIdx = items.Count;
            for (int k = 0; k < items.Count; k++)
            {
                if (items[k].Zone != RiskZone.Green)
                {
                    insertIdx = k;
                    break;
                }
            }
            items.Insert(insertIdx, autoCacheItem);

            // Внешняя открытая база Winapp2.ini (MoscaDotTo/Winapp2) — только найденные на ПК приложения, DefaultChecked = false
            if (includeWinapp2)
            {
                Winapp2DatabaseInfo winappInfo;
                List<CleanupItem> winappItems = Winapp2Parser.LoadDetectedRules(root, userProfiles, out winappInfo);
                for (int i = 0; i < winappItems.Count; i++)
                {
                    items.Add(winappItems[i]);
                }
            }

            ApplyProfile(items, profile);
            return items;
        }

        public static void ApplyProfile(List<CleanupItem> items, CleanupProfile profile)
        {
            if (items == null)
            {
                return;
            }

            for (int i = 0; i < items.Count; i++)
            {
                CleanupItem item = items[i];
                if (item == null)
                {
                    continue;
                }

                // Жёсткое правило: профиль НИКОГДА не отмечает Жёлтую/Красную зону, InspectOnly или Winapp2.ini
                if (item.Zone != RiskZone.Green || item.InspectOnly || item.Source != CleanupSource.BuiltIn)
                {
                    item.DefaultChecked = false;
                    item.IsChecked = false;
                    continue;
                }

                bool shouldCheck = ShouldCheckForProfile(item.Id, profile);
                item.DefaultChecked = shouldCheck;
                item.IsChecked = shouldCheck;
            }
        }

        public static bool ShouldCheckForProfile(string itemId, CleanupProfile profile)
        {
            if (string.IsNullOrEmpty(itemId))
            {
                return false;
            }

            // Базовый набор профиля «Обычный» (безопасные кэши без инструментов разработки, графики и игр)
            if (string.Equals(itemId, "green_temp", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_browsers", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_gpu", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_wu", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_do", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_dumps", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_winlogs", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_thumbs", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_messengers", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_office", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_media", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_pkg_temp", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(itemId, "green_autocache", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (profile == CleanupProfile.Gaming)
            {
                return string.Equals(itemId, "green_games", StringComparison.OrdinalIgnoreCase);
            }

            if (profile == CleanupProfile.Developer)
            {
                return string.Equals(itemId, "green_dev", StringComparison.OrdinalIgnoreCase);
            }

            if (profile == CleanupProfile.MediaDesign)
            {
                return string.Equals(itemId, "green_adobe", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(itemId, "green_figma", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(itemId, "green_unity_cache", StringComparison.OrdinalIgnoreCase);
            }

            return false;
        }

        private static void AddEnvTempIfOnDrive(CleanupItem item, string driveRoot)
        {
            string[] candidates = new string[]
            {
                Path.GetTempPath(),
                Environment.GetEnvironmentVariable("TEMP"),
                Environment.GetEnvironmentVariable("TMP")
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                string p = candidates[i];
                if (string.IsNullOrEmpty(p)) continue;
                try
                {
                    string full = Path.GetFullPath(p).TrimEnd('\\');
                    if (full.StartsWith(driveRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        AddDirTarget(item, full);
                    }
                }
                catch
                {
                }
            }
        }

        private static string GetRedirectedUserShellFolder(string valueName, string driveRoot)
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", false))
                {
                    if (key == null) return null;
                    string raw = key.GetValue(valueName) as string;
                    if (string.IsNullOrEmpty(raw)) return null;
                    string expanded = Environment.ExpandEnvironmentVariables(raw).Trim().Trim('"');
                    if (string.IsNullOrEmpty(expanded)) return null;
                    string full = Path.GetFullPath(expanded).TrimEnd('\\');
                    if (full.StartsWith(driveRoot, StringComparison.OrdinalIgnoreCase) && NativeWin32.IsDirectorySafe(full))
                    {
                        return full;
                    }
                }
            }
            catch
            {
            }
            return null;
        }

        private static void AddPhotoshopScratchTargets(CleanupItem item, string driveRoot, List<string> userProfiles)
        {
            // Сканируем корень диска и Temp на конкретные файлы "Photoshop Temp*" и добавляем через AddFileTarget,
            // чтобы не передавать сам корень диска в SafeDeleter.
            AddMatchingFilesInDir(item, driveRoot, "Photoshop Temp*");

            string envTemp = Path.GetTempPath();
            if (!string.IsNullOrEmpty(envTemp) && envTemp.StartsWith(driveRoot, StringComparison.OrdinalIgnoreCase))
            {
                AddMatchingFilesInDir(item, envTemp.TrimEnd('\\'), "Photoshop Temp*");
            }
            for (int i = 0; i < userProfiles.Count; i++)
            {
                AddMatchingFilesInDir(item, Path.Combine(userProfiles[i], "AppData\\Local\\Temp"), "Photoshop Temp*");
            }
        }

        private static void AddMatchingFilesInDir(CleanupItem item, string dirPath, string pattern)
        {
            if (string.IsNullOrEmpty(dirPath) || !NativeWin32.IsDirectorySafe(dirPath))
            {
                return;
            }
            if (dirPath.Length > 3 && NativeWin32.IsReparsePointPath(dirPath))
            {
                return;
            }
            int err;
            List<Win32FindEntry> matches = NativeWin32.EnumerateDirectory(dirPath, pattern, out err);
            for (int i = 0; i < matches.Count; i++)
            {
                if (!matches[i].IsDirectory && !matches[i].IsReparsePoint && !matches[i].IsCloudPlaceholder)
                {
                    AddFileTarget(item, Path.Combine(dirPath, matches[i].Name));
                }
            }
        }

        /// <summary>
        /// Извлекает безопасный подпуть кэша AE из параметра "Folder Path" файла Prefs.txt.
        /// В After Effects "Folder Path" указывает на РОДИТЕЛЬСКУЮ папку (по умолчанию %TEMP% или D:\Work),
        /// внутри которой AE создаёт подпапку "Adobe\After Effects". НИКОГДА не возвращает сам родительский путь!
        /// </summary>
        public static string ResolveAfterEffectsDiskCacheSubdir(string folderPathFromPrefs, string targetDriveRoot)
        {
            if (string.IsNullOrEmpty(folderPathFromPrefs) || string.IsNullOrEmpty(targetDriveRoot))
            {
                return null;
            }
            string parent = folderPathFromPrefs.Replace("\\\\", "\\").Trim().TrimEnd('\\');
            if (string.IsNullOrEmpty(parent))
            {
                return null;
            }
            string aeSubdir;
            try
            {
                aeSubdir = Path.GetFullPath(Path.Combine(parent, "Adobe\\After Effects")).TrimEnd('\\');
            }
            catch
            {
                return null;
            }
            if (!aeSubdir.StartsWith(targetDriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            if (!NativeWin32.IsDirectorySafe(aeSubdir) || NativeWin32.HasReparsePointInPath(aeSubdir))
            {
                return null;
            }
            string redReason;
            if (SafeDeleter.IsRedZonePath(aeSubdir, out redReason))
            {
                return null;
            }
            return aeSubdir;
        }

        private static List<string> DiscoverCustomAfterEffectsCachesOnDrive(List<string> osUserProfiles, string targetDriveRoot)
        {
            List<string> found = new List<string>();
            for (int i = 0; i < osUserProfiles.Count; i++)
            {
                string aeRoaming = Path.Combine(osUserProfiles[i], "AppData\\Roaming\\Adobe\\After Effects");
                if (!NativeWin32.IsDirectorySafe(aeRoaming) || NativeWin32.IsReparsePointPath(aeRoaming))
                {
                    continue;
                }
                int err;
                List<Win32FindEntry> verDirs = NativeWin32.EnumerateDirectory(aeRoaming, "*", out err);
                for (int v = 0; v < verDirs.Count; v++)
                {
                    if (!verDirs[v].IsDirectory || verDirs[v].IsReparsePoint) continue;
                    string verPath = Path.Combine(aeRoaming, verDirs[v].Name);
                    List<Win32FindEntry> prefFiles = NativeWin32.EnumerateDirectory(verPath, "*Prefs*.txt", out err);
                    for (int p = 0; p < prefFiles.Count; p++)
                    {
                        if (prefFiles[p].IsDirectory) continue;
                        string pf = Path.Combine(verPath, prefFiles[p].Name);
                        try
                        {
                            string[] lines = File.ReadAllLines(pf);
                            bool inDiskCacheSection = false;
                            for (int l = 0; l < lines.Length; l++)
                            {
                                string line = lines[l].Trim();
                                if (line.StartsWith("[", StringComparison.Ordinal))
                                {
                                    inDiskCacheSection = line.IndexOf("Disk Cache", StringComparison.OrdinalIgnoreCase) >= 0;
                                    continue;
                                }
                                if (inDiskCacheSection && line.IndexOf("\"Folder Path\"", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    Match m = Regex.Match(line, "\"Folder Path\"\\s*=\\s*\"([^\"]+)\"", RegexOptions.IgnoreCase);
                                    if (m.Success)
                                    {
                                        string safeAeSubdir = ResolveAfterEffectsDiskCacheSubdir(m.Groups[1].Value, targetDriveRoot);
                                        if (!string.IsNullOrEmpty(safeAeSubdir))
                                        {
                                            found.Add(safeAeSubdir);
                                        }
                                    }
                                }
                            }
                        }
                        catch
                        {
                        }
                    }
                }
            }
            return found;
        }

        private static List<string> DiscoverSteamLibrariesOnDrive(string targetDriveRoot, string osRoot)
        {
            List<string> libs = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> steamRoots = new List<string>();

            steamRoots.Add(Path.Combine(osRoot, "Program Files (x86)\\Steam"));
            steamRoots.Add(Path.Combine(osRoot, "Steam"));
            steamRoots.Add(Path.Combine(targetDriveRoot, "Steam"));
            steamRoots.Add(Path.Combine(targetDriveRoot, "SteamLibrary"));

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam", false))
                {
                    if (key != null)
                    {
                        string sp = key.GetValue("SteamPath") as string;
                        if (!string.IsNullOrEmpty(sp))
                        {
                            steamRoots.Add(sp.Replace('/', '\\'));
                        }
                    }
                }
            }
            catch
            {
            }

            for (int i = 0; i < steamRoots.Count; i++)
            {
                string vdf = Path.Combine(steamRoots[i], "steamapps\\libraryfolders.vdf");
                if (!File.Exists(vdf)) continue;
                try
                {
                    string text = File.ReadAllText(vdf);
                    MatchCollection mc = Regex.Matches(text, "\"path\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase);
                    for (int m = 0; m < mc.Count; m++)
                    {
                        string rawLib = mc[m].Groups[1].Value.Replace("\\\\", "\\").Trim();
                        if (rawLib.StartsWith(targetDriveRoot, StringComparison.OrdinalIgnoreCase) &&
                            NativeWin32.IsDirectorySafe(rawLib) && seen.Add(rawLib))
                        {
                            libs.Add(rawLib);
                        }
                    }
                }
                catch
                {
                }
            }

            // Fallback SteamLibrary in root of target drive
            string directLib = Path.Combine(targetDriveRoot, "SteamLibrary");
            if (NativeWin32.IsDirectorySafe(directLib) && seen.Add(directLib))
            {
                libs.Add(directLib);
            }

            return libs;
        }

        private static void AddLightroomInspectTargets(CleanupItem item, string lrDir)
        {
            if (!NativeWin32.IsDirectorySafe(lrDir) || NativeWin32.IsReparsePointPath(lrDir))
            {
                return;
            }
            AddWildcardSubdirTargets(item, lrDir, "* Previews.lrdata");
            AddWildcardSubdirTargets(item, lrDir, "* Smart Previews.lrdata");
            AddDirTarget(item, Path.Combine(lrDir, "Backups"));
            AddWildcardSubdirTargets(item, lrDir, "*", "Backups");
        }

        private static void AddWslVhdxTargets(CleanupItem item, string packagesDir)
        {
            if (!NativeWin32.IsDirectorySafe(packagesDir) || NativeWin32.IsReparsePointPath(packagesDir))
            {
                return;
            }
            int err;
            List<Win32FindEntry> pkgs = NativeWin32.EnumerateDirectory(packagesDir, "*", out err);
            for (int i = 0; i < pkgs.Count; i++)
            {
                if (!pkgs[i].IsDirectory || pkgs[i].IsReparsePoint) continue;
                string localState = Path.Combine(packagesDir, pkgs[i].Name + "\\LocalState");
                if (!NativeWin32.IsDirectorySafe(localState) || NativeWin32.IsReparsePointPath(localState)) continue;
                string ext4 = Path.Combine(localState, "ext4.vhdx");
                if (NativeWin32.ExistsSafe(ext4))
                {
                    AddFileTarget(item, ext4);
                }
            }
        }

        private static void AddWslLxssVhdxTargets(CleanupItem item, string targetDriveRoot)
        {
            try
            {
                using (RegistryKey lxss = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Lxss", false))
                {
                    if (lxss == null) return;
                    string[] subNames = lxss.GetSubKeyNames();
                    for (int i = 0; i < subNames.Length; i++)
                    {
                        try
                        {
                            using (RegistryKey distro = lxss.OpenSubKey(subNames[i], false))
                            {
                                if (distro == null) continue;
                                string basePath = distro.GetValue("BasePath") as string;
                                if (string.IsNullOrEmpty(basePath)) continue;
                                string cleaned = FormatHelper.StripLongPath(basePath.Trim().Trim('"'));
                                if (!cleaned.StartsWith(targetDriveRoot, StringComparison.OrdinalIgnoreCase)) continue;
                                string ext4 = Path.Combine(cleaned, "ext4.vhdx");
                                if (NativeWin32.ExistsSafe(ext4))
                                {
                                    AddFileTarget(item, ext4);
                                }
                            }
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
            }
        }

        private static List<string> DiscoverUserProfiles(string driveRoot)
        {
            List<string> profiles = new List<string>();
            string usersDir = Path.Combine(driveRoot, "Users");
            if (!NativeWin32.IsDirectorySafe(usersDir) || NativeWin32.IsReparsePointPath(usersDir))
            {
                return profiles;
            }

            int err;
            List<Win32FindEntry> entries = NativeWin32.EnumerateDirectory(usersDir, "*", out err);
            for (int i = 0; i < entries.Count; i++)
            {
                Win32FindEntry e = entries[i];
                if (!e.IsDirectory || e.IsReparsePoint)
                {
                    continue;
                }
                string n = e.Name;
                if (string.Equals(n, "Public", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n, "Default", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n, "Default User", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(n, "All Users", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                profiles.Add(Path.Combine(usersDir, n));
            }
            return profiles;
        }

        private static void AddBrowserCacheTargets(CleanupItem item, List<string> userProfiles)
        {
            string[] chromiumUserDataRelPaths = new string[]
            {
                "AppData\\Local\\Google\\Chrome\\User Data",
                "AppData\\Local\\Microsoft\\Edge\\User Data",
                "AppData\\Local\\Yandex\\YandexBrowser\\User Data",
                "AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data",
                "AppData\\Local\\Vivaldi\\User Data"
            };

            string[] chromiumCacheSubdirs = new string[]
            {
                "Cache",
                "Code Cache",
                "GPUCache",
                "DawnCache",
                "DawnWebGPUCache",
                "GrShaderCache",
                "ShaderCache",
                "Service Worker\\CacheStorage",
                "Service Worker\\ScriptCache",
                "Media Cache"
            };

            string[] operaLocalPaths = new string[]
            {
                "AppData\\Local\\Opera Software\\Opera Stable",
                "AppData\\Local\\Opera Software\\Opera GX Stable"
            };

            string[] firefoxCacheSubdirs = new string[]
            {
                "cache2",
                "startupCache",
                "jumpListCache",
                "shader-cache"
            };

            for (int uIdx = 0; uIdx < userProfiles.Count; uIdx++)
            {
                string u = userProfiles[uIdx];

                for (int b = 0; b < chromiumUserDataRelPaths.Length; b++)
                {
                    string userDataDir = Path.Combine(u, chromiumUserDataRelPaths[b]);
                    if (!NativeWin32.IsDirectorySafe(userDataDir) || NativeWin32.IsReparsePointPath(userDataDir))
                    {
                        continue;
                    }

                    AddDirTarget(item, Path.Combine(userDataDir, "ShaderCache"));
                    AddDirTarget(item, Path.Combine(userDataDir, "GrShaderCache"));

                    List<string> profileDirs = new List<string>();
                    profileDirs.Add(Path.Combine(userDataDir, "Default"));

                    int err;
                    List<Win32FindEntry> sub = NativeWin32.EnumerateDirectory(userDataDir, "Profile *", out err);
                    for (int s = 0; s < sub.Count; s++)
                    {
                        if (sub[s].IsDirectory && !sub[s].IsReparsePoint)
                        {
                            profileDirs.Add(Path.Combine(userDataDir, sub[s].Name));
                        }
                    }

                    for (int p = 0; p < profileDirs.Count; p++)
                    {
                        string prof = profileDirs[p];
                        if (!NativeWin32.IsDirectorySafe(prof))
                        {
                            continue;
                        }
                        for (int c = 0; c < chromiumCacheSubdirs.Length; c++)
                        {
                            AddDirTarget(item, Path.Combine(prof, chromiumCacheSubdirs[c]));
                        }
                    }
                }

                for (int o = 0; o < operaLocalPaths.Length; o++)
                {
                    string opDir = Path.Combine(u, operaLocalPaths[o]);
                    if (NativeWin32.IsDirectorySafe(opDir))
                    {
                        AddDirTarget(item, Path.Combine(opDir, "Cache"));
                        AddDirTarget(item, Path.Combine(opDir, "System Cache"));
                        AddDirTarget(item, Path.Combine(opDir, "Code Cache"));
                        AddDirTarget(item, Path.Combine(opDir, "GPUCache"));
                    }
                }

                // Firefox / Waterfox / LibreWolf / Floorp (СТРОГО AppData\Local, НИКОГДА AppData\Roaming!)
                string[] geckoLocalProfiles = new string[]
                {
                    "AppData\\Local\\Mozilla\\Firefox\\Profiles",
                    "AppData\\Local\\Waterfox\\Profiles",
                    "AppData\\Local\\LibreWolf\\Profiles",
                    "AppData\\Local\\Floorp\\Profiles"
                };
                for (int g = 0; g < geckoLocalProfiles.Length; g++)
                {
                    string ffProfiles = Path.Combine(u, geckoLocalProfiles[g]);
                    if (NativeWin32.IsDirectorySafe(ffProfiles) && !NativeWin32.IsReparsePointPath(ffProfiles))
                    {
                        int err;
                        List<Win32FindEntry> profs = NativeWin32.EnumerateDirectory(ffProfiles, "*", out err);
                        for (int p = 0; p < profs.Count; p++)
                        {
                            if (!profs[p].IsDirectory || profs[p].IsReparsePoint)
                            {
                                continue;
                            }
                            string pfDir = Path.Combine(ffProfiles, profs[p].Name);
                            for (int c = 0; c < firefoxCacheSubdirs.Length; c++)
                            {
                                AddDirTarget(item, Path.Combine(pfDir, firefoxCacheSubdirs[c]));
                            }
                        }
                    }
                }

                // Arc Browser (MSIX)
                AddWildcardSubdirTargets(item, Path.Combine(u, "AppData\\Local\\Packages"), "TheBrowserCompany.Arc_*", "LocalCache\\Local\\Arc\\User Data\\Default\\Cache");
                AddWildcardSubdirTargets(item, Path.Combine(u, "AppData\\Local\\Packages"), "TheBrowserCompany.Arc_*", "LocalCache\\Local\\Arc\\User Data\\Default\\Code Cache");
                AddWildcardSubdirTargets(item, Path.Combine(u, "AppData\\Local\\Packages"), "TheBrowserCompany.Arc_*", "LocalCache\\Local\\Arc\\User Data\\Default\\GPUCache");
            }
        }

        private static void AddTelegramCacheTargets(CleanupItem item, string driveRoot, List<string> userProfiles)
        {
            string[] clientNames = new string[]
            {
                "Telegram Desktop",
                "AyuGram Desktop",
                "Kotatogram Desktop",
                "64Gram Desktop"
            };

            // Portable installations in drive root
            AddTelegramTdataSafeSubpaths(item, Path.Combine(driveRoot, "Telegram\\tdata"));
            AddTelegramTdataSafeSubpaths(item, Path.Combine(driveRoot, "Telegram Desktop\\tdata"));
            AddTelegramTdataSafeSubpaths(item, Path.Combine(driveRoot, "AyuGram\\tdata"));

            for (int i = 0; i < userProfiles.Count; i++)
            {
                string u = userProfiles[i];
                for (int c = 0; c < clientNames.Length; c++)
                {
                    AddTelegramTdataSafeSubpaths(item, Path.Combine(u, "AppData\\Roaming\\" + clientNames[c] + "\\tdata"));
                }

                // UWP Store version
                string pkgs = Path.Combine(u, "AppData\\Local\\Packages");
                if (NativeWin32.IsDirectorySafe(pkgs) && !NativeWin32.IsReparsePointPath(pkgs))
                {
                    int err;
                    List<Win32FindEntry> tgPkgs = NativeWin32.EnumerateDirectory(pkgs, "TelegramMessengerLLP.*", out err);
                    for (int p = 0; p < tgPkgs.Count; p++)
                    {
                        if (tgPkgs[p].IsDirectory && !tgPkgs[p].IsReparsePoint)
                        {
                            string uwpTdata = Path.Combine(pkgs, tgPkgs[p].Name + "\\LocalCache\\Roaming\\Telegram Desktop UWP\\tdata");
                            AddTelegramTdataSafeSubpaths(item, uwpTdata);
                        }
                    }
                }
            }
        }

        private static void AddTelegramTdataSafeSubpaths(CleanupItem item, string tdataDir)
        {
            if (!NativeWin32.IsDirectorySafe(tdataDir) || NativeWin32.IsReparsePointPath(tdataDir))
            {
                return;
            }
            // STRICTLY cache subdirs — NEVER tdata root! Поддержка мультиаккаунтов user_data, user_data#2, user_data#3...
            AddDirTarget(item, Path.Combine(tdataDir, "user_data\\cache"));
            AddDirTarget(item, Path.Combine(tdataDir, "user_data\\media_cache"));
            AddWildcardSubdirTargets(item, tdataDir, "user_data#*", "cache");
            AddWildcardSubdirTargets(item, tdataDir, "user_data#*", "media_cache");
            AddDirTarget(item, Path.Combine(tdataDir, "emoji"));
            AddWildcardSubdirTargets(item, tdataDir, "temp*");
        }

        private static void AddDirTarget(CleanupItem item, string path, bool deleteRootFolder = false)
        {
            if (string.IsNullOrEmpty(path))
            {
                return;
            }
            string norm;
            try
            {
                norm = Path.GetFullPath(path).TrimEnd('\\');
            }
            catch
            {
                norm = path.TrimEnd('\\');
            }

            for (int i = 0; i < item.Targets.Count; i++)
            {
                CleanupTarget existing = item.Targets[i];
                if (!existing.IsFile && existing.SearchPattern == "*" &&
                    string.Equals(existing.Path.TrimEnd('\\'), norm, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            CleanupTarget t = new CleanupTarget();
            t.Path = norm;
            t.SearchPattern = "*";
            t.Recursive = true;
            t.IsFile = false;
            t.DeleteRootFolder = deleteRootFolder;
            item.Targets.Add(t);
            item.AllowedRoots.Add(norm);
        }

        private static void AddFileTarget(CleanupItem item, string filePath)
        {
            if (string.IsNullOrEmpty(filePath))
            {
                return;
            }
            string norm;
            try
            {
                norm = Path.GetFullPath(filePath);
            }
            catch
            {
                norm = filePath;
            }
            for (int i = 0; i < item.Targets.Count; i++)
            {
                if (item.Targets[i].IsFile && string.Equals(item.Targets[i].Path, norm, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
            CleanupTarget t = new CleanupTarget();
            t.Path = norm;
            t.IsFile = true;
            t.Recursive = false;
            item.Targets.Add(t);
            item.AllowedRoots.Add(norm);
        }

        private static void AddPatternTarget(CleanupItem item, string dirPath, string pattern, bool recursive)
        {
            if (string.IsNullOrEmpty(dirPath))
            {
                return;
            }
            string norm;
            try
            {
                norm = Path.GetFullPath(dirPath).TrimEnd('\\');
            }
            catch
            {
                norm = dirPath.TrimEnd('\\');
            }
            CleanupTarget t = new CleanupTarget();
            t.Path = norm;
            t.SearchPattern = pattern;
            t.Recursive = recursive;
            t.IsFile = false;
            item.Targets.Add(t);
            item.AllowedRoots.Add(norm);
        }

        private static void AddWildcardSubdirTargets(CleanupItem item, string parentDir, string pattern, string nestedSubpath = null)
        {
            if (!NativeWin32.IsDirectorySafe(parentDir))
            {
                return;
            }
            if (parentDir.Length > 3 && NativeWin32.IsReparsePointPath(parentDir))
            {
                return;
            }
            int err;
            List<Win32FindEntry> matches = NativeWin32.EnumerateDirectory(parentDir, pattern, out err);
            for (int i = 0; i < matches.Count; i++)
            {
                if (matches[i].IsDirectory && !matches[i].IsReparsePoint)
                {
                    string target = Path.Combine(parentDir, matches[i].Name);
                    if (!string.IsNullOrEmpty(nestedSubpath))
                    {
                        target = Path.Combine(target, nestedSubpath);
                    }
                    AddDirTarget(item, target);
                }
            }
        }
    }
}
