using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace DiskTriage
{
    public enum CleanupProfile
    {
        Normal = 0,
        Gaming = 1,
        Developer = 2,
        MediaDesign = 3
    }

    public class AppSettings
    {
        public CleanupProfile CleanupProfile { get; set; }
        public int TempMinAgeHours { get; set; }

        public AppSettings()
        {
            CleanupProfile = CleanupProfile.Normal;
            TempMinAgeHours = 24;
        }

        public static AppSettings Load()
        {
            return Load(FormatHelper.GetSettingsPath());
        }

        public static AppSettings Load(string path)
        {
            AppSettings settings = new AppSettings();
            if (string.IsNullOrEmpty(path))
            {
                return settings;
            }

            try
            {
                if (!File.Exists(path))
                {
                    return settings;
                }

                string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    string raw = lines[i];
                    if (string.IsNullOrEmpty(raw)) continue;
                    string line = raw.Trim();
                    if (line.Length == 0 || line[0] == '#' || line[0] == ';') continue;

                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;

                    string key = line.Substring(0, eq).Trim();
                    string val = line.Substring(eq + 1).Trim();

                    if (string.Equals(key, "CleanupProfile", StringComparison.OrdinalIgnoreCase))
                    {
                        CleanupProfile parsedProfile;
                        if (TryParseCleanupProfile(val, out parsedProfile))
                        {
                            settings.CleanupProfile = parsedProfile;
                        }
                    }
                    else if (string.Equals(key, "TempMinAgeHours", StringComparison.OrdinalIgnoreCase))
                    {
                        int hours;
                        if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out hours) &&
                            IsSupportedTempHours(hours))
                        {
                            settings.TempMinAgeHours = hours;
                        }
                    }
                }
            }
            catch
            {
            }

            return settings;
        }

        public bool Save()
        {
            return Save(FormatHelper.GetSettingsPath());
        }

        public bool Save(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

            try
            {
                string dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("# DiskTriage settings");
                sb.AppendLine("CleanupProfile=" + CleanupProfile.ToString());
                sb.AppendLine("TempMinAgeHours=" + NormalizeTempHours(TempMinAgeHours).ToString(CultureInfo.InvariantCulture));

                File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool TryParseCleanupProfile(string text, out CleanupProfile profile)
        {
            profile = CleanupProfile.Normal;
            if (string.IsNullOrEmpty(text))
            {
                return false;
            }

            string t = text.Trim();
            if (string.Equals(t, "Normal", StringComparison.OrdinalIgnoreCase))
            {
                profile = CleanupProfile.Normal;
                return true;
            }
            if (string.Equals(t, "Gaming", StringComparison.OrdinalIgnoreCase))
            {
                profile = CleanupProfile.Gaming;
                return true;
            }
            if (string.Equals(t, "Developer", StringComparison.OrdinalIgnoreCase))
            {
                profile = CleanupProfile.Developer;
                return true;
            }
            if (string.Equals(t, "MediaDesign", StringComparison.OrdinalIgnoreCase))
            {
                profile = CleanupProfile.MediaDesign;
                return true;
            }
            return false;
        }

        public static string GetProfileDisplayName(CleanupProfile profile)
        {
            switch (profile)
            {
                case CleanupProfile.Gaming:
                    return "Игровой";
                case CleanupProfile.Developer:
                    return "Разработчик";
                case CleanupProfile.MediaDesign:
                    return "Монтаж и графика";
                default:
                    return "Обычный";
            }
        }

        public static int ProfileToComboIndex(CleanupProfile profile)
        {
            switch (profile)
            {
                case CleanupProfile.Gaming:
                    return 1;
                case CleanupProfile.Developer:
                    return 2;
                case CleanupProfile.MediaDesign:
                    return 3;
                default:
                    return 0;
            }
        }

        public static CleanupProfile ProfileFromComboIndex(int index)
        {
            switch (index)
            {
                case 1:
                    return CleanupProfile.Gaming;
                case 2:
                    return CleanupProfile.Developer;
                case 3:
                    return CleanupProfile.MediaDesign;
                default:
                    return CleanupProfile.Normal;
            }
        }

        public static bool IsSupportedTempHours(int hours)
        {
            return hours == 12 || hours == 24 || hours == 48 || hours == 168;
        }

        public static int NormalizeTempHours(int hours)
        {
            return IsSupportedTempHours(hours) ? hours : 24;
        }
    }
}
