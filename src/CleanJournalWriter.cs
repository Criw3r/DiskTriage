using System;
using System.Globalization;
using System.IO;
using System.Text;

namespace DiskTriage
{
    public sealed class CleanJournalWriter : IDisposable
    {
        private StreamWriter _writer;
        private bool _disposed;

        public string FilePath { get; private set; }
        public int EntryCount { get; private set; }
        public bool IsActive { get; private set; }

        public CleanJournalWriter(string explicitPath)
        {
            string targetPath = explicitPath;
            if (string.IsNullOrEmpty(targetPath))
            {
                string fileName = "clean-" + DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + ".csv";
                targetPath = Path.Combine(FormatHelper.GetLogsDirectory(), fileName);
            }

            FilePath = targetPath;
            EntryCount = 0;
            IsActive = false;

            try
            {
                string dir = Path.GetDirectoryName(targetPath);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                // UTF-8 с BOM для корректного открытия кириллицы в Microsoft Excel
                FileStream fs = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.Read);
                _writer = new StreamWriter(fs, new UTF8Encoding(true));
                _writer.WriteLine("Время,Категория,Путь,Размер (байт),Результат");
                _writer.Flush();
                IsActive = true;
            }
            catch
            {
                CloseWriterSafe();
                IsActive = false;
            }
        }

        public void WriteEntry(string category, string path, long sizeBytes, string result)
        {
            if (!IsActive || _writer == null || _disposed)
            {
                return;
            }

            try
            {
                string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
                string line = string.Format(
                    CultureInfo.InvariantCulture,
                    "{0},{1},{2},{3},{4}",
                    EscapeCsv(timestamp),
                    EscapeCsv(category ?? ""),
                    EscapeCsv(path ?? ""),
                    sizeBytes.ToString(CultureInfo.InvariantCulture),
                    EscapeCsv(result ?? ""));

                _writer.WriteLine(line);
                EntryCount++;
            }
            catch
            {
            }
        }

        public static string EscapeCsv(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "";
            }

            bool mustQuote = value.IndexOf(',') >= 0 ||
                             value.IndexOf('"') >= 0 ||
                             value.IndexOf('\r') >= 0 ||
                             value.IndexOf('\n') >= 0;

            if (!mustQuote)
            {
                return value;
            }

            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            CloseWriterSafe();
        }

        private void CloseWriterSafe()
        {
            if (_writer != null)
            {
                try
                {
                    _writer.Flush();
                }
                catch
                {
                }
                try
                {
                    _writer.Dispose();
                }
                catch
                {
                }
                _writer = null;
            }
        }
    }
}
