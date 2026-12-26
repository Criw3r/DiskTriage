using System;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DiskTriage
{
    public static class FileReputation
    {
        private const int BufferSize = 65536;
        private const long MaxEntropySampleBytes = 8L * 1024L * 1024L;
        private const double PackedEntropyThreshold = 7.2;

        private const string VirusTotalFileUrlPrefix = "https://www.virustotal.com/gui/file/";

        public static bool IsValidVirusTotalUrl(string url)
        {
            if (string.IsNullOrEmpty(url))
            {
                return false;
            }
            if (!url.StartsWith(VirusTotalFileUrlPrefix, StringComparison.Ordinal))
            {
                return false;
            }
            string hash = url.Substring(VirusTotalFileUrlPrefix.Length);
            if (hash.Length != 64)
            {
                return false;
            }
            for (int i = 0; i < hash.Length; i++)
            {
                char ch = hash[i];
                bool isHex = (ch >= '0' && ch <= '9') ||
                             (ch >= 'a' && ch <= 'f') ||
                             (ch >= 'A' && ch <= 'F');
                if (!isHex)
                {
                    return false;
                }
            }
            return true;
        }

        public static FileReputationInfo InspectFile(string filePath)
        {
            FileReputationInfo info = new FileReputationInfo();
            if (string.IsNullOrEmpty(filePath))
            {
                return info;
            }

            string cleanPath;
            try
            {
                cleanPath = Path.GetFullPath(FormatHelper.StripLongPath(filePath.Trim()));
            }
            catch
            {
                info.FilePath = filePath;
                return info;
            }

            info.FilePath = cleanPath;
            if (!File.Exists(cleanPath))
            {
                return info;
            }

            bool isPeHeader = false;
            long[] histogram = new long[256];
            long sampledBytes = 0;

            try
            {
                using (SHA256 sha = SHA256.Create())
                using (FileStream fs = new FileStream(cleanPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    long fileLength = fs.Length;
                    info.SizeBytes = fileLength;

                    // Для файлов > 8 МБ сэмплируем равномерно по всему файлу, сохраняя потоковый SHA-256
                    long sampleStride = 1;
                    if (fileLength > MaxEntropySampleBytes)
                    {
                        sampleStride = (fileLength + MaxEntropySampleBytes - 1) / MaxEntropySampleBytes;
                        if (sampleStride < 1)
                        {
                            sampleStride = 1;
                        }
                    }

                    byte[] buf = new byte[BufferSize];
                    long blockIndex = 0;
                    int read;
                    while ((read = fs.Read(buf, 0, buf.Length)) > 0)
                    {
                        if (blockIndex == 0 && read >= 2 && buf[0] == (byte)'M' && buf[1] == (byte)'Z')
                        {
                            isPeHeader = true;
                        }

                        sha.TransformBlock(buf, 0, read, null, 0);

                        if (sampledBytes < MaxEntropySampleBytes && (sampleStride == 1 || (blockIndex % sampleStride) == 0))
                        {
                            int toCount = read;
                            long remaining = MaxEntropySampleBytes - sampledBytes;
                            if (toCount > remaining)
                            {
                                toCount = (int)remaining;
                            }
                            for (int i = 0; i < toCount; i++)
                            {
                                histogram[buf[i]]++;
                            }
                            sampledBytes += toCount;
                        }

                        blockIndex++;
                    }

                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    info.Sha256 = BytesToHex(sha.Hash);
                }

                info.Entropy = ComputeEntropyFromHistogram(histogram, sampledBytes);
                info.LooksPacked = isPeHeader && info.Entropy >= PackedEntropyThreshold;

                if (!string.IsNullOrEmpty(info.Sha256))
                {
                    string candidateUrl = VirusTotalFileUrlPrefix + info.Sha256;
                    if (IsValidVirusTotalUrl(candidateUrl))
                    {
                        info.VirusTotalUrl = candidateUrl;
                    }
                }
            }
            catch
            {
            }

            try
            {
                string signer;
                info.HasValidSignature = NativeWin32.HasValidAuthenticodeSignature(cleanPath, out signer);
                info.SignerName = signer ?? "";
            }
            catch
            {
                info.HasValidSignature = false;
                info.SignerName = "";
            }

            return info;
        }

        public static double CalculateShannonEntropy(byte[] data, int length)
        {
            if (data == null || length <= 0)
            {
                return 0.0;
            }

            int actualLength = Math.Min(length, data.Length);
            if (actualLength <= 0)
            {
                return 0.0;
            }

            long[] histogram = new long[256];
            for (int i = 0; i < actualLength; i++)
            {
                histogram[data[i]]++;
            }

            return ComputeEntropyFromHistogram(histogram, actualLength);
        }

        private static double ComputeEntropyFromHistogram(long[] histogram, long totalCount)
        {
            if (histogram == null || totalCount <= 0)
            {
                return 0.0;
            }

            double entropy = 0.0;
            double total = (double)totalCount;
            for (int i = 0; i < histogram.Length; i++)
            {
                long count = histogram[i];
                if (count > 0)
                {
                    double p = (double)count / total;
                    entropy -= p * Math.Log(p, 2.0);
                }
            }

            if (entropy < 0.0)
            {
                entropy = 0.0;
            }
            return entropy;
        }

        private static string BytesToHex(byte[] data)
        {
            if (data == null)
            {
                return "";
            }
            StringBuilder sb = new StringBuilder(data.Length * 2);
            for (int i = 0; i < data.Length; i++)
            {
                sb.Append(data[i].ToString("x2", CultureInfo.InvariantCulture));
            }
            return sb.ToString();
        }
    }
}
