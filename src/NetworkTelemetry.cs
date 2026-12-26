using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace DiskTriage
{
    public static class NetworkTelemetry
    {
        private const int AF_INET = 2;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const uint ERROR_INSUFFICIENT_BUFFER = 122;

        private const uint MIB_TCP_STATE_SYN_SENT = 3;
        private const uint MIB_TCP_STATE_ESTAB = 5;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_TCPROW_OWNER_PID
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
            public uint dwOwningPid;
        }

        private class ProcessNetMeta
        {
            public string ProcessName;
            public string ExecutablePath;
            public bool IsSigned;
            public bool IsSuspiciousLocation;
        }

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(
            IntPtr pTcpTable,
            ref int pdwSize,
            [MarshalAs(UnmanagedType.Bool)] bool bOrder,
            int ulAf,
            int tableClass,
            uint reserved);

        public static bool IsPrivateOrLoopbackIp(string ip)
        {
            if (string.IsNullOrEmpty(ip))
            {
                return true;
            }

            IPAddress addr;
            if (!IPAddress.TryParse(ip.Trim(), out addr))
            {
                return true;
            }

            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                return IsPrivateOrLoopbackIpv4Bytes(addr.GetAddressBytes());
            }

            if (addr.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (IPAddress.IsLoopback(addr) || addr.Equals(IPAddress.IPv6Any) || addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal)
                {
                    return true;
                }
                if (addr.IsIPv4MappedToIPv6)
                {
                    return IsPrivateOrLoopbackIpv4Bytes(addr.MapToIPv4().GetAddressBytes());
                }
                byte[] b6 = addr.GetAddressBytes();
                if (b6.Length == 16 && (b6[0] & 0xFE) == 0xFC) // fc00::/7 unique local
                {
                    return true;
                }
                return false;
            }

            return true;
        }

        private static bool IsPrivateOrLoopbackIpv4Bytes(byte[] b)
        {
            if (b == null || b.Length != 4)
            {
                return true;
            }

            byte b0 = b[0];
            byte b1 = b[1];

            if (b0 == 0) return true;                            // 0.0.0.0/8
            if (b0 == 127) return true;                          // 127.0.0.0/8 loopback
            if (b0 == 10) return true;                           // 10.0.0.0/8 RFC1918
            if (b0 == 192 && b1 == 168) return true;             // 192.168.0.0/16 RFC1918
            if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;  // 172.16.0.0/12 RFC1918
            if (b0 == 169 && b1 == 254) return true;             // 169.254.0.0/16 link-local
            if (b0 >= 224) return true;                          // multicast & reserved/broadcast

            return false;
        }

        public static List<NetworkConnectionEntry> GetSuspiciousExternalConnections()
        {
            List<NetworkConnectionEntry> result = new List<NetworkConnectionEntry>();
            IntPtr buffer = IntPtr.Zero;

            try
            {
                int buffSize = 0;
                uint ret = GetExtendedTcpTable(IntPtr.Zero, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                if (buffSize <= 0)
                {
                    return result;
                }

                buffer = Marshal.AllocHGlobal(buffSize);
                ret = GetExtendedTcpTable(buffer, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                if (ret == ERROR_INSUFFICIENT_BUFFER && buffSize > 0)
                {
                    Marshal.FreeHGlobal(buffer);
                    buffer = IntPtr.Zero;
                    buffer = Marshal.AllocHGlobal(buffSize);
                    ret = GetExtendedTcpTable(buffer, ref buffSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
                }

                if (ret != 0 || buffSize < 4)
                {
                    return result;
                }

                int rowCount = Marshal.ReadInt32(buffer);
                if (rowCount <= 0)
                {
                    return result;
                }

                int rowSize = Marshal.SizeOf(typeof(MIB_TCPROW_OWNER_PID));
                int maxRows = (buffSize - 4) / rowSize;
                if (rowCount > maxRows)
                {
                    rowCount = maxRows;
                }
                long baseAddr = buffer.ToInt64() + 4;

                Dictionary<int, ProcessNetMeta> pidCache = new Dictionary<int, ProcessNetMeta>();
                HashSet<string> dedupe = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < rowCount; i++)
                {
                    IntPtr rowPtr = new IntPtr(baseAddr + ((long)i * rowSize));
                    MIB_TCPROW_OWNER_PID row = (MIB_TCPROW_OWNER_PID)Marshal.PtrToStructure(rowPtr, typeof(MIB_TCPROW_OWNER_PID));

                    if (row.dwState != MIB_TCP_STATE_ESTAB && row.dwState != MIB_TCP_STATE_SYN_SENT)
                    {
                        continue;
                    }

                    int pid = unchecked((int)row.dwOwningPid);
                    if (pid <= 4)
                    {
                        continue;
                    }

                    string remoteIp = new IPAddress((long)row.dwRemoteAddr).ToString();
                    int remotePort = DecodePort(row.dwRemotePort);
                    if (remotePort <= 0 || IsPrivateOrLoopbackIp(remoteIp))
                    {
                        continue;
                    }

                    ProcessNetMeta meta;
                    if (!pidCache.TryGetValue(pid, out meta))
                    {
                        meta = InspectProcessForNetwork(pid);
                        pidCache[pid] = meta;
                    }

                    if (meta == null || meta.IsSigned || !meta.IsSuspiciousLocation)
                    {
                        continue;
                    }

                    string stateText = row.dwState == MIB_TCP_STATE_ESTAB ? "ESTABLISHED" : "SYN_SENT";
                    string dedupeKey = pid + "|" + remoteIp + ":" + remotePort + "|" + stateText;
                    if (!dedupe.Add(dedupeKey))
                    {
                        continue;
                    }

                    string localIp = new IPAddress((long)row.dwLocalAddr).ToString();
                    int localPort = DecodePort(row.dwLocalPort);

                    NetworkConnectionEntry entry = new NetworkConnectionEntry();
                    entry.Pid = pid;
                    entry.ProcessName = meta.ProcessName;
                    entry.ExecutablePath = meta.ExecutablePath;
                    entry.LocalEndpoint = localIp + ":" + localPort;
                    entry.RemoteAddress = remoteIp;
                    entry.RemotePort = remotePort;
                    entry.State = stateText;
                    entry.IsSigned = meta.IsSigned;
                    entry.IsSuspiciousLocation = meta.IsSuspiciousLocation;
                    result.Add(entry);
                }
            }
            catch
            {
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }

            return result;
        }

        private static ProcessNetMeta InspectProcessForNetwork(int pid)
        {
            ProcessNetMeta meta = new ProcessNetMeta();
            meta.ProcessName = "";
            meta.ExecutablePath = "";
            meta.IsSigned = false;
            meta.IsSuspiciousLocation = false;

            string exePath = ProcessFreezer.QueryProcessImagePath(pid);
            string procName = "";
            try
            {
                using (Process p = Process.GetProcessById(pid))
                {
                    procName = p.ProcessName ?? "";
                }
            }
            catch
            {
                if (!string.IsNullOrEmpty(exePath))
                {
                    try { procName = Path.GetFileNameWithoutExtension(exePath) ?? ""; } catch { }
                }
            }

            meta.ProcessName = procName;
            meta.ExecutablePath = exePath ?? "";

            if (string.IsNullOrEmpty(meta.ExecutablePath))
            {
                return meta;
            }

            meta.IsSuspiciousLocation = ProcessFreezer.IsSuspiciousLocation(meta.ExecutablePath);
            if (!meta.IsSuspiciousLocation)
            {
                return meta;
            }

            string publisher;
            meta.IsSigned = NativeWin32.HasValidAuthenticodeSignature(meta.ExecutablePath, out publisher);
            return meta;
        }

        private static int DecodePort(uint rawPort)
        {
            return (int)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));
        }
    }
}
