using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using WinSecAnalyzer.Helpers;
using WinSecAnalyzer.Models;

namespace WinSecAnalyzer.Services;

[SupportedOSPlatform("windows")]
public class NetworkService
{
    private delegate uint TableFetcher(IntPtr buffer, ref int size);

    public List<NetworkConnectionInfo> GetTcpConnections()
    {
        return GetConnectionsV4<NativeMethods.MIB_TCPROW_OWNER_PID>(
            FetchTcpTable, "TCP",
            row =>
            {
                var ip = new IPAddress((long)row.remoteAddr);
                return !IPAddress.IsLoopback(ip) && !IsPrivate(ip);
            });
    }

    public List<NetworkConnectionInfo> GetUdpEndpoints()
    {
        return GetConnectionsV4<NativeMethods.MIB_UDPROW_OWNER_PID>(
            FetchUdpTable, "UDP", _ => false);
    }

    private static uint FetchTcpTable(IntPtr buf, ref int size) =>
        NativeMethods.GetExtendedTcpTable(buf, ref size, true, NativeMethods.AF_INET,
            NativeMethods.TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL);

    private static uint FetchUdpTable(IntPtr buf, ref int size) =>
        NativeMethods.GetExtendedUdpTable(buf, ref size, true, NativeMethods.AF_INET,
            NativeMethods.UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID);

    private List<NetworkConnectionInfo> GetConnectionsV4<T>(
        TableFetcher fetch,
        string protocol,
        Func<T, bool> isSuspicious) where T : struct
    {
        var result = new List<NetworkConnectionInfo>();

        int bufferSize = 0;
        uint ret = fetch(IntPtr.Zero, ref bufferSize);
        if (ret != NativeMethods.ERROR_INSUFFICIENT_BUFFER) return result;

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            ret = fetch(buffer, ref bufferSize);
            if (ret != 0) return result;

            int rowCount = Marshal.ReadInt32(buffer);
            int rowSize = Marshal.SizeOf<T>();
            IntPtr rowPtr = IntPtr.Add(buffer, 4);

            for (int i = 0; i < rowCount; i++)
            {
                var row = Marshal.PtrToStructure<T>(rowPtr)!;
                var info = MapToConnectionInfo(row, protocol);
                info.IsSuspicious = isSuspicious(row);
                result.Add(info);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        // Fill process names
        try
        {
            var processes = System.Diagnostics.Process.GetProcesses()
                .ToDictionary(p => p.Id, p => p.ProcessName);
            foreach (var conn in result)
            {
                if (processes.TryGetValue((int)conn.Pid, out var name))
                    conn.ProcessName = name;
            }
        }
        catch { }

        return result;
    }

    private NetworkConnectionInfo MapToConnectionInfo<T>(T row, string protocol)
    {
        var info = new NetworkConnectionInfo { Protocol = protocol };

        if (row is NativeMethods.MIB_TCPROW_OWNER_PID tcp)
        {
            info.LocalAddress = NativeMethods.UIntToIpString(tcp.localAddr);
            info.LocalPort = NativeMethods.Ntohs(tcp.localPort);
            info.RemoteAddress = NativeMethods.UIntToIpString(tcp.remoteAddr);
            info.RemotePort = NativeMethods.Ntohs(tcp.remotePort);
            info.State = ((NativeMethods.MIB_TCP_STATE)tcp.state).ToString();
            info.Pid = tcp.owningPid;
        }
        else if (row is NativeMethods.MIB_UDPROW_OWNER_PID udp)
        {
            info.LocalAddress = NativeMethods.UIntToIpString(udp.localAddr);
            info.LocalPort = NativeMethods.Ntohs(udp.localPort);
            info.RemoteAddress = "*";
            info.RemotePort = 0;
            info.State = "LISTENING";
            info.Pid = udp.owningPid;
        }

        return info;
    }

    private static bool IsPrivate(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (bytes.Length != 4) return true;
        // 10.0.0.0/8
        if (bytes[0] == 10) return true;
        // 172.16.0.0/12
        if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;
        // 192.168.0.0/16
        if (bytes[0] == 192 && bytes[1] == 168) return true;
        // 127.0.0.0/8
        if (bytes[0] == 127) return true;
        return false;
    }
}
