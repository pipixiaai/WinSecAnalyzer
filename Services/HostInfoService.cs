using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using WinSecAnalyzer.Helpers;
using WinSecAnalyzer.Models;

namespace WinSecAnalyzer.Services;

[SupportedOSPlatform("windows")]
public class HostInfoService
{
    /// <summary>Enumerate local user accounts via NetUserEnum.</summary>
    public List<UserAccountInfo> GetUsers()
    {
        var result = new List<UserAccountInfo>();
        int ret = NativeMethods.NetUserEnum(null, 3, NativeMethods.FILTER_NORMAL_ACCOUNT,
            out var buf, -1, out var read, out var total, out _);
        if (ret != 0) return result;

        try
        {
            int size = Marshal.SizeOf<NativeMethods.USER_INFO_3>();
            var ptr = buf;
            for (int i = 0; i < read; i++)
            {
                var u = Marshal.PtrToStructure<NativeMethods.USER_INFO_3>(ptr);
                var info = new UserAccountInfo
                {
                    Username = u.usri3_name ?? "",
                    FullName = u.usri3_full_name ?? "",
                    LastLogon = DateTime.FromFileTimeUtc(u.usri3_last_logon).ToLocalTime(),
                    Enabled = (u.usri3_flags & NativeMethods.UF_ACCOUNTDISABLE) == 0,
                    IsHidden = (u.usri3_name ?? "").EndsWith("$"),
                    Flags = FormatFlags(u.usri3_flags)
                };
                result.Add(info);
                ptr = IntPtr.Add(ptr, size);
            }
        }
        finally
        {
            NativeMethods.NetApiBufferFree(buf);
        }
        return result;
    }

    /// <summary>Enumerate scheduled tasks via schtasks.exe output parsing.</summary>
    public List<ScheduledTaskInfo> GetScheduledTasks()
    {
        var result = new List<ScheduledTaskInfo>();
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = "/query /FO CSV /V",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.GetEncoding(936) // GBK fallback
            };

            using var process = System.Diagnostics.Process.Start(psi);
            if (process == null) return result;

            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();

            // Parse CSV output — schtasks CSV uses quoted values
            var lines = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length < 2) return result;

            // Parse header to find column indices
            var header = ParseCsvLine(lines[0]);
            int idxName = -1, idxPath = -1, idxState = -1, idxLastRun = -1, idxNextRun = -1, idxAuthor = -1;
            for (int i = 0; i < header.Count; i++)
            {
                var h = header[i].Trim('"');
                if (h.Contains("TaskName")) idxName = i;
                else if (h == "Path") idxPath = i;
                else if (h == "Status") idxState = i;
                else if (h == "Last Run Time") idxLastRun = i;
                else if (h == "Next Run Time") idxNextRun = i;
                else if (h == "Author") idxAuthor = i;
            }

            for (int i = 1; i < lines.Length; i++)
            {
                var cols = ParseCsvLine(lines[i]);
                var info = new ScheduledTaskInfo
                {
                    Name = GetColumn(cols, idxName),
                    Path = GetColumn(cols, idxPath),
                    State = GetColumn(cols, idxState),
                    LastRunTime = GetColumn(cols, idxLastRun),
                    NextRunTime = GetColumn(cols, idxNextRun),
                    Author = GetColumn(cols, idxAuthor)
                };
                if (!string.IsNullOrEmpty(info.Name) && info.Name != "TaskName")
                    result.Add(info);
            }
        }
        catch { }
        return result;
    }

    /// <summary>Enumerate Windows services with status and config.</summary>
    public List<ServiceInfo> GetServices()
    {
        var result = new List<ServiceInfo>();
        var scm = NativeMethods.OpenSCManagerW(null, null,
            NativeMethods.SC_MANAGER_ENUMERATE_SERVICE | NativeMethods.SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero) return result;

        try
        {
            // First call to get buffer size
            uint resumeHandle = 0;
            NativeMethods.EnumServicesStatusExW(scm, 0, NativeMethods.SERVICE_WIN32,
                3 /* all states */, IntPtr.Zero, 0,
                out var needed, out _, ref resumeHandle, null);

            var buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                uint resume = 0;
                if (!NativeMethods.EnumServicesStatusExW(scm, 0, NativeMethods.SERVICE_WIN32,
                    3, buffer, needed, out needed, out var count, ref resume, null))
                    return result;

                int entrySize = Marshal.SizeOf<NativeMethods.ENUM_SERVICE_STATUS_PROCESS>();
                var ptr = buffer;
                for (uint i = 0; i < count; i++)
                {
                    var entry = Marshal.PtrToStructure<NativeMethods.ENUM_SERVICE_STATUS_PROCESS>(ptr);
                    var status = entry.ServiceStatusProcess;
                    var info = new ServiceInfo
                    {
                        Name = entry.lpServiceName ?? "",
                        DisplayName = entry.lpDisplayName ?? "",
                        Status = ServiceStateToString(status.dwCurrentState),
                        StartType = "",
                        BinaryPath = "",
                        LogOnAs = ""
                    };

                    // Get detailed config
                    var hService = NativeMethods.OpenServiceW(scm, info.Name, NativeMethods.SERVICE_QUERY_CONFIG);
                    if (hService != IntPtr.Zero)
                    {
                        try
                        {
                            NativeMethods.QueryServiceConfigW(hService, IntPtr.Zero, 0, out var cfgNeeded);
                            var cfgBuf = Marshal.AllocHGlobal((int)cfgNeeded);
                            try
                            {
                                if (NativeMethods.QueryServiceConfigW(hService, cfgBuf, cfgNeeded, out _))
                                {
                                    var cfg = Marshal.PtrToStructure<NativeMethods.QUERY_SERVICE_CONFIGW>(cfgBuf);
                                    info.StartType = StartTypeToString(cfg.dwStartType);
                                    info.BinaryPath = cfg.lpBinaryPathName ?? "";
                                    info.LogOnAs = cfg.lpServiceStartName ?? "";
                                }
                            }
                            finally { Marshal.FreeHGlobal(cfgBuf); }
                        }
                        finally { NativeMethods.CloseServiceHandle(hService); }
                    }
                    result.Add(info);
                    ptr = IntPtr.Add(ptr, entrySize);
                }
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { NativeMethods.CloseServiceHandle(scm); }

        return result;
    }

    /// <summary>Enumerate startup items from registry Run/RunOnce keys.</summary>
    public List<StartupItemInfo> GetStartupItems()
    {
        var result = new List<StartupItemInfo>();
        var locations = new[]
        {
            (NativeMethods.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
            (NativeMethods.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            (NativeMethods.HKEY_CURRENT_USER, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
            (NativeMethods.HKEY_CURRENT_USER, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
            (NativeMethods.HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
        };

        foreach (var (hive, key) in locations)
        {
            var source = $"{(hive == NativeMethods.HKEY_LOCAL_MACHINE ? "HKLM" : "HKCU")}\\{key.Split('\\')[^1]}";
            int ret = NativeMethods.RegOpenKeyExW(hive, key, 0,
                NativeMethods.KEY_READ | NativeMethods.KEY_WOW64_64KEY, out var hKey);
            if (ret != 0)
            {
                ret = NativeMethods.RegOpenKeyExW(hive, key, 0,
                    NativeMethods.KEY_READ | NativeMethods.KEY_WOW64_32KEY, out hKey);
            }
            if (ret != 0) continue;

            try
            {
                var nameBuilder = new System.Text.StringBuilder(260);
                uint index = 0;
                while (true)
                {
                    uint nameLen = 260;
                    uint dataLen = 0;
                    int r = NativeMethods.RegEnumValueW(hKey, index, nameBuilder, ref nameLen,
                        IntPtr.Zero, out _, IntPtr.Zero, IntPtr.Zero);
                    if (r == NativeMethods.ERROR_NO_MORE_ITEMS) break;
                    if (r != 0) { index++; continue; }

                    // Get value data
                    dataLen = 4096;
                    var data = Marshal.AllocHGlobal((int)dataLen);
                    try
                    {
                        r = NativeMethods.RegQueryValueExW(hKey, nameBuilder.ToString(),
                            IntPtr.Zero, out _, data, ref dataLen);
                        if (r == 0)
                        {
                            result.Add(new StartupItemInfo
                            {
                                Source = source,
                                EntryName = nameBuilder.ToString(),
                                Command = Marshal.PtrToStringAuto(data) ?? ""
                            });
                        }
                    }
                    finally { Marshal.FreeHGlobal(data); }
                    index++;
                }
            }
            finally { NativeMethods.RegCloseKey(hKey); }
        }
        return result;
    }

    /// <summary>Enumerate IFEO (Image File Execution Options) hijacks.</summary>
    public List<ImageHijackInfo> GetImageHijacks()
    {
        var result = new List<ImageHijackInfo>();
        const string ifeoPath = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";

        int ret = NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_LOCAL_MACHINE, ifeoPath, 0,
            NativeMethods.KEY_READ | NativeMethods.KEY_WOW64_64KEY, out var hKey);
        if (ret != 0) return result;

        try
        {
            var nameBuilder = new System.Text.StringBuilder(260);
            uint index = 0;
            while (true)
            {
                uint nameLen = 260;
                int r = NativeMethods.RegEnumKeyExW(hKey, index, nameBuilder, ref nameLen,
                    IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out _);
                if (r == NativeMethods.ERROR_NO_MORE_ITEMS) break;
                if (r != 0) { index++; continue; }

                var subKeyName = nameBuilder.ToString();
                // Check for Debugger value in this subkey
                int subRet = NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_LOCAL_MACHINE,
                    $"{ifeoPath}\\{subKeyName}", 0, NativeMethods.KEY_QUERY_VALUE | NativeMethods.KEY_WOW64_64KEY,
                    out var subKey);
                if (subRet == 0)
                {
                    try
                    {
                        uint dataLen = 2048;
                        var data = Marshal.AllocHGlobal((int)dataLen);
                        try
                        {
                            subRet = NativeMethods.RegQueryValueExW(subKey, "Debugger",
                                IntPtr.Zero, out _, data, ref dataLen);
                            if (subRet == 0)
                            {
                                result.Add(new ImageHijackInfo
                                {
                                    ImageName = subKeyName,
                                    DebuggerValue = Marshal.PtrToStringAuto(data) ?? ""
                                });
                            }
                        }
                        finally { Marshal.FreeHGlobal(data); }
                    }
                    finally { NativeMethods.RegCloseKey(subKey); }
                }
                index++;
            }
        }
        finally { NativeMethods.RegCloseKey(hKey); }

        return result;
    }

    private static string FormatFlags(uint flags)
    {
        var parts = new List<string>();
        if ((flags & 0x0001) != 0) parts.Add("UF_SCRIPT");
        if ((flags & 0x0002) != 0) parts.Add("UF_ACCOUNTDISABLE");
        if ((flags & 0x0008) != 0) parts.Add("UF_INTERDOMAIN_TRUST_ACCOUNT");
        if ((flags & 0x0010) != 0) parts.Add("UF_WORKSTATION_TRUST_ACCOUNT");
        if ((flags & 0x0020) != 0) parts.Add("UF_PASSWD_NOTREQD");
        if ((flags & 0x0040) != 0) parts.Add("UF_PASSWD_CANT_CHANGE");
        if ((flags & 0x0200) != 0) parts.Add("UF_DONT_EXPIRE_PASSWD");
        return parts.Count > 0 ? string.Join(", ", parts) : "NONE";
    }

    private static string ServiceStateToString(uint state) => state switch
    {
        1 => "已停止", 2 => "启动中", 3 => "停止中",
        4 => "运行中", 5 => "继续中", 6 => "暂停中",
        7 => "已暂停", _ => $"Unknown({state})"
    };

    private static string StartTypeToString(uint startType) => startType switch
    {
        0 => "Boot", 1 => "System",
        2 => "自动", 3 => "手动",
        4 => "已禁用", _ => $"Unknown({startType})"
    };

    private static List<string> ParseCsvLine(string line)
    {
        var fields = new List<string>();
        bool inQuotes = false;
        int start = 0;
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '"') inQuotes = !inQuotes;
            else if (line[i] == ',' && !inQuotes)
            {
                fields.Add(line[start..i].Trim('"'));
                start = i + 1;
            }
        }
        fields.Add(line[start..].Trim('"'));
        return fields;
    }

    private static string GetColumn(List<string> cols, int index)
    {
        if (index >= 0 && index < cols.Count) return cols[index].Trim('"');
        return "";
    }
}
