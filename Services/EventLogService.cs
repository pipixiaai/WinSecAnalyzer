using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Runtime.Versioning;
using System.Text;
using WinSecAnalyzer.Models;

namespace WinSecAnalyzer.Services;

[SupportedOSPlatform("windows")]
public class EventLogService
{
    /// <summary>
    /// Read Windows event log entries with optional filters.
    /// </summary>
    public List<EventLogEntry> ReadEvents(string logName, int[]? eventIds = null,
        DateTime? startTime = null, DateTime? endTime = null, int maxResults = 5000)
    {
        var entries = new List<EventLogEntry>();

        try
        {
            string xpath = BuildXPath(eventIds, startTime, endTime);
            var query = new EventLogQuery(logName, PathType.LogName, xpath)
            {
                ReverseDirection = true // newest first
            };

            using var reader = new EventLogReader(query);
            int count = 0;
            EventRecord? record;
            while ((record = reader.ReadEvent()) != null && count < maxResults)
            {
                using (record)
                {
                    entries.Add(MapEventRecord(record));
                    count++;
                }
            }
        }
        catch (EventLogNotFoundException)
        {
            // Log channel doesn't exist on this system
        }
        catch { }

        return entries;
    }

    /// <summary>Get predefined security event categories.</summary>
    public static List<EventLogCategory> GetCategories()
    {
        return new List<EventLogCategory>
        {
            new() { DisplayName = "登录成功", LogName = "Security", EventIds = [4624, 4648] },
            new() { DisplayName = "登录失败", LogName = "Security", EventIds = [4625] },
            new() { DisplayName = "RDP 连接", LogName = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", EventIds = [21, 22, 23, 24, 25, 41, 1149] },
            new() { DisplayName = "服务创建", LogName = "System", EventIds = [7045] },
            new() { DisplayName = "账户创建", LogName = "Security", EventIds = [4720, 4722, 4724, 4725, 4726] },
            new() { DisplayName = "PowerShell", LogName = "Microsoft-Windows-PowerShell/Operational", EventIds = [4103, 4104] },
            new() { DisplayName = "计划任务", LogName = "Microsoft-Windows-TaskScheduler/Operational", EventIds = [106, 140, 141, 200, 201] },
            new() { DisplayName = "进程创建", LogName = "Security", EventIds = [4688] },
            new() { DisplayName = "审计清除", LogName = "Security", EventIds = [1102] },
            new() { DisplayName = "WMI 活动", LogName = "Microsoft-Windows-WMI-Activity/Operational", EventIds = [5857, 5858, 5859, 5860, 5861] },
            new() { DisplayName = "最近文件", LogName = "___RecentFiles___", EventIds = [] },
        };
    }

    private static string BuildXPath(int[]? eventIds, DateTime? startTime, DateTime? endTime)
    {
        var sb = new StringBuilder("*[System[");
        bool hasCondition = false;

        if (eventIds is { Length: > 0 })
        {
            sb.Append('(');
            for (int i = 0; i < eventIds.Length; i++)
            {
                if (i > 0) sb.Append(" or ");
                sb.Append($"EventID={eventIds[i]}");
            }
            sb.Append(')');
            hasCondition = true;
        }

        if (startTime.HasValue || endTime.HasValue)
        {
            if (hasCondition) sb.Append(" and ");
            sb.Append("TimeCreated[");
            if (startTime.HasValue)
                sb.Append($"@SystemTime >= '{startTime.Value.ToUniversalTime():s}Z'");
            if (startTime.HasValue && endTime.HasValue)
                sb.Append(" and ");
            if (endTime.HasValue)
                sb.Append($"@SystemTime <= '{endTime.Value.ToUniversalTime():s}Z'");
            sb.Append(']');
        }

        sb.Append("]]");
        return sb.ToString();
    }

    private static EventLogEntry MapEventRecord(EventRecord record)
    {
        return new EventLogEntry
        {
            TimeCreated = record.TimeCreated?.ToLocalTime() ?? DateTime.MinValue,
            EventId = record.Id,
            Level = LevelToString(record.Level),
            Provider = record.ProviderName ?? "",
            UserId = record.UserId?.Value ?? "",
            Message = TruncateMessage(record.FormatDescription() ?? "")
        };
    }

    private static string LevelToString(byte? level) => level switch
    {
        1 => "Critical", 2 => "Error", 3 => "Warning",
        4 => "Information", 5 => "Verbose", _ => "Unknown"
    };

    private static string TruncateMessage(string msg, int maxLength = 500)
    {
        if (msg.Length <= maxLength) return msg;
        return msg[..maxLength] + "...";
    }
}

public class EventLogCategory
{
    public string DisplayName { get; set; } = "";
    public string LogName { get; set; } = "";
    public int[] EventIds { get; set; } = [];
}

/// <summary>Reads recently opened files from Recent folder, UserAssist, and RecentDocs registry.</summary>
[SupportedOSPlatform("windows")]
public static class RecentFilesReader
{
    public static List<Models.RecentFileInfo> ReadRecentFiles()
    {
        var result = new List<Models.RecentFileInfo>();
        result.AddRange(ReadRecentFolder());
        result.AddRange(ReadUserAssist());
        result.AddRange(ReadRecentDocs());
        // Deduplicate by file path, keep latest
        return result.GroupBy(f => f.FilePath)
                     .Select(g => g.OrderByDescending(f => f.LastAccessed ?? DateTime.MinValue).First())
                     .OrderByDescending(f => f.LastAccessed ?? DateTime.MinValue)
                     .Take(500)
                     .ToList();
    }

    private static List<Models.RecentFileInfo> ReadRecentFolder()
    {
        var list = new List<Models.RecentFileInfo>();
        try
        {
            string recentPath = Environment.GetFolderPath(Environment.SpecialFolder.Recent);
            if (!Directory.Exists(recentPath)) return list;

            foreach (var file in Directory.GetFiles(recentPath, "*.lnk", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var fi = new FileInfo(file);
                    var target = ResolveShortcut(file);
                    list.Add(new Models.RecentFileInfo
                    {
                        FileName = Path.GetFileNameWithoutExtension(file),
                        FilePath = string.IsNullOrEmpty(target) ? file : target,
                        Source = "RecentFolder",
                        LastAccessed = fi.LastAccessTime > DateTime.MinValue.AddYears(1)
                            ? fi.LastAccessTime : fi.CreationTime
                    });
                }
                catch { }
            }
        }
        catch { }
        return list;
    }

    private static List<Models.RecentFileInfo> ReadUserAssist()
    {
        var list = new List<Models.RecentFileInfo>();
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count");
            if (key != null)
                list.AddRange(ParseUserAssistEntries(key));
        }
        catch { }
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{F4E57C4B-2032-45C0-A9AB-443BCFE33D9F}\Count");
            if (key != null)
                list.AddRange(ParseUserAssistEntries(key));
        }
        catch { }
        return list;
    }

    private static List<Models.RecentFileInfo> ParseUserAssistEntries(Microsoft.Win32.RegistryKey key)
    {
        var list = new List<Models.RecentFileInfo>();
        foreach (var valueName in key.GetValueNames())
        {
            try
            {
                var raw = key.GetValue(valueName) as byte[];
                if (raw is not { Length: >= 72 }) continue;

                // Decode ROT13-rotated Unicode name
                var decoded = new string(valueName
                    .Select(c => c >= 'A' && c <= 'Z' ? (char)((c - 'A' + 13) % 26 + 'A') :
                                 c >= 'a' && c <= 'z' ? (char)((c - 'a' + 13) % 26 + 'a') : c)
                    .ToArray());

                // Run count: bytes 4-7 (little-endian int)
                int runCount = BitConverter.ToInt32(raw, 4);
                // Last execution: bytes 60-67 (FILETIME as long)
                long fileTime = BitConverter.ToInt64(raw, 60);

                DateTime? lastExec = null;
                if (fileTime > 0) lastExec = DateTime.FromFileTimeUtc(fileTime).ToLocalTime();

                list.Add(new Models.RecentFileInfo
                {
                    FileName = Path.GetFileName(decoded),
                    FilePath = decoded,
                    Source = "UserAssist",
                    LastAccessed = lastExec,
                    RunCount = runCount
                });
            }
            catch { }
        }
        return list;
    }

    private static List<Models.RecentFileInfo> ReadRecentDocs()
    {
        var list = new List<Models.RecentFileInfo>();
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs");
            if (key == null) return list;

            // RecentDocs contains .txt, .pdf, folder, etc. subkeys with MRU lists
            foreach (var subKeyName in key.GetSubKeyNames())
            {
                try
                {
                    using var subKey = key.OpenSubKey(subKeyName);
                    if (subKey == null) continue;

                    var mrulist = subKey.GetValue("MRUListEx") as byte[];
                    if (mrulist is not { Length: >= 4 }) continue;

                    // Parse MRU order from MRUListEx (sequence of DWORDs, terminated by 0xFFFFFFFF)
                    for (int i = 0; i < mrulist.Length - 4; i += 4)
                    {
                        int index = BitConverter.ToInt32(mrulist, i);
                        if (index < 0) break;

                        var entry = subKey.GetValue(index.ToString()) as byte[];
                        if (entry == null) continue;

                        // Data is UTF-16LE string, may be null-terminated
                        var path = System.Text.Encoding.Unicode.GetString(entry)
                            .TrimEnd('\0');
                        if (string.IsNullOrEmpty(path)) continue;

                        list.Add(new Models.RecentFileInfo
                        {
                            FileName = Path.GetFileName(path),
                            FilePath = path,
                            Source = "RecentDocs",
                            LastAccessed = null
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
        return list;
    }

    private static string ResolveShortcut(string shortcutPath)
    {
        try
        {
            // Use WScript.Shell COM to resolve .lnk
            var type = Type.GetTypeFromProgID("WScript.Shell");
            if (type == null) return shortcutPath;
            dynamic? shell = Activator.CreateInstance(type);
            if (shell == null) return shortcutPath;
            dynamic? lnk = shell.CreateShortcut(shortcutPath);
            return lnk?.TargetPath ?? shortcutPath;
        }
        catch { return shortcutPath; }
    }
}
