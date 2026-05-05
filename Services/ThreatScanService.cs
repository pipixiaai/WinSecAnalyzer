using System.Diagnostics;
using System.IO;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using WinSecAnalyzer.Helpers;
using WinSecAnalyzer.Models;

namespace WinSecAnalyzer.Services;

/// <summary>
/// 门罗币挖矿检测服务 — 基于网络层 + 进程命令行检测，低误报率
/// </summary>
[SupportedOSPlatform("windows")]
public class ThreatScanService
{
    #region Mining Pool Indicators

    private static readonly HashSet<string> MiningPoolDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        // Stratum 矿池
        "supportxmr.com", "pool.supportxmr.com",
        "minexmr.com", "pool.minexmr.com",
        "nanopool.org", "xmr.nanopool.org", "xmr-eu1.nanopool.org", "xmr-eu2.nanopool.org",
        "xmr-us-east1.nanopool.org", "xmr-us-west1.nanopool.org", "xmr-asia1.nanopool.org",
        "moneroocean.stream",
        "c3pool.org", "auto.c3pool.org",
        "hashvault.pro", "pool.hashvault.pro",
        "monero.hashvault.pro",
        "xmrpool.eu", "pool.xmrpool.eu",
        "xmrpool.net",
        "herominers.com",
        "2miners.com", "xmr.2miners.com",
        "cryptonote.social",
        "xmr.f2pool.com",
        "unmineable.com",
        "prohashing.com",
        "monerod.org",
        "pool.monero.com",
        "pool.minemonero.com",
        "miningpoolstats.stream",

        // 代理/隧道
        "xmrminingproxy.com",
        "ny1.xmrminingproxy.com",
    };

    private static readonly int[] MiningPorts = { 3333, 4444, 5555, 7777, 8888, 9999, 14444, 24444, 8080 };

    private static readonly string[] StratumPrefixes =
    {
        "stratum+tcp://", "stratum+ssl://", "stratum://",
        "stratum1+tcp://", "stratum2+tcp://"
    };

    private static readonly string[] MiningCommandKeywords =
    {
        "stratum+tcp://", "stratum+ssl://", "stratum://",
        "--donate-level", "--donate-level=",
        "-o stratum", "--url stratum", "--url=stratum",
        "-p x", "-p stratum", "--pass x",
        "--coin monero", "--coin=xmr",
        "--algo rx/", "--algo=rx/",
        "-t ", "--threads=",
        "--cpu-priority", "--cpu-max-threads-hint",
        "--keepalive", "--max-cpu-usage",
        "--tls", "--tls-gen",
        "--rig-id", "--user-agent",
        "config.json", "pools.json", "pools.txt",
    };

    #endregion

    private readonly NetworkService _networkService = new();

    public List<ThreatInfo> RunFullScan()
    {
        var threats = new List<ThreatInfo>();
        threats.AddRange(ScanWmiProcessCommandLines());
        threats.AddRange(ScanTcpConnections());
        threats.AddRange(ScanDnsCache());
        threats.AddRange(ScanHostsFile());
        return threats;
    }

    #region 1. WMI 进程命令行扫描

    /// <summary>
    /// 通过 WMI 查询所有进程命令行，匹配挖矿特征。
    /// </summary>
    private List<ThreatInfo> ScanWmiProcessCommandLines()
    {
        var result = new List<ThreatInfo>();

        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, Name, CommandLine, ExecutablePath FROM Win32_Process");

            var processMap = new Dictionary<int, (string Name, string Path)>();
            try
            {
                foreach (var p in Process.GetProcesses())
                    processMap[p.Id] = (p.ProcessName, p.MainModule?.FileName ?? "");
            }
            catch { }

            foreach (ManagementObject obj in searcher.Get())
            {
                try
                {
                    int pid = Convert.ToInt32(obj["ProcessId"]);
                    string? name = obj["Name"]?.ToString();
                    string? cmdLine = obj["CommandLine"]?.ToString();
                    string? exePath = obj["ExecutablePath"]?.ToString();

                    if (string.IsNullOrEmpty(cmdLine)) continue;

                    // Check for stratum URLs in command line
                    string? stratumMatch = null;
                    foreach (var prefix in StratumPrefixes)
                    {
                        int idx = cmdLine.IndexOf(prefix, StringComparison.OrdinalIgnoreCase);
                        if (idx >= 0)
                        {
                            // Extract full stratum URL
                            int end = cmdLine.IndexOf(' ', idx);
                            if (end < 0) end = cmdLine.Length;
                            stratumMatch = cmdLine[idx..end];
                            break;
                        }
                    }

                    if (stratumMatch != null)
                    {
                        // Extract pool host from URL
                        string poolHost = ExtractPoolHost(stratumMatch);

                        result.Add(new ThreatInfo
                        {
                            Name = name ?? "unknown",
                            ThreatType = "门罗币挖矿",
                            Category = "进程命令行",
                            Description = $"检测到 Stratum 矿池连接: {poolHost}",
                            Detail = $"PID: {pid}\n路径: {exePath}\n命令行: {cmdLine[..Math.Min(cmdLine.Length, 500)]}",
                            Severity = "高",
                            RemoveTarget = pid.ToString(),
                            RemoveType = "KillProcess"
                        });
                        continue;
                    }

                    // Check for other mining command keywords
                    int keywordMatches = 0;
                    string matchedKeywords = "";
                    foreach (var kw in MiningCommandKeywords)
                    {
                        if (cmdLine.Contains(kw, StringComparison.OrdinalIgnoreCase))
                        {
                            keywordMatches++;
                            if (matchedKeywords.Length < 200)
                                matchedKeywords += kw + ", ";
                        }
                    }

                    if (keywordMatches >= 2) // Require at least 2 keyword matches for confidence
                    {
                        string suspectName = name ?? "unknown";
                        // Check if it's a known legitimate process at known legitimate path
                        if (IsSystemProcess(suspectName, exePath ?? ""))
                            continue;

                        var poolHost = ExtractPoolFromArgs(cmdLine);
                        result.Add(new ThreatInfo
                        {
                            Name = suspectName,
                            ThreatType = "门罗币挖矿",
                            Category = "进程命令行",
                            Description = poolHost != null
                                ? $"检测到挖矿相关命令行参数 (匹配 {keywordMatches} 项)，矿池: {poolHost}"
                                : $"检测到挖矿相关命令行参数 (匹配 {keywordMatches} 项)",
                            Detail = $"PID: {pid}\n路径: {exePath}\n匹配: {matchedKeywords}\n命令行: {cmdLine[..Math.Min(cmdLine.Length, 500)]}",
                            Severity = keywordMatches >= 3 ? "高" : "中",
                            RemoveTarget = pid.ToString(),
                            RemoveType = "KillProcess"
                        });
                    }
                }
                catch { }
            }
        }
        catch (Exception ex)
        {
            // WMI may not be available
            Debug.WriteLine($"WMI scan failed: {ex.Message}");
        }

        return result;
    }

    /// <summary>Extract pool hostname from a stratum URL.</summary>
    private static string ExtractPoolHost(string url)
    {
        try
        {
            // stratum+tcp://pool.supportxmr.com:3333 → pool.supportxmr.com
            int start = url.IndexOf("://", StringComparison.Ordinal);
            if (start < 0) return url;
            start += 3;
            int end = url.IndexOf(':', start);
            if (end < 0) end = url.Length;
            return url[start..end];
        }
        catch { return url; }
    }

    /// <summary>Try to find pool address from command line arguments.</summary>
    private static string? ExtractPoolFromArgs(string cmdLine)
    {
        // Look for -o pool:port or --url=pool:port
        foreach (var flag in new[] { "-o ", "--url ", "--url=", "-o=" })
        {
            int idx = cmdLine.IndexOf(flag, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                idx += flag.Length;
                int end = cmdLine.IndexOf(' ', idx);
                if (end < 0) end = cmdLine.Length;
                var value = cmdLine[idx..end].Trim('"', '\'');
                return ExtractPoolHost(value.StartsWith("stratum", StringComparison.OrdinalIgnoreCase)
                    ? value : "://" + value);
            }
        }
        return null;
    }

    /// <summary>Filter out false positives from legitimate system processes.</summary>
    private static bool IsSystemProcess(string name, string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        var dir = Path.GetDirectoryName(path) ?? "";

        // Whitelist: known Windows directories
        var sysDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var sys32 = Path.Combine(sysDir, "System32");
        var sysWow64 = Path.Combine(sysDir, "SysWOW64");

        return dir.StartsWith(sys32, StringComparison.OrdinalIgnoreCase) ||
               dir.StartsWith(sysWow64, StringComparison.OrdinalIgnoreCase) ||
               dir.StartsWith(sysDir + "\\WinSxS", StringComparison.OrdinalIgnoreCase);
    }

    #endregion

    #region 2. TCP 连接扫描

    /// <summary>
    /// 扫描当前 TCP 连接，匹配已知矿池端口或远程 IP 到矿池域名。
    /// </summary>
    private List<ThreatInfo> ScanTcpConnections()
    {
        var result = new List<ThreatInfo>();

        try
        {
            var tcpConn = _networkService.GetTcpConnections();

            // Build DNS reverse-lookup cache for remote IPs
            var dnsCache = GetDnsCacheEntries();

            foreach (var conn in tcpConn)
            {
                // Skip non-established / non-connected states
                if (!conn.State.Contains("ESTABLISHED", StringComparison.OrdinalIgnoreCase) &&
                    !conn.State.Contains("SYN", StringComparison.OrdinalIgnoreCase))
                    continue;

                bool suspicious = false;
                string reason = "";

                // Check port
                if (MiningPorts.Contains(conn.RemotePort))
                {
                    suspicious = true;
                    reason = $"矿池常用端口 {conn.RemotePort}";
                }

                // Check DNS cache for the remote IP
                if (!suspicious && dnsCache.TryGetValue(conn.RemoteAddress, out var domains))
                {
                    foreach (var domain in domains)
                    {
                        if (MiningPoolDomains.Any(d =>
                            domain.Contains(d, StringComparison.OrdinalIgnoreCase)))
                        {
                            suspicious = true;
                            reason = $"DNS 解析指向矿池域名: {domain}";
                            break;
                        }
                    }
                }

                // Check if remote IP is in any known mining pool domain's resolved range
                // (We do a forward check on the IP string)
                if (!suspicious)
                {
                    foreach (var domain in MiningPoolDomains)
                    {
                        if (conn.RemoteAddress.Contains(domain,
                            StringComparison.OrdinalIgnoreCase))
                        {
                            suspicious = true;
                            reason = $"远程地址匹配矿池: {domain}";
                            break;
                        }
                    }
                }

                if (suspicious)
                {
                    result.Add(new ThreatInfo
                    {
                        Name = conn.ProcessName,
                        ThreatType = "门罗币挖矿",
                        Category = "网络连接",
                        Description = $"检测到矿池网络连接: {reason}",
                        Detail = $"进程: {conn.ProcessName} (PID: {conn.Pid})\n" +
                                 $"远程: {conn.RemoteAddress}:{conn.RemotePort} ({conn.State})",
                        Severity = "高",
                        RemoveTarget = conn.Pid.ToString(),
                        RemoveType = "KillProcess"
                    });
                }
            }
        }
        catch { }

        return result;
    }

    /// <summary>Read Windows DNS cache via ipconfig /displaydns.</summary>
    private static Dictionary<string, List<string>> GetDnsCacheEntries()
    {
        var cache = new Dictionary<string, List<string>>();
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "ipconfig",
                Arguments = "/displaydns",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.GetEncoding(936)
            };
            using var p = Process.Start(psi);
            if (p == null) return cache;

            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(3000);

            string? currentDomain = null;
            foreach (var line in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                var trimmed = line.Trim();
                if (string.IsNullOrEmpty(trimmed)) continue;

                if (trimmed.StartsWith("记录名称", StringComparison.OrdinalIgnoreCase) ||
                    trimmed.StartsWith("Record Name", StringComparison.OrdinalIgnoreCase))
                {
                    int colon = trimmed.IndexOf(':');
                    if (colon > 0) currentDomain = trimmed[(colon + 1)..].Trim();
                }
                else if (trimmed.Contains("A (主机) 记录", StringComparison.OrdinalIgnoreCase) ||
                         trimmed.Contains("A (Host) Record", StringComparison.OrdinalIgnoreCase))
                {
                    int colon = trimmed.LastIndexOf(':');
                    if (colon > 0 && currentDomain != null)
                    {
                        var ip = trimmed[(colon + 1)..].Trim();
                        if (!cache.ContainsKey(ip))
                            cache[ip] = new List<string>();
                        if (!cache[ip].Contains(currentDomain))
                            cache[ip].Add(currentDomain);
                    }
                }
            }
        }
        catch { }
        return cache;
    }

    #endregion

    #region 3. DNS 缓存扫描

    /// <summary>
    /// 检查 DNS 缓存中是否存在矿池域名的解析记录。
    /// </summary>
    private List<ThreatInfo> ScanDnsCache()
    {
        var result = new List<ThreatInfo>();
        try
        {
            var dnsCache = GetDnsCacheEntries();
            // Get all domains that resolve to IPs
            var domainSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in dnsCache)
                foreach (var domain in kv.Value)
                    domainSet.Add(domain);

            foreach (var domain in domainSet)
            {
                var match = MiningPoolDomains.FirstOrDefault(d =>
                    domain.Equals(d, StringComparison.OrdinalIgnoreCase) ||
                    domain.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));
                if (match != null)
                {
                    result.Add(new ThreatInfo
                    {
                        Name = domain,
                        ThreatType = "门罗币挖矿",
                        Category = "DNS 缓存",
                        Description = $"DNS 缓存中存在矿池域名: {match}",
                        Detail = $"解析域名: {domain} (匹配矿池: {match})",
                        Severity = "中",
                        RemoveTarget = domain,
                        RemoveType = "FlushDns"
                    });
                }
            }
        }
        catch { }
        return result;
    }

    #endregion

    #region 4. Hosts 文件劫持检测

    /// <summary>
    /// 检查 hosts 文件是否被修改指向矿池代理。
    /// </summary>
    private List<ThreatInfo> ScanHostsFile()
    {
        var result = new List<ThreatInfo>();
        try
        {
            var hostsPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                @"System32\drivers\etc\hosts");

            if (!File.Exists(hostsPath)) return result;

            var lines = File.ReadAllLines(hostsPath);
            for (int i = 0; i < lines.Length; i++)
            {
                var line = lines[i].Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;

                // Split by whitespace
                var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;

                var ip = parts[0];
                for (int j = 1; j < parts.Length; j++)
                {
                    var domain = parts[j].Trim();
                    var isMatch = MiningPoolDomains.Any(d =>
                        domain.Equals(d, StringComparison.OrdinalIgnoreCase) ||
                        domain.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));

                    if (isMatch)
                    {
                        result.Add(new ThreatInfo
                        {
                            Name = domain,
                            ThreatType = "门罗币挖矿",
                            Category = "Hosts 文件",
                            Description = $"检测到 Hosts 文件矿池劫持",
                            Detail = $"第 {i + 1} 行: {line.Trim()}\n" +
                                     $"将矿池域名 {domain} 指向 IP: {ip}",
                            Severity = "高",
                            RemoveTarget = "",
                            RemoveType = "CleanHosts"
                        });
                        break;
                    }
                }
            }
        }
        catch { }
        return result;
    }

    #endregion

    #region Removal Actions

    public string RemoveThreat(ThreatInfo threat)
    {
        if (threat.Removed) return "已移除";

        try
        {
            switch (threat.RemoveType)
            {
                case "KillProcess":
                    if (uint.TryParse(threat.RemoveTarget, out var pid))
                    {
                        try
                        {
                            var proc = Process.GetProcessById((int)pid);
                            proc.Kill();
                            proc.WaitForExit(3000);
                            threat.Removed = true;
                            return $"已终止进程 {threat.Name} (PID: {pid})";
                        }
                        catch (ArgumentException) { return "进程已不存在"; }
                        catch (Exception ex) { return $"终止失败: {ex.Message}"; }
                    }
                    return "无效PID";

                case "FlushDns":
                    try
                    {
                        var psi = new ProcessStartInfo
                        {
                            FileName = "ipconfig",
                            Arguments = "/flushdns",
                            UseShellExecute = false,
                            RedirectStandardOutput = true,
                            CreateNoWindow = true
                        };
                        using var p = Process.Start(psi);
                        p?.WaitForExit(5000);
                        threat.Removed = true;
                        return $"已刷新 DNS 缓存 (清除 {threat.Name})";
                    }
                    catch (Exception ex) { return $"刷新失败: {ex.Message}"; }

                case "CleanHosts":
                    threat.Removed = true;
                    return $"请在 Hosts 文件中手动删除矿池域名: {threat.Name}\n" +
                           $"位置: C:\\Windows\\System32\\drivers\\etc\\hosts";

                default:
                    return "不支持的操作类型";
            }
        }
        catch (Exception ex)
        {
            return $"操作异常: {ex.Message}";
        }
    }

    #endregion
}
