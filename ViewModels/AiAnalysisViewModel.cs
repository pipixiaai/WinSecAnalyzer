using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using System.Text;
using System.Windows;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class AiAnalysisViewModel : ObservableObject
{
    private readonly AiChatService _aiService = new();
    private readonly ThreatBookService _threatBook = new();
    private readonly NetworkService _networkService = new();

    // ===== AI Report Tab =====
    [ObservableProperty] private AiProvider? _selectedProvider;
    [ObservableProperty] private string _aiModel = "";
    [ObservableProperty] private string _aiApiKey = "";
    [ObservableProperty] private string _aiReport = "";
    [ObservableProperty] private bool _isAiLoading;
    [ObservableProperty] private string? _aiStatus;
    [ObservableProperty] private bool _includeProcess = true;
    [ObservableProperty] private bool _includeNetwork = true;
    [ObservableProperty] private bool _includeHost = true;
    [ObservableProperty] private bool _includeEventLog = true;
    [ObservableProperty] private bool _includeThreatScan = true;

    public ObservableCollection<AiProvider> AiProviders { get; } = new();

    // ===== ThreatBook IP Tab =====
    [ObservableProperty] private string _tbApiKey = "";
    [ObservableProperty] private string _tbStatus = "";
    [ObservableProperty] private bool _isTbLoading;

    public ObservableCollection<IpCheckItem> ExternalIps { get; set; } = new();

    public AiAnalysisViewModel()
    {
        foreach (var p in AiChatService.Providers)
            AiProviders.Add(p);

        // Default to DeepSeek
        SelectedProvider = AiProviders.FirstOrDefault();
        if (SelectedProvider != null)
        {
            AiApiKey = SelectedProvider.DefaultApiKey;
            AiModel = SelectedProvider.DefaultModel;
        }

        // Default TB test key
        TbApiKey = "0f11bf697a164bfda44a48487c688b2a600e67107aba4ef5847241a6fdff80b8";
    }

    /// <summary>When provider changes, update default key and model.</summary>
    partial void OnSelectedProviderChanged(AiProvider? value)
    {
        if (value != null)
        {
            AiApiKey = value.DefaultApiKey;
            AiModel = value.DefaultModel;
        }
    }

    #region AI Report

    [RelayCommand]
    private void RefreshExternalIps()
    {
        ExternalIps.Clear();
        try
        {
            var tcp = _networkService.GetTcpConnections();
            var udp = _networkService.GetUdpEndpoints();

            var seen = new HashSet<string>();
            foreach (var c in tcp.Concat(udp))
            {
                if (string.IsNullOrEmpty(c.RemoteAddress) || c.RemoteAddress == "*" ||
                    c.RemoteAddress == "0.0.0.0" || c.RemoteAddress.StartsWith("127."))
                    continue;
                if (seen.Add(c.RemoteAddress))
                {
                    ExternalIps.Add(new IpCheckItem
                    {
                        Ip = c.RemoteAddress,
                        ProcessName = c.ProcessName,
                        Pid = c.Pid,
                        Port = c.RemotePort,
                        Protocol = c.Protocol
                    });
                }
            }
        }
        catch { }
    }

    [RelayCommand]
    private async Task GenerateReportAsync()
    {
        if (SelectedProvider == null) return;
        if (string.IsNullOrWhiteSpace(AiApiKey))
        {
            AiStatus = $"请先填写 {SelectedProvider.Name} API Key";
            return;
        }

        IsAiLoading = true;
        AiReport = "";

        try
        {
            AiStatus = "正在收集各模块数据...";
            var sb = new StringBuilder();
            var progress = new Progress<string>(msg =>
                Application.Current.Dispatcher.Invoke(() => AiStatus = msg));

            await Task.Run(() =>
            {
                if (IncludeProcess)
                {
                    ((IProgress<string>)progress).Report("正在收集进程数据...");
                    var ps = new ProcessService();
                    var procs = ps.GetProcesses();
                    sb.AppendLine("## 进程列表");
                    sb.AppendLine($"共 {procs.Count} 个进程");
                    foreach (var p in procs.Take(100))
                        sb.AppendLine($"- {p.Name} | PID:{p.Pid} | PPID:{p.Ppid} | 父:{p.ParentName} | 路径:{p.FilePath}");
                    sb.AppendLine();
                }

                if (IncludeNetwork)
                {
                    ((IProgress<string>)progress).Report("正在收集网络连接数据...");
                    var ns = new NetworkService();
                    var tcp = ns.GetTcpConnections();
                    var udp = ns.GetUdpEndpoints();
                    sb.AppendLine("## 网络连接");
                    sb.AppendLine($"TCP: {tcp.Count}, UDP: {udp.Count}");
                    foreach (var c in tcp.Where(c => !string.IsNullOrEmpty(c.RemoteAddress) && c.RemoteAddress != "0.0.0.0").Take(80))
                        sb.AppendLine($"- TCP {c.LocalAddress}:{c.LocalPort} -> {c.RemoteAddress}:{c.RemotePort} [{c.State}] PID:{c.Pid} {c.ProcessName}");
                    foreach (var c in udp.Take(30))
                        sb.AppendLine($"- UDP {c.LocalAddress}:{c.LocalPort} PID:{c.Pid} {c.ProcessName}");
                    sb.AppendLine();
                }

                if (IncludeHost)
                {
                    ((IProgress<string>)progress).Report("正在收集主机信息...");
                    var hs = new HostInfoService();
                    var users = hs.GetUsers();
                    var startups = hs.GetStartupItems();
                    var services = hs.GetServices();
                    sb.AppendLine("## 主机信息");
                    sb.AppendLine($"用户数: {users.Count}, 服务数: {services.Count}, 启动项: {startups.Count}");
                    foreach (var u in users.Where(u => u.IsHidden || !u.Enabled))
                        sb.AppendLine($"- 用户: {u.Username} (隐藏:{u.IsHidden}, 启用:{u.Enabled})");
                    foreach (var s in startups.Take(30))
                        sb.AppendLine($"- 启动项: [{s.Source}] {s.EntryName} = {s.Command}");
                    foreach (var sv in services.Where(s => s.Status == "运行中").Take(50))
                        sb.AppendLine($"- 服务: {sv.Name} [{sv.Status}] {sv.BinaryPath}");
                    sb.AppendLine();
                }
            });

            var systemPrompt = @"你是一位资深 Windows 安全分析专家，擅长 DFIR（数字取证与事件响应）。
请基于以下从 Windows 主机采集的数据，生成一份专业的安全分析报告。

报告格式使用 Markdown，包含以下部分：
1. **总体评估** — 主机是否存在安全威胁，风险等级
2. **进程分析** — 可疑进程、隐藏进程、异常父子进程关系
3. **网络分析** — 可疑外连、C2通信特征、异常端口
4. **主机信息** — 隐藏账户、可疑启动项、异常服务
5. **威胁检测** — 已识别的威胁类型和严重程度
6. **处置建议** — 具体的清除和加固步骤
7. **IOC 摘要** — 提取的威胁指标（IP、域名、文件路径、哈希）

请使用中文撰写，专业但不晦涩，适合安全运维人员阅读。";

            var report = await _aiService.ChatAsync(
                SelectedProvider, AiApiKey, AiModel,
                systemPrompt, sb.ToString(), progress);

            AiReport = report;
            AiStatus = $"报告生成完成 ({SelectedProvider.Name})";
        }
        catch (Exception ex)
        {
            AiStatus = $"错误: {ex.Message}";
        }
        finally
        {
            IsAiLoading = false;
        }
    }

    #endregion

    #region ThreatBook IP Analysis

    [RelayCommand]
    private async Task QuerySelectedIpsAsync()
    {
        if (string.IsNullOrWhiteSpace(TbApiKey))
        {
            TbStatus = "请先填写微步 API Key";
            return;
        }
        var checkedIps = ExternalIps.Where(i => i.IsChecked).ToList();
        if (checkedIps.Count == 0)
        {
            TbStatus = "请先在 IP 列表中勾选要查询的 IP";
            return;
        }

        IsTbLoading = true;
        TbStatus = "正在查询微步威胁情报...";
        int done = 0;

        foreach (var item in checkedIps)
        {
            try
            {
                var result = await _threatBook.QueryIpAsync(TbApiKey, item.Ip);

                if (result.ResponseCode != 0)
                {
                    item.Result = $"查询失败: {result.VerboseMsg}";
                }
                else
                {
                    item.Result = result.ToSummary();
                    item.IsMalicious = result.IsMalicious;
                }
                done++;
                TbStatus = $"已查询 {done} 个 IP...";
            }
            catch (Exception ex)
            {
                item.Result = $"查询失败: {ex.Message}";
            }
        }

        TbStatus = $"查询完成: {done} 个 IP 已分析";
        IsTbLoading = false;
    }

    #endregion
}

/// <summary>IP 检查项，用于界面勾选和展示结果</summary>
public partial class IpCheckItem : ObservableObject
{
    [ObservableProperty] private bool _isChecked;
    public string Ip { get; set; } = "";
    public string ProcessName { get; set; } = "";
    public uint Pid { get; set; }
    public ushort Port { get; set; }
    public string Protocol { get; set; } = "";
    [ObservableProperty] private string _result = "";
    [ObservableProperty] private bool _isMalicious;
}
