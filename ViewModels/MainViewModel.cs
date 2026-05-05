using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class MainViewModel : ObservableObject
{
    [ObservableProperty]
    private object? _currentView;

    [ObservableProperty]
    private string _currentTitle = "进程分析";

    [ObservableProperty]
    private bool _isAdmin;

    public ObservableCollection<SidebarMenuItem> MenuItems { get; } = new();

    private readonly Dictionary<string, object> _viewCache = new();

    public MainViewModel()
    {
        IsAdmin = CheckAdmin();

        MenuItems.Add(new SidebarMenuItem { Name = "进程分析", Icon = "", ViewKey = "Process" });
        MenuItems.Add(new SidebarMenuItem { Name = "外连分析", Icon = "", ViewKey = "Network" });
        MenuItems.Add(new SidebarMenuItem { Name = "主机信息", Icon = "", ViewKey = "Host" });
        MenuItems.Add(new SidebarMenuItem { Name = "日志分析", Icon = "", ViewKey = "EventLog" });
        MenuItems.Add(new SidebarMenuItem { Name = "门罗币查杀", Icon = "", ViewKey = "ThreatScan" });
        MenuItems.Add(new SidebarMenuItem { Name = "AI 分析", Icon = "", ViewKey = "AiAnalysis" });

        // Default to process view
        Navigate("Process");
    }

    [RelayCommand]
    private void Navigate(string key)
    {
        CurrentView = key switch
        {
            "Process" => GetCached(key, () => new ProcessAnalysisViewModel(new ProcessService())),
            "Network" => GetCached(key, () => new NetworkAnalysisViewModel(new NetworkService())),
            "Host" => GetCached(key, () => new HostInfoViewModel(new HostInfoService())),
            "EventLog" => GetCached(key, () => new EventLogViewModel(new EventLogService())),
            "ThreatScan" => GetCached(key, () => new ThreatScanViewModel(new ThreatScanService())),
            "AiAnalysis" => GetCached(key, () => new AiAnalysisViewModel()),
            _ => CurrentView!
        };

        CurrentTitle = key switch
        {
            "Process" => "进程分析",
            "Network" => "外连分析",
            "Host" => "主机信息",
            "EventLog" => "日志分析",
            "ThreatScan" => "门罗币查杀",
            "AiAnalysis" => "AI 分析",
            _ => CurrentTitle
        };
    }

    private object GetCached(string key, Func<object> factory)
    {
        if (!_viewCache.TryGetValue(key, out var vm))
            _viewCache[key] = vm = factory();
        return vm;
    }

    private static bool CheckAdmin()
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
}
