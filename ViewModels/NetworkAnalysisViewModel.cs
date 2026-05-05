using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class NetworkAnalysisViewModel : ObservableObject
{
    private readonly NetworkService _service;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string? _statusMessage;
    [ObservableProperty] private string _filter = "全部";

    public ObservableCollection<NetworkConnectionInfo> Connections { get; set; } = new();

    public List<string> FilterOptions { get; } = new() { "全部", "TCP", "UDP" };

    public NetworkAnalysisViewModel(NetworkService service)
    {
        _service = service;
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        IsLoading = true;
        StatusMessage = "正在获取网络连接...";
        try
        {
            var all = new List<NetworkConnectionInfo>();
            all.AddRange(await Task.Run(() => _service.GetTcpConnections()));
            all.AddRange(await Task.Run(() => _service.GetUdpEndpoints()));

            Connections.Clear();
            foreach (var c in all)
            {
                if (Filter == "全部" || c.Protocol == Filter)
                    Connections.Add(c);
            }
            var suspicious = Connections.Count(c => c.IsSuspicious);
            StatusMessage = $"共 {Connections.Count} 条连接 (可疑: {suspicious})";
        }
        catch (Exception ex)
        {
            StatusMessage = $"错误: {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    partial void OnFilterChanged(string value)
    {
        RefreshCommand.Execute(null);
    }
}
