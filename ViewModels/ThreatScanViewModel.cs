using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using System.Windows;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class ThreatScanViewModel : ObservableObject
{
    private readonly ThreatScanService _service;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string? _statusMessage;
    [ObservableProperty] private ThreatInfo? _selectedThreat;
    [ObservableProperty] private string _filterType = "全部";
    [ObservableProperty] private string _filterSeverity = "全部";

    public ObservableCollection<ThreatInfo> Threats { get; set; } = new();
    public List<string> TypeFilterOptions { get; } = new() { "全部", "门罗币挖矿" };
    public List<string> SeverityFilterOptions { get; } = new() { "全部", "高", "中", "低" };

    private List<ThreatInfo> _allThreats = new();

    public ThreatScanViewModel(ThreatScanService service)
    {
        _service = service;
    }

    [RelayCommand]
    private async Task ScanAsync()
    {
        IsLoading = true;
        StatusMessage = "正在全盘扫描威胁...";
        Threats.Clear();
        _allThreats.Clear();

        try
        {
            var threats = await Task.Run(() => _service.RunFullScan());
            _allThreats = threats;
            ApplyFilter();
            var highSeverity = Threats.Count(t => t.Severity == "高");
            StatusMessage = $"扫描完成: 共 {Threats.Count} 项威胁 (高危: {highSeverity})";
        }
        catch (Exception ex)
        {
            StatusMessage = $"扫描错误: {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    [RelayCommand]
    private void Remove(ThreatInfo? threat)
    {
        if (threat == null || !threat.CanRemove) return;
        var confirm = MessageBox.Show(
            $"确定要清除以下威胁吗?\n\n{threat.Name}\n{threat.Description}\n{threat.Detail}",
            "确认清除", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var result = _service.RemoveThreat(threat);
        StatusMessage = result;
    }

    [RelayCommand]
    private void RemoveAll()
    {
        var removable = _allThreats.Where(t => t.CanRemove && !t.Removed).ToList();
        if (removable.Count == 0)
        {
            StatusMessage = "没有可清除的威胁";
            return;
        }
        var confirm = MessageBox.Show(
            $"确定要清除全部 {removable.Count} 项威胁吗？此操作不可撤销！",
            "确认全部清除", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        int removed = 0;
        foreach (var threat in removable)
        {
            var result = _service.RemoveThreat(threat);
            if (threat.Removed) removed++;
        }
        StatusMessage = $"已清除 {removed}/{removable.Count} 项威胁";
        ApplyFilter();
    }

    [RelayCommand]
    private void RescanSingle()
    {
        ScanCommand.Execute(null);
    }

    partial void OnFilterTypeChanged(string value) => ApplyFilter();
    partial void OnFilterSeverityChanged(string value) => ApplyFilter();

    private void ApplyFilter()
    {
        var filtered = _allThreats.AsEnumerable();
        if (FilterType != "全部") filtered = filtered.Where(t => t.ThreatType == FilterType);
        if (FilterSeverity != "全部") filtered = filtered.Where(t => t.Severity == FilterSeverity);

        Threats.Clear();
        foreach (var t in filtered) Threats.Add(t);
    }
}
