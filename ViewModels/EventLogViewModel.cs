using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class EventLogViewModel : ObservableObject
{
    private readonly EventLogService _service;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string? _statusMessage;
    [ObservableProperty] private EventLogCategory? _selectedCategory;
    [ObservableProperty] private string _dateRange = "24小时";
    [ObservableProperty] private string _customEventId = "";
    [ObservableProperty] private EventLogEntry? _selectedEntry;
    [ObservableProperty] private RecentFileInfo? _selectedRecentFile;
    [ObservableProperty] private bool _isRecentFilesCategory;

    public ObservableCollection<EventLogCategory> Categories { get; set; } = new();
    public ObservableCollection<EventLogEntry> Events { get; set; } = new();
    public ObservableCollection<RecentFileInfo> RecentFiles { get; set; } = new();
    public List<string> DateRangeOptions { get; } = new() { "1小时", "24小时", "7天", "30天", "全部" };

    public EventLogViewModel(EventLogService service)
    {
        _service = service;
        Categories = new ObservableCollection<EventLogCategory>(EventLogService.GetCategories());
    }

    partial void OnSelectedCategoryChanged(EventLogCategory? value)
    {
        IsRecentFilesCategory = value?.LogName == "___RecentFiles___";
        if (IsRecentFilesCategory)
            _ = LoadRecentFilesAsync();
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (SelectedCategory == null) return;

        if (IsRecentFilesCategory)
        {
            await LoadRecentFilesAsync();
            return;
        }

        IsLoading = true;
        StatusMessage = $"正在查询 {SelectedCategory.DisplayName} 事件...";

        try
        {
            DateTime? startTime = DateRange switch
            {
                "1小时" => DateTime.Now.AddHours(-1),
                "24小时" => DateTime.Now.AddDays(-1),
                "7天" => DateTime.Now.AddDays(-7),
                "30天" => DateTime.Now.AddDays(-30),
                _ => null
            };

            int[]? eventIds = SelectedCategory.EventIds;

            if (!string.IsNullOrWhiteSpace(CustomEventId))
            {
                var customIds = CustomEventId.Split(',', '，', ' ')
                    .Select(s => int.TryParse(s.Trim(), out var id) ? id : (int?)null)
                    .Where(id => id.HasValue).Select(id => id!.Value).ToArray();
                if (customIds.Length > 0)
                    eventIds = (eventIds ?? []).Concat(customIds).Distinct().ToArray();
            }

            var entries = await Task.Run(() =>
                _service.ReadEvents(SelectedCategory.LogName, eventIds, startTime, maxResults: 5000));

            Events.Clear();
            foreach (var e in entries) Events.Add(e);
            StatusMessage = $"共 {Events.Count} 条记录 ({SelectedCategory.DisplayName})";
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

    private async Task LoadRecentFilesAsync()
    {
        IsLoading = true;
        StatusMessage = "正在读取最近打开的文件...";
        try
        {
            var files = await Task.Run(() => RecentFilesReader.ReadRecentFiles());
            RecentFiles.Clear();
            foreach (var f in files) RecentFiles.Add(f);
            StatusMessage = $"共 {RecentFiles.Count} 个最近文件 (来源: Recent文件夹 + UserAssist + RecentDocs)";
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

    [RelayCommand]
    private void CopyMessage(EventLogEntry? entry)
    {
        if (entry != null)
            System.Windows.Clipboard.SetText(
                $"Time: {entry.TimeCreated:yyyy-MM-dd HH:mm:ss}\n" +
                $"EventID: {entry.EventId}\n" +
                $"Level: {entry.Level}\n" +
                $"Provider: {entry.Provider}\n" +
                $"User: {entry.UserId}\n\n{entry.Message}");
    }

    [RelayCommand]
    private void CopyFilePath(RecentFileInfo? file)
    {
        if (file != null)
            System.Windows.Clipboard.SetText(file.FilePath);
    }

    [RelayCommand]
    private void OpenFile(RecentFileInfo? file)
    {
        if (file == null) return;
        try
        {
            if (System.IO.File.Exists(file.FilePath))
                System.Diagnostics.Process.Start("explorer.exe", $"/select,\"{file.FilePath}\"");
            else if (System.IO.Directory.Exists(file.FilePath))
                System.Diagnostics.Process.Start("explorer.exe", file.FilePath);
        }
        catch { }
    }
}
