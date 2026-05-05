using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class HostInfoViewModel : ObservableObject
{
    private readonly HostInfoService _service;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string? _statusMessage;
    [ObservableProperty] private int _selectedTabIndex;

    public ObservableCollection<UserAccountInfo> Users { get; set; } = new();
    public ObservableCollection<ScheduledTaskInfo> ScheduledTasks { get; set; } = new();
    public ObservableCollection<ServiceInfo> Services { get; set; } = new();
    public ObservableCollection<StartupItemInfo> StartupItems { get; set; } = new();
    public ObservableCollection<ImageHijackInfo> ImageHijacks { get; set; } = new();

    public HostInfoViewModel(HostInfoService service)
    {
        _service = service;
    }

    partial void OnSelectedTabIndexChanged(int value)
    {
        switch (value)
        {
            case 0 when Users.Count == 0: RefreshUsers(); break;
            case 1 when ScheduledTasks.Count == 0: RefreshScheduledTasks(); break;
            case 2 when Services.Count == 0: RefreshServices(); break;
            case 3 when StartupItems.Count == 0: RefreshStartupItems(); break;
            case 4 when ImageHijacks.Count == 0: RefreshImageHijacks(); break;
        }
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        IsLoading = true;
        StatusMessage = "正在采集主机信息...";
        try
        {
            await Task.Run(() =>
            {
                if (SelectedTabIndex == 0) AddItems(Users, _service.GetUsers());
                else if (SelectedTabIndex == 1) AddItems(ScheduledTasks, _service.GetScheduledTasks());
                else if (SelectedTabIndex == 2) AddItems(Services, _service.GetServices());
                else if (SelectedTabIndex == 3) AddItems(StartupItems, _service.GetStartupItems());
                else if (SelectedTabIndex == 4) AddItems(ImageHijacks, _service.GetImageHijacks());
            });
            StatusMessage = $"共 {Users.Count} 用户 / {ScheduledTasks.Count} 计划任务 / " +
                            $"{Services.Count} 服务 / {StartupItems.Count} 启动项 / {ImageHijacks.Count} IFEO";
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

    private void RefreshUsers() => SafeLoad(() => AddItems(Users, _service.GetUsers()));
    private void RefreshScheduledTasks() => SafeLoad(() => AddItems(ScheduledTasks, _service.GetScheduledTasks()));
    private void RefreshServices() => SafeLoad(() => AddItems(Services, _service.GetServices()));
    private void RefreshStartupItems() => SafeLoad(() => AddItems(StartupItems, _service.GetStartupItems()));
    private void RefreshImageHijacks() => SafeLoad(() => AddItems(ImageHijacks, _service.GetImageHijacks()));

    private void SafeLoad(Action load)
    {
        try { load(); } catch (Exception ex) { StatusMessage = $"错误: {ex.Message}"; }
    }

    private static void AddItems<T>(ObservableCollection<T> collection, List<T> items)
    {
        System.Windows.Application.Current.Dispatcher.Invoke(() =>
        {
            collection.Clear();
            foreach (var item in items) collection.Add(item);
        });
    }
}
