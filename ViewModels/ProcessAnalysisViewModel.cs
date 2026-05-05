using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using WinSecAnalyzer.Models;
using WinSecAnalyzer.Services;

namespace WinSecAnalyzer.ViewModels;

public partial class ProcessAnalysisViewModel : ObservableObject
{
    private readonly ProcessService _service;

    [ObservableProperty] private bool _isLoading;
    [ObservableProperty] private string? _statusMessage;
    [ObservableProperty] private ProcessInfo? _selectedProcess;

    public ObservableCollection<ProcessInfo> Processes { get; set; } = new();
    public ObservableCollection<DllInfo> Dlls { get; set; } = new();

    public ProcessAnalysisViewModel(ProcessService service)
    {
        _service = service;
    }

    partial void OnSelectedProcessChanged(ProcessInfo? value)
    {
        Dlls.Clear();
        if (value?.Pid > 0)
        {
            var dlls = _service.GetProcessDlls(value.Pid);
            foreach (var d in dlls) Dlls.Add(d);
        }
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        IsLoading = true;
        StatusMessage = "正在枚举进程...";
        try
        {
            var processes = await Task.Run(() => _service.GetProcesses());
            Processes.Clear();
            foreach (var p in processes) Processes.Add(p);
            StatusMessage = $"共 {Processes.Count} 个进程";

            // Lazy MD5
            foreach (var proc in Processes)
            {
                if (!string.IsNullOrEmpty(proc.FilePath))
                {
                    proc.Md5Hash = await Task.Run(() => _service.ComputeMd5(proc.FilePath));
                }
            }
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
    private void KillProcess(ProcessInfo? process)
    {
        if (process == null) return;
        var result = MessageBox.Show(
            $"确定要终止进程 {process.Name} (PID: {process.Pid}) 吗？",
            "确认", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (result == MessageBoxResult.Yes)
        {
            _service.KillProcess(process.Pid);
            RefreshCommand.Execute(null);
        }
    }

    [RelayCommand]
    private void OpenFileLocation(ProcessInfo? process)
    {
        if (process == null || string.IsNullOrEmpty(process.FilePath))
            return;
        if (System.IO.File.Exists(process.FilePath))
        {
            Process.Start("explorer.exe", $"/select,\"{process.FilePath}\"");
        }
    }

    [RelayCommand]
    private void CopyInfo(ProcessInfo? process)
    {
        if (process == null) return;
        Clipboard.SetText(
            $"Name: {process.Name}\n" +
            $"PID: {process.Pid}\n" +
            $"PPID: {process.Ppid}\n" +
            $"Parent: {process.ParentName}\n" +
            $"Path: {process.FilePath}\n" +
            $"CreateTime: {process.CreateTime:yyyy-MM-dd HH:mm:ss}");
    }

    [RelayCommand]
    private void CopyPid(ProcessInfo? process)
    {
        if (process != null)
            Clipboard.SetText(process.Pid.ToString());
    }
}
