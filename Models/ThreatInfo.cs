namespace WinSecAnalyzer.Models;

public class ThreatInfo
{
    public string Name { get; set; } = "";
    public string ThreatType { get; set; } = "";     // SilverFox / MoneroMiner / Suspicious
    public string Category { get; set; } = "";       // 进程 / 文件 / 计划任务 / 服务 / 启动项 / 网络 / IFEO / Defender
    public string Description { get; set; } = "";
    public string Detail { get; set; } = "";         // File path, process name, registry key, etc.
    public string Severity { get; set; } = "中";      // 高 / 中 / 低
    public bool CanRemove { get; set; } = true;
    public bool Removed { get; set; }

    // For removal action identification
    public string RemoveTarget { get; set; } = "";   // PID / file path / task name / service name / registry path
    public string RemoveType { get; set; } = "";     // KillProcess / DeleteFile / DeleteTask / DeleteRegistry / DeleteService
}
