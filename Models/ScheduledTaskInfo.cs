namespace WinSecAnalyzer.Models;

public class ScheduledTaskInfo
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string State { get; set; } = "";
    public string LastRunTime { get; set; } = "";
    public string NextRunTime { get; set; } = "";
    public string Author { get; set; } = "";
}
