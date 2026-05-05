namespace WinSecAnalyzer.Models;

public class ProcessInfo
{
    public string Name { get; set; } = "";
    public uint Pid { get; set; }
    public uint Ppid { get; set; }
    public string ParentName { get; set; } = "";
    public DateTime CreateTime { get; set; }
    public string FilePath { get; set; } = "";
    public string Md5Hash { get; set; } = "";
}
