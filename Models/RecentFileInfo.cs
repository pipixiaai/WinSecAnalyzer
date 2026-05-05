namespace WinSecAnalyzer.Models;

public class RecentFileInfo
{
    public string FileName { get; set; } = "";
    public string FilePath { get; set; } = "";
    public string Source { get; set; } = "";          // RecentFolder / UserAssist / RecentDocs
    public DateTime? LastAccessed { get; set; }
    public int RunCount { get; set; }
}
