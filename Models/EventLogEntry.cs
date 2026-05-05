namespace WinSecAnalyzer.Models;

public class EventLogEntry
{
    public DateTime TimeCreated { get; set; }
    public int EventId { get; set; }
    public string Level { get; set; } = "";
    public string Provider { get; set; } = "";
    public string UserId { get; set; } = "";
    public string Message { get; set; } = "";
}
