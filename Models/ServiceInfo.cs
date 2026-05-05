namespace WinSecAnalyzer.Models;

public class ServiceInfo
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Status { get; set; } = "";
    public string StartType { get; set; } = "";
    public string BinaryPath { get; set; } = "";
    public string LogOnAs { get; set; } = "";
}
