namespace WinSecAnalyzer.Models;

public class NetworkConnectionInfo
{
    public string Protocol { get; set; } = "";
    public string LocalAddress { get; set; } = "";
    public ushort LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public ushort RemotePort { get; set; }
    public string State { get; set; } = "";
    public uint Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public bool IsSuspicious { get; set; }
}
