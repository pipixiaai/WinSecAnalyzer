namespace WinSecAnalyzer.Models;

public class UserAccountInfo
{
    public string Username { get; set; } = "";
    public string FullName { get; set; } = "";
    public string Sid { get; set; } = "";
    public DateTime LastLogon { get; set; }
    public bool Enabled { get; set; }
    public bool IsHidden { get; set; }
    public string Flags { get; set; } = "";
}
