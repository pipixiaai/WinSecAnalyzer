using System.ComponentModel;
using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using WinSecAnalyzer.Helpers;
using WinSecAnalyzer.Models;

namespace WinSecAnalyzer.Services;

[SupportedOSPlatform("windows")]
public class ProcessService
{
    public List<ProcessInfo> GetProcesses()
    {
        var result = new List<ProcessInfo>();
        var snapshot = NativeMethods.CreateToolhelp32Snapshot(
            NativeMethods.TH32CS_SNAPPROCESS, 0);

        if (snapshot == IntPtr.Zero || snapshot == (IntPtr)(-1))
            throw new Win32Exception();

        try
        {
            var entry = new NativeMethods.PROCESSENTRY32W();
            entry.dwSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.PROCESSENTRY32W>();

            if (NativeMethods.Process32FirstW(snapshot, ref entry))
            {
                do
                {
                    var info = new ProcessInfo
                    {
                        Name = entry.szExeFile,
                        Pid = entry.th32ProcessID,
                        Ppid = entry.th32ParentProcessID,
                    };
                    FillProcessDetails(info);
                    result.Add(info);
                }
                while (NativeMethods.Process32NextW(snapshot, ref entry));
            }
        }
        finally
        {
            NativeMethods.CloseHandle(snapshot);
        }

        // Fill parent names
        var pidToName = result.ToDictionary(p => p.Pid, p => p.Name);
        pidToName[0] = "System Idle Process";
        foreach (var proc in result)
        {
            if (proc.Ppid > 0 && pidToName.TryGetValue(proc.Ppid, out var parent))
                proc.ParentName = parent;
            else
                proc.ParentName = pidToName.GetValueOrDefault(proc.Ppid, "-");
        }

        return result;
    }

    private void FillProcessDetails(ProcessInfo info)
    {
        if (info.Pid == 0 || info.Pid == 4) return;
        var access = NativeMethods.PROCESS_QUERY_INFORMATION | NativeMethods.PROCESS_VM_READ;
        var hProcess = NativeMethods.OpenProcess(access, false, info.Pid);
        if (hProcess == IntPtr.Zero)
        {
            // Try with limited access
            hProcess = NativeMethods.OpenProcess(NativeMethods.PROCESS_QUERY_LIMITED_INFORMATION, false, info.Pid);
        }
        if (hProcess == IntPtr.Zero) return;

        try
        {
            // Get full path
            var sb = new StringBuilder(1024);
            uint size = 1024;
            if (NativeMethods.QueryFullProcessImageNameW(hProcess, 0, sb, ref size))
                info.FilePath = sb.ToString();

            // Get creation time
            if (NativeMethods.GetProcessTimes(hProcess, out var createTime, out _, out _, out _))
                info.CreateTime = NativeMethods.FileTimeToDateTime(createTime);
        }
        finally
        {
            NativeMethods.CloseHandle(hProcess);
        }
    }

    public List<DllInfo> GetProcessDlls(uint pid)
    {
        var result = new List<DllInfo>();
        if (pid == 0 || pid == 4) return result;

        var access = NativeMethods.PROCESS_QUERY_INFORMATION | NativeMethods.PROCESS_VM_READ;
        var hProcess = NativeMethods.OpenProcess(access, false, pid);
        if (hProcess == IntPtr.Zero) return result;

        try
        {
            var hModules = new IntPtr[4096];
            if (!NativeMethods.EnumProcessModules(hProcess, hModules, (uint)(hModules.Length * IntPtr.Size), out var needed))
                return result;

            int count = Math.Min((int)(needed / IntPtr.Size), hModules.Length);
            var sb = new StringBuilder(1024);
            for (int i = 0; i < count; i++)
            {
                sb.Clear();
                var len = NativeMethods.GetModuleFileNameExW(hProcess, hModules[i], sb, 1024);
                if (len > 0)
                {
                    var path = sb.ToString();
                    result.Add(new DllInfo
                    {
                        ModuleName = Path.GetFileName(path),
                        FilePath = path
                    });
                }
            }
        }
        finally
        {
            NativeMethods.CloseHandle(hProcess);
        }
        return result;
    }

    public bool KillProcess(uint pid)
    {
        var hProcess = NativeMethods.OpenProcess(NativeMethods.PROCESS_TERMINATE, false, pid);
        if (hProcess == IntPtr.Zero) return false;
        try
        {
            return NativeMethods.TerminateProcess(hProcess, 1);
        }
        finally
        {
            NativeMethods.CloseHandle(hProcess);
        }
    }

    public string ComputeMd5(string filePath)
    {
        try
        {
            using var md5 = MD5.Create();
            using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read,
                FileShare.Read, 65536, FileOptions.SequentialScan);
            var hash = md5.ComputeHash(stream);
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }
        catch (UnauthorizedAccessException) { return "[拒绝访问]"; }
        catch (IOException) { return "[文件锁定]"; }
        catch { return "[错误]"; }
    }
}
