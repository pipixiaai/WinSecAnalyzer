using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace WinSecAnalyzer.Helpers;

[SupportedOSPlatform("windows")]
internal static class NativeMethods
{
    #region Constants

    public const uint PROCESS_TERMINATE = 0x0001;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint TH32CS_SNAPPROCESS = 0x00000002;
    public const uint TH32CS_SNAPMODULE = 0x00000008;
    public const int MAX_PATH = 260;

    // TCP/UDP table classes
    public const int AF_INET = 2;
    public const int AF_INET6 = 23;
    public const int ERROR_INSUFFICIENT_BUFFER = 122;

    // Registry
    public const int HKEY_LOCAL_MACHINE = unchecked((int)0x80000002);
    public const int HKEY_CURRENT_USER = unchecked((int)0x80000001);
    public const int KEY_READ = 0x20019;
    public const int KEY_WOW64_64KEY = 0x0100;
    public const int KEY_WOW64_32KEY = 0x0200;
    public const int KEY_QUERY_VALUE = 0x0001;
    public const int KEY_ENUMERATE_SUB_KEYS = 0x0008;
    public const int ERROR_NO_MORE_ITEMS = 259;

    // User accounts
    public const int FILTER_NORMAL_ACCOUNT = 0x0002;
    public const int UF_ACCOUNTDISABLE = 0x0002;
    public const int UF_PASSWD_NOTREQD = 0x0020;

    // Services
    public const int SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    public const int SC_MANAGER_CONNECT = 0x0001;
    public const int SERVICE_QUERY_CONFIG = 0x0001;
    public const int SERVICE_WIN32 = 0x00000030;

    #endregion

    #region Enums

    public enum TCP_TABLE_CLASS
    {
        TCP_TABLE_BASIC_LISTENER,
        TCP_TABLE_BASIC_CONNECTIONS,
        TCP_TABLE_BASIC_ALL,
        TCP_TABLE_OWNER_PID_LISTENER,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
        TCP_TABLE_OWNER_PID_ALL,
        TCP_TABLE_OWNER_MODULE_LISTENER,
        TCP_TABLE_OWNER_MODULE_CONNECTIONS,
        TCP_TABLE_OWNER_MODULE_ALL
    }

    public enum MIB_TCP_STATE : uint
    {
        CLOSED = 1, LISTEN = 2, SYN_SENT = 3, SYN_RCVD = 4,
        ESTABLISHED = 5, FIN_WAIT1 = 6, FIN_WAIT2 = 7,
        CLOSE_WAIT = 8, CLOSING = 9, LAST_ACK = 10,
        TIME_WAIT = 11, DELETE_TCB = 12
    }

    public enum UDP_TABLE_CLASS
    {
        UDP_TABLE_BASIC,
        UDP_TABLE_OWNER_PID,
        UDP_TABLE_OWNER_MODULE
    }

    #endregion

    #region Process (kernel32.dll + psapi.dll)

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct MODULEENTRY32W
    {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExePath;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Module32FirstW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Module32NextW(IntPtr hSnapshot, ref MODULEENTRY32W lpme);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags,
        [MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetProcessTimes(IntPtr hProcess, out long lpCreationTime,
        out long lpExitTime, out long lpKernelTime, out long lpUserTime);

    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumProcessModules(IntPtr hProcess, IntPtr[] hModules, uint cb,
        out uint lpcbNeeded);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule,
        [MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder lpFilename, uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

    #endregion

    #region Network (iphlpapi.dll)

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] remoteAddr;
        public uint remoteScopeId;
        public uint remotePort;
        public uint state;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_UDPROW_OWNER_PID
    {
        public uint localAddr;
        public uint localPort;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        public uint owningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen,
        bool order, int ulAf, TCP_TABLE_CLASS tableClass, uint reserved = 0);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int dwOutBufLen,
        bool order, int ulAf, UDP_TABLE_CLASS tableClass, uint reserved = 0);

    #endregion

    #region Registry (advapi32.dll)

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern int RegOpenKeyExW(int hKey, string lpSubKey, uint ulOptions,
        int samDesired, out IntPtr phkResult);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern int RegEnumValueW(IntPtr hKey, uint dwIndex,
        [MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder lpValueName,
        ref uint lpcchValueName, IntPtr lpReserved, out uint lpType,
        IntPtr lpData, IntPtr lpcbData);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern int RegQueryValueExW(IntPtr hKey, string lpValueName,
        IntPtr lpReserved, out uint lpType, IntPtr lpData, ref uint lpcbData);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern int RegCloseKey(IntPtr hKey);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern int RegEnumKeyExW(IntPtr hKey, uint dwIndex,
        [MarshalAs(UnmanagedType.LPWStr)] System.Text.StringBuilder lpName,
        ref uint lpcchName, IntPtr lpReserved, IntPtr lpClass, IntPtr lpcchClass,
        out long lpftLastWriteTime);

    #endregion

    #region User Accounts (netapi32.dll)

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct USER_INFO_3
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_name;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_password;
        public int usri3_password_age;
        public uint usri3_priv;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_home_dir;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_comment;
        public uint usri3_flags;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_script_path;
        public uint usri3_auth_flags;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_full_name;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_usr_comment;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_parms;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_workstations;
        public int usri3_last_logon;
        public int usri3_last_logoff;
        public int usri3_acct_expires;
        public int usri3_max_storage;
        public int usri3_units_per_week;
        public IntPtr usri3_logon_hours;
        public int usri3_bad_pw_count;
        public int usri3_num_logons;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_logon_server;
        public int usri3_country_code;
        public int usri3_codepage;
        public int usri3_user_id;
        public uint usri3_primary_group_id;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_profile;
        [MarshalAs(UnmanagedType.LPWStr)] public string usri3_home_dir_drive;
        public int usri3_password_expired;
    }

    [DllImport("netapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern int NetUserEnum(
        [MarshalAs(UnmanagedType.LPWStr)] string? servername,
        int level, int filter, out IntPtr bufptr, int prefmaxlen,
        out int entriesread, out int totalentries, out int resume_handle);

    [DllImport("netapi32.dll")]
    public static extern int NetApiBufferFree(IntPtr Buffer);

    #endregion

    #region Services (advapi32.dll)

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ENUM_SERVICE_STATUS_PROCESS
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string lpServiceName;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpDisplayName;
        public SERVICE_STATUS_PROCESS ServiceStatusProcess;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct QUERY_SERVICE_CONFIGW
    {
        public uint dwServiceType;
        public uint dwStartType;
        public uint dwErrorControl;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpBinaryPathName;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpLoadOrderGroup;
        public uint dwTagId;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpDependencies;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpServiceStartName;
        [MarshalAs(UnmanagedType.LPWStr)] public string lpDisplayName;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumServicesStatusExW(IntPtr hSCManager, uint infoLevel,
        uint dwServiceType, uint dwServiceState, IntPtr lpServices, uint cbBufSize,
        out uint pcbBytesNeeded, out uint lpServicesReturned, ref uint lpResumeHandle,
        string? pszGroupName);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryServiceConfigW(IntPtr hService, IntPtr lpServiceConfig,
        uint cbBufSize, out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName,
        uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryServiceStatusEx(IntPtr hService, uint InfoLevel,
        IntPtr lpBuffer, uint cbBufSize, out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern int CloseServiceHandle(IntPtr hSCObject);

    #endregion

    #region Helpers

    /// <summary>Convert a raw uint IPv4 address to dotted string.</summary>
    public static string UIntToIpString(uint addr)
    {
        return $"{(addr >> 24) & 0xFF}.{(addr >> 16) & 0xFF}.{(addr >> 8) & 0xFF}.{addr & 0xFF}";
    }

    /// <summary>Convert a byte array IPv6 address to colon-hex string.</summary>
    public static string BytesToIpv6String(byte[] addr)
    {
        if (addr == null || addr.Length != 16) return "::";
        return string.Join(":", Enumerable.Range(0, 8)
            .Select(i => (addr[i * 2] << 8 | addr[i * 2 + 1]).ToString("x")));
    }

    /// <summary>Convert network byte order port to host byte order.</summary>
    public static ushort Ntohs(uint netPort)
    {
        return (ushort)System.Net.IPAddress.NetworkToHostOrder((short)(netPort & 0xFFFF));
    }

    public static DateTime FileTimeToDateTime(long fileTime)
    {
        if (fileTime <= 0) return DateTime.MinValue;
        return DateTime.FromFileTimeUtc(fileTime).ToLocalTime();
    }

    #endregion
}
