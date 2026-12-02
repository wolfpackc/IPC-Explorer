using System.Runtime.InteropServices;

namespace IpcExplorer.Native;

/// <summary>
/// Declaraciones P/Invoke de las API Win32 que NtApiDotNet no cubre.
/// Todas son llamadas de CONSULTA: ninguna crea, modifica ni borra configuración.
/// </summary>
internal static partial class NativeMethods
{
    // ---- iphlpapi.dll: tablas de sockets con PID dueño ----------------------------------

    public const int AF_INET = 2;
    public const int AF_INET6 = 23;
    public const int TCP_TABLE_OWNER_PID_ALL = 5;   // TCP_TABLE_CLASS
    public const int UDP_TABLE_OWNER_PID = 1;       // UDP_TABLE_CLASS
    public const int ERROR_INSUFFICIENT_BUFFER = 122;

    /// <summary>GetExtendedTcpTable: conexiones y listeners TCP con el PID que posee el socket.</summary>
    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern int GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder,
        int ulAf, int tableClass, int reserved);

    /// <summary>GetExtendedUdpTable: endpoints UDP con el PID que posee el socket.</summary>
    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern int GetExtendedUdpTable(IntPtr pUdpTable, ref int pdwSize, bool bOrder,
        int ulAf, int tableClass, int reserved);

    // ---- kernel32.dll: named pipes ------------------------------------------------------

    /// <summary>
    /// GetNamedPipeServerProcessId: PID del proceso que creó el extremo servidor.
    /// Internamente es NtFsControlFile(FSCTL_PIPE_GET_PIPE_ATTRIBUTE, "ServerProcessId").
    /// </summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetNamedPipeServerProcessId(SafeHandle pipe, out uint serverProcessId);

    // ---- advapi32.dll: Service Control Manager (solo consulta de estado) -----------------

    public const uint SC_MANAGER_CONNECT = 0x0001;
    public const uint SERVICE_QUERY_STATUS = 0x0004;
    public const int SC_STATUS_PROCESS_INFO = 0;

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

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenService(IntPtr scm, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel,
        out SERVICE_STATUS_PROCESS status, int bufSize, out int bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseServiceHandle(IntPtr handle);

    // ---- netapi32.dll: servidor SMB local (srvsvc) --------------------------------------

    public const int MAX_PREFERRED_LENGTH = -1;
    public const int NERR_Success = 0;
    public const int ERROR_ACCESS_DENIED = 5;
    public const int ERROR_MORE_DATA = 234;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHARE_INFO_1
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi1_netname;
        public uint shi1_type;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi1_remark;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHARE_INFO_2
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi2_netname;
        public uint shi2_type;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi2_remark;
        public uint shi2_permissions;
        public uint shi2_max_uses;
        public uint shi2_current_uses;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi2_path;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi2_passwd;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SESSION_INFO_10
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? sesi10_cname;
        [MarshalAs(UnmanagedType.LPWStr)] public string? sesi10_username;
        public uint sesi10_time;
        public uint sesi10_idle_time;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct FILE_INFO_3
    {
        public uint fi3_id;
        public uint fi3_permissions;
        public uint fi3_num_locks;
        [MarshalAs(UnmanagedType.LPWStr)] public string? fi3_pathname;
        [MarshalAs(UnmanagedType.LPWStr)] public string? fi3_username;
    }

    /// <summary>NetShareEnum: recursos compartidos del servidor (nivel 1 sin admin, nivel 2 con admin).</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetShareEnum(string? serverName, int level, out IntPtr buffer, int prefMaxLen,
        out int entriesRead, out int totalEntries, ref int resumeHandle);

    /// <summary>NetSessionEnum: sesiones SMB establecidas contra este equipo.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetSessionEnum(string? serverName, string? uncClientName, string? userName, int level,
        out IntPtr buffer, int prefMaxLen, out int entriesRead, out int totalEntries, ref int resumeHandle);

    /// <summary>NetFileEnum: ficheros y PIPES abiertos ahora mismo a través del servidor SMB.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetFileEnum(string? serverName, string? basePath, string? userName, int level,
        out IntPtr buffer, int prefMaxLen, out int entriesRead, out int totalEntries, ref IntPtr resumeHandle);

    [DllImport("netapi32.dll")]
    public static extern int NetApiBufferFree(IntPtr buffer);

    // ---- dwmapi.dll: barra de título oscura de nuestras propias ventanas ---------------

    public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
