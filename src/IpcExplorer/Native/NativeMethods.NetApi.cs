using System.Runtime.InteropServices;

namespace IpcExplorer.Native;

/// <summary>
/// NetAPI (netapi32). Cada función Net* es un cliente RPC ya hecho: marshaliza la llamada
/// NDR a la interfaz srvsvc (MS-SRVS, UUID 4b324fc8-1670-01d3-1278-5a47bf6ee188) que
/// implementa el servicio Servidor. Con servidor null el destino es el equipo local.
/// </summary>
internal static partial class NativeMethods
{
    public const int NERR_NetNameNotFound = 2310;
    public const int NERR_DuplicateShare = 2118;
    public const int NERR_ClientNameNotFound = 2312;
    public const int NERR_ServerNotStarted = 2114;
    public const uint STYPE_DISKTREE = 0;
    public const uint ACCESS_ALL = 0x7F;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SHARE_INFO_502
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi502_netname;
        public uint shi502_type;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi502_remark;
        public uint shi502_permissions;
        public int shi502_max_uses;
        public uint shi502_current_uses;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi502_path;
        [MarshalAs(UnmanagedType.LPWStr)] public string? shi502_passwd;
        public uint shi502_reserved;
        public IntPtr shi502_security_descriptor;   // SD autorrelativo (permisos del recurso)
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SESSION_INFO_502
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string? sesi502_cname;
        [MarshalAs(UnmanagedType.LPWStr)] public string? sesi502_username;
        public uint sesi502_num_opens;
        public uint sesi502_time;
        public uint sesi502_idle_time;
        public uint sesi502_user_flags;            // SESS_GUEST = 1, SESS_NOENCRYPTION = 2
        [MarshalAs(UnmanagedType.LPWStr)] public string? sesi502_cltype_name;
        [MarshalAs(UnmanagedType.LPWStr)] public string? sesi502_transport;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct STAT_SERVER_0
    {
        public uint sts0_start;
        public uint sts0_fopens;
        public uint sts0_devopens;
        public uint sts0_jobsqueued;
        public uint sts0_sopens;
        public uint sts0_stimedout;
        public uint sts0_serrorout;
        public uint sts0_pwerrors;
        public uint sts0_permerrors;
        public uint sts0_syserrors;
        public uint sts0_bytessent_low;
        public uint sts0_bytessent_high;
        public uint sts0_bytesrcvd_low;
        public uint sts0_bytesrcvd_high;
        public uint sts0_avresponse;
        public uint sts0_reqbufneed;
        public uint sts0_bigbufneed;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SERVER_INFO_101
    {
        public uint sv101_platform_id;
        [MarshalAs(UnmanagedType.LPWStr)] public string? sv101_name;
        public uint sv101_version_major;
        public uint sv101_version_minor;
        public uint sv101_type;
        [MarshalAs(UnmanagedType.LPWStr)] public string? sv101_comment;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SERVER_TRANSPORT_INFO_1
    {
        public uint svti1_numberofvcs;
        [MarshalAs(UnmanagedType.LPWStr)] public string? svti1_transportname;
        public IntPtr svti1_transportaddress;
        public uint svti1_transportaddresslength;
        [MarshalAs(UnmanagedType.LPWStr)] public string? svti1_networkaddress;
        [MarshalAs(UnmanagedType.LPWStr)] public string? svti1_domain;
    }

    /// <summary>NetShareGetInfo: un recurso concreto. Nivel 502 (con su SD) exige administrador.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetShareGetInfo(string? serverName, string netName, int level, out IntPtr buffer);

    /// <summary>NetShareAdd → NetrShareAdd. Crea un recurso compartido (requiere administrador).</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetShareAdd(string? serverName, int level, ref SHARE_INFO_502 info, out int parmErr);

    /// <summary>NetShareDel → NetrShareDel. Elimina un recurso compartido (no borra la carpeta).</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetShareDel(string? serverName, string netName, int reserved);

    /// <summary>NetSessionDel → NetrSessionDel. Cierra la sesión SMB de un cliente.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetSessionDel(string? serverName, string? uncClientName, string? userName);

    /// <summary>NetFileClose → NetrFileClose. Fuerza el cierre de un fichero o pipe abierto por red.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetFileClose(string? serverName, uint fileId);

    /// <summary>NetStatisticsGet("LanmanServer", 0) → contadores STAT_SERVER_0 del servidor.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetStatisticsGet(string? serverName, string service, int level, int options, out IntPtr buffer);

    /// <summary>NetServerGetInfo nivel 101: plataforma, versión, tipo de servidor y comentario.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetServerGetInfo(string? serverName, int level, out IntPtr buffer);

    /// <summary>NetServerTransportEnum: transportes (NetBT, TCP directo...) a los que está enlazado el servidor.</summary>
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int NetServerTransportEnum(string? serverName, int level, out IntPtr buffer, int prefMaxLen,
        out int entriesRead, out int totalEntries, ref int resumeHandle);
}
