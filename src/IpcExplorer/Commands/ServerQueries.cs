using System.Runtime.InteropServices;
using IpcExplorer.Core;
using static IpcExplorer.Native.NativeMethods;

namespace IpcExplorer.Commands;

/// <summary>Consultas y acciones sobre el servidor SMB local a través de srvsvc (NetAPI).</summary>
public static class ServerQueries
{
    public sealed record Session(string Client, string User, uint Opens, uint Seconds, uint Idle, bool Guest,
        bool NoEncryption, string ClientType, string Transport, int Level);

    public sealed record OpenFile(uint Id, string Path, string User, uint Permissions, uint Locks);

    /// <summary>NetSessionEnum: nivel 502 (con transporte y tipo de cliente) o 10 si no hay permisos.</summary>
    public static List<Session> Sessions(out string? error)
    {
        var list = new List<Session>();
        error = null;
        int resume = 0;
        int rc = NetSessionEnum(null, null, null, 502, out IntPtr buf, MAX_PREFERRED_LENGTH, out int read, out _, ref resume);
        if (rc == NERR_Success || rc == ERROR_MORE_DATA)
        {
            try
            {
                int size = Marshal.SizeOf<SESSION_INFO_502>();
                for (int i = 0; i < read; i++)
                {
                    var s = Marshal.PtrToStructure<SESSION_INFO_502>(buf + i * size);
                    list.Add(new Session(s.sesi502_cname ?? "?", s.sesi502_username ?? "",
                        s.sesi502_num_opens, s.sesi502_time, s.sesi502_idle_time,
                        (s.sesi502_user_flags & 1) != 0, (s.sesi502_user_flags & 2) != 0,
                        s.sesi502_cltype_name ?? "", s.sesi502_transport ?? "", 502));
                }
            }
            finally { NetApiBufferFree(buf); }
            return list;
        }

        resume = 0;
        rc = NetSessionEnum(null, null, null, 10, out buf, MAX_PREFERRED_LENGTH, out read, out _, ref resume);
        if (rc != NERR_Success && rc != ERROR_MORE_DATA) { error = ShareService.NetError(rc); return list; }
        try
        {
            int size = Marshal.SizeOf<SESSION_INFO_10>();
            for (int i = 0; i < read; i++)
            {
                var s = Marshal.PtrToStructure<SESSION_INFO_10>(buf + i * size);
                list.Add(new Session(s.sesi10_cname ?? "?", s.sesi10_username ?? "", 0, s.sesi10_time, s.sesi10_idle_time,
                    false, false, "", "", 10));
            }
        }
        finally { NetApiBufferFree(buf); }
        return list;
    }

    public static IReadOnlyList<ChoiceItem> SessionChoices()
    {
        try
        {
            return Sessions(out _)
                .Select(s => new ChoiceItem($"{s.Client}|{s.User}", $"{s.Client} · {(s.User.Length == 0 ? "(anónimo)" : s.User)}"))
                .ToList();
        }
        catch { return Array.Empty<ChoiceItem>(); }
    }

    /// <summary>NetFileEnum nivel 3: ficheros y pipes que los clientes SMB tienen abiertos.</summary>
    public static List<OpenFile> OpenFiles(out string? error)
    {
        var list = new List<OpenFile>();
        error = null;
        IntPtr resume = IntPtr.Zero;
        int rc = NetFileEnum(null, null, null, 3, out IntPtr buf, MAX_PREFERRED_LENGTH, out int read, out _, ref resume);
        if (rc != NERR_Success && rc != ERROR_MORE_DATA) { error = ShareService.NetError(rc); return list; }
        try
        {
            int size = Marshal.SizeOf<FILE_INFO_3>();
            for (int i = 0; i < read; i++)
            {
                var f = Marshal.PtrToStructure<FILE_INFO_3>(buf + i * size);
                list.Add(new OpenFile(f.fi3_id, f.fi3_pathname ?? "", f.fi3_username ?? "", f.fi3_permissions, f.fi3_num_locks));
            }
        }
        finally { NetApiBufferFree(buf); }
        return list;
    }

    public static IReadOnlyList<ChoiceItem> OpenFileChoices()
    {
        try { return OpenFiles(out _).Select(f => new ChoiceItem(f.Id.ToString(), $"#{f.Id} {f.Path} ← {f.User}")).ToList(); }
        catch { return Array.Empty<ChoiceItem>(); }
    }

    /// <summary>NetStatisticsGet("LanmanServer", 0) → STAT_SERVER_0.</summary>
    internal static STAT_SERVER_0? Statistics(out string? error)
    {
        error = null;
        int rc = NetStatisticsGet(null, "LanmanServer", 0, 0, out IntPtr buf);
        if (rc != NERR_Success) { error = ShareService.NetError(rc); return null; }
        try { return Marshal.PtrToStructure<STAT_SERVER_0>(buf); }
        finally { NetApiBufferFree(buf); }
    }

    /// <summary>NetServerGetInfo nivel 101.</summary>
    internal static SERVER_INFO_101? Info(out string? error)
    {
        error = null;
        int rc = NetServerGetInfo(null, 101, out IntPtr buf);
        if (rc != NERR_Success) { error = ShareService.NetError(rc); return null; }
        try { return Marshal.PtrToStructure<SERVER_INFO_101>(buf); }
        finally { NetApiBufferFree(buf); }
    }

    public static string ServerTypeText(uint type)
    {
        var flags = new (uint Bit, string Name)[]
        {
            (0x1, "estación de trabajo"), (0x2, "servidor"), (0x4, "SQL Server"), (0x8, "controlador de dominio"),
            (0x10, "DC de reserva"), (0x20, "servidor de hora"), (0x100, "miembro de dominio"), (0x200, "servidor de impresión"),
            (0x1000, "Windows NT"), (0x8000, "Windows NT Server"), (0x10000, "explorador potencial"),
            (0x20000, "explorador de reserva"), (0x40000, "explorador maestro"), (0x400000, "Windows"),
            (0x800000, "raíz DFS"), (0x2000000, "Terminal Server"),
        };
        var names = flags.Where(f => (type & f.Bit) != 0).Select(f => f.Name).ToList();
        return $"0x{type:X8}" + (names.Count > 0 ? " (" + string.Join(", ", names) + ")" : "");
    }

    /// <summary>NetServerTransportEnum nivel 1: transportes del servidor (NetBT, TCP directo...).</summary>
    public static List<(string Name, string Network, uint Vcs, string Domain)> Transports(out string? error)
    {
        var list = new List<(string, string, uint, string)>();
        error = null;
        int resume = 0;
        int rc = NetServerTransportEnum(null, 1, out IntPtr buf, MAX_PREFERRED_LENGTH, out int read, out _, ref resume);
        if (rc != NERR_Success && rc != ERROR_MORE_DATA) { error = ShareService.NetError(rc); return list; }
        try
        {
            int size = Marshal.SizeOf<SERVER_TRANSPORT_INFO_1>();
            for (int i = 0; i < read; i++)
            {
                var t = Marshal.PtrToStructure<SERVER_TRANSPORT_INFO_1>(buf + i * size);
                list.Add((t.svti1_transportname ?? "", t.svti1_networkaddress ?? "", t.svti1_numberofvcs, t.svti1_domain ?? ""));
            }
        }
        finally { NetApiBufferFree(buf); }
        return list;
    }

    public static void DeleteSession(string client, string user)
    {
        string unc = client.StartsWith(@"\\") ? client : @"\\" + client;
        int rc = NetSessionDel(null, unc, string.IsNullOrEmpty(user) ? null : user);
        if (rc != NERR_Success) throw new InvalidOperationException("NetSessionDel: " + ShareService.NetError(rc));
    }

    public static void CloseFile(uint id)
    {
        int rc = NetFileClose(null, id);
        if (rc != NERR_Success) throw new InvalidOperationException("NetFileClose: " + ShareService.NetError(rc));
    }
}
