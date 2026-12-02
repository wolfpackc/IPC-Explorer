using System.Runtime.InteropServices;
using System.Text;
using IpcExplorer.Core;
using IpcExplorer.Visualization;
using NtApiDotNet;
using static IpcExplorer.Native.NativeMethods;

namespace IpcExplorer.Commands;

/// <summary>
/// Recursos compartidos: enumeración (srvsvc), seguridad del recurso y de la carpeta, contenido
/// vía SMB (\\host\recurso) o vía ruta local, metadatos y recurso de laboratorio.
/// </summary>
public static class ShareService
{
    public const string LabShareName = "IPCX_Lab";

    public sealed class ShareEntry
    {
        public string Name { get; init; } = "";
        public uint Type { get; init; }
        public string Remark { get; init; } = "";
        public string? Path { get; init; }
        public uint? CurrentUses { get; init; }
        public int? MaxUses { get; init; }
        public string? Sddl { get; init; }
        public int Level { get; init; }
        public string TypeText => TypeName(Type);
        public bool IsIpc => (Type & 0xFF) == 3;
        public bool IsSpecial => (Type & 0x80000000) != 0;
    }

    public static string TypeName(uint type)
    {
        string basic = (type & 0xFF) switch
        {
            0 => "Disco", 1 => "Impresora", 2 => "Dispositivo", 3 => "IPC (pipes)", _ => "Tipo " + (type & 0xFF),
        };
        if ((type & 0x80000000) != 0) basic += " · administrativo";
        if ((type & 0x40000000) != 0) basic += " · temporal";
        return basic;
    }

    /// <summary>"localhost" o vacío = este equipo (servidor null en NetAPI).</summary>
    public static string? ServerArg(string? host) =>
        string.IsNullOrWhiteSpace(host) || host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        host == "127.0.0.1" || host == "." ? null : @"\\" + host.TrimStart('\\');

    /// <summary>
    /// NetShareEnum → NetrShareEnum (srvsvc). Intenta el nivel 502 (ruta, usos y SD; requiere
    /// administrador), luego el 2 y por último el 1 (nombre, tipo y comentario).
    /// </summary>
    public static List<ShareEntry> Enumerate(string? host, out int level, out string? error)
    {
        var list = new List<ShareEntry>();
        error = null;
        string? server = ServerArg(host);
        foreach (int lv in new[] { 502, 2, 1 })
        {
            int resume = 0;
            int rc = NetShareEnum(server, lv, out IntPtr buf, MAX_PREFERRED_LENGTH, out int read, out _, ref resume);
            if (rc == ERROR_ACCESS_DENIED) { error = SystemContext.Denied; continue; }
            if (rc != NERR_Success && rc != ERROR_MORE_DATA) { error = NetError(rc); break; }
            try
            {
                for (int i = 0; i < read; i++)
                {
                    switch (lv)
                    {
                        case 502:
                        {
                            var s = Marshal.PtrToStructure<SHARE_INFO_502>(buf + i * Marshal.SizeOf<SHARE_INFO_502>());
                            list.Add(new ShareEntry
                            {
                                Name = s.shi502_netname ?? "", Type = s.shi502_type, Remark = s.shi502_remark ?? "",
                                Path = s.shi502_path, CurrentUses = s.shi502_current_uses, MaxUses = s.shi502_max_uses,
                                Sddl = SdToSddl(s.shi502_security_descriptor), Level = 502,
                            });
                            break;
                        }
                        case 2:
                        {
                            var s = Marshal.PtrToStructure<SHARE_INFO_2>(buf + i * Marshal.SizeOf<SHARE_INFO_2>());
                            list.Add(new ShareEntry
                            {
                                Name = s.shi2_netname ?? "", Type = s.shi2_type, Remark = s.shi2_remark ?? "",
                                Path = s.shi2_path, CurrentUses = s.shi2_current_uses, MaxUses = unchecked((int)s.shi2_max_uses), Level = 2,
                            });
                            break;
                        }
                        default:
                        {
                            var s = Marshal.PtrToStructure<SHARE_INFO_1>(buf + i * Marshal.SizeOf<SHARE_INFO_1>());
                            list.Add(new ShareEntry { Name = s.shi1_netname ?? "", Type = s.shi1_type, Remark = s.shi1_remark ?? "", Level = 1 });
                            break;
                        }
                    }
                }
            }
            finally { NetApiBufferFree(buf); }
            level = lv;
            error = null;
            return list.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }
        level = 0;
        return list;
    }

    public static IReadOnlyList<ChoiceItem> ShareChoices()
    {
        try
        {
            return Enumerate(null, out _, out _)
                .Select(s => new ChoiceItem(s.Name, $"{s.Name}  ·  {s.TypeText}"))
                .ToList();
        }
        catch { return Array.Empty<ChoiceItem>(); }
    }

    public static IReadOnlyList<ChoiceItem> DiskShareChoices()
    {
        try
        {
            return Enumerate(null, out _, out _).Where(s => (s.Type & 0xFF) == 0)
                .Select(s => new ChoiceItem(s.Name, $"{s.Name}  ·  {s.TypeText}"))
                .ToList();
        }
        catch { return Array.Empty<ChoiceItem>(); }
    }

    /// <summary>NetShareGetInfo nivel 502: ruta local y SD del recurso (permisos de recurso compartido).</summary>
    public static (string? Path, string? Sddl, string? Error) GetShareSecurity(string? host, string share)
    {
        int rc = NetShareGetInfo(ServerArg(host), share, 502, out IntPtr buf);
        if (rc != NERR_Success) return (null, null, NetError(rc));
        try
        {
            var s = Marshal.PtrToStructure<SHARE_INFO_502>(buf);
            return (s.shi502_path, SdToSddl(s.shi502_security_descriptor), null);
        }
        finally { NetApiBufferFree(buf); }
    }

    /// <summary>GetNamedSecurityInfo(SE_FILE_OBJECT) de una ruta local o UNC → SecurityDescriptor de NtApiDotNet.</summary>
    public static (SecurityDescriptor? Sd, string? Error) GetFileSecurity(string path)
    {
        int rc = GetNamedSecurityInfoW(path, SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            out _, out _, out _, out _, out IntPtr sd);
        if (rc != 0) return (null, rc == 5 ? SystemContext.Denied : new System.ComponentModel.Win32Exception(rc).Message);
        try
        {
            string? sddl = SdToSddl(sd);
            return sddl is null ? (null, "No se pudo convertir el SD") : (new SecurityDescriptor(sddl), null);
        }
        finally { LocalFree(sd); }
    }

    /// <summary>Permisos de recurso compartido: máscaras con nombre (Lectura / Cambio / Control total).</summary>
    public static string ShareMaskText(uint mask) => mask switch
    {
        0x001F01FF => "Control total",
        0x001301BF => "Cambiar",
        0x001200A9 => "Leer",
        0x10000000 => "Control total (GENERIC_ALL)",
        _ => $"0x{mask:X8}",
    };

    public static string DescribeShareSd(string sddl)
    {
        var sd = new SecurityDescriptor(sddl);
        var sb = new StringBuilder();
        if (sd.Dacl is null || sd.Dacl.NullAcl) return "  DACL nula: acceso total para todos\n";
        foreach (var ace in sd.Dacl)
            sb.AppendLine($"  {(ace.IsDeniedAce ? "DENEGAR" : "PERMITIR"),-9} {SystemContext.SidName(ace.Sid),-40} {ShareMaskText(ace.Mask.Access)}");
        sb.AppendLine($"  SDDL: {sddl}");
        return sb.ToString();
    }

    /// <summary>Ruta UNC del recurso: el acceso pasa por el redirector SMB aunque sea este mismo equipo.</summary>
    public static string UncPath(string? host, string share) =>
        $@"\\{(string.IsNullOrWhiteSpace(host) ? "localhost" : host.TrimStart('\\'))}\{share}";

    /// <summary>Publica en el mapa el camino que recorre un acceso a un recurso por SMB.</summary>
    public static List<FlowStep> SmbPath(FlowOperation flow, string what)
    {
        return new List<FlowStep>
        {
            flow.Step(Nodes.App, Nodes.SmbClient, "CreateFile / FindFirstFile UNC"),
            flow.Step(Nodes.SmbClient, Nodes.Tcpip, "TCP 445 (loopback)"),
            flow.Step(Nodes.Tcpip, Nodes.SmbServer, "SMB2 NEGOTIATE / SESSION_SETUP"),
            flow.Step(Nodes.SmbServer, Nodes.Lsass, "Autenticación (Kerberos / NTLM)"),
            flow.Step(Nodes.SmbServer, Nodes.Shares, "TREE_CONNECT " + what),
            flow.Step(Nodes.Shares, Nodes.Fs, "CREATE / QUERY_DIRECTORY"),
        };
    }

    public static void CloseAll(List<FlowStep> steps, bool ok, bool denied, string? detail)
    {
        // Las respuestas vuelven en orden inverso.
        for (int i = steps.Count - 1; i >= 0; i--)
        {
            if (ok) steps[i].Ok(i == steps.Count - 1 ? detail : null);
            else if (denied) steps[i].Denied(i == steps.Count - 1 ? detail : null);
            else steps[i].Fail(i == steps.Count - 1 ? detail : null);
        }
    }

    // ---- recurso de laboratorio ---------------------------------------------------------------

    /// <summary>
    /// Crea la carpeta de laboratorio con ficheros de ejemplo (texto, CSV, JSON, imagen BMP) y la
    /// comparte como IPCX_Lab con permisos de recurso "Todos: Leer, Administradores: Control total".
    /// API: NetShareAdd nivel 502 → NetrShareAdd (srvsvc).
    /// </summary>
    public static string CreateLabShare()
    {
        string dir = AppPaths.LabShareFolder;
        Directory.CreateDirectory(Path.Combine(dir, "documentos"));
        Directory.CreateDirectory(Path.Combine(dir, "fotos"));
        File.WriteAllText(Path.Combine(dir, "LEEME.txt"),
            "Recurso compartido de laboratorio creado por IPC Explorer V2.\r\n" +
            "Sirve para practicar la exploración de recursos por SMB sin tocar datos reales.\r\n" +
            "Se elimina con el comando \"Eliminar el recurso de laboratorio\" (la carpeta se conserva).\r\n", Encoding.UTF8);
        File.WriteAllText(Path.Combine(dir, "documentos", "inventario.csv"),
            "equipo;servicio;puerto\r\nSRV01;LanmanServer;445\r\nSRV01;RpcSs;135\r\nPC07;Spooler;445\r\n", Encoding.UTF8);
        File.WriteAllText(Path.Combine(dir, "documentos", "config.json"),
            "{\r\n  \"share\": \"IPCX_Lab\",\r\n  \"permisos\": \"Todos: lectura\",\r\n  \"proposito\": \"laboratorio\"\r\n}\r\n", Encoding.UTF8);
        File.WriteAllBytes(Path.Combine(dir, "fotos", "cuadricula.bmp"), ImageInfo.SampleBitmap());
        File.WriteAllBytes(Path.Combine(dir, "fotos", "miniatura.bmp"), ImageInfo.SampleBitmap(96, 64));

        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("D:(A;;0x1200a9;;;WD)(A;;FA;;;BA)", SDDL_REVISION_1,
                out IntPtr sd, out _))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "ConvertStringSecurityDescriptor");
        try
        {
            var info = new SHARE_INFO_502
            {
                shi502_netname = LabShareName,
                shi502_type = STYPE_DISKTREE,
                shi502_remark = "Laboratorio de IPC Explorer V2 (solo lectura)",
                shi502_permissions = ACCESS_ALL,
                shi502_max_uses = -1,
                shi502_path = dir,
                shi502_security_descriptor = sd,
            };
            int rc = NetShareAdd(null, 502, ref info, out int parmErr);
            if (rc == NERR_DuplicateShare) return dir;
            if (rc != NERR_Success) throw new InvalidOperationException($"NetShareAdd: {NetError(rc)} (parámetro {parmErr})");
        }
        finally { LocalFree(sd); }
        return dir;
    }

    /// <summary>NetShareDel → NetrShareDel. Solo se permite sobre IPCX_Lab.</summary>
    public static void DeleteLabShare()
    {
        int rc = NetShareDel(null, LabShareName, 0);
        if (rc != NERR_Success && rc != NERR_NetNameNotFound) throw new InvalidOperationException("NetShareDel: " + NetError(rc));
    }

    public static string NetError(int rc) => rc switch
    {
        0 => "correcto",
        ERROR_ACCESS_DENIED => SystemContext.Denied,
        NERR_ServerNotStarted => "el servicio Servidor no está iniciado",
        NERR_NetNameNotFound => "el recurso no existe",
        NERR_DuplicateShare => "el recurso ya existe",
        NERR_ClientNameNotFound => "no existe una sesión con ese cliente",
        53 => "no se encuentra la ruta de red (servidor inaccesible)",
        1722 => "el servidor RPC no está disponible",
        _ => $"error {rc} ({new System.ComponentModel.Win32Exception(rc).Message})",
    };

    // ---- named pipes: pruebas de disponibilidad ------------------------------------------------

    /// <summary>WaitNamedPipe con 1 ms: ¿hay una instancia libre? No conecta con el servidor del pipe.</summary>
    public static (bool Available, int Error) PipeHasFreeInstance(string pipe)
    {
        bool ok = WaitNamedPipeW(@"\\.\pipe\" + pipe, 1);
        return (ok, ok ? 0 : Marshal.GetLastWin32Error());
    }

    /// <summary>
    /// Abre \\host\pipe\nombre con CreateFile (solo FILE_READ_ATTRIBUTES): la petición viaja por
    /// el cliente SMB hasta IPC$ del servidor, igual que una conexión remota real. Así se ve el
    /// efecto de PIPE_REJECT_REMOTE_CLIENTS y del DACL frente a un token de red.
    /// Ojo: para el servidor del pipe cuenta como un cliente que se conecta y se va.
    /// </summary>
    public static int OpenPipeOverSmb(string host, string pipe)
    {
        using var h = CreateFileW($@"\\{host}\pipe\{pipe}", FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        return h.IsInvalid ? Marshal.GetLastWin32Error() : 0;
    }

    public static string PipeError(int code) => code switch
    {
        0 => "abierto correctamente (y cerrado al instante)",
        2 => "ERROR_FILE_NOT_FOUND: el pipe no existe",
        5 => "ERROR_ACCESS_DENIED: el DACL del pipe o PIPE_REJECT_REMOTE_CLIENTS lo impiden",
        53 => "ERROR_BAD_NETPATH: no se encuentra la ruta de red (¿servidor detenido?)",
        67 => "ERROR_BAD_NET_NAME: IPC$ no disponible",
        121 => "ERROR_SEM_TIMEOUT: todas las instancias están ocupadas",
        231 => "ERROR_PIPE_BUSY: todas las instancias están ocupadas",
        1326 => "ERROR_LOGON_FAILURE: autenticación rechazada",
        _ => $"error {code} ({new System.ComponentModel.Win32Exception(code).Message})",
    };
}
