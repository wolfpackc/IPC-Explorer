using System.Runtime.InteropServices;
using System.Text;
using IpcExplorer.Core;
using IpcExplorer.Native;

namespace IpcExplorer.Providers;

/// <summary>
/// Pestaña 4 — el servidor SMB local como puerta de entrada remota a los named pipes.
/// Reúne: estado del servicio LanmanServer, listeners en 445/139, política de sesión nula,
/// recursos compartidos (IPC$ incluido), sesiones, pipes abiertos ahora por clientes de red
/// y los pipes que el análisis estático considera alcanzables.
/// Todo son consultas locales; no se conecta a ningún equipo ni se cambia configuración.
/// </summary>
public sealed class SmbServerProvider : IIpcProvider
{
    private readonly NamedPipeProvider _pipes;

    public SmbServerProvider(NamedPipeProvider pipes) => _pipes = pipes;

    public string Title => "Servidor SMB";
    public bool HasTree => true;

    public IReadOnlyList<ColumnDef> Columns { get; } = new[]
    {
        new ColumnDef("Categoría", 150),
        new ColumnDef("Nombre", 260),
        new ColumnDef("Valor", 300),
        new ColumnDef("Detalle", 520, IsVerdict: true),
    };

    private static IpcRow Row(string cat, string name, string value, string detail,
        Verdict verdict = Verdict.None, bool denied = false, string? longText = null)
    {
        return new IpcRow(cat + "|" + name, cat, name, value, detail)
        {
            Verdict = verdict,
            AccessDenied = denied,
            Detail = $"{cat.ToUpperInvariant()}  {name}\n{new string('─', 70)}\n  Valor   : {value}\n  Detalle : {detail}\n" +
                     (longText is null ? "" : "\n" + longText),
        };
    }

    public ProviderSnapshot Collect(CancellationToken ct)
    {
        var snap = new ProviderSnapshot();
        var policy = SmbPolicy.Read();

        // ---- Servicio ----------------------------------------------------------------------
        snap.Rows.Add(Row("Servicio", "LanmanServer", policy.ServiceState,
            policy.ServiceRunning ? $"alojado en PID {policy.ServicePid} ({SystemContext.ProcessName(policy.ServicePid)})"
                                  : "sin el servicio Servidor no existe IPC$ ni acceso remoto a pipes",
            policy.ServiceRunning ? Verdict.Allowed : Verdict.Denied,
            longText: "  Fuente  : QueryServiceStatusEx (SERVICE_QUERY_STATUS)\n"));

        // ---- Puertos -------------------------------------------------------------------------
        // Reutiliza la tabla TCP del proveedor de sockets: quién escucha en 445 (SMB directo)
        // y 139 (SMB sobre NetBIOS). Normalmente PID 4 (System), porque escucha srv2.sys/srvnet.sys.
        var sockets = SocketProvider.ReadAll();
        var listeners = sockets.Where(s => s.Protocol.StartsWith("TCP") && s.State == "LISTEN" && (s.LocalPort == 445 || s.LocalPort == 139)).ToList();
        foreach (int port in new[] { 445, 139 })
        {
            var l = listeners.Where(s => s.LocalPort == port).ToList();
            snap.Rows.Add(Row("Puerto", "TCP " + port,
                l.Count > 0 ? "EN ESCUCHA" : "cerrado",
                l.Count > 0 ? string.Join(", ", l.Select(s => $"{s.LocalAddress} (PID {s.Pid} {SystemContext.ProcessName(s.Pid)})").Distinct())
                            : "ningún socket en LISTEN en este puerto",
                l.Count > 0 ? Verdict.Allowed : Verdict.Denied,
                longText: "  Fuente  : GetExtendedTcpTable. Que el puerto escuche no dice nada del firewall,\n            que esta herramienta no consulta.\n"));
        }
        int established = sockets.Count(s => s.Protocol.StartsWith("TCP") && s.LocalPort == 445 && s.State == "ESTABLISHED");

        // ---- Política (registro, solo lectura) ----------------------------------------------
        snap.Rows.Add(Row("Política", "NullSessionPipes",
            policy.NullSessionPipes.Length == 0 ? "(vacío)" : string.Join(", ", policy.NullSessionPipes),
            "pipes que admiten sesión nula aunque RestrictNullSessAccess=1"));
        snap.Rows.Add(Row("Política", "NullSessionShares",
            policy.NullSessionShares.Length == 0 ? "(vacío)" : string.Join(", ", policy.NullSessionShares),
            "recursos accesibles con sesión nula"));
        snap.Rows.Add(Row("Política", "RestrictNullSessAccess", policy.RestrictNullSessAccess ? "1" : "0",
            policy.RestrictNullSessAccess ? "la sesión nula solo llega a lo listado en NullSession*"
                                          : "la sesión nula puede abrir cualquier pipe cuyo DACL lo permita"));
        snap.Rows.Add(Row("Política", "EveryoneIncludesAnonymous", policy.EveryoneIncludesAnonymous ? "1" : "0",
            policy.EveryoneIncludesAnonymous ? "el token anónimo incluye Todos (S-1-1-0)" : "el token anónimo NO incluye Todos"));
        snap.Rows.Add(Row("Política", "SMB1", policy.Smb1, "protocolo SMBv1 en el servidor"));
        snap.Rows.Add(Row("Política", "SMB2", policy.Smb2, "protocolo SMBv2/v3 en el servidor"));
        snap.Rows.Add(Row("Política", "RequireSecuritySignature", policy.RequireSigning, "firma SMB obligatoria"));
        if (policy.ReadError is not null)
            snap.Rows.Add(Row("Política", "(error de lectura)", SystemContext.Denied, policy.ReadError, denied: true));

        // ---- Recursos compartidos -----------------------------------------------------------
        var shares = ReadShares(out string? shareError);
        foreach (var s in shares)
            snap.Rows.Add(Row("Recurso", s.Name, s.Type, s.Extra));
        if (shareError is not null)
            snap.Rows.Add(Row("Recurso", "(enumeración)", shareError, "NetShareEnum", denied: shareError == SystemContext.Denied));

        // ---- Sesiones -------------------------------------------------------------------------
        var sessions = ReadSessions(out string? sessError);
        foreach (var s in sessions)
            snap.Rows.Add(Row("Sesión", s.Client, s.User, s.Extra));
        if (sessError is not null)
            snap.Rows.Add(Row("Sesión", "(enumeración)", sessError, "NetSessionEnum nivel 10", denied: sessError == SystemContext.Denied));

        // ---- Pipes abiertos ahora mismo por clientes de red ---------------------------------
        var open = ReadOpenFiles(out string? fileError);
        foreach (var f in open)
            snap.Rows.Add(Row(f.IsPipe ? "Pipe en uso (red)" : "Fichero en uso (red)", $"{f.Path}  #{f.Id}", f.User, f.Extra));
        if (fileError is not null)
            snap.Rows.Add(Row("Pipe en uso (red)", "(enumeración)", fileError, "NetFileEnum nivel 3 requiere administrador",
                denied: fileError == SystemContext.Denied));

        // ---- Pipes expuestos según el análisis estático --------------------------------------
        // Si la pestaña de pipes aún no se ha cargado, se pide una lectura al otro proveedor.
        if (_pipes.LastPipes.Count == 0)
        {
            try { _pipes.Collect(ct, policy); } catch (OperationCanceledException) { throw; } catch { }
        }
        var pipes = _pipes.LastPipes;
        var exposed = pipes.Where(p => p.Remote?.Verdict == Verdict.Allowed).OrderBy(p => p.Name).ToList();
        int unknown = pipes.Count(p => p.Remote?.Verdict == Verdict.Unknown);
        foreach (var p in exposed)
            snap.Rows.Add(Row("Pipe expuesto", p.Name,
                p.Pid >= 0 ? $"PID {p.Pid} {SystemContext.ProcessName(p.Pid)}" : "dueño no disponible",
                p.Remote!.Short, Verdict.Allowed, longText: p.Remote.Long));

        // ---- Esqueleto: SMB -> IPC$ -> pipes -> procesos ---------------------------------
        var root = new TreeNodeInfo($"SMB · LanmanServer {policy.ServiceState}",
            policy.ServiceRunning ? Verdict.Allowed : Verdict.Denied);
        var transport = root.Add(new TreeNodeInfo("Transporte"));
        foreach (int port in new[] { 445, 139 })
        {
            bool up = listeners.Any(s => s.LocalPort == port);
            transport.Add(new TreeNodeInfo($"TCP {port} · {(up ? "en escucha" : "cerrado")}", up ? Verdict.Allowed : Verdict.Denied));
        }
        transport.Add(new TreeNodeInfo($"{established} conexiones TCP establecidas en 445 · {sessions.Count} sesiones SMB"));

        var sharesNode = root.Add(new TreeNodeInfo($"Recursos compartidos ({shares.Count})"));
        TreeNodeInfo? ipc = null;
        foreach (var s in shares)
        {
            var n = sharesNode.Add(new TreeNodeInfo($"{s.Name} · {s.Type}"));
            if (s.Name.Equals("IPC$", StringComparison.OrdinalIgnoreCase)) ipc = n;
        }
        ipc ??= sharesNode.Add(new TreeNodeInfo(
            policy.ServiceRunning ? "IPC$ · (no enumerado)" : "IPC$ · no existe (servicio detenido)",
            policy.ServiceRunning ? Verdict.Unknown : Verdict.Denied));

        var exposedNode = ipc.Add(new TreeNodeInfo($"Pipes alcanzables ({exposed.Count})", Verdict.Allowed));
        foreach (var p in exposed)
        {
            var pn = exposedNode.Add(new TreeNodeInfo("\\pipe\\" + p.Name, Verdict.Allowed, p.Remote!.Long));
            pn.Add(new TreeNodeInfo(p.Pid >= 0 ? $"PID {p.Pid} · {SystemContext.ProcessName(p.Pid)}" : "proceso no disponible"));
            pn.Add(new TreeNodeInfo(p.Remote.Short["PERMITIDO · ".Length..]));
        }
        ipc.Add(new TreeNodeInfo($"Pipes denegados ({pipes.Count - exposed.Count - unknown})", Verdict.Denied,
            "Consulta el motivo exacto de cada uno en la pestaña Named Pipes."));
        if (unknown > 0)
            ipc.Add(new TreeNodeInfo($"Pipes sin veredicto ({unknown})", Verdict.Unknown,
                "No se pudo leer su DACL. Ejecuta como administrador para reducir este grupo."));

        var inUse = ipc.Add(new TreeNodeInfo(fileError is null
            ? $"En uso ahora por clientes de red ({open.Count(f => f.IsPipe)})" : $"En uso ahora: {fileError}",
            fileError is null ? Verdict.None : Verdict.Unknown));
        foreach (var f in open.Where(f => f.IsPipe))
            inUse.Add(new TreeNodeInfo($"{f.Path} ← {f.User}"));

        snap.Tree = root;
        snap.Status = $"LanmanServer {policy.ServiceState} · {shares.Count} recursos · {sessions.Count} sesiones · " +
                      $"{exposed.Count} pipes alcanzables de {pipes.Count}" +
                      (SystemContext.IsAdmin ? "" : " · sin administrador: sesiones y ficheros abiertos pueden faltar");
        return snap;
    }

    // ------------------------------------------------------------------------------------------

    private sealed record ShareEntry(string Name, string Type, string Extra);
    private sealed record SessionEntry(string Client, string User, string Extra);
    private sealed record OpenEntry(uint Id, string Path, string User, string Extra, bool IsPipe);

    private static string ErrorText(int rc) => rc switch
    {
        NativeMethods.ERROR_ACCESS_DENIED => SystemContext.Denied,
        2114 => "servicio Servidor no iniciado",        // NERR_ServerNotStarted
        _ => "error " + rc,
    };

    private static string ShareType(uint type)
    {
        string basic = (type & 0xFF) switch
        {
            0 => "disco", 1 => "cola de impresión", 2 => "dispositivo", 3 => "IPC (pipes)", _ => "tipo " + (type & 0xFF),
        };
        if ((type & 0x80000000) != 0) basic += ", administrativo";   // STYPE_SPECIAL
        if ((type & 0x40000000) != 0) basic += ", temporal";         // STYPE_TEMPORARY
        return basic;
    }

    /// <summary>
    /// API: NetShareEnum. Nivel 2 (ruta local y usos actuales) exige administrador;
    /// si se deniega se cae al nivel 1 (nombre, tipo y comentario), que no lo exige.
    /// </summary>
    private static List<ShareEntry> ReadShares(out string? error)
    {
        var list = new List<ShareEntry>();
        error = null;
        int resume = 0;
        int rc = NativeMethods.NetShareEnum(null, 2, out IntPtr buf, NativeMethods.MAX_PREFERRED_LENGTH,
            out int read, out _, ref resume);
        if (rc == NativeMethods.NERR_Success)
        {
            try
            {
                int size = Marshal.SizeOf<NativeMethods.SHARE_INFO_2>();
                for (int i = 0; i < read; i++)
                {
                    var s = Marshal.PtrToStructure<NativeMethods.SHARE_INFO_2>(buf + i * size);
                    list.Add(new ShareEntry(s.shi2_netname ?? "", ShareType(s.shi2_type),
                        $"ruta: {(string.IsNullOrEmpty(s.shi2_path) ? "(ninguna)" : s.shi2_path)} · usos: {s.shi2_current_uses} · {s.shi2_remark}"));
                }
            }
            finally { NativeMethods.NetApiBufferFree(buf); }
            return list;
        }

        resume = 0;
        rc = NativeMethods.NetShareEnum(null, 1, out buf, NativeMethods.MAX_PREFERRED_LENGTH, out read, out _, ref resume);
        if (rc != NativeMethods.NERR_Success) { error = ErrorText(rc); return list; }
        try
        {
            int size = Marshal.SizeOf<NativeMethods.SHARE_INFO_1>();
            for (int i = 0; i < read; i++)
            {
                var s = Marshal.PtrToStructure<NativeMethods.SHARE_INFO_1>(buf + i * size);
                list.Add(new ShareEntry(s.shi1_netname ?? "", ShareType(s.shi1_type),
                    $"{s.shi1_remark} · ruta y usos: {SystemContext.Denied} (nivel 2 requiere administrador)"));
            }
        }
        finally { NativeMethods.NetApiBufferFree(buf); }
        return list;
    }

    /// <summary>API: NetSessionEnum nivel 10 (equipo cliente, usuario, duración e inactividad).</summary>
    private static List<SessionEntry> ReadSessions(out string? error)
    {
        var list = new List<SessionEntry>();
        error = null;
        int resume = 0;
        int rc = NativeMethods.NetSessionEnum(null, null, null, 10, out IntPtr buf, NativeMethods.MAX_PREFERRED_LENGTH,
            out int read, out _, ref resume);
        if (rc != NativeMethods.NERR_Success) { error = ErrorText(rc); return list; }
        try
        {
            int size = Marshal.SizeOf<NativeMethods.SESSION_INFO_10>();
            for (int i = 0; i < read; i++)
            {
                var s = Marshal.PtrToStructure<NativeMethods.SESSION_INFO_10>(buf + i * size);
                list.Add(new SessionEntry(s.sesi10_cname ?? "?",
                    string.IsNullOrEmpty(s.sesi10_username) ? "(sesión nula / anónimo)" : s.sesi10_username,
                    $"activa {s.sesi10_time} s · inactiva {s.sesi10_idle_time} s"));
            }
        }
        finally { NativeMethods.NetApiBufferFree(buf); }
        return list;
    }

    /// <summary>
    /// API: NetFileEnum nivel 3. Lista lo que los clientes SMB tienen abierto; los pipes
    /// abiertos vía IPC$ aparecen con rutas tipo "\PIPE\srvsvc". Requiere administrador.
    /// </summary>
    private static List<OpenEntry> ReadOpenFiles(out string? error)
    {
        var list = new List<OpenEntry>();
        error = null;
        IntPtr resume = IntPtr.Zero;
        int rc = NativeMethods.NetFileEnum(null, null, null, 3, out IntPtr buf, NativeMethods.MAX_PREFERRED_LENGTH,
            out int read, out _, ref resume);
        if (rc != NativeMethods.NERR_Success) { error = ErrorText(rc); return list; }
        try
        {
            int size = Marshal.SizeOf<NativeMethods.FILE_INFO_3>();
            for (int i = 0; i < read; i++)
            {
                var f = Marshal.PtrToStructure<NativeMethods.FILE_INFO_3>(buf + i * size);
                string path = f.fi3_pathname ?? "";
                bool pipe = path.Contains("\\PIPE\\", StringComparison.OrdinalIgnoreCase);
                list.Add(new OpenEntry(f.fi3_id, path, f.fi3_username ?? "?",
                    $"permisos 0x{f.fi3_permissions:X} · bloqueos {f.fi3_num_locks}", pipe));
            }
        }
        finally { NativeMethods.NetApiBufferFree(buf); }
        return list;
    }
}
