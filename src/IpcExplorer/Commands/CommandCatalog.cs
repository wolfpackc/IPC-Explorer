using System.Globalization;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using IpcExplorer.Config;
using IpcExplorer.Core;
using IpcExplorer.Providers;
using IpcExplorer.Visualization;
using NtApiDotNet;

namespace IpcExplorer.Commands;

/// <summary>
/// Catálogo de comandos predefinidos. Ninguno acepta texto libre: los parámetros salen de
/// listas generadas en vivo o son números acotados. Los que modifican el sistema lo declaran
/// (Modifies = true) y la interfaz pide confirmación antes de ejecutarlos.
/// </summary>
public static class CommandCatalog
{
    public const string CatIpc = "Información IPC";
    public const string CatRpc = "RPC (endpoint mapper y srvsvc)";
    public const string CatShares = "Recursos compartidos";
    public const string CatServer = "Servidor y sesiones SMB";
    public const string CatSecurity = "Seguridad y tokens";
    public const string CatNet = "Conectividad y pruebas de protocolo";
    public const string CatSystem = "Estado del sistema";
    public const string CatActions = "Acciones (modifican el sistema)";

    private static List<CommandDefinition>? _all;
    public static IReadOnlyList<CommandDefinition> All => _all ??= Build();

    public static CommandDefinition? Find(string id) => All.FirstOrDefault(c => c.Id == id);

    // ---- parámetros reutilizables ----------------------------------------------------------------
    private static CommandParameter PipeParam() => new()
    {
        Name = "pipe", Label = "Named pipe", Choices = IpcInventory.PipeChoices, Default = "srvsvc",
        Help = "Pipes existentes ahora mismo en \\Device\\NamedPipe.",
    };
    private static CommandParameter ShareParam(bool diskOnly = false) => new()
    {
        Name = "share", Label = "Recurso compartido",
        Choices = diskOnly ? ShareService.DiskShareChoices : ShareService.ShareChoices,
        Help = "Recursos que publica este equipo (NetShareEnum).",
    };
    private static CommandParameter TargetParam() => new()
    {
        Name = "target", Label = "Destino (solo este equipo)", Choices = IpcInventory.LocalTargets, Default = "127.0.0.1",
    };
    private static CommandParameter LimitParam(int def = 500) => new()
    {
        Name = "limit", Label = "Máximo de elementos", Kind = ParamKind.Number, Min = 10, Max = 20000, Default = def.ToString(),
    };

    private static List<CommandDefinition> Build() => new()
    {
        // =========================================================================================
        //  INFORMACIÓN IPC
        // =========================================================================================
        new()
        {
            Id = "ipc.pipes", Category = CatIpc, Title = "Enumerar named pipes",
            Description = "Lista todos los named pipes del sistema con sus instancias actuales y máximas.",
            Apis = "NtOpenFile(\\Device\\NamedPipe\\) + NtQueryDirectoryFile(FileDirectoryInformation)",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Pipes, "NtQueryDirectoryFile");
                var pipes = IpcInventory.Pipes();
                step.Ok($"{pipes.Count} pipes");
                FlowBus.SetNodeInfo(Nodes.Pipes, pipes.Count.ToString());
                var r = CommandResult.Ok($"{pipes.Count} named pipes").Table("Nombre", "Instancias", "Máximo", "Ruta Win32");
                foreach (var p in pipes)
                    r.Add(p.Name, p.Instances.ToString(), p.MaxInstances is < 0 or >= 255 ? "∞" : p.MaxInstances.ToString(), @"\\.\pipe\" + p.Name);
                return r;
            },
        },
        new()
        {
            Id = "ipc.alpc", Category = CatIpc, Title = "Enumerar puertos ALPC de \\RPC Control",
            Description = "Lista los puertos ALPC con nombre del directorio \\RPC Control, donde publican sus endpoints " +
                          "los servidores RPC locales (ncalrpc). Los nombres LRPC-xxxx son endpoints dinámicos.",
            Apis = "NtOpenDirectoryObject + NtQueryDirectoryObject",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Alpc, "NtQueryDirectoryObject(\\RPC Control)");
                var items = IpcInventory.ObjectDirectory(@"\RPC Control").Where(e => e.Type == "ALPC Port").ToList();
                step.Ok($"{items.Count} puertos");
                FlowBus.SetNodeInfo(Nodes.Alpc, items.Count.ToString());
                var r = CommandResult.Ok($"{items.Count} puertos ALPC en \\RPC Control").Table("Nombre", "Ruta completa", "Clase");
                foreach (var (name, _) in items)
                    r.Add(name, @"\RPC Control\" + name, name.StartsWith("LRPC-", StringComparison.OrdinalIgnoreCase) ? "endpoint dinámico" : "endpoint con nombre");
                return r;
            },
        },
        new()
        {
            Id = "ipc.objdir", Category = CatIpc, Title = "Listar un directorio del Object Manager",
            Description = "Muestra los objetos con nombre de un directorio del espacio de nombres del kernel (como WinObj).",
            Apis = "NtOpenDirectoryObject(DIRECTORY_QUERY) + NtQueryDirectoryObject",
            Parameters = new[] { new CommandParameter { Name = "dir", Label = "Directorio", Choices = IpcInventory.ObjectDirectories, Default = @"\RPC Control" } },
            Execute = ctx =>
            {
                string dir = ctx.Arg("dir");
                var step = ctx.Flow.Step(Nodes.App, Nodes.Alpc, "NtQueryDirectoryObject(" + dir + ")");
                List<(string Name, string Type)> items;
                try { items = IpcInventory.ObjectDirectory(dir); }
                catch (UnauthorizedAccessException ex) { step.Denied(ex.Message); throw; }
                step.Ok($"{items.Count} objetos");
                var r = CommandResult.Ok($"{items.Count} objetos en {dir}").Table("Nombre", "Tipo");
                foreach (var (name, type) in items) r.Add(name, type);
                var byType = items.GroupBy(i => i.Type).OrderByDescending(g => g.Count()).Select(g => $"{g.Key}: {g.Count()}");
                r.Text = "Por tipo: " + string.Join(" · ", byType);
                return r;
            },
        },
        new()
        {
            Id = "ipc.objsd", Category = CatIpc, Title = "Security descriptor de un directorio del Object Manager",
            Description = "Abre el directorio pidiendo READ_CONTROL y muestra su SD: quién puede crear objetos " +
                          "(por ejemplo, puertos ALPC en \\RPC Control) y quién puede listarlo.",
            Apis = "NtOpenDirectoryObject(READ_CONTROL) + NtQuerySecurityObject",
            Parameters = new[] { new CommandParameter { Name = "dir", Label = "Directorio", Choices = IpcInventory.ObjectDirectories, Default = @"\RPC Control" } },
            Execute = ctx =>
            {
                string dir = ctx.Arg("dir");
                var step = ctx.Flow.Step(Nodes.App, Nodes.Srm, "SeAccessCheck(READ_CONTROL) " + dir);
                using var open = NtDirectory.Open(dir, null, DirectoryAccessRights.ReadControl, false);
                if (!open.IsSuccess) { step.Denied(open.Status.ToString()); return CommandResult.Fail($"{dir}: {open.Status}", denied: true); }
                var sd = open.Result.GetSecurityDescriptor(SecurityFormatter.Wanted, false);
                if (!sd.IsSuccess) { step.Denied(sd.Status.ToString()); return CommandResult.Fail($"NtQuerySecurityObject: {sd.Status}", denied: true); }
                step.Ok();
                return CommandResult.Ok($"SD de {dir}: {SecurityFormatter.Summary(sd.Result)}",
                    SecurityFormatter.Describe(sd.Result, typeof(DirectoryAccessRights)));
            },
        },
        new()
        {
            Id = "ipc.pipesd", Category = CatIpc, Title = "Dueño y DACL de un named pipe",
            Description = "Abre el extremo cliente solo con READ_CONTROL | FILE_READ_ATTRIBUTES (sin leer ni escribir datos), " +
                          "obtiene el PID del servidor y el SD, y cierra.",
            Apis = "NtOpenFile + GetNamedPipeServerProcessId (FSCTL_PIPE_GET_PIPE_ATTRIBUTE) + NtQuerySecurityObject",
            Parameters = new[] { PipeParam() },
            Execute = ctx =>
            {
                string pipe = ctx.Arg("pipe");
                var toNpfs = ctx.Flow.Step(Nodes.App, Nodes.Pipes, "NtOpenFile(READ_CONTROL)");
                var toSrm = ctx.Flow.Step(Nodes.Pipes, Nodes.Srm, "SeAccessCheck");
                using var file = NtFile.Open(@"\Device\NamedPipe\" + pipe, null,
                    FileAccessRights.ReadControl | FileAccessRights.ReadAttributes | FileAccessRights.Synchronize,
                    FileShareMode.Read | FileShareMode.Write, FileOpenOptions.NonDirectoryFile | FileOpenOptions.SynchronousIoNonAlert, false);
                if (!file.IsSuccess)
                {
                    bool denied = file.Status == NtStatus.STATUS_ACCESS_DENIED;
                    if (denied) { toSrm.Denied(); toNpfs.Denied(); } else { toSrm.Fail(file.Status.ToString()); toNpfs.Fail(); }
                    return CommandResult.Fail($"{pipe}: {file.Status}", denied: denied);
                }
                toSrm.Ok();
                toNpfs.Ok();
                int pid = Native.NativeMethods.GetNamedPipeServerProcessId(file.Result.Handle, out uint p) ? (int)p : -1;
                var sd = file.Result.GetSecurityDescriptor(SecurityFormatter.Wanted, false);
                var text = new StringBuilder();
                text.AppendLine($"Pipe     : \\\\.\\pipe\\{pipe}");
                text.AppendLine($"Servidor : {(pid >= 0 ? $"PID {pid} ({SystemContext.ProcessName(pid)})" : "no disponible")}");
                text.AppendLine();
                text.Append(SecurityFormatter.Describe(sd.IsSuccess ? sd.Result : null, typeof(FileAccessRights)));
                return CommandResult.Ok($"{pipe} · servidor {(pid >= 0 ? SystemContext.ProcessName(pid) : "?")} · " +
                                        SecurityFormatter.Summary(sd.IsSuccess ? sd.Result : null), text.ToString());
            },
        },
        new()
        {
            Id = "ipc.pipewait", Category = CatIpc, Title = "¿Tiene el pipe una instancia libre? (sin conectar)",
            Description = "Pregunta a NPFS si hay una instancia del pipe esperando cliente. No establece conexión con el servidor del pipe.",
            Apis = "WaitNamedPipeW(\\\\.\\pipe\\nombre, 1 ms) → FSCTL_PIPE_WAIT",
            Parameters = new[] { PipeParam() },
            Execute = ctx =>
            {
                string pipe = ctx.Arg("pipe");
                var step = ctx.Flow.Step(Nodes.App, Nodes.Pipes, "FSCTL_PIPE_WAIT");
                var (ok, err) = ShareService.PipeHasFreeInstance(pipe);
                if (ok) { step.Ok("instancia libre"); return CommandResult.Ok($"{pipe}: hay al menos una instancia libre esperando cliente."); }
                step.Fail(ShareService.PipeError(err));
                return CommandResult.Fail($"{pipe}: {ShareService.PipeError(err)}");
            },
        },
        new()
        {
            Id = "ipc.pipesmb", Category = CatIpc, Title = "Abrir un pipe a través de SMB (\\\\equipo\\pipe\\nombre)",
            Description = "Abre el pipe por la ruta de red de ESTE equipo: la petición sale por el cliente SMB, entra por " +
                          "IPC$ del servidor y se evalúa con un token de red. Comprueba de verdad si el pipe es alcanzable " +
                          "remotamente (incluido PIPE_REJECT_REMOTE_CLIENTS). Para el servidor del pipe cuenta como una " +
                          "conexión de cliente que se cierra al instante.",
            Apis = "CreateFileW(\\\\host\\pipe\\x, FILE_READ_ATTRIBUTES) → SMB2 CREATE sobre IPC$",
            Parameters = new[] { PipeParam(), new CommandParameter { Name = "host", Label = "Ruta de este equipo", Choices = IpcInventory.SmbHosts, Default = "127.0.0.1" } },
            Execute = ctx =>
            {
                string pipe = ctx.Arg("pipe"), host = ctx.Arg("host");
                var steps = new List<FlowStep>
                {
                    ctx.Flow.Step(Nodes.App, Nodes.SmbClient, "CreateFile UNC"),
                    ctx.Flow.Step(Nodes.SmbClient, Nodes.Tcpip, "TCP 445"),
                    ctx.Flow.Step(Nodes.Tcpip, Nodes.SmbServer, "SMB2 SESSION_SETUP"),
                    ctx.Flow.Step(Nodes.SmbServer, Nodes.Lsass, "Token de red"),
                    ctx.Flow.Step(Nodes.SmbServer, Nodes.Ipc, "TREE_CONNECT IPC$"),
                    ctx.Flow.Step(Nodes.Ipc, Nodes.Pipes, "SMB2 CREATE " + pipe),
                };
                int code = ShareService.OpenPipeOverSmb(host, pipe);
                ShareService.CloseAll(steps, code == 0, code == 5, ShareService.PipeError(code));
                string unc = $@"\\{host}\pipe\{pipe}";
                return code == 0
                    ? CommandResult.Ok($"{unc}: accesible por SMB con tus credenciales.")
                    : CommandResult.Fail($"{unc}: {ShareService.PipeError(code)}", denied: code == 5);
            },
        },
        new()
        {
            Id = "ipc.listen", Category = CatIpc, Title = "Puertos en escucha (TCP y UDP) con su proceso",
            Description = "Endpoints TCP en LISTEN y UDP enlazados, con el proceso que los posee.",
            Apis = "GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) + GetExtendedUdpTable(UDP_TABLE_OWNER_PID)",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Tcpip, "GetExtendedTcpTable");
                var all = SocketProvider.ReadAll().Where(s => s.State == "LISTEN" || s.Protocol.StartsWith("UDP")).ToList();
                step.Ok($"{all.Count} endpoints");
                var r = CommandResult.Ok($"{all.Count} endpoints en escucha").Table("Protocolo", "Dirección", "Puerto", "PID", "Proceso");
                foreach (var s in all.OrderBy(s => s.LocalPort))
                    r.Add(s.Protocol, s.LocalAddress.ToString(), s.LocalPort.ToString(), s.Pid.ToString(), SystemContext.ProcessName(s.Pid));
                return r;
            },
        },
        new()
        {
            Id = "ipc.procsock", Category = CatIpc, Title = "Sockets de un proceso",
            Description = "Todas las conexiones y puertos de un proceso concreto.",
            Apis = "GetExtendedTcpTable / GetExtendedUdpTable filtrado por PID",
            Parameters = new[] { new CommandParameter { Name = "pid", Label = "Proceso", Choices = IpcInventory.SocketProcesses } },
            Execute = ctx =>
            {
                int pid = ctx.IntArg("pid");
                var step = ctx.Flow.Step(Nodes.App, Nodes.Tcpip, $"Tablas TCP/UDP (PID {pid})");
                var all = SocketProvider.ReadAll().Where(s => s.Pid == pid).ToList();
                step.Ok();
                var r = CommandResult.Ok($"{SystemContext.ProcessName(pid)} (PID {pid}): {all.Count} sockets").Table("Protocolo", "Local", "Remoto", "Estado");
                foreach (var s in all)
                    r.Add(s.Protocol, $"{s.LocalAddress}:{s.LocalPort}", s.RemoteAddress is null ? "*" : $"{s.RemoteAddress}:{s.RemotePort}", s.State);
                return r;
            },
        },

        // =========================================================================================
        //  RPC
        // =========================================================================================
        new()
        {
            Id = "rpc.epm", Category = CatRpc, Title = "Endpoints del endpoint mapper",
            Description = "Lista cada interfaz RPC registrada y dónde escucha: puerto ALPC (ncalrpc), named pipe (ncacn_np) " +
                          "o puerto TCP (ncacn_ip_tcp). Es la tabla que consultan los clientes RPC para encontrar un servicio.",
            Apis = "RpcMgmtEpEltInqBegin / RpcMgmtEpEltInqNextW / RpcBindingToStringBindingW (rpcrt4)",
            Execute = ctx =>
            {
                var toRpc = ctx.Flow.Step(Nodes.App, Nodes.Rpc, "ept_lookup (epmapper)");
                var toAlpc = ctx.Flow.Step(Nodes.Rpc, Nodes.Alpc, "ALPC \\RPC Control\\epmapper");
                var eps = RpcEndpointMapper.Enumerate();
                toAlpc.Ok(); toRpc.Ok($"{eps.Count} endpoints");
                FlowBus.SetNodeInfo(Nodes.Rpc, eps.Count.ToString());
                var r = CommandResult.Ok($"{eps.Count} endpoints · {eps.Select(e => e.Interface).Distinct().Count()} interfaces")
                    .Table("Interfaz conocida", "UUID", "Versión", "Transporte", "Endpoint", "Anotación");
                foreach (var e in eps.OrderBy(e => e.KnownName.Length == 0).ThenBy(e => e.KnownName).ThenBy(e => e.Protocol))
                    r.Add(e.KnownName, e.Interface.ToString(), e.Version, RpcEndpointMapper.ProtocolText(e.Protocol), e.Endpoint_, e.Annotation);
                r.Text = "Por transporte: " + string.Join(" · ",
                    eps.GroupBy(e => RpcEndpointMapper.ProtocolText(e.Protocol)).Select(g => $"{g.Key}: {g.Count()}"));
                return r;
            },
        },
        new()
        {
            Id = "rpc.serverinfo", Category = CatRpc, Title = "NetrServerGetInfo: información del servidor",
            Description = "Llama a srvsvc para obtener plataforma, versión, nombre, tipo de servidor y comentario.",
            Apis = "NetServerGetInfo(101) → RPC srvsvc opnum 21 (NetrServerGetInfo)",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrServerGetInfo");
                var info = ServerQueries.Info(out var err);
                if (info is null) { step.Fail(err); return CommandResult.Fail(err ?? "error"); }
                step.Ok();
                var i = info.Value;
                return CommandResult.Ok($"{i.sv101_name} · versión {i.sv101_version_major}.{i.sv101_version_minor}",
                    $"Nombre       : {i.sv101_name}\nPlataforma   : {i.sv101_platform_id} (500 = NT)\n" +
                    $"Versión      : {i.sv101_version_major}.{i.sv101_version_minor}\nTipo         : {ServerQueries.ServerTypeText(i.sv101_type)}\n" +
                    $"Comentario   : {i.sv101_comment}\n");
            },
        },
        new()
        {
            Id = "rpc.transports", Category = CatRpc, Title = "NetrServerTransportEnum: transportes del servidor",
            Description = "Transportes a los que está enlazado el servidor SMB (TCP directo en 445, NetBT en 139 por interfaz).",
            Apis = "NetServerTransportEnum(1) → RPC srvsvc NetrServerTransportEnum",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrServerTransportEnum");
                var list = ServerQueries.Transports(out var err);
                if (err is not null) { step.Fail(err); return CommandResult.Fail(err); }
                step.Ok();
                var r = CommandResult.Ok($"{list.Count} transportes").Table("Transporte", "Dirección de red", "Circuitos", "Dominio");
                foreach (var t in list) r.Add(t.Name, t.Network, t.Vcs.ToString(), t.Domain);
                return r;
            },
        },
        new()
        {
            Id = "rpc.stats", Category = CatRpc, Title = "NetrServerStatisticsGet: contadores del servidor",
            Description = "Sesiones abiertas, errores de contraseña y de permisos, bytes enviados/recibidos desde el arranque del servicio.",
            Apis = "NetStatisticsGet(\"LanmanServer\", 0) → STAT_SERVER_0",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrServerStatisticsGet");
                var st = ServerQueries.Statistics(out var err);
                if (st is null) { step.Fail(err); return CommandResult.Fail(err ?? "error", denied: err == SystemContext.Denied); }
                step.Ok();
                var s = st.Value;
                ulong sent = (ulong)s.sts0_bytessent_high << 32 | s.sts0_bytessent_low;
                ulong recv = (ulong)s.sts0_bytesrcvd_high << 32 | s.sts0_bytesrcvd_low;
                var r = CommandResult.Ok($"{s.sts0_sopens} sesiones · {s.sts0_pwerrors} errores de contraseña · {s.sts0_permerrors} errores de permisos")
                    .Table("Contador", "Valor");
                r.Add("Inicio de las estadísticas", DateTimeOffset.FromUnixTimeSeconds(s.sts0_start).LocalDateTime.ToString("g"));
                r.Add("Ficheros abiertos", s.sts0_fopens.ToString());
                r.Add("Sesiones iniciadas", s.sts0_sopens.ToString());
                r.Add("Sesiones caducadas", s.sts0_stimedout.ToString());
                r.Add("Sesiones terminadas por error", s.sts0_serrorout.ToString());
                r.Add("Errores de contraseña", s.sts0_pwerrors.ToString());
                r.Add("Errores de permisos", s.sts0_permerrors.ToString());
                r.Add("Errores de sistema", s.sts0_syserrors.ToString());
                r.Add("Bytes enviados", FormatBytes(sent));
                r.Add("Bytes recibidos", FormatBytes(recv));
                return r;
            },
        },

        // =========================================================================================
        //  RECURSOS COMPARTIDOS
        // =========================================================================================
        new()
        {
            Id = "sh.list", Category = CatShares, Title = "Listar recursos compartidos",
            Description = "Todos los recursos que publica este equipo, incluidos IPC$ y los administrativos (C$, ADMIN$).",
            Apis = "NetShareEnum(502 → 2 → 1) → RPC srvsvc NetrShareEnum",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrShareEnum");
                var shares = ShareService.Enumerate(null, out int level, out string? err);
                if (err is not null) { step.Fail(err); return CommandResult.Fail(err); }
                step.Ok($"{shares.Count} recursos (nivel {level})");
                ctx.Flow.Note(Nodes.SmbServer, Nodes.Shares, $"{shares.Count} recursos", FlowStatus.Success);
                FlowBus.SetNodeInfo(Nodes.Shares, shares.Count.ToString());
                var r = CommandResult.Ok($"{shares.Count} recursos (información de nivel {level}" +
                                         (level < 502 ? "; ejecuta como administrador para ver rutas y permisos" : "") + ")")
                    .Table("Nombre", "Tipo", "Ruta local", "Usos", "Comentario", "Permisos del recurso");
                foreach (var s in shares)
                    r.Add(s.Name, s.TypeText, s.Path ?? "—", s.CurrentUses?.ToString() ?? "—", s.Remark,
                        s.Sddl is null ? "—" : SummarizeShareSd(s.Sddl));
                return r;
            },
        },
        new()
        {
            Id = "sh.perm", Category = CatShares, Title = "Permisos de un recurso compartido",
            Description = "Lee el security descriptor del recurso (los permisos de \"Compartir\", distintos de los NTFS). " +
                          "El acceso efectivo por red es la intersección de ambos.",
            Apis = "NetShareGetInfo(502) → shi502_security_descriptor → ConvertSecurityDescriptorToStringSecurityDescriptor",
            RequiresAdmin = true,
            Parameters = new[] { ShareParam() },
            Execute = ctx =>
            {
                string share = ctx.Arg("share");
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrShareGetInfo(502)");
                var (path, sddl, err) = ShareService.GetShareSecurity(null, share);
                if (err is not null) { step.Fail(err); return CommandResult.Fail(err, denied: err == SystemContext.Denied); }
                step.Ok();
                string text = $"Recurso : {share}\nRuta    : {path}\n\n" +
                              (sddl is null ? "Sin security descriptor propio: se aplican los permisos predeterminados (Todos: Leer).\n"
                                            : ShareService.DescribeShareSd(sddl));
                return CommandResult.Ok($"{share}: {(sddl is null ? "permisos predeterminados" : SummarizeShareSd(sddl))}", text);
            },
        },
        new()
        {
            Id = "sh.ntfs", Category = CatShares, Title = "Permisos NTFS de la carpeta compartida",
            Description = "Propietario y DACL de la carpeta que hay detrás del recurso (leídos directamente del disco).",
            Apis = "NetShareGetInfo(502) para la ruta + GetNamedSecurityInfoW(SE_FILE_OBJECT)",
            RequiresAdmin = true,
            Parameters = new[] { ShareParam(diskOnly: true) },
            Execute = ctx =>
            {
                string share = ctx.Arg("share");
                var (path, _, err) = ShareService.GetShareSecurity(null, share);
                if (err is not null || string.IsNullOrEmpty(path)) return CommandResult.Fail(err ?? "El recurso no tiene ruta local");
                var step = ctx.Flow.Step(Nodes.App, Nodes.Fs, "GetNamedSecurityInfo " + path);
                var (sd, sdErr) = ShareService.GetFileSecurity(path);
                if (sd is null) { step.Denied(sdErr); return CommandResult.Fail(sdErr ?? "error", denied: true); }
                step.Ok();
                return CommandResult.Ok($"{path}: {SecurityFormatter.Summary(sd)}",
                    $"Carpeta: {path}\n\n" + SecurityFormatter.Describe(sd, typeof(FileAccessRights)));
            },
        },
        new()
        {
            Id = "sh.dir", Category = CatShares, Title = "Listar el contenido de un recurso por SMB",
            Description = "Recorre el recurso por su ruta UNC (\\\\localhost\\recurso): cada listado es una petición SMB real " +
                          "a este mismo equipo, con tus credenciales y los permisos de recurso + NTFS.",
            Apis = "FindFirstFileExW/FindNextFileW sobre UNC → SMB2 TREE_CONNECT + CREATE + QUERY_DIRECTORY",
            Parameters = new[]
            {
                ShareParam(diskOnly: true),
                new CommandParameter { Name = "depth", Label = "Profundidad", Kind = ParamKind.Number, Min = 1, Max = 5, Default = "2" },
                LimitParam(),
            },
            Execute = ctx =>
            {
                string share = ctx.Arg("share");
                string root = ShareService.UncPath(null, share);
                int depth = ctx.IntArg("depth"), limit = ctx.IntArg("limit");
                var steps = ShareService.SmbPath(ctx.Flow, share);
                var r = new CommandResult().Table("Ruta relativa", "Tipo", "Tamaño", "Modificado", "Atributos");
                int dirs = 0, files = 0; long bytes = 0;
                try
                {
                    Walk(new DirectoryInfo(root), root, depth, limit, r, ref dirs, ref files, ref bytes, ctx.Token);
                    ShareService.CloseAll(steps, true, false, $"{files} ficheros");
                }
                catch (UnauthorizedAccessException ex) { ShareService.CloseAll(steps, false, true, ex.Message); return CommandResult.Fail($"{root}: acceso denegado", ex.Message, true); }
                catch (IOException ex) { ShareService.CloseAll(steps, false, false, ex.Message); return CommandResult.Fail($"{root}: {ex.Message}"); }
                r.Summary = $"{root}: {dirs} carpetas, {files} ficheros, {FormatBytes((ulong)bytes)}" + (r.Rows.Count >= limit ? " (límite alcanzado)" : "");
                return r;
            },
        },
        new()
        {
            Id = "sh.meta", Category = CatShares, Title = "Inventario de tipos de archivo de un recurso",
            Description = "Recorre el recurso por SMB y resume cuántas imágenes, documentos, vídeos, ejecutables, etc. contiene, " +
                          "su tamaño y los ficheros más grandes y más recientes.",
            Apis = "Enumeración UNC recursiva (SMB2 QUERY_DIRECTORY) + clasificación por extensión",
            Parameters = new[] { ShareParam(diskOnly: true), LimitParam(5000) },
            Execute = ctx =>
            {
                string root = ShareService.UncPath(null, ctx.Arg("share"));
                int limit = ctx.IntArg("limit");
                var steps = ShareService.SmbPath(ctx.Flow, ctx.Arg("share"));
                var files = new List<FileInfo>();
                try
                {
                    var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
                    foreach (var f in new DirectoryInfo(root).EnumerateFiles("*", opts))
                    {
                        ctx.Token.ThrowIfCancellationRequested();
                        files.Add(f);
                        if (files.Count >= limit) break;
                    }
                    ShareService.CloseAll(steps, true, false, $"{files.Count} ficheros");
                }
                catch (UnauthorizedAccessException ex) { ShareService.CloseAll(steps, false, true, ex.Message); return CommandResult.Fail("Acceso denegado", ex.Message, true); }
                catch (IOException ex) { ShareService.CloseAll(steps, false, false, ex.Message); return CommandResult.Fail(ex.Message); }

                var r = CommandResult.Ok($"{files.Count} ficheros · {FormatBytes((ulong)files.Sum(f => SafeLength(f)))}")
                    .Table("Categoría", "Ficheros", "Tamaño total", "Extensiones");
                foreach (var g in files.GroupBy(f => ImageInfo.Category(f.Extension)).OrderByDescending(g => g.Count()))
                    r.Add(g.Key, g.Count().ToString(), FormatBytes((ulong)g.Sum(f => SafeLength(f))),
                        string.Join(" ", g.GroupBy(f => f.Extension.ToLowerInvariant()).OrderByDescending(x => x.Count()).Take(8).Select(x => $"{x.Key}×{x.Count()}")));
                var sb = new StringBuilder("Más grandes:\n");
                foreach (var f in files.OrderByDescending(SafeLength).Take(10)) sb.AppendLine($"  {FormatBytes((ulong)SafeLength(f)),10}  {Rel(root, f.FullName)}");
                sb.AppendLine("\nMás recientes:");
                foreach (var f in files.OrderByDescending(f => f.LastWriteTime).Take(10)) sb.AppendLine($"  {f.LastWriteTime:g}  {Rel(root, f.FullName)}");
                r.Text = sb.ToString();
                return r;
            },
        },
        new()
        {
            Id = "sh.media", Category = CatShares, Title = "Buscar fotos y documentos en un recurso",
            Description = "Localiza imágenes (con formato y dimensiones leídas de la cabecera) o documentos dentro del recurso.",
            Apis = "Enumeración UNC + lectura de cabeceras PNG/JPEG/GIF/BMP (sin decodificar la imagen)",
            Parameters = new[]
            {
                ShareParam(diskOnly: true),
                new CommandParameter
                {
                    Name = "kind", Label = "Buscar", Default = "img",
                    Choices = () => new[] { new ChoiceItem("img", "Fotos e imágenes"), new ChoiceItem("doc", "Documentos"), new ChoiceItem("exe", "Ejecutables y scripts") },
                },
                LimitParam(1000),
            },
            Execute = ctx =>
            {
                string share = ctx.Arg("share"), kind = ctx.Arg("kind");
                string root = ShareService.UncPath(null, share);
                var set = kind switch { "doc" => ImageInfo.DocExt, "exe" => ImageInfo.ExecExt, _ => ImageInfo.ImageExt };
                var steps = ShareService.SmbPath(ctx.Flow, share);
                var r = new CommandResult().Table("Fichero", "Tamaño", "Modificado", "Formato", "Dimensiones");
                try
                {
                    var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true };
                    foreach (var f in new DirectoryInfo(root).EnumerateFiles("*", opts))
                    {
                        ctx.Token.ThrowIfCancellationRequested();
                        if (!set.Contains(f.Extension)) continue;
                        var info = kind == "img" ? ImageInfo.TryRead(f.FullName) : null;
                        r.Add(Rel(root, f.FullName), FormatBytes((ulong)SafeLength(f)), f.LastWriteTime.ToString("g"),
                            info?.Format ?? f.Extension.TrimStart('.').ToUpperInvariant(),
                            info is { Width: > 0 } i ? $"{i.Width}×{i.Height}" : "");
                        if (r.Rows.Count >= ctx.IntArg("limit")) break;
                    }
                    ShareService.CloseAll(steps, true, false, $"{r.Rows.Count} encontrados");
                }
                catch (UnauthorizedAccessException ex) { ShareService.CloseAll(steps, false, true, ex.Message); return CommandResult.Fail("Acceso denegado", ex.Message, true); }
                catch (IOException ex) { ShareService.CloseAll(steps, false, false, ex.Message); return CommandResult.Fail(ex.Message); }
                r.Summary = $"{r.Rows.Count} ficheros encontrados en {root}";
                r.Text = "Para ver una imagen o un documento, usa la pestaña \"Recursos compartidos\": tiene vista previa.";
                return r;
            },
        },
        new()
        {
            Id = "sh.access", Category = CatShares, Title = "Probar acceso a un recurso por SMB",
            Description = "Intenta abrir la raíz del recurso por \\\\localhost\\recurso y dice si se concede o se deniega, y por qué.",
            Apis = "FindFirstFileExW sobre UNC → SMB2 TREE_CONNECT + CREATE",
            Parameters = new[] { ShareParam() },
            Execute = ctx =>
            {
                string share = ctx.Arg("share");
                string root = ShareService.UncPath(null, share);
                var steps = ShareService.SmbPath(ctx.Flow, share);
                try
                {
                    if (share.Equals("IPC$", StringComparison.OrdinalIgnoreCase))
                    {
                        ShareService.CloseAll(steps, true, false, "IPC$ no tiene ficheros");
                        return CommandResult.Ok("IPC$ no contiene ficheros: es el recurso por el que se abren named pipes " +
                                                "(\\\\equipo\\pipe\\nombre). Usa \"Abrir un pipe a través de SMB\".");
                    }
                    int count = Directory.EnumerateFileSystemEntries(root).Take(1000).Count();
                    ShareService.CloseAll(steps, true, false, $"{count} entradas");
                    return CommandResult.Ok($"{root}: acceso concedido ({count} entradas en la raíz).");
                }
                catch (UnauthorizedAccessException ex)
                {
                    ShareService.CloseAll(steps, false, true, ex.Message);
                    return CommandResult.Fail($"{root}: acceso denegado. Los permisos del recurso o los NTFS no te conceden lectura " +
                                              "(los administrativos como C$ requieren un token de administrador sin filtrar).", ex.Message, true);
                }
                catch (IOException ex)
                {
                    ShareService.CloseAll(steps, false, false, ex.Message);
                    return CommandResult.Fail($"{root}: {ex.Message}");
                }
            },
        },
        new()
        {
            Id = "sh.client", Category = CatShares, Title = "Unidades de red y conexiones del cliente SMB",
            Description = "Unidades asignadas y conexiones abiertas de ESTE equipo hacia servidores SMB, con el dialecto negociado.",
            Apis = "Get-SmbMapping + Get-SmbConnection (MSFT_SmbMapping / MSFT_SmbConnection)",
            Execute = ctx => RunPs(ctx, Nodes.SmbClient, "Get-SmbConnection",
                "$m = Get-SmbMapping | Select-Object LocalPath, RemotePath, Status | Format-Table -AutoSize | Out-String -Width 200; " +
                "$c = Get-SmbConnection | Select-Object ServerName, ShareName, UserName, Dialect, NumOpens, Encrypted, Signed | Format-Table -AutoSize | Out-String -Width 200; " +
                "'UNIDADES ASIGNADAS'; if ($m.Trim()) { $m } else { '  (ninguna)' }; 'CONEXIONES ABIERTAS'; if ($c.Trim()) { $c } else { '  (ninguna)' }"),
        },

        // =========================================================================================
        //  SERVIDOR Y SESIONES
        // =========================================================================================
        new()
        {
            Id = "srv.sessions", Category = CatServer, Title = "Sesiones SMB activas",
            Description = "Clientes conectados ahora a este servidor: equipo, usuario, ficheros abiertos, duración, si es invitado o sin cifrar.",
            Apis = "NetSessionEnum(502 → 10) → RPC srvsvc NetrSessionEnum",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrSessionEnum");
                var list = ServerQueries.Sessions(out var err);
                if (err is not null) { step.Fail(err); return CommandResult.Fail(err, denied: err == SystemContext.Denied); }
                step.Ok($"{list.Count} sesiones");
                ctx.Flow.Note(Nodes.SmbServer, Nodes.Sessions, $"{list.Count} sesiones", FlowStatus.Success);
                FlowBus.SetNodeInfo(Nodes.Sessions, list.Count.ToString());
                var r = CommandResult.Ok($"{list.Count} sesiones activas").Table("Cliente", "Usuario", "Abiertos", "Activa", "Inactiva", "Invitado", "Sin cifrado", "Transporte");
                foreach (var s in list)
                    r.Add(s.Client, s.User.Length == 0 ? "(anónimo)" : s.User, s.Level == 502 ? s.Opens.ToString() : "—",
                        TimeSpan.FromSeconds(s.Seconds).ToString(), TimeSpan.FromSeconds(s.Idle).ToString(),
                        s.Level == 502 ? (s.Guest ? "sí" : "no") : "—", s.Level == 502 ? (s.NoEncryption ? "sí" : "no") : "—", s.Transport);
                return r;
            },
        },
        new()
        {
            Id = "srv.files", Category = CatServer, Title = "Ficheros y pipes abiertos por red",
            Description = "Lo que los clientes SMB tienen abierto ahora mismo. Los pipes aparecen como \\PIPE\\nombre.",
            Apis = "NetFileEnum(3) → RPC srvsvc NetrFileEnum",
            RequiresAdmin = true,
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrFileEnum");
                var list = ServerQueries.OpenFiles(out var err);
                if (err is not null) { step.Fail(err); return CommandResult.Fail(err, denied: err == SystemContext.Denied); }
                step.Ok($"{list.Count} abiertos");
                var r = CommandResult.Ok($"{list.Count} ficheros/pipes abiertos ({list.Count(f => f.Path.Contains("\\PIPE\\", StringComparison.OrdinalIgnoreCase))} pipes)")
                    .Table("Id", "Ruta", "Usuario", "Permisos", "Bloqueos");
                foreach (var f in list) r.Add(f.Id.ToString(), f.Path, f.User, $"0x{f.Permissions:X}", f.Locks.ToString());
                return r;
            },
        },
        new()
        {
            Id = "srv.smbsessions", Category = CatServer, Title = "Dialecto, firma y cifrado de cada sesión",
            Description = "Para cada cliente conectado: dialecto SMB, si la sesión está firmada o cifrada y número de ficheros abiertos.",
            Apis = "Get-SmbSession (MSFT_SmbSession)",
            RequiresAdmin = true,
            Execute = ctx => RunPs(ctx, Nodes.Sessions, "Get-SmbSession",
                "$s = Get-SmbSession | Select-Object SessionId, ClientComputerName, ClientUserName, Dialect, NumOpens, SecondsExists, " +
                "@{n='Firmada';e={$_.SessionFlags}}, Encrypted | Format-Table -AutoSize | Out-String -Width 220; if ($s.Trim()) { $s } else { 'No hay sesiones SMB activas.' }"),
        },
        new()
        {
            Id = "srv.shareacc", Category = CatServer, Title = "Permisos de todos los recursos (Get-SmbShareAccess)",
            Description = "Permisos de recurso compartido de cada recurso, según el módulo SmbShare.",
            Apis = "Get-SmbShare | Get-SmbShareAccess (MSFT_SmbShareAccessControlEntry)",
            RequiresAdmin = true,
            Execute = ctx => RunPs(ctx, Nodes.Shares, "Get-SmbShareAccess",
                "Get-SmbShare | Get-SmbShareAccess | Select-Object Name, AccountName, AccessControlType, AccessRight | Format-Table -AutoSize | Out-String -Width 200"),
        },
        new()
        {
            Id = "srv.events", Category = CatServer, Title = "Eventos recientes del servidor SMB",
            Description = "Últimos 60 eventos de los registros Operational, Security y Audit del servidor SMB " +
                          "(accesos SMB1 auditados, fallos de firma, cifrado, autenticaciones rechazadas...).",
            Apis = "Get-WinEvent -LogName Microsoft-Windows-SMBServer/*",
            RequiresAdmin = true,
            Execute = ctx => RunPs(ctx, Nodes.SmbServer, "Get-WinEvent",
                "$logs = 'Microsoft-Windows-SMBServer/Operational','Microsoft-Windows-SMBServer/Security','Microsoft-Windows-SMBServer/Audit'; " +
                "$e = Get-WinEvent -LogName $logs -MaxEvents 60 -ErrorAction SilentlyContinue | Sort-Object TimeCreated -Descending | " +
                "Select-Object TimeCreated, Id, LevelDisplayName, LogName, @{n='Mensaje';e={($_.Message -split \"`n\")[0]}}; " +
                "if ($e) { $e | Format-Table -AutoSize -Wrap | Out-String -Width 240 } else { 'Sin eventos recientes.' }", timeoutMs: 90_000),
        },

        // =========================================================================================
        //  SEGURIDAD Y TOKENS
        // =========================================================================================
        new()
        {
            Id = "sec.token", Category = CatSecurity, Title = "Mi token de acceso",
            Description = "Usuario, grupos (con sus atributos), privilegios, nivel de integridad y elevación del token de este proceso: " +
                          "la identidad que el SRM compara con cada DACL.",
            Apis = "NtOpenProcessToken + NtQueryInformationToken (TokenUser, TokenGroups, TokenPrivileges, TokenIntegrityLevel, TokenElevation)",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Srm, "NtQueryInformationToken");
                var r = TokenReport.Build();
                step.Ok();
                return r;
            },
        },
        new()
        {
            Id = "sec.netsim", Category = CatSecurity, Title = "Simular un acceso de red a un pipe",
            Description = "Reproduce sobre el papel la decisión de srv2 y del SRM para tres tokens de red hipotéticos (sesión nula, " +
                          "usuario autenticado y administrador) contra el DACL del pipe y la política de sesión nula. No envía tráfico.",
            Apis = "NtQuerySecurityObject + lectura de LanmanServer\\Parameters y Lsa + SeAccessCheck simulado",
            Parameters = new[] { PipeParam() },
            Execute = ctx =>
            {
                string pipe = ctx.Arg("pipe");
                var step = ctx.Flow.Step(Nodes.App, Nodes.Pipes, "NtQuerySecurityObject");
                using var file = NtFile.Open(@"\Device\NamedPipe\" + pipe, null,
                    FileAccessRights.ReadControl | FileAccessRights.Synchronize, FileShareMode.Read | FileShareMode.Write,
                    FileOpenOptions.NonDirectoryFile | FileOpenOptions.SynchronousIoNonAlert, false);
                SecurityDescriptor? sd = null;
                if (file.IsSuccess)
                {
                    var q = file.Result.GetSecurityDescriptor(SecurityFormatter.Wanted, false);
                    if (q.IsSuccess) sd = q.Result;
                }
                if (sd is null) step.Denied(); else step.Ok();
                var policyStep = ctx.Flow.Step(Nodes.App, Nodes.Registry, "Política de sesión nula");
                var policy = SmbPolicy.Read();
                policyStep.Ok();
                var verdict = RemoteAccessEvaluator.Evaluate(pipe, sd, policy);
                ctx.Flow.Note(Nodes.Srm, Nodes.Ipc, "Veredicto simulado",
                    verdict.Verdict == Verdict.Allowed ? FlowStatus.Success : verdict.Verdict == Verdict.Denied ? FlowStatus.Denied : FlowStatus.Info);
                var r = CommandResult.Ok(verdict.Short, verdict.Long + "\n\nPara comprobarlo de verdad usa \"Abrir un pipe a través de SMB\".");
                r.Success = verdict.Verdict != Verdict.Unknown;
                return r;
            },
        },
        new()
        {
            Id = "sec.sids", Category = CatSecurity, Title = "SIDs bien conocidos y su nombre en este equipo",
            Description = "Traduce los SIDs que más aparecen en los DACL de pipes y recursos al nombre local (que depende del idioma).",
            Apis = "LsaLookupSids (LookupAccountSid) vía LSA",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Lsass, "LsaLookupSids");
                var r = CommandResult.Ok($"{TokenReport.WellKnown.Length} SIDs resueltos").Table("SID", "Nombre local", "Significado");
                foreach (var (sid, meaning) in TokenReport.WellKnown)
                {
                    string name;
                    try { name = SystemContext.SidName(new Sid(sid)); } catch { name = "(no resoluble)"; }
                    r.Add(sid, name, meaning);
                }
                step.Ok();
                return r;
            },
        },
        new()
        {
            Id = "sec.anon", Category = CatSecurity, Title = "Resumen de la política de acceso anónimo",
            Description = "Qué puede hacer hoy una sesión nula contra este equipo, según la configuración real.",
            Apis = "Registro: LanmanServer\\Parameters (RestrictNullSessAccess, NullSessionPipes/Shares), Lsa (RestrictAnonymous*, EveryoneIncludesAnonymous)",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Registry, "Lectura de directivas");
                var r = CommandResult.Ok("Política de acceso anónimo").Table("Ajuste", "Valor", "Significado");
                foreach (var id in new[] { "reg.RestrictNullSessAccess", "reg.NullSessionPipes", "reg.NullSessionShares",
                                           "lsa.RestrictAnonymous", "lsa.RestrictAnonymousSAM", "lsa.EveryoneIncludesAnonymous" })
                {
                    var s = SettingsCatalog.Find(id)!;
                    var st = s.Read(SystemSnapshot.Empty);
                    r.Add(s.Name, s.Label(st.Value), s.Description);
                }
                step.Ok();
                var policy = SmbPolicy.Read();
                bool open = !policy.RestrictNullSessAccess || policy.NullSessionPipes.Length > 0 || policy.EveryoneIncludesAnonymous;
                r.Summary = open ? "La sesión nula tiene alguna puerta abierta: revisa los valores marcados." : "La sesión nula está restringida (configuración segura).";
                r.Success = !open;
                return r;
            },
        },

        // =========================================================================================
        //  CONECTIVIDAD Y PRUEBAS DE PROTOCOLO (solo este equipo)
        // =========================================================================================
        new()
        {
            Id = "net.smb2", Category = CatNet, Title = "Negociación SMB2/3 contra este equipo",
            Description = "Construye a mano un SMB2 NEGOTIATE (dialectos 2.0.2 a 3.1.1, contextos de integridad, cifrado y firma), " +
                          "lo envía a 127.0.0.1:445 y decodifica la respuesta: dialecto elegido, firma obligatoria, capacidades, " +
                          "cifrado y algoritmo de firma. No autentica ni abre nada.",
            Apis = "TCP 445 + NetBIOS framing + SMB2 NEGOTIATE (MS-SMB2 §2.2.3/§2.2.4)",
            Parameters = new[] { TargetParam() },
            Execute = ctx =>
            {
                var steps = new List<FlowStep>
                {
                    ctx.Flow.Step(Nodes.App, Nodes.Tcpip, "TCP 445"),
                    ctx.Flow.Step(Nodes.Tcpip, Nodes.SmbServer, "SMB2 NEGOTIATE"),
                };
                var res = SmbProbe.NegotiateSmb2(ctx.Arg("target"), ctx.Token);
                if (!res.Responded || res.Error.Length > 0)
                {
                    ShareService.CloseAll(steps, false, false, res.Error);
                    return CommandResult.Fail("Sin negociación: " + res.Error, "Petición enviada:\n" + SmbProbe.HexDump(res.Request));
                }
                ShareService.CloseAll(steps, true, false, SmbProbe.DialectName(res.Dialect));
                bool required = (res.SecurityMode & 2) != 0;
                var r = CommandResult.Ok($"Dialecto {SmbProbe.DialectName(res.Dialect)} · firma {(required ? "OBLIGATORIA" : "no obligatoria")}")
                    .Table("Campo", "Valor");
                r.Add("Dialecto negociado", SmbProbe.DialectName(res.Dialect));
                r.Add("SecurityMode", $"0x{res.SecurityMode:X} (firma {((res.SecurityMode & 1) != 0 ? "habilitada" : "no habilitada")}, {(required ? "obligatoria" : "no obligatoria")})");
                r.Add("Capacidades", CapabilitiesText(res.Capabilities));
                r.Add("GUID del servidor", res.ServerGuid.ToString());
                r.Add("Máx. transacción / lectura / escritura", $"{FormatBytes(res.MaxTransact)} / {FormatBytes(res.MaxRead)} / {FormatBytes(res.MaxWrite)}");
                r.Add("Hora del servidor", res.SystemTime?.ToString("G") ?? "—");
                r.Add("Token SPNEGO inicial", $"{res.SecurityBlobLength} bytes");
                foreach (var c in res.Contexts) r.Add("Contexto 3.1.1", c);
                r.Text = "PETICIÓN (construida por IPC Explorer)\n" + SmbProbe.HexDump(res.Request) +
                         "\nRESPUESTA DEL SERVIDOR\n" + SmbProbe.HexDump(res.Response);
                return r;
            },
        },
        new()
        {
            Id = "net.smb1", Category = CatNet, Title = "¿Acepta este equipo SMB1?",
            Description = "Envía un SMB1 NEGOTIATE que ofrece solo el dialecto \"NT LM 0.12\" a este equipo. Si el servidor lo acepta, " +
                          "SMB1 está habilitado (lo que comprueban los escáneres de EternalBlue). Si corta la conexión, está deshabilitado.",
            Apis = "TCP 445 + SMB_COM_NEGOTIATE (MS-CIFS §2.2.4.52)",
            Parameters = new[] { TargetParam() },
            Execute = ctx =>
            {
                var steps = new List<FlowStep>
                {
                    ctx.Flow.Step(Nodes.App, Nodes.Tcpip, "TCP 445"),
                    ctx.Flow.Step(Nodes.Tcpip, Nodes.SmbServer, "SMB1 NEGOTIATE (NT LM 0.12)"),
                };
                var res = SmbProbe.NegotiateSmb1(ctx.Arg("target"), ctx.Token);
                // Aquí "éxito" es que SMB1 esté DESHABILITADO: el mapa lo pinta verde.
                ShareService.CloseAll(steps, !res.Accepted, res.Accepted, res.Verdict);
                var r = res.Accepted
                    ? CommandResult.Fail("SMB1 HABILITADO en este equipo", denied: true)
                    : CommandResult.Ok("SMB1 deshabilitado (correcto)");
                r.Text = res.Verdict + "\n\n" +
                         (res.Accepted ? $"SecurityMode 0x{res.SecurityMode:X2} · Capacidades 0x{res.Capabilities:X8}\n\n" + Warnings.Smb1 + "\n\n" : "") +
                         "PETICIÓN\n" + SmbProbe.HexDump(res.Request) +
                         (res.Response.Length > 0 ? "\nRESPUESTA\n" + SmbProbe.HexDump(res.Response) : "");
                return r;
            },
        },
        new()
        {
            Id = "net.ports", Category = CatNet, Title = "Comprobar puertos SMB locales (445 y 139)",
            Description = "Quién escucha en 445 (SMB directo) y 139 (SMB sobre NetBIOS) y si aceptan conexión TCP desde este equipo.",
            Apis = "GetExtendedTcpTable + connect() a 127.0.0.1",
            Execute = ctx =>
            {
                var r = CommandResult.Ok("").Table("Puerto", "En escucha", "Proceso", "Conexión TCP local");
                var sockets = SocketProvider.ReadAll();
                int open = 0;
                foreach (int port in new[] { 445, 139 })
                {
                    var listeners = sockets.Where(s => s.Protocol.StartsWith("TCP") && s.State == "LISTEN" && s.LocalPort == port).ToList();
                    var step = ctx.Flow.Step(Nodes.App, Nodes.Tcpip, $"connect 127.0.0.1:{port}");
                    string connect;
                    try
                    {
                        using var tcp = new TcpClient();
                        var t = tcp.ConnectAsync("127.0.0.1", port);
                        connect = t.Wait(1500) && tcp.Connected ? "aceptada" : "sin respuesta";
                    }
                    catch (Exception ex) { connect = "rechazada (" + (ex.InnerException?.Message ?? ex.Message) + ")"; }
                    if (connect == "aceptada") { step.Ok(); open++; } else step.Fail(connect);
                    r.Add(port.ToString(), listeners.Count > 0 ? "sí" : "no",
                        string.Join(", ", listeners.Select(l => $"{l.LocalAddress} PID {l.Pid} ({SystemContext.ProcessName(l.Pid)})").Distinct()),
                        connect);
                }
                r.Summary = $"{open} de 2 puertos SMB aceptan conexión local";
                r.Text = "El PID 4 (System) es lo normal: escuchan srvnet.sys/srv2.sys en modo kernel. Que acepte en local no dice " +
                         "nada del firewall para conexiones entrantes desde otros equipos.";
                return r;
            },
        },

        // =========================================================================================
        //  ESTADO DEL SISTEMA
        // =========================================================================================
        new()
        {
            Id = "sys.services", Category = CatSystem, Title = "Estado de los servicios y drivers de la pila SMB",
            Description = "Tipo de inicio, estado, PID y dependencias de cada servicio y driver relacionado con SMB e IPC.",
            Apis = "QueryServiceConfigW + QueryServiceStatusEx (SCM)",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.Scm, "QueryServiceConfig / Status");
                var names = new[] { "LanmanServer", "LanmanWorkstation", "srv2", "srvnet", "mrxsmb", "mrxsmb10", "mrxsmb20", "rdbss",
                                    "bowser", "Browser", "LmHosts", "NetBT", "RpcSs", "RpcEptMapper", "Spooler", "RemoteRegistry",
                                    "FDResPub", "fdPHost", "SSDPSRV", "Netlogon", "mpssvc" };
                var r = CommandResult.Ok("").Table("Servicio", "Nombre", "Clase", "Inicio", "Estado", "PID", "Depende de");
                int running = 0;
                foreach (var n in names)
                {
                    var i = ServiceManager.Query(n);
                    if (!i.Exists) { r.Add(n, "(no instalado)", "", "", "", "", ""); continue; }
                    if (i.Running) running++;
                    r.Add(n, i.DisplayName, i.IsDriver ? "driver" : "servicio", ServiceInfo.StartModeText(i.StartMode), i.StateText,
                        i.ProcessId > 0 ? i.ProcessId.ToString() : "", string.Join(", ", i.Dependencies));
                }
                step.Ok();
                var server = ServiceManager.Query("LanmanServer");
                var ws = ServiceManager.Query("LanmanWorkstation");
                FlowBus.SetNodeInfo(Nodes.SmbServer, server.StateText, server.Running ? FlowStatus.Success : FlowStatus.Denied);
                FlowBus.SetNodeInfo(Nodes.SmbClient, ws.StateText, ws.Running ? FlowStatus.Success : FlowStatus.Denied);
                string role = (server.Running, ws.Running) switch
                {
                    (true, true) => "cliente y servidor SMB",
                    (true, false) => "solo servidor SMB",
                    (false, true) => "solo cliente SMB",
                    _ => "SMB deshabilitado",
                };
                r.Summary = $"Rol actual: {role} · {running} en ejecución";
                return r;
            },
        },
        new()
        {
            Id = "sys.serverconfig", Category = CatSystem, Title = "Configuración efectiva del servidor SMB",
            Description = "Todos los parámetros de MSFT_SmbServerConfiguration tal como los ve ahora el driver.",
            Apis = "Get-SmbServerConfiguration",
            RequiresAdmin = true,
            Execute = ctx => RunPs(ctx, Nodes.SmbServer, "Get-SmbServerConfiguration",
                "Get-SmbServerConfiguration | Format-List * | Out-String -Width 200"),
        },
        new()
        {
            Id = "sys.clientconfig", Category = CatSystem, Title = "Configuración efectiva del cliente SMB",
            Description = "Todos los parámetros de MSFT_SmbClientConfiguration.",
            Apis = "Get-SmbClientConfiguration",
            Execute = ctx => RunPs(ctx, Nodes.SmbClient, "Get-SmbClientConfiguration",
                "Get-SmbClientConfiguration | Format-List * | Out-String -Width 200"),
        },
        new()
        {
            Id = "sys.firewall", Category = CatSystem, Title = "Reglas de firewall de compartición y detección",
            Description = "Reglas de los grupos \"Compartir archivos e impresoras\" y \"Detección de redes\": perfil, estado, puertos y programa.",
            Apis = "Get-NetFirewallRule -Group + Get-NetFirewallPortFilter",
            Execute = ctx => RunPs(ctx, Nodes.Firewall, "Get-NetFirewallRule",
                $"Get-NetFirewallRule -Group '{SystemSnapshot.FileAndPrinterSharingGroup}','{SystemSnapshot.NetworkDiscoveryGroup}' | " +
                "ForEach-Object { $p = $_ | Get-NetFirewallPortFilter; [pscustomobject]@{ Grupo=$_.Group; Regla=$_.DisplayName; Perfil=$_.Profile; " +
                "Habilitada=$_.Enabled; Dirección=$_.Direction; Protocolo=$p.Protocol; Puerto=($p.LocalPort -join ',') } } | " +
                "Sort-Object Grupo, Perfil | Format-Table -AutoSize | Out-String -Width 240", timeoutMs: 90_000),
        },

        // =========================================================================================
        //  ACCIONES (modifican el sistema, reversibles)
        // =========================================================================================
        new()
        {
            Id = "act.restartsrv", Category = CatActions, Title = "Reiniciar el servicio Servidor",
            Description = "Detiene LanmanServer (y los servicios que dependen de él) y lo vuelve a arrancar. Necesario para aplicar " +
                          "algunos ajustes del registro. Los clientes conectados se desconectarán y reconectarán.",
            Apis = "ControlService(STOP) + StartService (SCM), con EnumDependentServices",
            RequiresAdmin = true, Modifies = true, Risk = Risk.Low,
            Warning = "Se cortarán las sesiones SMB activas contra este equipo.",
            Execute = ctx =>
            {
                SettingsEngine.RestartServer();
                return CommandResult.Ok("Servicio Servidor reiniciado.");
            },
        },
        new()
        {
            Id = "act.labcreate", Category = CatActions, Title = "Crear el recurso compartido de laboratorio",
            Description = $"Crea {AppPaths.LabShareFolder} con ficheros de ejemplo (texto, CSV, JSON e imágenes BMP) y la comparte " +
                          $"como {ShareService.LabShareName} (Todos: Leer, Administradores: Control total). Ideal para practicar con " +
                          "los comandos de recursos y la pestaña de exploración sin tocar datos reales.",
            Apis = "NetShareAdd(502) → RPC srvsvc NetrShareAdd + ConvertStringSecurityDescriptorToSecurityDescriptorW",
            RequiresAdmin = true, Modifies = true, Risk = Risk.Low,
            Warning = "El recurso será visible por red para quien pueda conectarse a este equipo (solo lectura).",
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrShareAdd");
                string dir = ShareService.CreateLabShare();
                step.Ok();
                ctx.Flow.Note(Nodes.SmbServer, Nodes.Shares, "+ " + ShareService.LabShareName, FlowStatus.Success);
                return CommandResult.Ok($"Recurso {ShareService.LabShareName} creado → {dir}",
                    $"Ruta UNC: \\\\localhost\\{ShareService.LabShareName}\nCarpeta local: {dir}\n\n" +
                    "Se deshace con \"Eliminar el recurso de laboratorio\".");
            },
        },
        new()
        {
            Id = "act.labdelete", Category = CatActions, Title = "Eliminar el recurso de laboratorio",
            Description = $"Deja de compartir {ShareService.LabShareName}. La carpeta y sus ficheros se conservan. No permite borrar ningún otro recurso.",
            Apis = "NetShareDel → RPC srvsvc NetrShareDel",
            RequiresAdmin = true, Modifies = true, Risk = Risk.None,
            Execute = ctx =>
            {
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrShareDel");
                ShareService.DeleteLabShare();
                step.Ok();
                ctx.Flow.Note(Nodes.SmbServer, Nodes.Shares, "− " + ShareService.LabShareName, FlowStatus.Success);
                return CommandResult.Ok($"Recurso {ShareService.LabShareName} eliminado (la carpeta se conserva).");
            },
        },
        new()
        {
            Id = "act.sessiondel", Category = CatActions, Title = "Desconectar una sesión SMB",
            Description = "Cierra la sesión de un cliente conectado a este servidor. Si el cliente sigue usando el recurso, se reconectará.",
            Apis = "NetSessionDel → RPC srvsvc NetrSessionDel",
            RequiresAdmin = true, Modifies = true, Risk = Risk.Low,
            Warning = "El cliente puede perder datos no guardados en ficheros abiertos por red.",
            Parameters = new[] { new CommandParameter { Name = "session", Label = "Sesión", Choices = ServerQueries.SessionChoices } },
            Execute = ctx =>
            {
                var parts = ctx.Arg("session").Split('|');
                var step = ctx.Flow.Step(Nodes.App, Nodes.Sessions, "srvsvc NetrSessionDel");
                ServerQueries.DeleteSession(parts[0], parts.Length > 1 ? parts[1] : "");
                step.Ok();
                return CommandResult.Ok($"Sesión de {parts[0]} cerrada.");
            },
        },
        new()
        {
            Id = "act.fileclose", Category = CatActions, Title = "Cerrar un fichero o pipe abierto por red",
            Description = "Fuerza el cierre de un fichero o pipe que un cliente SMB tiene abierto en este servidor.",
            Apis = "NetFileClose → RPC srvsvc NetrFileClose",
            RequiresAdmin = true, Modifies = true, Risk = Risk.Low,
            Warning = "La aplicación del cliente recibirá un error al usar ese fichero.",
            Parameters = new[] { new CommandParameter { Name = "file", Label = "Fichero abierto", Choices = ServerQueries.OpenFileChoices } },
            Execute = ctx =>
            {
                uint id = uint.Parse(ctx.Arg("file"), CultureInfo.InvariantCulture);
                var step = ctx.Flow.Step(Nodes.App, Nodes.SmbServer, "srvsvc NetrFileClose");
                ServerQueries.CloseFile(id);
                step.Ok();
                return CommandResult.Ok($"Fichero #{id} cerrado.");
            },
        },
    };

    // ---- utilidades -------------------------------------------------------------------------------

    private static CommandResult RunPs(CommandContext ctx, string node, string label, string script, int timeoutMs = 60_000)
    {
        var toWmi = ctx.Flow.Step(Nodes.App, Nodes.Wmi, label);
        var toNode = ctx.Flow.Step(Nodes.Wmi, node, label);
        var res = PowerShellRunner.Run(script, timeoutMs, source: "Comandos");
        if (!res.Ok)
        {
            bool denied = res.ErrorText.Contains("deneg", StringComparison.OrdinalIgnoreCase) ||
                          res.ErrorText.Contains("denied", StringComparison.OrdinalIgnoreCase);
            if (denied) { toNode.Denied(res.ErrorText); toWmi.Denied(); } else { toNode.Fail(res.ErrorText); toWmi.Fail(); }
            return CommandResult.Fail(res.ErrorText, denied: denied);
        }
        toNode.Ok(); toWmi.Ok();
        int lines = res.StdOut.Split('\n').Count(l => l.Trim().Length > 0);
        return CommandResult.Ok($"{label}: {lines} líneas", res.StdOut);
    }

    private static void Walk(DirectoryInfo dir, string root, int depth, int limit, CommandResult r,
        ref int dirs, ref int files, ref long bytes, CancellationToken ct)
    {
        var opts = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 };
        foreach (var entry in dir.EnumerateFileSystemInfos("*", opts))
        {
            ct.ThrowIfCancellationRequested();
            if (r.Rows.Count >= limit) return;
            bool isDir = entry is DirectoryInfo;
            long size = entry is FileInfo f ? SafeLength(f) : 0;
            if (isDir) dirs++; else { files++; bytes += size; }
            r.Add(Rel(root, entry.FullName), isDir ? "Carpeta" : ImageInfo.Category(entry.Extension),
                isDir ? "" : FormatBytes((ulong)size), entry.LastWriteTime.ToString("g"), entry.Attributes.ToString());
            if (isDir && depth > 1) Walk((DirectoryInfo)entry, root, depth - 1, limit, r, ref dirs, ref files, ref bytes, ct);
        }
    }

    private static long SafeLength(FileInfo f)
    {
        try { return f.Length; } catch { return 0; }
    }

    private static string Rel(string root, string full) =>
        full.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? full[root.Length..].TrimStart('\\') : full;

    public static string FormatBytes(ulong b) => b switch
    {
        < 1024 => $"{b} B",
        < 1024 * 1024 => $"{b / 1024.0:0.#} KB",
        < 1024UL * 1024 * 1024 => $"{b / 1048576.0:0.#} MB",
        _ => $"{b / 1073741824.0:0.##} GB",
    };

    private static string SummarizeShareSd(string sddl)
    {
        try
        {
            var sd = new SecurityDescriptor(sddl);
            if (sd.Dacl is null || sd.Dacl.NullAcl) return "acceso total";
            return string.Join(" · ", sd.Dacl.Select(a =>
                $"{(a.IsDeniedAce ? "✖ " : "")}{SystemContext.SidName(a.Sid)}: {ShareService.ShareMaskText(a.Mask.Access)}"));
        }
        catch { return sddl; }
    }

    private static string CapabilitiesText(uint caps)
    {
        var names = new (uint, string)[]
        {
            (0x01, "DFS"), (0x02, "LEASING"), (0x04, "LARGE_MTU"), (0x08, "MULTI_CHANNEL"),
            (0x10, "PERSISTENT_HANDLES"), (0x20, "DIRECTORY_LEASING"), (0x40, "ENCRYPTION"), (0x80, "NOTIFICATIONS"),
        };
        var on = names.Where(n => (caps & n.Item1) != 0).Select(n => n.Item2);
        return $"0x{caps:X8} " + string.Join(" | ", on);
    }

    /// <summary>Huella SHA-256 de un fichero (para la vista de metadatos).</summary>
    public static string Sha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexString(SHA256.HashData(fs));
    }
}
