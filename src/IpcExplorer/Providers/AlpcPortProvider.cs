using System.Text;
using IpcExplorer.Core;
using NtApiDotNet;

namespace IpcExplorer.Providers;

/// <summary>
/// Pestaña 1 — puertos ALPC con nombre.
///
/// Un puerto ALPC de conexión no se puede "abrir por nombre" (no existe NtOpenAlpcPort;
/// solo NtAlpcConnectPort, que ya es hablar con el servidor). Por eso se cruzan dos fuentes
/// puramente pasivas:
///   1. El espacio de nombres del Object Manager, para saber QUÉ puertos existen y dónde.
///   2. La tabla global de handles, para saber QUIÉN los tiene y leer su seguridad.
/// </summary>
public sealed class AlpcPortProvider : IIpcProvider
{
    private const string AlpcType = "ALPC Port";
    private const int MaxDepth = 8;

    public string Title => "ALPC Ports";
    public bool HasTree => false;

    public IReadOnlyList<ColumnDef> Columns { get; } = new[]
    {
        new ColumnDef("Nombre", 300),
        new ColumnDef("Directorio", 190),
        new ColumnDef("PID", 60),
        new ColumnDef("Proceso", 150),
        new ColumnDef("Propietario", 190),
        new ColumnDef("DACL (resumen)", 520),
    };

    private sealed record HandleInfo(string Name, SecurityDescriptor? Sd);
    private sealed class PortInfo
    {
        public bool InNamespace;
        public SecurityDescriptor? Sd;
        public SortedSet<int> Pids = new();
    }

    // Caché (pid, handle, acceso) -> nombre + SD. Evita duplicar miles de handles en cada refresco.
    private Dictionary<(int Pid, int Handle, uint Access), HandleInfo> _cache = new();
    private readonly object _lock = new();

    public ProviderSnapshot Collect(CancellationToken ct)
    {
        lock (_lock)
        {
            var snap = new ProviderSnapshot();
            var ports = new Dictionary<string, PortInfo>(StringComparer.OrdinalIgnoreCase);
            var deniedDirs = new List<string>();

            // --- 1. Recorrido del namespace del Object Manager --------------------------------
            WalkDirectory("\\", 0, ports, deniedDirs, ct);

            // --- 2. Tabla global de handles -------------------------------------------------
            // API: NtQuerySystemInformation(SystemExtendedHandleInformation) -> todos los handles
            // del sistema con PID, índice de tipo y máscara concedida. Esto no abre nada.
            var newCache = new Dictionary<(int, int, uint), HandleInfo>();
            int unnamed = 0, unreadable = 0;
            try
            {
                foreach (var h in NtSystemInfo.GetHandles(-1, true))
                {
                    ct.ThrowIfCancellationRequested();
                    if (h.ObjectType != AlpcType) continue;

                    var key = (h.ProcessId, h.Handle, h.GrantedAccess.Access);
                    if (!_cache.TryGetValue(key, out var info))
                    {
                        // API: NtOpenProcess(PROCESS_DUP_HANDLE) + NtDuplicateObject(SAME_ACCESS)
                        // para traer una copia del handle a nuestro proceso; después
                        // NtQueryObject(ObjectNameInformation) para el nombre y
                        // NtQuerySecurityObject para el security descriptor. La copia se cierra
                        // enseguida. Sin admin solo funciona con procesos de nuestro usuario.
                        string name = "";
                        SecurityDescriptor? sd = null;
                        bool valid = false;
                        try
                        {
                            valid = h.HandleValid;
                            name = h.Name;
                            sd = h.SecurityDescriptor;
                        }
                        catch { }
                        if (!valid) { unreadable++; continue; }   // no se cachea: puede ir a mejor si se eleva
                        info = new HandleInfo(name, sd);
                    }
                    newCache[key] = info;

                    // Los puertos sin nombre son los extremos de comunicación cliente/servidor
                    // de conexiones ya establecidas; solo interesan los puertos de conexión.
                    if (info.Name.Length == 0) { unnamed++; continue; }

                    if (!ports.TryGetValue(info.Name, out var port))
                        ports[info.Name] = port = new PortInfo();
                    port.Pids.Add(h.ProcessId);
                    port.Sd ??= info.Sd;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                snap.Status = "No se pudo leer la tabla de handles: " + ex.Message + "  ";
            }
            _cache = newCache;

            // --- 3. Filas -------------------------------------------------------------------
            foreach (var (path, port) in ports)
            {
                int cut = path.LastIndexOf('\\');
                string name = cut >= 0 ? path[(cut + 1)..] : path;
                string dir = cut > 0 ? path[..cut] : "\\";

                bool resolved = port.Pids.Count > 0;
                string unresolved = SystemContext.IsAdmin ? "no resuelto (proceso protegido)" : SystemContext.Denied;
                string pid = resolved ? string.Join(", ", port.Pids) : unresolved;
                string proc = resolved ? string.Join(", ", port.Pids.Select(SystemContext.ProcessName).Distinct()) : unresolved;
                string owner = port.Sd is null ? unresolved : SystemContext.SidName(port.Sd.Owner?.Sid);
                string dacl = port.Sd is null ? unresolved : SecurityFormatter.Summary(port.Sd);

                var row = new IpcRow(path, name, dir, pid, proc, owner, dacl)
                {
                    AccessDenied = !resolved || port.Sd is null,
                };

                var sb = new StringBuilder();
                sb.AppendLine($"PUERTO ALPC  {path}");
                sb.AppendLine(new string('─', 70));
                sb.AppendLine($"  Directorio  : {dir}");
                sb.AppendLine($"  En namespace: {(port.InNamespace ? "sí (visto en NtQueryDirectoryObject)" : "no listado (directorio inaccesible); visto solo por handle")}");
                if (resolved)
                    foreach (int p in port.Pids)
                        sb.AppendLine($"  Dueño       : PID {p}  {SystemContext.ProcessName(p)}");
                else
                    sb.AppendLine($"  Dueño       : {unresolved}");
                sb.AppendLine();
                sb.AppendLine("SECURITY DESCRIPTOR (lo que evalúa el SRM en NtAlpcConnectPort)");
                sb.Append(SecurityFormatter.Describe(port.Sd, typeof(AlpcAccessRights)));
                sb.AppendLine();
                sb.AppendLine("  Nota: en un puerto ALPC el bit relevante es 0x1 (ALPC_PORT_CONNECT).");
                row.Detail = sb.ToString();
                snap.Rows.Add(row);
            }

            snap.Status += $"{ports.Count} puertos con nombre · {unnamed} handles de puertos de comunicación sin nombre" +
                           (unreadable > 0 ? $" · {unreadable} handles ALPC no legibles ({SystemContext.Denied})" : "") +
                           (deniedDirs.Count > 0 ? $" · {deniedDirs.Count} directorios no listables" : "");
            return snap;
        }
    }

    /// <summary>
    /// Recorre un directorio de objetos y sus subdirectorios.
    /// API: NtOpenDirectoryObject(DIRECTORY_QUERY) + NtQueryDirectoryObject, que devuelve
    /// pares (nombre, tipo). Nos quedamos con los de tipo "ALPC Port" y bajamos por los
    /// "Directory" (\RPC Control, \BaseNamedObjects, \Sessions\N\..., \Windows, etc.).
    /// Los enlaces simbólicos no se siguen, así que no puede haber ciclos.
    /// </summary>
    private static void WalkDirectory(string path, int depth, Dictionary<string, PortInfo> ports,
        List<string> denied, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        List<ObjectDirectoryInformation> entries;
        try
        {
            using var result = NtDirectory.Open(path, null, DirectoryAccessRights.Query, false);
            if (!result.IsSuccess) { denied.Add(path); return; }
            entries = result.Result.Query().ToList();
        }
        catch { denied.Add(path); return; }

        foreach (var e in entries)
        {
            string full = path == "\\" ? "\\" + e.Name : path + "\\" + e.Name;
            if (e.NtTypeName == AlpcType)
            {
                if (!ports.TryGetValue(full, out var port))
                    ports[full] = port = new PortInfo();
                port.InNamespace = true;
            }
            else if (e.NtTypeName == "Directory" && depth < MaxDepth)
            {
                WalkDirectory(full, depth + 1, ports, denied, ct);
            }
        }
    }
}
