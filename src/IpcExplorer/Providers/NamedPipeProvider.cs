using System.Text;
using IpcExplorer.Core;
using IpcExplorer.Native;
using NtApiDotNet;

namespace IpcExplorer.Providers;

/// <summary>
/// Pestaña 2 — named pipes del sistema de ficheros NPFS (\Device\NamedPipe).
/// </summary>
public sealed class NamedPipeProvider : IIpcProvider
{
    private const string Root = @"\Device\NamedPipe\";

    public string Title => "Named Pipes";
    public bool HasTree => false;

    public IReadOnlyList<ColumnDef> Columns { get; } = new[]
    {
        new ColumnDef("Nombre", 320),
        new ColumnDef("Instancias", 80),
        new ColumnDef("PID", 60),
        new ColumnDef("Proceso", 150),
        new ColumnDef("ACL", 420),
        new ColumnDef("Acceso remoto", 460, IsVerdict: true),
    };

    /// <summary>Lo que se averiguó de un pipe al sondearlo una vez.</summary>
    public sealed class PipeInfo
    {
        public string Name = "";
        public long Instances, MaxInstances;
        public int Pid = -1;
        public SecurityDescriptor? Sd;
        public string ProbeStatus = "sin sondear";
        public bool Final;                      // true = no hace falta volver a sondear
        public RemoteAccessEvaluator.Result? Remote;
    }

    private readonly Dictionary<string, PipeInfo> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    /// <summary>Última lectura, para que el proveedor SMB reutilice el análisis sin repetirlo.</summary>
    public IReadOnlyList<PipeInfo> LastPipes { get; private set; } = Array.Empty<PipeInfo>();

    public ProviderSnapshot Collect(CancellationToken ct) => Collect(ct, SmbPolicy.Read());

    public ProviderSnapshot Collect(CancellationToken ct, SmbPolicy policy)
    {
        lock (_lock)
        {
            var snap = new ProviderSnapshot();
            var current = new List<PipeInfo>();

            // API: NtOpenFile(\Device\NamedPipe\, FILE_LIST_DIRECTORY) + NtQueryDirectoryFile
            // (FileDirectoryInformation). Es lo mismo que hace "dir \\.\pipe\". En NPFS los
            // campos de tamaño se reutilizan: EndOfFile = instancias actuales,
            // AllocationSize = máximo de instancias (-1 = ilimitado).
            try
            {
                using var dir = NtFile.Open(Root, null,
                    FileAccessRights.ReadData | FileAccessRights.Synchronize,
                    FileShareMode.Read | FileShareMode.Write,
                    FileOpenOptions.DirectoryFile | FileOpenOptions.SynchronousIoNonAlert);

                foreach (var e in dir.QueryDirectoryInfo())
                {
                    ct.ThrowIfCancellationRequested();
                    if (!_cache.TryGetValue(e.FileName, out var info))
                        _cache[e.FileName] = info = new PipeInfo { Name = e.FileName };
                    info.Instances = e.EndOfFile;
                    info.MaxInstances = e.AllocationSize;
                    current.Add(info);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                snap.Status = "No se pudo listar \\Device\\NamedPipe: " + ex.Message;
                return snap;
            }

            // Olvida los pipes que ya no existen.
            var alive = new HashSet<string>(current.Select(p => p.Name), StringComparer.OrdinalIgnoreCase);
            foreach (var gone in _cache.Keys.Where(k => !alive.Contains(k)).ToList()) _cache.Remove(gone);

            int denied = 0;
            foreach (var info in current)
            {
                if (!info.Final && Settings.ProbePipes) Probe(info);
                info.Remote = RemoteAccessEvaluator.Evaluate(info.Name, info.Sd, policy);

                bool noPid = info.Pid < 0;
                // Texto para lo que falta: el motivo del sondeo, o "no disponible" si el sondeo fue bien.
                string missing = info.ProbeStatus == "correcto" ? "no disponible" : info.ProbeStatus;
                if (info.ProbeStatus == SystemContext.Denied) denied++;
                string max = info.MaxInstances < 0 || info.MaxInstances >= 255 ? "∞" : info.MaxInstances.ToString();
                var row = new IpcRow(info.Name,
                    info.Name,
                    $"{info.Instances}/{max}",
                    noPid ? missing : info.Pid.ToString(),
                    noPid ? missing : SystemContext.ProcessName(info.Pid),
                    info.Sd is null ? missing : SecurityFormatter.Summary(info.Sd),
                    info.Remote.Short)
                {
                    Verdict = info.Remote.Verdict,
                    AccessDenied = info.ProbeStatus == SystemContext.Denied,
                };

                var sb = new StringBuilder();
                sb.AppendLine($"NAMED PIPE  \\\\.\\pipe\\{info.Name}");
                sb.AppendLine(new string('─', 70));
                sb.AppendLine($"  Ruta NT     : {Root}{info.Name}");
                sb.AppendLine($"  Instancias  : {info.Instances} actuales / {max} máximo");
                sb.AppendLine($"  Servidor    : {(noPid ? missing : $"PID {info.Pid}  {SystemContext.ProcessName(info.Pid)}")}");
                sb.AppendLine($"  Sondeo      : {info.ProbeStatus}");
                sb.AppendLine();
                sb.AppendLine("SECURITY DESCRIPTOR (lo que evalúa el SRM cuando un cliente abre el pipe)");
                sb.Append(SecurityFormatter.Describe(info.Sd, typeof(FileAccessRights)));
                sb.AppendLine();
                sb.AppendLine("ACCESO REMOTO POR SMB (\\\\equipo\\IPC$) — análisis estático");
                sb.Append(info.Remote.Long);
                row.Detail = sb.ToString();
                snap.Rows.Add(row);
            }

            LastPipes = current;
            snap.Status = $"{current.Count} pipes" +
                          (denied > 0 ? $" · {denied} con {SystemContext.Denied}" : "") +
                          (Settings.ProbePipes ? "" : " · sondeo desactivado: dueño y ACL no disponibles");
            return snap;
        }
    }

    /// <summary>
    /// Averigua dueño y seguridad de un pipe. NPFS no ofrece ninguna consulta "desde fuera":
    /// hay que tener un handle al pipe. Se abre el extremo CLIENTE pidiendo solo
    /// READ_CONTROL | FILE_READ_ATTRIBUTES (ni lectura ni escritura de datos), se consulta y
    /// se cierra. Es lo mismo que hacen accesschk o Get-NtFile, pero OJO: para el servidor
    /// cuenta como una conexión de cliente que se cierra al instante. Por eso se hace UNA
    /// sola vez por pipe (resultado cacheado) y se puede desactivar desde la barra superior.
    /// </summary>
    private static void Probe(PipeInfo info)
    {
        try
        {
            // API: NtOpenFile sobre \Device\NamedPipe\<nombre>.
            using var result = NtFile.Open(Root + info.Name, null,
                FileAccessRights.ReadControl | FileAccessRights.ReadAttributes | FileAccessRights.Synchronize,
                FileShareMode.Read | FileShareMode.Write,
                FileOpenOptions.NonDirectoryFile | FileOpenOptions.SynchronousIoNonAlert, false);

            if (!result.IsSuccess)
            {
                switch (result.Status)
                {
                    case NtStatus.STATUS_ACCESS_DENIED:
                        info.ProbeStatus = SystemContext.Denied;      // el DACL no nos da READ_CONTROL
                        info.Final = true;
                        break;
                    case NtStatus.STATUS_PIPE_NOT_AVAILABLE:
                    case NtStatus.STATUS_INSTANCE_NOT_AVAILABLE:
                    case NtStatus.STATUS_PIPE_BUSY:
                        // Todas las instancias ocupadas o ninguna en escucha: se reintenta en
                        // el siguiente refresco (el intento fallido no llega a conectar).
                        info.ProbeStatus = "sin instancia libre";
                        break;
                    default:
                        info.ProbeStatus = result.Status.ToString();
                        info.Final = true;
                        break;
                }
                return;
            }

            var file = result.Result;

            // API: GetNamedPipeServerProcessId -> FSCTL_PIPE_GET_PIPE_ATTRIBUTE("ServerProcessId").
            if (NativeMethods.GetNamedPipeServerProcessId(file.Handle, out uint pid)) info.Pid = (int)pid;

            // API: NtQuerySecurityObject(OWNER | GROUP | DACL | LABEL) sobre el handle.
            var sd = file.GetSecurityDescriptor(SecurityFormatter.Wanted, false);
            if (sd.IsSuccess) info.Sd = sd.Result;

            info.ProbeStatus = "correcto";
            info.Final = true;
        }
        catch (Exception ex)
        {
            info.ProbeStatus = "error: " + ex.Message;
            info.Final = true;
        }
    }
}
