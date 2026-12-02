using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using NtApiDotNet;

namespace IpcExplorer.Core;

/// <summary>Contexto común: privilegios del proceso, nombres de proceso y resolución de SIDs.</summary>
public static class SystemContext
{
    public const string Denied = "acceso denegado";

    /// <summary>
    /// ¿Token elevado con BUILTIN\Administrators habilitado?
    /// API: OpenProcessToken + CheckTokenMembership (vía WindowsPrincipal.IsInRole).
    /// </summary>
    public static bool IsAdmin { get; } = ComputeIsAdmin();

    private static bool ComputeIsAdmin()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    /// <summary>
    /// Si somos administradores, habilita SeDebugPrivilege en NUESTRO token
    /// (NtAdjustPrivilegesToken). Solo afecta a este proceso: permite abrir procesos de
    /// otros usuarios con PROCESS_DUP_HANDLE para leer nombre y seguridad de sus handles.
    /// </summary>
    public static void TryEnableDebugPrivilege()
    {
        if (!IsAdmin) return;
        try { NtToken.EnableDebugPrivilege(); } catch { /* sin el privilegio simplemente se verá menos */ }
    }

    // ---- nombres de proceso -------------------------------------------------------------

    private static Dictionary<int, string> _procNames = new();
    private static long _procStamp;
    private static readonly object ProcLock = new();

    /// <summary>
    /// PID -> nombre de imagen. API: NtQuerySystemInformation(SystemProcessInformation)
    /// a través de Process.GetProcesses(); no requiere abrir cada proceso, así que
    /// funciona también sin privilegios. La instantánea se reutiliza durante 1,5 s.
    /// </summary>
    public static string ProcessName(int pid)
    {
        if (pid == 0) return "System Idle Process";
        if (pid == 4) return "System";
        lock (ProcLock)
        {
            long now = Environment.TickCount64;
            if (now - _procStamp > 1500 || _procNames.Count == 0)
            {
                var map = new Dictionary<int, string>();
                foreach (var p in Process.GetProcesses())
                {
                    try { map[p.Id] = p.ProcessName; } catch { }
                    p.Dispose();
                }
                _procNames = map;
                _procStamp = now;
            }
            return _procNames.TryGetValue(pid, out var name) ? name : "(terminado)";
        }
    }

    // ---- SIDs ---------------------------------------------------------------------------

    private static readonly ConcurrentDictionary<string, string> SidNames = new();

    /// <summary>
    /// SID -> "DOMINIO\cuenta". API: LsaLookupSids / LookupAccountSid (NtApiDotNet: Sid.Name).
    /// Se cachea porque cada búsqueda es una llamada LPC a LSASS.
    /// </summary>
    public static string SidName(Sid? sid)
    {
        if (sid is null) return "(ninguno)";
        string s = sid.ToString();
        return SidNames.GetOrAdd(s, _ =>
        {
            try
            {
                string n = sid.Name;
                return string.IsNullOrEmpty(n) ? s : n;
            }
            catch { return s; }
        });
    }
}
