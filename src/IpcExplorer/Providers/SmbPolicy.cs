using IpcExplorer.Native;
using Microsoft.Win32;

namespace IpcExplorer.Providers;

/// <summary>
/// Fotografía (solo lectura) de la configuración del servidor SMB que decide si un pipe
/// local es alcanzable desde la red a través de IPC$.
/// </summary>
public sealed class SmbPolicy
{
    private const string ParamsKey = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    private const string LsaKey = @"SYSTEM\CurrentControlSet\Control\Lsa";

    /// <summary>Estado del servicio "Servidor" (LanmanServer / srv2.sys).</summary>
    public string ServiceState { get; private set; } = "desconocido";
    public bool ServiceRunning { get; private set; }
    public int ServicePid { get; private set; }

    /// <summary>Directiva "Acceso a redes: canalizaciones con nombre accesibles anónimamente".</summary>
    public string[] NullSessionPipes { get; private set; } = Array.Empty<string>();
    public string[] NullSessionShares { get; private set; } = Array.Empty<string>();
    /// <summary>Directiva "Restringir acceso anónimo a canalizaciones con nombre y recursos compartidos" (por defecto 1).</summary>
    public bool RestrictNullSessAccess { get; private set; } = true;
    /// <summary>Directiva "Permitir la aplicación de los permisos Todos a los usuarios anónimos" (por defecto 0).</summary>
    public bool EveryoneIncludesAnonymous { get; private set; }
    public string Smb1 { get; private set; } = "(valor no definido)";
    public string Smb2 { get; private set; } = "(valor no definido: activo por defecto)";
    public string RequireSigning { get; private set; } = "(valor no definido)";
    public string? ReadError { get; private set; }

    public static SmbPolicy Read()
    {
        var p = new SmbPolicy();

        // API: OpenSCManager(SC_MANAGER_CONNECT) + OpenService(SERVICE_QUERY_STATUS)
        //      + QueryServiceStatusEx. Solo consulta; no arranca ni detiene el servicio.
        IntPtr scm = NativeMethods.OpenSCManager(null, null, NativeMethods.SC_MANAGER_CONNECT);
        if (scm != IntPtr.Zero)
        {
            IntPtr svc = NativeMethods.OpenService(scm, "LanmanServer", NativeMethods.SERVICE_QUERY_STATUS);
            if (svc != IntPtr.Zero)
            {
                if (NativeMethods.QueryServiceStatusEx(svc, NativeMethods.SC_STATUS_PROCESS_INFO, out var st,
                        System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.SERVICE_STATUS_PROCESS>(), out _))
                {
                    p.ServiceRunning = st.dwCurrentState == 4;
                    p.ServicePid = (int)st.dwProcessId;
                    p.ServiceState = st.dwCurrentState switch
                    {
                        1 => "STOPPED", 2 => "START_PENDING", 3 => "STOP_PENDING", 4 => "RUNNING",
                        5 => "CONTINUE_PENDING", 6 => "PAUSE_PENDING", 7 => "PAUSED",
                        _ => "estado " + st.dwCurrentState,
                    };
                }
                NativeMethods.CloseServiceHandle(svc);
            }
            else p.ServiceState = "no instalado o " + Core.SystemContext.Denied;
            NativeMethods.CloseServiceHandle(scm);
        }

        // API: RegOpenKeyEx(KEY_READ) + RegQueryValueEx sobre HKLM. Nunca se escribe.
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(ParamsKey, writable: false);
            if (key is not null)
            {
                p.NullSessionPipes = Multi(key.GetValue("NullSessionPipes"));
                p.NullSessionShares = Multi(key.GetValue("NullSessionShares"));
                if (key.GetValue("RestrictNullSessAccess") is int r) p.RestrictNullSessAccess = r != 0;
                if (key.GetValue("SMB1") is int s1) p.Smb1 = s1 != 0 ? "1 (habilitado)" : "0 (deshabilitado)";
                if (key.GetValue("SMB2") is int s2) p.Smb2 = s2 != 0 ? "1 (habilitado)" : "0 (deshabilitado)";
                if (key.GetValue("RequireSecuritySignature") is int rs) p.RequireSigning = rs != 0 ? "1 (obligatoria)" : "0 (no obligatoria)";
            }
            using var lsa = Registry.LocalMachine.OpenSubKey(LsaKey, writable: false);
            if (lsa?.GetValue("EveryoneIncludesAnonymous") is int e) p.EveryoneIncludesAnonymous = e != 0;
        }
        catch (Exception ex) { p.ReadError = ex.Message; }

        return p;
    }

    private static string[] Multi(object? value) => value switch
    {
        string[] arr => arr.Where(s => !string.IsNullOrWhiteSpace(s)).ToArray(),
        string s when s.Length > 0 => new[] { s },
        _ => Array.Empty<string>(),
    };
}
