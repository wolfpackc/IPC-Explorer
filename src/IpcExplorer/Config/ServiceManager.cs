using System.ComponentModel;
using System.Runtime.InteropServices;
using IpcExplorer.Core;
using static IpcExplorer.Native.NativeMethods;

namespace IpcExplorer.Config;

public enum ServiceStartMode { Boot = 0, System = 1, Automatic = 2, Manual = 3, Disabled = 4, AutomaticDelayed = 100 }

public sealed class ServiceInfo
{
    public string Name { get; init; } = "";
    public bool Exists { get; init; }
    public string DisplayName { get; init; } = "";
    public bool IsDriver { get; init; }
    public ServiceStartMode StartMode { get; init; }
    public uint State { get; init; }              // SERVICE_STOPPED=1 ... SERVICE_RUNNING=4
    public int ProcessId { get; init; }
    public IReadOnlyList<string> Dependencies { get; init; } = Array.Empty<string>();
    public string? Error { get; init; }

    public bool Running => State == 4;
    public string StateText => State switch
    {
        1 => "Detenido", 2 => "Iniciándose", 3 => "Deteniéndose", 4 => "En ejecución",
        5 => "Reanudándose", 6 => "Pausándose", 7 => "En pausa", _ => "desconocido",
    };

    public static string StartModeText(ServiceStartMode mode) => mode switch
    {
        ServiceStartMode.Boot => "Arranque (boot)",
        ServiceStartMode.System => "Sistema",
        ServiceStartMode.Automatic => "Automático",
        ServiceStartMode.AutomaticDelayed => "Automático (retrasado)",
        ServiceStartMode.Manual => "Manual",
        ServiceStartMode.Disabled => "Deshabilitado",
        _ => mode.ToString(),
    };
}

/// <summary>
/// Envoltorio del Service Control Manager. Todo pasa por advapi32:
///   OpenSCManager → OpenService → QueryServiceConfig / ChangeServiceConfig /
///   StartService / ControlService(STOP) / EnumDependentServices.
/// Los cambios de tipo de inicio y dependencias se guardan en
/// HKLM\SYSTEM\CurrentControlSet\Services\&lt;nombre&gt; (lo hace el SCM, no nosotros).
/// </summary>
public static class ServiceManager
{
    private const uint SERVICE_KERNEL_DRIVER = 0x1, SERVICE_FILE_SYSTEM_DRIVER = 0x2;

    private sealed class Handle : IDisposable
    {
        public IntPtr Value;
        public Handle(IntPtr value) => Value = value;
        public void Dispose()
        {
            if (Value != IntPtr.Zero) CloseServiceHandle(Value);
            Value = IntPtr.Zero;
        }
    }

    private static Handle OpenScm()
    {
        var h = OpenSCManager(null, null, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if (h == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager");
        return new Handle(h);
    }

    private static Handle OpenSvc(Handle scm, string name, uint access)
    {
        var h = OpenService(scm.Value, name, access);
        if (h == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            throw new Win32Exception(err, err == ERROR_SERVICE_DOES_NOT_EXIST
                ? $"El servicio '{name}' no existe en este equipo"
                : $"OpenService({name}): {new Win32Exception(err).Message}");
        }
        return new Handle(h);
    }

    // ---- consulta ---------------------------------------------------------------------------

    public static ServiceInfo Query(string name)
    {
        try
        {
            using var scm = OpenScm();
            using var svc = OpenSvc(scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);

            // QueryServiceConfigW en dos pasos: primero para saber el tamaño del búfer.
            QueryServiceConfigW(svc.Value, IntPtr.Zero, 0, out int needed);
            IntPtr buf = Marshal.AllocHGlobal(Math.Max(needed, 1));
            try
            {
                if (!QueryServiceConfigW(svc.Value, buf, needed, out _))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceConfig");
                var cfg = Marshal.PtrToStructure<QUERY_SERVICE_CONFIG>(buf);

                var mode = (ServiceStartMode)cfg.dwStartType;
                if (mode == ServiceStartMode.Automatic && IsDelayed(svc.Value)) mode = ServiceStartMode.AutomaticDelayed;

                QueryServiceStatusEx(svc.Value, SC_STATUS_PROCESS_INFO, out var status,
                    Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out _);

                return new ServiceInfo
                {
                    Name = name,
                    Exists = true,
                    DisplayName = Marshal.PtrToStringUni(cfg.lpDisplayName) ?? name,
                    IsDriver = (cfg.dwServiceType & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER)) != 0,
                    StartMode = mode,
                    State = status.dwCurrentState,
                    ProcessId = (int)status.dwProcessId,
                    Dependencies = ReadMultiString(cfg.lpDependencies),
                };
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ERROR_SERVICE_DOES_NOT_EXIST)
        {
            return new ServiceInfo { Name = name, Exists = false, Error = "no existe en este equipo" };
        }
        catch (Exception ex)
        {
            return new ServiceInfo { Name = name, Exists = true, Error = ex.Message };
        }
    }

    /// <summary>QueryServiceConfig2(SERVICE_CONFIG_DELAYED_AUTO_START_INFO).</summary>
    private static bool IsDelayed(IntPtr svc)
    {
        IntPtr buf = Marshal.AllocHGlobal(16);
        try
        {
            return QueryServiceConfig2W(svc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, buf, 16, out _) &&
                   Marshal.ReadInt32(buf) != 0;
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    /// <summary>Lee una lista REG_MULTI_SZ en memoria ("a\0b\0\0"). Los grupos llevan prefijo '+'.</summary>
    private static List<string> ReadMultiString(IntPtr ptr)
    {
        var list = new List<string>();
        if (ptr == IntPtr.Zero) return list;
        int offset = 0;
        while (true)
        {
            string? s = Marshal.PtrToStringUni(ptr + offset);
            if (string.IsNullOrEmpty(s)) break;
            list.Add(s);
            offset += (s.Length + 1) * 2;
        }
        return list;
    }

    // ---- configuración ----------------------------------------------------------------------

    /// <summary>ChangeServiceConfig (+ ChangeServiceConfig2 para "automático retrasado").</summary>
    public static void SetStartMode(string name, ServiceStartMode mode)
    {
        using var scm = OpenScm();
        using var svc = OpenSvc(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);

        uint start = mode == ServiceStartMode.AutomaticDelayed ? (uint)ServiceStartMode.Automatic : (uint)mode;
        if (!ChangeServiceConfigW(svc.Value, SERVICE_NO_CHANGE, start, SERVICE_NO_CHANGE,
                null, null, IntPtr.Zero, null, null, null, null))
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"ChangeServiceConfig({name})");

        if (mode is ServiceStartMode.Automatic or ServiceStartMode.AutomaticDelayed)
        {
            var info = new SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart = mode == ServiceStartMode.AutomaticDelayed ? 1 : 0 };
            if (!ChangeServiceConfig2W(svc.Value, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, ref info))
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"ChangeServiceConfig2({name})");
        }
        ActionLog.Debug("SCM", $"ChangeServiceConfig({name}) → {ServiceInfo.StartModeText(mode)}");
    }

    /// <summary>Sustituye la lista de dependencias (equivale a "sc.exe config X depend= a/b/c").</summary>
    public static void SetDependencies(string name, IEnumerable<string> dependencies)
    {
        using var scm = OpenScm();
        using var svc = OpenSvc(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
        // El marshaller añade un \0 final; cada elemento lleva el suyo → queda "a\0b\0\0".
        string list = string.Concat(dependencies.Select(d => d + "\0"));
        if (list.Length == 0) list = "\0";
        if (!ChangeServiceConfigW(svc.Value, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                null, null, IntPtr.Zero, list, null, null, null))
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"ChangeServiceConfig(dependencias de {name})");
        ActionLog.Debug("SCM", $"Dependencias de {name} → {string.Join("/", dependencies)}");
    }

    // ---- arranque y parada ------------------------------------------------------------------

    /// <summary>StartService y espera hasta RUNNING (o error).</summary>
    public static void Start(string name, int timeoutMs = 30_000)
    {
        using var scm = OpenScm();
        using var svc = OpenSvc(scm, name, SERVICE_START | SERVICE_QUERY_STATUS);
        if (!StartServiceW(svc.Value, 0, IntPtr.Zero))
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ERROR_SERVICE_ALREADY_RUNNING) return;
            if (err == ERROR_SERVICE_DISABLED)
                throw new Win32Exception(err, $"{name} está deshabilitado: cambia antes su tipo de inicio");
            throw new Win32Exception(err, $"StartService({name}): {new Win32Exception(err).Message}");
        }
        WaitFor(svc.Value, 4, timeoutMs, name);
        ActionLog.Debug("SCM", $"StartService({name}) → en ejecución");
    }

    /// <summary>
    /// Detiene un servicio. Si otros servicios activos dependen de él, los detiene primero
    /// (EnumDependentServices, recursivo), igual que "Stop-Service -Force". Devuelve la
    /// lista de servicios detenidos, en orden, para poder volver a arrancarlos.
    /// </summary>
    public static List<string> Stop(string name, int timeoutMs = 30_000)
    {
        var stopped = new List<string>();
        StopRecursive(name, stopped, timeoutMs, 0);
        return stopped;
    }

    private static void StopRecursive(string name, List<string> stopped, int timeoutMs, int depth)
    {
        if (depth > 8) throw new InvalidOperationException("Cadena de dependencias demasiado profunda");
        using var scm = OpenScm();
        using var svc = OpenSvc(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS);

        foreach (var dependent in ActiveDependents(svc.Value))
            StopRecursive(dependent, stopped, timeoutMs, depth + 1);

        if (!ControlService(svc.Value, SERVICE_CONTROL_STOP, out _))
        {
            int err = Marshal.GetLastWin32Error();
            if (err == ERROR_SERVICE_NOT_ACTIVE) return;
            throw new Win32Exception(err, $"ControlService(STOP, {name}): {new Win32Exception(err).Message}");
        }
        WaitFor(svc.Value, 1, timeoutMs, name);
        stopped.Add(name);
        ActionLog.Debug("SCM", $"ControlService(STOP, {name}) → detenido");
    }

    private static List<string> ActiveDependents(IntPtr svc)
    {
        var list = new List<string>();
        EnumDependentServicesW(svc, SERVICE_ACTIVE, IntPtr.Zero, 0, out int needed, out _);
        if (needed == 0) return list;
        IntPtr buf = Marshal.AllocHGlobal(needed);
        try
        {
            if (!EnumDependentServicesW(svc, SERVICE_ACTIVE, buf, needed, out _, out int count)) return list;
            int size = Marshal.SizeOf<ENUM_SERVICE_STATUS>();
            for (int i = 0; i < count; i++)
            {
                var e = Marshal.PtrToStructure<ENUM_SERVICE_STATUS>(buf + i * size);
                string? n = Marshal.PtrToStringUni(e.lpServiceName);
                if (!string.IsNullOrEmpty(n)) list.Add(n);
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }

    /// <summary>Servicios activos que dependen de éste (para avisar antes de pararlo).</summary>
    public static List<string> GetActiveDependents(string name)
    {
        try
        {
            using var scm = OpenScm();
            using var svc = OpenSvc(scm, name, SERVICE_ENUMERATE_DEPENDENTS);
            return ActiveDependents(svc.Value);
        }
        catch { return new List<string>(); }
    }

    /// <summary>Detiene y vuelve a arrancar el servicio y los dependientes que estaban en marcha.</summary>
    public static void Restart(string name)
    {
        var stopped = Stop(name);
        // Se arrancan en orden inverso al de parada: primero el servicio base.
        for (int i = stopped.Count - 1; i >= 0; i--)
        {
            try { Start(stopped[i]); }
            catch (Exception ex) { ActionLog.Warn("SCM", $"No se pudo rearrancar {stopped[i]}", ex.Message); }
        }
        if (!stopped.Contains(name)) Start(name);
    }

    private static void WaitFor(IntPtr svc, uint target, int timeoutMs, string name)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (true)
        {
            if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, out var st, Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out _))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceStatusEx");
            if (st.dwCurrentState == target) return;
            if (target == 4 && st.dwCurrentState == 1 && st.dwWin32ExitCode != 0)
                throw new Win32Exception((int)st.dwWin32ExitCode, $"{name} se detuvo al arrancar: {new Win32Exception((int)st.dwWin32ExitCode).Message}");
            if (Environment.TickCount64 > deadline)
                throw new TimeoutException($"{name} no llegó al estado esperado en {timeoutMs / 1000} s");
            Thread.Sleep(250);
        }
    }
}
