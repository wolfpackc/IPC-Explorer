using System.Globalization;
using System.Text.Json;
using IpcExplorer.Core;
using IpcExplorer.Visualization;
using Microsoft.Win32;

namespace IpcExplorer.Config;

// =====================================================================================
//  1. Parámetros de Set-SmbServerConfiguration / Set-SmbClientConfiguration
// =====================================================================================

/// <summary>
/// Un parámetro de las clases CIM MSFT_SmbServerConfiguration / MSFT_SmbClientConfiguration.
/// Escritura: Set-Smb(Server|Client)Configuration -Parametro valor -Force. El cmdlet aplica el
/// cambio en caliente al driver y lo persiste en
/// HKLM\SYSTEM\CurrentControlSet\Services\(LanmanServer|LanmanWorkstation)\Parameters.
/// Si el parámetro no aparece en Get-..., es que esa versión de Windows no lo soporta.
/// </summary>
public sealed class SmbConfigSetting : SettingDefinition
{
    public SmbConfigSetting(bool server, string parameter)
    {
        IsServer = server;
        Parameter = parameter;
    }

    public bool IsServer { get; }
    public string Parameter { get; }
    /// <summary>Traducción opcional del valor JSON (p. ej. enumeraciones CIM numéricas).</summary>
    public Func<JsonElement, string?>? Map { get; init; }

    private string Cmdlet => IsServer ? "SmbServerConfiguration" : "SmbClientConfiguration";
    public override string Backend => $"Set-{Cmdlet} -{Parameter}";
    public override string Via => Nodes.Wmi;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        var dict = IsServer ? s.Server : s.Client;
        if (dict is null)
        {
            string? err = IsServer ? s.ServerError : s.ClientError;
            if (!SystemContext.IsAdmin) err = "Leer Get-" + Cmdlet + " requiere administrador. " + err;
            return SettingState.Unknown(err);
        }
        if (!dict.TryGetValue(Parameter, out var el))
            return SettingState.NotAvailable($"Esta versión de Windows no tiene el parámetro {Parameter}.");
        return SettingState.Of(Convert(el));
    }

    private string? Convert(JsonElement el)
    {
        string? mapped = Map?.Invoke(el);
        if (mapped is not null) return mapped;
        return el.ValueKind switch
        {
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            JsonValueKind.Number => el.GetRawText(),
            JsonValueKind.String => el.GetString(),
            JsonValueKind.Array => string.Join("\n", el.EnumerateArray().Select(x => x.ToString()).Where(x => x.Length > 0)),
            JsonValueKind.Null => Kind == SettingKind.StringList ? "" : null,
            _ => el.GetRawText(),
        };
    }

    protected override void WriteCore(string value)
    {
        string arg = Kind switch
        {
            SettingKind.Toggle => PowerShellRunner.Bool(value == "true"),
            SettingKind.Number => long.Parse(value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
            SettingKind.StringList => PowerShellRunner.Array(SplitList(value)),
            _ => PowerShellRunner.Quote(value),
        };
        var r = PowerShellRunner.Run($"Set-{Cmdlet} -{Parameter} {arg} -Force -Confirm:$false", source: "SMB");
        if (!r.Ok) throw new InvalidOperationException($"Set-{Cmdlet} -{Parameter}: {r.ErrorText}");
    }

    internal static IEnumerable<string> SplitList(string value) =>
        value.Split(new[] { '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Dialecto SMB: el CIM lo devuelve como número (0x0311) o como texto (SMB311).</summary>
    public static string? DialectMap(JsonElement el)
    {
        if (el.ValueKind == JsonValueKind.String) return el.GetString();
        if (el.ValueKind != JsonValueKind.Number) return null;
        return el.GetInt32() switch
        {
            0 => "None", 0x202 => "SMB202", 0x210 => "SMB210", 0x300 => "SMB300", 0x302 => "SMB302", 0x311 => "SMB311",
            int other => other.ToString(CultureInfo.InvariantCulture),
        };
    }
}

/// <summary>
/// Caso especial del servidor SMB 1.0. En Windows moderno la caracteristica opcional
/// "SMB1Protocol-Server" suele estar DESINSTALADA; entonces el driver/servicio no existe y
/// `Set-SmbServerConfiguration -EnableSMB1Protocol $true` falla con
/// "El servicio especificado no existe". Por eso aqui, al ACTIVAR:
///   1) se instala la caracteristica con DISM (Enable-WindowsOptionalFeature, requiere reinicio);
///   2) se pone EnableSMB1Protocol=$true (si el servicio aun no existe por falta de reinicio,
///      se informa de reinicio pendiente en vez de dar error).
/// Al DESACTIVAR solo se baja el parametro; si el servicio no existe, ya esta apagado (no es error).
/// Para desinstalar del todo la caracteristica se usa la tarjeta "Servidor SMB 1.0/CIFS" (DISM).
/// </summary>
public sealed class Smb1ServerSetting : SettingDefinition
{
    private const string Feature = "SMB1Protocol-Server";
    public override int ApplyOrder => 5; // como las caracteristicas: antes que el resto del lote
    public override string Backend => "Enable-WindowsOptionalFeature SMB1Protocol-Server + Set-SmbServerConfiguration -EnableSMB1Protocol";
    public override string Via => Nodes.Wmi;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        string? feat = s.Features is not null && s.Features.TryGetValue(Feature, out var fs) ? fs : null;
        bool featInstalled = feat is "Enabled" or "EnablePending";
        bool featMissing = feat is "Disabled" or "DisabledWithPayloadRemoved";

        // Sin la caracteristica el servidor SMB1 esta apagado, da igual el parametro del registro.
        if (featMissing)
        {
            string nota = feat == "DisabledWithPayloadRemoved"
                ? "Caracteristica SMB1 servidor desinstalada y sin archivos. Activar aqui la instala (reinicio y quiza Windows Update)."
                : "Caracteristica SMB1 servidor no instalada. Activar aqui la instala (requiere reinicio).";
            return SettingState.Of("false", nota);
        }

        if (s.Server is null)
        {
            if (feat is null)
                return SettingState.Unknown(SystemContext.IsAdmin ? s.ServerError : "Leer requiere administrador. " + s.ServerError);
            return SettingState.Of(featInstalled ? "true" : "false", "No se pudo leer el parametro; se refleja el estado de la caracteristica.");
        }
        bool cfgOn = s.Server.TryGetValue("EnableSMB1Protocol", out var el) && el.ValueKind == JsonValueKind.True;
        return SettingState.Of(cfgOn ? "true" : "false");
    }

    protected override void WriteCore(string value)
    {
        if (value == "true")
        {
            // 1) Asegurar la caracteristica. Si ya esta, Enable-WindowsOptionalFeature no hace nada.
            string install =
                "$f = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol-Server'; " +
                "if ($f.State -ne 'Enabled') { " +
                "$r = Enable-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol-Server' -All -NoRestart; " +
                "'FEATURE_INSTALLED RestartNeeded=' + $r.RestartNeeded } else { 'FEATURE_PRESENT' }";
            var ri = PowerShellRunner.Run(install, timeoutMs: 15 * 60_000, source: "DISM");
            if (!ri.Ok)
            {
                if (FeatureInstallHelp.NeedsDownload(ri.ErrorText))
                    throw new InvalidOperationException(FeatureInstallHelp.Message("Servidor SMB 1.0/CIFS", ri.ErrorText));
                throw new InvalidOperationException("No se pudo instalar la caracteristica SMB1 servidor: " + ri.ErrorText);
            }
            ActionLog.Info("DISM", "SMB1Protocol-Server", ri.StdOut);
            bool justInstalled = ri.StdOut.Contains("FEATURE_INSTALLED");

            // 2) Activar el parametro en caliente.
            var rc = PowerShellRunner.Run("Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -Confirm:$false", source: "SMB");
            if (!rc.Ok)
            {
                // Si acabamos de instalar la caracteristica, el servicio aun no existe hasta reiniciar: no es un fallo.
                if (justInstalled || ServicioInexistente(rc.ErrorText))
                    throw new RebootRequiredException(
                        "Caracteristica SMB1 servidor instalada. Reinicia el equipo para que empiece a aceptar conexiones SMB1.");
                throw new InvalidOperationException("Set-SmbServerConfiguration -EnableSMB1Protocol: " + rc.ErrorText);
            }
        }
        else
        {
            var rc = PowerShellRunner.Run("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false", source: "SMB");
            // Si el servicio no existe, el servidor SMB1 ya estaba apagado: no es un error.
            if (!rc.Ok && !ServicioInexistente(rc.ErrorText))
                throw new InvalidOperationException("Set-SmbServerConfiguration -EnableSMB1Protocol: " + rc.ErrorText);
        }
    }

    /// <summary>Reconoce el error de servicio inexistente (ERROR_SERVICE_DOES_NOT_EXIST, 1060).</summary>
    private static bool ServicioInexistente(string msg) =>
        msg.Contains("no existe", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("does not exist", StringComparison.OrdinalIgnoreCase) ||
        msg.Contains("1060", StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// Traduce los errores de instalacion de caracteristicas opcionales (DISM) que significan
/// "faltan los archivos y no se pudieron descargar" en un mensaje claro para el usuario,
/// con la opcion de solucionarlo (conectarse a Internet / Windows Update / medio de instalacion).
/// </summary>
internal static class FeatureInstallHelp
{
    public static bool NeedsDownload(string msg)
    {
        if (string.IsNullOrEmpty(msg)) return false;
        string m = msg.ToLowerInvariant();
        return m.Contains("0x800f0954") || m.Contains("0x800f081f") || m.Contains("0x800f0906") ||
               m.Contains("0x800f0907") || m.Contains("origen") || m.Contains("source") ||
               m.Contains("no se pudo descargar") || m.Contains("could not be downloaded") ||
               m.Contains("download") || m.Contains("windows update") || m.Contains("payload");
    }

    public static string Message(string featureLabel, string raw) =>
        $"No se pudieron obtener los archivos de la caracteristica «{featureLabel}»: esta desinstalada sin archivos " +
        "y Windows no pudo descargarlos. Conectate a Internet para que Windows Update los descargue y vuelve a activarla, " +
        "o instalala desde un medio de Windows (DISM /Online /Add-Capability, o Enable-WindowsOptionalFeature -Source). " +
        "Detalle tecnico: " + raw;
}

/// <summary>
/// Caso especial del cliente SMB 1.0, analogo a <see cref="Smb1ServerSetting"/>. Al ACTIVAR instala la
/// caracteristica "SMB1Protocol-Client" (que trae el driver mrxsmb10) con DISM y, si el driver ya existe,
/// lo habilita y lo anade a las dependencias de LanmanWorkstation; si acaba de instalarse, informa de
/// reinicio pendiente. Al DESACTIVAR deshabilita el driver y quita la dependencia; si el driver no existe,
/// el cliente SMB1 ya esta apagado (no es error). Asi no aparece el control "no disponible": siempre se
/// puede activar y la app instala lo que falte.
/// </summary>
public sealed class Smb1ClientSetting : SettingDefinition
{
    private const string Feature = "SMB1Protocol-Client";
    private const string Driver = "mrxsmb10";
    private const string Dependency = "MRxSmb10";
    public override int ApplyOrder => 5;
    public override string Backend => "Enable-WindowsOptionalFeature SMB1Protocol-Client + ChangeServiceConfig(mrxsmb10) + dependencias LanmanWorkstation";
    public override string Via => Nodes.Wmi;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        string? feat = s.Features is not null && s.Features.TryGetValue(Feature, out var fs) ? fs : null;
        bool featMissing = feat is "Disabled" or "DisabledWithPayloadRemoved";
        if (featMissing)
        {
            string nota = feat == "DisabledWithPayloadRemoved"
                ? "Caracteristica cliente SMB1 desinstalada y sin archivos. Activar aqui la instala (reinicio y quiza Windows Update)."
                : "Caracteristica cliente SMB1 no instalada. Activar aqui la instala (requiere reinicio).";
            return SettingState.Of("false", nota);
        }
        var drv = ServiceManager.Query(Driver);
        if (!drv.Exists)
            return SettingState.Of(feat is "Enabled" or "EnablePending" ? "true" : "false",
                "El driver mrxsmb10 todavia no esta; si acabas de instalar la caracteristica, reinicia el equipo.");
        bool enabled = drv.StartMode != ServiceStartMode.Disabled;
        return SettingState.Of(enabled ? "true" : "false");
    }

    protected override void WriteCore(string value)
    {
        if (value == "true")
        {
            // 1) Asegurar la caracteristica (instala mrxsmb10).
            string install =
                "$f = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol-Client'; " +
                "if ($f.State -ne 'Enabled') { " +
                "$r = Enable-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol-Client' -All -NoRestart; " +
                "'FEATURE_INSTALLED RestartNeeded=' + $r.RestartNeeded } else { 'FEATURE_PRESENT' }";
            var ri = PowerShellRunner.Run(install, timeoutMs: 15 * 60_000, source: "DISM");
            if (!ri.Ok)
            {
                if (FeatureInstallHelp.NeedsDownload(ri.ErrorText))
                    throw new InvalidOperationException(FeatureInstallHelp.Message("Cliente SMB 1.0/CIFS", ri.ErrorText));
                throw new InvalidOperationException("No se pudo instalar la caracteristica cliente SMB1: " + ri.ErrorText);
            }
            ActionLog.Info("DISM", "SMB1Protocol-Client", ri.StdOut);
            bool justInstalled = ri.StdOut.Contains("FEATURE_INSTALLED");

            // 2) Si el driver ya existe, habilitarlo y anadir la dependencia de LanmanWorkstation.
            var drv = ServiceManager.Query(Driver);
            if (!drv.Exists)
                throw new RebootRequiredException(
                    "Caracteristica cliente SMB1 instalada. Reinicia el equipo para que el driver mrxsmb10 este disponible y el equipo pueda hablar SMB1.");
            var ws = ServiceManager.Query("LanmanWorkstation");
            var deps = ws.Dependencies.Where(d => !d.Equals(Dependency, StringComparison.OrdinalIgnoreCase)).ToList();
            deps.Insert(Math.Max(0, deps.Count - 1), Dependency);
            ServiceManager.SetStartMode(Driver, ServiceStartMode.Automatic);
            ServiceManager.SetDependencies("LanmanWorkstation", deps);
            if (justInstalled)
                throw new RebootRequiredException("Cliente SMB1 configurado. Reinicia el equipo para que empiece a usarse.");
        }
        else
        {
            var drv = ServiceManager.Query(Driver);
            if (!drv.Exists) return; // ya esta apagado
            var ws = ServiceManager.Query("LanmanWorkstation");
            var deps = ws.Dependencies.Where(d => !d.Equals(Dependency, StringComparison.OrdinalIgnoreCase)).ToList();
            ServiceManager.SetStartMode(Driver, ServiceStartMode.Disabled);
            ServiceManager.SetDependencies("LanmanWorkstation", deps);
        }
    }
}

// =====================================================================================
//  2. Valores del registro (HKLM)
// =====================================================================================

/// <summary>
/// Un valor de HKLM. Lectura: RegOpenKeyEx + RegQueryValueEx (Microsoft.Win32.Registry).
/// Escritura: RegCreateKeyEx + RegSetValueEx. Opción especial <see cref="DeleteToken"/>:
/// borra el valor para que Windows vuelva a usar su predeterminado.
/// </summary>
public sealed class RegistrySetting : SettingDefinition
{
    public const string DeleteToken = "__borrar__";

    public RegistrySetting(string keyPath, string valueName, RegistryValueKind valueKind = RegistryValueKind.DWord)
    {
        KeyPath = keyPath;
        ValueName = valueName;
        ValueKind = valueKind;
    }

    public string KeyPath { get; }
    public string ValueName { get; }
    public RegistryValueKind ValueKind { get; }
    /// <summary>Valor efectivo cuando el valor no existe (predeterminado interno de Windows).</summary>
    public string? MissingValue { get; init; }
    /// <summary>Para Kind=Toggle: dato que significa "habilitado" / "deshabilitado".</summary>
    public string OnValue { get; init; } = "1";
    public string OffValue { get; init; } = "0";

    public override string Backend => $"HKLM\\{KeyPath}\\{ValueName} ({ValueKind})";
    public override string Via => Nodes.Registry;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        using var key = RegistryHelper.Hklm.OpenSubKey(KeyPath);
        object? raw = key?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (raw is null)
            return new SettingState
            {
                Value = ToCanonical(MissingValue),
                Missing = true,
                Note = "Valor no definido en el registro: Windows usa su predeterminado.",
            };
        string text = raw switch
        {
            int i => unchecked((uint)i).ToString(CultureInfo.InvariantCulture),
            long l => l.ToString(CultureInfo.InvariantCulture),
            string[] arr => string.Join("\n", arr.Where(x => x.Length > 0)),
            byte[] bytes => Convert.ToHexString(bytes),
            _ => raw.ToString() ?? "",
        };
        return SettingState.Of(ToCanonical(text));
    }

    private string? ToCanonical(string? raw)
    {
        if (raw is null || Kind != SettingKind.Toggle) return raw;
        if (raw == OnValue) return "true";
        if (raw == OffValue) return "false";
        return raw;
    }

    protected override void WriteCore(string value)
    {
        using var key = RegistryHelper.Hklm.CreateSubKey(KeyPath, writable: true)
            ?? throw new InvalidOperationException($"No se pudo abrir HKLM\\{KeyPath}");
        if (value == DeleteToken)
        {
            key.DeleteValue(ValueName, throwOnMissingValue: false);
            return;
        }
        string raw = Kind == SettingKind.Toggle ? (value == "true" ? OnValue : OffValue) : value;
        switch (ValueKind)
        {
            case RegistryValueKind.DWord:
                key.SetValue(ValueName, unchecked((int)uint.Parse(raw, CultureInfo.InvariantCulture)), RegistryValueKind.DWord);
                break;
            case RegistryValueKind.MultiString:
                key.SetValue(ValueName, SmbConfigSetting.SplitList(raw).ToArray(), RegistryValueKind.MultiString);
                break;
            default:
                key.SetValue(ValueName, raw, ValueKind);
                break;
        }
    }
}

// =====================================================================================
//  3. Servicios y drivers (Service Control Manager)
// =====================================================================================

/// <summary>Tipo de inicio de un servicio o driver (ChangeServiceConfig).</summary>
public sealed class ServiceStartSetting : SettingDefinition
{
    public ServiceStartSetting(string serviceName, bool isDriver)
    {
        ServiceName = serviceName;
        IsDriver = isDriver;
        Kind = SettingKind.Choice;
    }

    public string ServiceName { get; }
    public bool IsDriver { get; }
    public override int ApplyOrder => 10;   // antes de arrancar/parar
    public override string Backend => $"ChangeServiceConfig({ServiceName}) → HKLM\\SYSTEM\\CurrentControlSet\\Services\\{ServiceName}\\Start";
    public override string Via => Nodes.Scm;

    public static IReadOnlyList<SettingOption> ServiceOptions(Risk disabledRisk = Risk.Medium, string? disabledWarning = null) => new[]
    {
        new SettingOption(((int)ServiceStartMode.Automatic).ToString(), "Automático"),
        new SettingOption(((int)ServiceStartMode.AutomaticDelayed).ToString(), "Automático (retrasado)"),
        new SettingOption(((int)ServiceStartMode.Manual).ToString(), "Manual"),
        new SettingOption(((int)ServiceStartMode.Disabled).ToString(), "Deshabilitado", disabledRisk, disabledWarning),
    };

    public static IReadOnlyList<SettingOption> DriverOptions(Risk disabledRisk = Risk.High, string? disabledWarning = null) => new[]
    {
        new SettingOption(((int)ServiceStartMode.Boot).ToString(), "Arranque (boot)", Risk.Medium),
        new SettingOption(((int)ServiceStartMode.System).ToString(), "Sistema", Risk.Low),
        new SettingOption(((int)ServiceStartMode.Automatic).ToString(), "Automático"),
        new SettingOption(((int)ServiceStartMode.Manual).ToString(), "Manual (a demanda)"),
        new SettingOption(((int)ServiceStartMode.Disabled).ToString(), "Deshabilitado", disabledRisk, disabledWarning),
    };

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        var info = ServiceManager.Query(ServiceName);
        if (!info.Exists) return SettingState.NotAvailable($"{ServiceName} no existe en este equipo.");
        if (info.Error is not null) return SettingState.Unknown(info.Error);
        return SettingState.Of(((int)info.StartMode).ToString(), $"{info.DisplayName} · {info.StateText}");
    }

    protected override void WriteCore(string value) =>
        ServiceManager.SetStartMode(ServiceName, (ServiceStartMode)int.Parse(value, CultureInfo.InvariantCulture));
}

/// <summary>Estado en ejecución de un servicio (StartService / ControlService STOP).</summary>
public sealed class ServiceStateSetting : SettingDefinition
{
    public const string Running = "running";
    public const string Stopped = "stopped";

    public ServiceStateSetting(string serviceName)
    {
        ServiceName = serviceName;
        Kind = SettingKind.Choice;
    }

    public string ServiceName { get; }
    public override int ApplyOrder => 20;
    public override string Backend => $"StartService / ControlService(SERVICE_CONTROL_STOP) sobre {ServiceName}";
    public override string Via => Nodes.Scm;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        var info = ServiceManager.Query(ServiceName);
        if (!info.Exists) return SettingState.NotAvailable($"{ServiceName} no existe en este equipo.");
        if (info.Error is not null) return SettingState.Unknown(info.Error);
        string? note = null;
        if (info.Running)
        {
            var deps = ServiceManager.GetActiveDependents(ServiceName);
            note = (info.ProcessId > 0 ? $"PID {info.ProcessId} ({SystemContext.ProcessName(info.ProcessId)}). " : "") +
                   (deps.Count > 0 ? $"Dependientes activos que también se detendrían: {string.Join(", ", deps)}." : "");
        }
        else if (info.State != 1) note = "Estado transitorio: " + info.StateText;
        return SettingState.Of(info.Running ? Running : Stopped, note);
    }

    protected override void WriteCore(string value)
    {
        if (value == Running) ServiceManager.Start(ServiceName);
        else
        {
            var stopped = ServiceManager.Stop(ServiceName);
            if (stopped.Count > 1)
                ActionLog.Info("SCM", $"Para detener {ServiceName} se detuvieron también: {string.Join(", ", stopped.Where(x => x != ServiceName))}");
        }
    }
}

/// <summary>
/// Driver del cliente SMB (mrxsmb10 = SMB1, mrxsmb20 = SMB2/3). Desactivarlo es el
/// procedimiento documentado por Microsoft:
///   sc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi   (quitar la dependencia)
///   sc.exe config mrxsmb10 start= disabled
/// Aquí se hace lo mismo con ChangeServiceConfig. Surte efecto tras reiniciar.
/// </summary>
public sealed class ClientDriverSetting : SettingDefinition
{
    public ClientDriverSetting(string driver, string dependencyName)
    {
        Driver = driver;
        DependencyName = dependencyName;
        Effect = ApplyEffect.Reboot;
        Node = Nodes.SmbClient;
    }

    public string Driver { get; }
    public string DependencyName { get; }
    public override int ApplyOrder => 15;
    public override string Backend => $"ChangeServiceConfig({Driver}) + dependencias de LanmanWorkstation";
    public override string Via => Nodes.Scm;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        var drv = ServiceManager.Query(Driver);
        if (!drv.Exists)
            return SettingState.NotAvailable($"El driver {Driver} no está instalado" +
                (Driver.EndsWith("10") ? " (se instala con la característica \"Cliente SMB 1.0/CIFS\")." : "."));
        var ws = ServiceManager.Query("LanmanWorkstation");
        bool depends = ws.Dependencies.Any(d => d.Equals(DependencyName, StringComparison.OrdinalIgnoreCase));
        bool enabled = drv.StartMode != ServiceStartMode.Disabled;
        if (enabled == depends) return SettingState.Of(enabled ? "true" : "false");
        return SettingState.Of("false", $"Configuración incoherente: driver {(enabled ? "habilitado" : "deshabilitado")}, " +
                                        $"LanmanWorkstation {(depends ? "depende" : "no depende")} de {DependencyName}.");
    }

    protected override void WriteCore(string value)
    {
        bool enable = value == "true";
        var ws = ServiceManager.Query("LanmanWorkstation");
        var deps = ws.Dependencies.Where(d => !d.Equals(DependencyName, StringComparison.OrdinalIgnoreCase)).ToList();
        if (enable) deps.Insert(Math.Max(0, deps.Count - 1), DependencyName);
        ServiceManager.SetStartMode(Driver, enable ? ServiceStartMode.Automatic : ServiceStartMode.Disabled);
        ServiceManager.SetDependencies("LanmanWorkstation", deps);
    }
}

// =====================================================================================
//  4. Características opcionales de Windows (DISM)
// =====================================================================================

/// <summary>Enable/Disable-WindowsOptionalFeature -Online (DISM). Siempre requiere reinicio.</summary>
public sealed class FeatureSetting : SettingDefinition
{
    public FeatureSetting(string featureName)
    {
        FeatureName = featureName;
        Effect = ApplyEffect.Reboot;
    }

    public string FeatureName { get; }
    public override int ApplyOrder => 5;
    public override string Backend => $"Enable/Disable-WindowsOptionalFeature -Online -FeatureName {FeatureName}";
    public override string Via => Nodes.Wmi;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        if (s.Features is null) return SettingState.Unknown(s.FeaturesError);
        if (!s.Features.TryGetValue(FeatureName, out var state))
            return SettingState.NotAvailable("Esta edición de Windows no incluye esta característica.");
        return state switch
        {
            "Enabled" => SettingState.Of("true"),
            "EnablePending" => SettingState.Of("true", "Activación pendiente de reinicio."),
            "DisablePending" => SettingState.Of("false", "Desactivación pendiente de reinicio."),
            "DisabledWithPayloadRemoved" => SettingState.Of("false", "Desinstalada y sin archivos: activarla puede requerir Windows Update."),
            _ => SettingState.Of("false"),
        };
    }

    protected override void WriteCore(string value)
    {
        string cmd = value == "true"
            ? $"$x = Enable-WindowsOptionalFeature -Online -FeatureName {PowerShellRunner.Quote(FeatureName)} -All -NoRestart; 'RestartNeeded=' + $x.RestartNeeded"
            : $"$x = Disable-WindowsOptionalFeature -Online -FeatureName {PowerShellRunner.Quote(FeatureName)} -NoRestart; 'RestartNeeded=' + $x.RestartNeeded";
        var r = PowerShellRunner.Run(cmd, timeoutMs: 15 * 60_000, source: "DISM");
        if (!r.Ok)
        {
            // Al INSTALAR, el fallo más típico es que Windows no tenga los archivos (payload eliminado) y no
            // pueda descargarlos: damos un mensaje accionable en vez del código de error de DISM.
            if (value == "true" && FeatureInstallHelp.NeedsDownload(r.ErrorText))
                throw new InvalidOperationException(FeatureInstallHelp.Message(FeatureName, r.ErrorText));
            throw new InvalidOperationException($"DISM {FeatureName}: {r.ErrorText}");
        }
        ActionLog.Info("DISM", $"{FeatureName} → {(value == "true" ? "habilitada" : "deshabilitada")}", r.StdOut);
    }
}

// =====================================================================================
//  5. Grupos de reglas del Firewall de Windows
// =====================================================================================

/// <summary>
/// Activa o desactiva todas las reglas de un grupo para un perfil (Dominio, Privado, Público).
/// Es exactamente lo que hacen los interruptores de "Configuración de uso compartido avanzado".
/// API: Get-NetFirewallRule -Group | Enable/Disable-NetFirewallRule (módulo NetSecurity → MSFT_NetFirewallRule).
/// </summary>
public sealed class FirewallGroupSetting : SettingDefinition
{
    public FirewallGroupSetting(string groupKey, string groupResource, string profile)
    {
        GroupKey = groupKey;
        GroupResource = groupResource;
        Profile = profile;
        Node = Nodes.Firewall;
    }

    public string GroupKey { get; }
    public string GroupResource { get; }
    public string Profile { get; }

    public override string Backend => $"Get-NetFirewallRule -Group '{GroupResource}' (perfil {Profile}) | Enable/Disable-NetFirewallRule";
    public override string Via => Nodes.Wmi;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        if (s.Firewall is null) return SettingState.Unknown(s.FirewallError);
        if (!s.Firewall.TryGetValue($"{GroupKey}|{Profile}", out var count) || count.Total == 0)
            return SettingState.NotAvailable("No hay reglas de este grupo para este perfil.");
        if (count.Enabled == count.Total) return SettingState.Of("true", $"{count.Total} reglas habilitadas.");
        if (count.Enabled == 0) return SettingState.Of("false", $"{count.Total} reglas deshabilitadas.");
        return SettingState.Of("false", $"Parcial: {count.Enabled} de {count.Total} reglas habilitadas.");
    }

    protected override void WriteCore(string value)
    {
        string verb = value == "true" ? "Enable" : "Disable";
        string script =
            $"$r = @(Get-NetFirewallRule -Group {PowerShellRunner.Quote(GroupResource)} | " +
            $"Where-Object {{ $_.Profile.ToString() -eq 'Any' -or $_.Profile.ToString() -match {PowerShellRunner.Quote(Profile)} }}); " +
            "if ($r.Count -eq 0) { throw 'No se encontraron reglas' }; " +
            $"$r | {verb}-NetFirewallRule; 'Reglas: ' + $r.Count";
        var r = PowerShellRunner.Run(script, source: "Firewall");
        if (!r.Ok) throw new InvalidOperationException(r.ErrorText);
    }
}

// =====================================================================================
//  6. NetBIOS sobre TCP/IP (todas las interfaces)
// =====================================================================================

/// <summary>
/// NetbiosOptions por interfaz: 0 = según DHCP, 1 = habilitado, 2 = deshabilitado.
/// Se escribe en HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{GUID}
/// y, para que surta efecto sin reiniciar, se llama además a
/// Win32_NetworkAdapterConfiguration.SetTcpipNetbios en los adaptadores activos (WMI).
/// Con NetBIOS deshabilitado, el puerto 139 (SMB sobre NetBT) deja de escuchar.
/// </summary>
public sealed class NetBiosSetting : SettingDefinition
{
    private const string InterfacesKey = @"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";

    public NetBiosSetting()
    {
        Kind = SettingKind.Choice;
        Node = Nodes.Tcpip;
    }

    public override string Backend => $"HKLM\\{InterfacesKey}\\Tcpip_*\\NetbiosOptions + Win32_NetworkAdapterConfiguration.SetTcpipNetbios";
    public override string Via => Nodes.Wmi;

    protected override SettingState ReadCore(SystemSnapshot s)
    {
        using var root = RegistryHelper.Hklm.OpenSubKey(InterfacesKey);
        if (root is null) return SettingState.NotAvailable("NetBT no está instalado.");
        var values = new List<int>();
        foreach (var name in root.GetSubKeyNames().Where(n => n.StartsWith("Tcpip_", StringComparison.OrdinalIgnoreCase)))
        {
            using var k = root.OpenSubKey(name);
            values.Add(k?.GetValue("NetbiosOptions") is int v ? v : 0);
        }
        if (values.Count == 0) return SettingState.NotAvailable("No hay interfaces con NetBT.");
        var distinct = values.Distinct().ToList();
        if (distinct.Count == 1) return SettingState.Of(distinct[0].ToString(), $"{values.Count} interfaces.");
        int majority = values.GroupBy(v => v).OrderByDescending(g => g.Count()).First().Key;
        return SettingState.Of(majority.ToString(),
            $"Mixto entre {values.Count} interfaces: " + string.Join(", ", values.GroupBy(v => v).Select(g => $"{Label(g.Key.ToString())} ×{g.Count()}")));
    }

    protected override void WriteCore(string value)
    {
        int v = int.Parse(value, CultureInfo.InvariantCulture);
        using (var root = RegistryHelper.Hklm.OpenSubKey(InterfacesKey, writable: true))
        {
            if (root is not null)
                foreach (var name in root.GetSubKeyNames().Where(n => n.StartsWith("Tcpip_", StringComparison.OrdinalIgnoreCase)))
                {
                    using var k = root.OpenSubKey(name, writable: true);
                    k?.SetValue("NetbiosOptions", v, RegistryValueKind.DWord);
                }
        }
        string script =
            "$n = 0; Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | ForEach-Object { " +
            $"$res = Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]{v} }}; " +
            "if ($res.ReturnValue -ne 0 -and $res.ReturnValue -ne 1) { throw ('SetTcpipNetbios devolvió ' + $res.ReturnValue + ' en ' + $_.Description) }; $n++ }; " +
            "'Adaptadores actualizados: ' + $n";
        var r = PowerShellRunner.Run(script, source: "NetBIOS");
        if (!r.Ok) throw new InvalidOperationException("Registro actualizado, pero WMI falló (hará falta reiniciar): " + r.ErrorText);
    }
}
