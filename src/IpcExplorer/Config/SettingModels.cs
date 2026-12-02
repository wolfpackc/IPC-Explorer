using IpcExplorer.Visualization;
using Microsoft.Win32;

namespace IpcExplorer.Config;

public enum SettingKind { Toggle, Choice, Number, StringList }

/// <summary>Riesgo de dejar el ajuste en un valor concreto. High/Critical exigen confirmación explícita.</summary>
public enum Risk { None, Low, Medium, High, Critical }

/// <summary>Qué hace falta para que el cambio surta efecto.</summary>
public enum ApplyEffect { Immediate, RestartServer, RestartWorkstation, Reboot }

public sealed record SettingOption(string Value, string Label, Risk Risk = Risk.None, string? Warning = null);

/// <summary>Valor leído del sistema.</summary>
public sealed class SettingState
{
    /// <summary>Valor canónico; null = no se pudo leer (p. ej. hace falta administrador).</summary>
    public string? Value { get; init; }
    /// <summary>False si el ajuste no existe en esta versión/edición de Windows.</summary>
    public bool Available { get; init; } = true;
    public string? Note { get; set; }
    /// <summary>True si una directiva de grupo fija el valor (HKLM\SOFTWARE\Policies\...).</summary>
    public bool PolicyManaged { get; set; }
    /// <summary>True si el valor no existe en el registro (se usa el predeterminado interno de Windows).</summary>
    public bool Missing { get; init; }

    public static SettingState Of(string? value, string? note = null) => new() { Value = value, Note = note };
    public static SettingState Unknown(string? why) => new() { Value = null, Note = why };
    public static SettingState NotAvailable(string why) => new() { Available = false, Note = why };
}

/// <summary>
/// Directiva de grupo que, si existe, manda sobre el valor normal. Al aplicar un cambio en un
/// ajuste "gestionado por directiva" se escribe también aquí para que el cambio sea efectivo
/// (si el equipo está en un dominio, la próxima actualización de GPO puede volver a pisarlo).
/// </summary>
public sealed record PolicyOverride(string KeyPath, string ValueName, Func<int, string> FromDword, Func<string, int> ToDword)
{
    public static PolicyOverride Toggle(string keyPath, string valueName) =>
        new(keyPath, valueName, d => d != 0 ? "true" : "false", v => v == "true" ? 1 : 0);
}

/// <summary>
/// Un ajuste configurable. Las subclases implementan dónde se lee y cómo se escribe
/// (cmdlet SMB, registro, SCM, DISM, firewall, WMI). Todo lo demás —explicación, riesgo,
/// valor por defecto, efecto— es declarativo y lo usa la interfaz.
/// </summary>
public abstract class SettingDefinition
{
    private static readonly SettingOption[] ToggleDefault =
    {
        new("true", "Habilitado"),
        new("false", "Deshabilitado"),
    };

    public required string Id { get; init; }
    public required string Category { get; init; }
    public required string Name { get; init; }
    public required string Description { get; init; }
    public string Impact { get; init; } = "";
    public SettingKind Kind { get; init; } = SettingKind.Toggle;
    public IReadOnlyList<SettingOption> Options { get; init; } = Array.Empty<SettingOption>();
    /// <summary>Valor predeterminado de Windows; null si depende de la versión o edición.</summary>
    public string? DefaultValue { get; init; }
    public ApplyEffect Effect { get; init; } = ApplyEffect.Immediate;
    public int Min { get; init; }
    public int Max { get; init; } = int.MaxValue;
    public string Unit { get; init; } = "";
    /// <summary>Componente del mapa al que afecta (para la visualización).</summary>
    public string Node { get; init; } = Nodes.SmbServer;
    public PolicyOverride? Policy { get; init; }
    /// <summary>Orden de aplicación dentro de un lote (los tipos de inicio van antes que arrancar servicios).</summary>
    public virtual int ApplyOrder => 50;

    /// <summary>Descripción técnica del almacenamiento (se muestra en la tarjeta).</summary>
    public abstract string Backend { get; }
    /// <summary>Nodo intermedio por el que pasa la escritura (registro, SCM, PowerShell/CIM).</summary>
    public abstract string Via { get; }

    protected abstract SettingState ReadCore(SystemSnapshot snapshot);
    protected abstract void WriteCore(string value);

    public IReadOnlyList<SettingOption> EffectiveOptions =>
        Options.Count > 0 ? Options : Kind == SettingKind.Toggle ? ToggleDefault : Array.Empty<SettingOption>();

    public SettingState Read(SystemSnapshot snapshot)
    {
        SettingState state;
        try { state = ReadCore(snapshot); }
        catch (Exception ex) { state = SettingState.Unknown("Error al leer: " + ex.Message); }

        if (Policy is not null && state.Available)
        {
            int? dword = ReadPolicy();
            if (dword is not null)
            {
                string pv = Policy.FromDword(dword.Value);
                state.PolicyManaged = true;
                state.Note = Join(state.Note,
                    $"Fijado por directiva de grupo (HKLM\\{Policy.KeyPath}\\{Policy.ValueName} = {Label(pv)}). " +
                    "Al aplicar se modificará también la directiva local.");
                // La directiva manda: ése es el valor efectivo.
                return new SettingState { Value = pv, Note = state.Note, PolicyManaged = true };
            }
        }
        return state;
    }

    public void Write(string value)
    {
        WriteCore(value);
        if (Policy is not null && ReadPolicy() is not null)
        {
            using var key = RegistryHelper.Hklm.CreateSubKey(Policy.KeyPath, writable: true);
            key.SetValue(Policy.ValueName, Policy.ToDword(value), RegistryValueKind.DWord);
        }
    }

    private int? ReadPolicy()
    {
        if (Policy is null) return null;
        using var key = RegistryHelper.Hklm.OpenSubKey(Policy.KeyPath);
        return key?.GetValue(Policy.ValueName) is int v ? v : null;
    }

    public SettingOption? Option(string? value) =>
        value is null ? null : EffectiveOptions.FirstOrDefault(o => string.Equals(o.Value, value, StringComparison.OrdinalIgnoreCase));

    public string Label(string? value)
    {
        if (value is null) return "desconocido";
        if (value == RegistrySetting.DeleteToken) return "(sin definir: predeterminado de Windows)";
        var option = Option(value);
        if (option is not null) return option.Label;
        return Kind switch
        {
            SettingKind.StringList => value.Length == 0 ? "(vacío)" : value.Replace("\n", ", "),
            SettingKind.Number => Unit.Length > 0 ? $"{value} {Unit}" : value,
            _ => value,
        };
    }

    public Risk RiskOf(string? value) => Option(value)?.Risk ?? Risk.None;
    public string? WarningOf(string? value) => Option(value)?.Warning;

    public static string EffectText(ApplyEffect effect) => effect switch
    {
        ApplyEffect.Immediate => "Inmediato",
        ApplyEffect.RestartServer => "Reiniciar servicio Servidor",
        ApplyEffect.RestartWorkstation => "Reiniciar Estación de trabajo",
        _ => "Reiniciar el equipo",
    };

    protected static string? Join(string? a, string b) => string.IsNullOrEmpty(a) ? b : a + " " + b;
}

/// <summary>Acceso al registro de 64 bits (la app es x64, pero se fija explícitamente).</summary>
public static class RegistryHelper
{
    public static RegistryKey Hklm { get; } = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
}
