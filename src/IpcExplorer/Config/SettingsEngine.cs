using IpcExplorer.Core;
using IpcExplorer.Visualization;

namespace IpcExplorer.Config;

/// <summary>
/// La escritura se realizó, pero no surte efecto hasta reiniciar el equipo (p. ej. se instaló
/// una característica de Windows). El motor la trata como ÉXITO con reinicio pendiente, no como error.
/// </summary>
public sealed class RebootRequiredException : Exception
{
    public RebootRequiredException(string message) : base(message) { }
}

/// <summary>Un cambio solicitado: ajuste, estado actual (para la copia de seguridad) y valor nuevo.</summary>
public sealed record ChangeRequest(SettingDefinition Setting, SettingState? Current, string NewValue)
{
    public string? OldValue => Current?.Value;
    /// <summary>Valor a guardar para poder deshacer: si el valor no existía en el registro, se restaurará borrándolo.</summary>
    public string? BackupValue => Current is { Missing: true } ? RegistrySetting.DeleteToken : Current?.Value;
}

public sealed record ChangeOutcome(ChangeRequest Request, bool Success, string Message);

public sealed class ApplyReport
{
    public List<ChangeOutcome> Outcomes { get; } = new();
    public HashSet<ApplyEffect> PendingEffects { get; } = new();
    public string? BackupFile { get; set; }
    public int Succeeded => Outcomes.Count(o => o.Success);
    public int Failed => Outcomes.Count(o => !o.Success);
}

/// <summary>
/// Aplica cambios de configuración de forma ordenada, registrada y reversible:
///   1. Ordena: características → tipos de inicio → arranques → resto → paradas.
///   2. Para cada cambio publica el flujo en el mapa (app → backend → componente).
///   3. Escribe con el backend real (cmdlet, registro, SCM, DISM, firewall, WMI).
///   4. Anota valor anterior y nuevo en una copia de seguridad JSON para poder revertir.
/// Un fallo no detiene el lote: se informa y se sigue con el resto.
/// </summary>
public static class SettingsEngine
{
    public static ApplyReport Apply(IReadOnlyList<ChangeRequest> changes, string reason,
        Action<string>? progress = null, CancellationToken ct = default)
    {
        var report = new ApplyReport();
        if (changes.Count == 0) return report;

        if (!SystemContext.IsAdmin)
            throw new UnauthorizedAccessException("Cambiar la configuración del sistema requiere ejecutar IPC Explorer como administrador.");

        var backup = new BackupRecord { Reason = reason };
        var flow = FlowBus.Begin(reason);
        ActionLog.Info("Configuración", $"Aplicando {changes.Count} cambio(s): {reason}");

        int i = 0;
        foreach (var change in changes.OrderBy(OrderKey))
        {
            ct.ThrowIfCancellationRequested();
            var s = change.Setting;
            string label = $"{s.Name}: {s.Label(change.OldValue)} → {s.Label(change.NewValue)}";
            progress?.Invoke($"[{++i}/{changes.Count}] {s.Name}");

            var toBackend = flow.Step(Nodes.App, s.Via, s.Backend);
            var toTarget = flow.Step(s.Via, s.Node, s.Name);
            try
            {
                s.Write(change.NewValue);
                toTarget.Ok(s.Label(change.NewValue));
                toBackend.Ok();
                report.Outcomes.Add(new ChangeOutcome(change, true, "Aplicado"));
                if (s.Effect != ApplyEffect.Immediate) report.PendingEffects.Add(s.Effect);
                backup.Entries.Add(new BackupEntry
                {
                    SettingId = s.Id, Name = s.Name, OldValue = change.BackupValue, NewValue = change.NewValue,
                });
                ActionLog.Success("Configuración", label, $"Backend: {s.Backend}");
            }
            catch (RebootRequiredException rr)
            {
                // Se aplicó correctamente, pero hace falta reiniciar para que tenga efecto.
                toTarget.Ok("reinicio pendiente");
                toBackend.Ok();
                report.Outcomes.Add(new ChangeOutcome(change, true, rr.Message));
                report.PendingEffects.Add(ApplyEffect.Reboot);
                backup.Entries.Add(new BackupEntry
                {
                    SettingId = s.Id, Name = s.Name, OldValue = change.BackupValue, NewValue = change.NewValue,
                });
                ActionLog.Success("Configuración", label + " · requiere reinicio", rr.Message);
            }
            catch (Exception ex)
            {
                bool denied = ex is UnauthorizedAccessException ||
                              ex.Message.Contains("denegado", StringComparison.OrdinalIgnoreCase) ||
                              ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase);
                if (denied) { toTarget.Denied(ex.Message); toBackend.Denied(); }
                else { toTarget.Fail(ex.Message); toBackend.Fail(); }
                report.Outcomes.Add(new ChangeOutcome(change, false, ex.Message));
                ActionLog.Error("Configuración", "Falló: " + label, ex.Message);
            }
        }

        if (backup.Entries.Count > 0) report.BackupFile = BackupStore.Save(backup);
        ActionLog.Info("Configuración", $"Resultado: {report.Succeeded} aplicados, {report.Failed} con error" +
                                       (report.BackupFile is null ? "" : $" · copia de seguridad {Path.GetFileName(report.BackupFile)}"));
        return report;
    }

    /// <summary>Paradas de servicio al final: así un perfil puede cambiar la configuración antes de parar.</summary>
    private static int OrderKey(ChangeRequest c) =>
        c.Setting is ServiceStateSetting && c.NewValue == ServiceStateSetting.Stopped ? 90 : c.Setting.ApplyOrder;

    /// <summary>Construye las peticiones de un conjunto (id, valor) saltando las que ya están así o no existen.</summary>
    public static (List<ChangeRequest> Changes, List<string> Skipped) Plan(
        IEnumerable<(string Id, string Value)> targets, SystemSnapshot snapshot)
    {
        var changes = new List<ChangeRequest>();
        var skipped = new List<string>();
        foreach (var (id, value) in targets)
        {
            var setting = SettingsCatalog.Find(id);
            if (setting is null) { skipped.Add($"{id}: ajuste desconocido"); continue; }
            var state = setting.Read(snapshot);
            if (!state.Available) { skipped.Add($"{setting.Name}: no disponible en este equipo"); continue; }
            if (state.Value is not null && string.Equals(state.Value, value, StringComparison.OrdinalIgnoreCase)) continue;
            if (value == RegistrySetting.DeleteToken && state.Missing) continue;
            changes.Add(new ChangeRequest(setting, state, value));
        }
        return (changes, skipped);
    }

    /// <summary>Reinicia el servicio Servidor para aplicar ajustes que lo necesitan.</summary>
    public static void RestartServer()
    {
        var flow = FlowBus.Begin("Reiniciar servicio Servidor");
        var step = flow.Step(Nodes.Scm, Nodes.SmbServer, "Stop + Start LanmanServer");
        try
        {
            ServiceManager.Restart("LanmanServer");
            step.Ok();
            ActionLog.Success("SCM", "Servicio Servidor reiniciado");
        }
        catch (Exception ex)
        {
            step.Fail(ex.Message);
            ActionLog.Error("SCM", "No se pudo reiniciar el servicio Servidor", ex.Message);
            throw;
        }
    }
}
