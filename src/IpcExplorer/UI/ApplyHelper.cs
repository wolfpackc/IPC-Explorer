using System.Text;
using System.Windows;
using IpcExplorer.Config;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>
/// Flujo común para cualquier cambio de configuración (ajuste suelto, perfil, matriz de
/// protocolos, revertir copia, importar): comprobar administrador → confirmar → aplicar en
/// segundo plano → mostrar resultado → ofrecer reinicio del servicio → releer el sistema.
/// </summary>
public static class ApplyHelper
{
    public static async Task<ApplyReport?> ConfirmAndApplyAsync(string title, string reason,
        IReadOnlyList<ChangeRequest> changes, IReadOnlyList<string>? skipped = null, string? extraWarning = null)
    {
        var owner = MainWindow.Instance;
        if (changes.Count == 0)
        {
            string msg = "No hay nada que cambiar: el sistema ya tiene esos valores.";
            if (skipped is { Count: > 0 }) msg += "\n\nOmitidos:\n · " + string.Join("\n · ", skipped);
            MessageBox.Show(owner, msg, title, MessageBoxButton.OK, MessageBoxImage.Information);
            return null;
        }

        if (!SystemContext.IsAdmin)
        {
            OfferElevation("Aplicar cambios de configuración del sistema");
            return null;
        }

        var dialog = new ConfirmWindow(title,
            $"Se van a aplicar {changes.Count} cambio(s) en este equipo. Antes se guardará una copia de seguridad con " +
            "los valores actuales para poder revertirlos desde la pestaña Logs.",
            ConfirmWindow.FromChanges(changes), extraWarning, skipped, changes.Select(c => c.Setting.Effect))
        { Owner = owner };
        if (dialog.ShowDialog() != true) return null;

        ApplyReport report;
        owner.ShowBusy("Aplicando cambios…");
        try
        {
            report = await Task.Run(() => SettingsEngine.Apply(changes, reason,
                p => owner.Dispatcher.BeginInvoke(() => owner.SetBusyText(p))));
        }
        catch (Exception ex)
        {
            owner.HideBusy();
            MessageBox.Show(owner, ex.Message, title, MessageBoxButton.OK, MessageBoxImage.Error);
            return null;
        }
        owner.HideBusy();

        ShowReport(title, report);

        if (report.PendingEffects.Contains(ApplyEffect.RestartServer) &&
            MessageBox.Show(owner, "Algunos cambios necesitan reiniciar el servicio Servidor (LanmanServer).\n" +
                                   "Las sesiones SMB activas se cortarán.\n\n¿Reiniciarlo ahora?",
                title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
        {
            owner.ShowBusy("Reiniciando el servicio Servidor…");
            try { await Task.Run(SettingsEngine.RestartServer); }
            catch (Exception ex) { MessageBox.Show(owner, ex.Message, title, MessageBoxButton.OK, MessageBoxImage.Error); }
            finally { owner.HideBusy(); }
        }
        if (report.PendingEffects.Contains(ApplyEffect.RestartWorkstation))
            ActionLog.Warn("Configuración", "Hay cambios que requieren reiniciar el servicio Estación de trabajo o el equipo.");
        if (report.PendingEffects.Contains(ApplyEffect.Reboot))
            owner.MarkRebootPending();

        await SettingsStore.RefreshAsync();
        return report;
    }

    private static void ShowReport(string title, ApplyReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Aplicados: {report.Succeeded}    Con error: {report.Failed}");
        if (report.BackupFile is not null) sb.AppendLine($"Copia de seguridad: {report.BackupFile}");
        if (report.PendingEffects.Count > 0)
            sb.AppendLine("Pendiente: " + string.Join(", ", report.PendingEffects.Select(SettingDefinition.EffectText)));
        sb.AppendLine();
        foreach (var o in report.Outcomes)
        {
            var s = o.Request.Setting;
            sb.AppendLine($"{(o.Success ? "✔" : "✖")} {s.Name}");
            sb.AppendLine($"    {s.Label(o.Request.OldValue)} → {s.Label(o.Request.NewValue)}");
            if (!o.Success) sb.AppendLine($"    Error: {o.Message}");
        }
        new DetailWindow($"{title} · resultado", sb.ToString()) { Owner = MainWindow.Instance }.Show();
    }

    /// <summary>Explica que hace falta administrador y ofrece reiniciar la aplicación elevada.</summary>
    public static void OfferElevation(string what)
    {
        var owner = MainWindow.Instance;
        if (MessageBox.Show(owner,
                $"{what} requiere ejecutar IPC Explorer como administrador.\n\n" +
                "¿Quieres reiniciar la aplicación con privilegios de administrador? (Aparecerá el aviso de UAC.)",
                "Se necesitan privilegios de administrador", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes)
            owner.RelaunchAsAdmin();
    }
}
