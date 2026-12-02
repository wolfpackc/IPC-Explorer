using System.ComponentModel;
using System.Diagnostics;

namespace IpcExplorer.Core;

/// <summary>
/// Reinicia la aplicación con token elevado.
/// API: ShellExecuteEx con el verbo "runas" (Process.Start con UseShellExecute=true), que es
/// lo que dispara el diálogo de UAC. La instancia actual debe cerrarse si devuelve true.
/// </summary>
public static class AdminRelauncher
{
    public const string TabArgument = "--tab=";

    public static bool TryRelaunchElevated(int selectedTab)
    {
        string? exe = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exe)) return false;
        try
        {
            Process.Start(new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = TabArgument + selectedTab,
                WorkingDirectory = AppContext.BaseDirectory,
            });
            ActionLog.Info("Aplicación", "Reiniciando como administrador");
            return true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // ERROR_CANCELLED: el usuario pulsó "No" en el diálogo de UAC.
            ActionLog.Warn("Aplicación", "Elevación cancelada por el usuario");
            return false;
        }
        catch (Exception ex)
        {
            ActionLog.Error("Aplicación", "No se pudo reiniciar como administrador", ex.Message);
            return false;
        }
    }

    /// <summary>Pestaña a restaurar tras el reinicio (argumento --tab=N).</summary>
    public static int RequestedTab(string[] args)
    {
        foreach (var arg in args)
            if (arg.StartsWith(TabArgument, StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(arg[TabArgument.Length..], out int tab))
                return tab;
        return 0;
    }
}
