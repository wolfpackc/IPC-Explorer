using System.Windows;
using IpcExplorer.Core;
using IpcExplorer.UI;

namespace IpcExplorer;

public partial class App : Application
{
    /// <summary>Pestaña a mostrar al arrancar (se usa al reiniciar como administrador).</summary>
    public static int StartTab { get; private set; }

    /// <summary>Fija la pestaña inicial (lo usa ThemeManager al recrear la ventana al cambiar de estilo).</summary>
    internal static void SetStartTab(int tab) => StartTab = tab;

    protected override void OnStartup(StartupEventArgs e)
    {
        StartTab = AdminRelauncher.RequestedTab(e.Args);

        // Aplica el estilo visual guardado antes de crear la ventana principal.
        ThemeManager.ApplyResources(ThemeManager.LoadSaved());

        // Red de seguridad: un fallo inesperado en la UI se muestra y se registra, no cierra la aplicación.
        DispatcherUnhandledException += (_, args) =>
        {
            ActionLog.Error("Aplicación", "Excepción no controlada", args.Exception.ToString());
            MessageBox.Show(args.Exception.Message, "IPC Explorer V2 — error no controlado",
                MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            ActionLog.Error("Aplicación", "Excepción en tarea", args.Exception.ToString());
            args.SetObserved();
        };

        ActionLog.Info("Aplicación", $"IPC Explorer V2 iniciado como {(SystemContext.IsAdmin ? "ADMINISTRADOR" : "usuario estándar")} " +
                                     $"en {Environment.MachineName} ({Environment.OSVersion.VersionString})");
        base.OnStartup(e);
    }
}
