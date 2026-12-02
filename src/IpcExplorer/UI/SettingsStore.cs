using IpcExplorer.Config;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>
/// Última lectura del estado del sistema, compartida por todas las pestañas de configuración.
/// La lectura se hace en segundo plano y avisa con <see cref="Changed"/> en el hilo de la UI.
/// </summary>
public static class SettingsStore
{
    private static Task? _current;

    public static SystemSnapshot Snapshot { get; private set; } = SystemSnapshot.Empty;
    public static bool Loading { get; private set; }

    /// <summary>Se dispara (en el hilo de UI) al empezar y al terminar cada lectura.</summary>
    public static event Action? Changed;

    public static Task RefreshAsync()
    {
        if (_current is { IsCompleted: false }) return _current;
        _current = DoRefresh();
        return _current;
    }

    private static async Task DoRefresh()
    {
        Loading = true;
        Changed?.Invoke();
        try
        {
            Snapshot = await Task.Run(SystemSnapshot.Read);
            ActionLog.Debug("Configuración", $"Estado del sistema leído ({Snapshot.Time:HH:mm:ss})");
        }
        catch (Exception ex)
        {
            ActionLog.Error("Configuración", "Error al leer el estado del sistema", ex.Message);
        }
        finally
        {
            Loading = false;
            Changed?.Invoke();
        }
    }
}
