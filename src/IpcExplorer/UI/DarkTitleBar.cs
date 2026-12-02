using System.Windows;
using System.Windows.Interop;
using IpcExplorer.Native;

namespace IpcExplorer.UI;

/// <summary>
/// Barra de título oscura. API: DwmSetWindowAttribute(DWMWA_USE_IMMERSIVE_DARK_MODE).
/// Solo afecta a las ventanas de esta aplicación.
/// </summary>
internal static class DarkTitleBar
{
    public static void Apply(Window window, bool dark = true)
    {
        window.SourceInitialized += (_, _) =>
        {
            try
            {
                int on = dark ? 1 : 0;
                NativeMethods.DwmSetWindowAttribute(new WindowInteropHelper(window).Handle,
                    NativeMethods.DWMWA_USE_IMMERSIVE_DARK_MODE, ref on, sizeof(int));
            }
            catch { /* Windows antiguo sin este atributo: se queda la barra clara */ }
        };
    }
}
