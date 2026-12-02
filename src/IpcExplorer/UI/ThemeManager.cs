using System;
using System.IO;
using System.Windows;
using IpcExplorer.Core;

namespace IpcExplorer.UI;

/// <summary>Estilos visuales disponibles.</summary>
public enum AppTheme { Terminal, Windows11, Windows10 }

/// <summary>
/// Gestiona el estilo visual. Cada tema es un ResourceDictionary que reutiliza los estilos del tema
/// oscuro (Dark.xaml) y solo cambia la paleta y las fuentes. El elegido se guarda en disco y se
/// reaplica al arrancar. Cambiarlo en caliente recrea la ventana principal para que TODAS las vistas
/// tomen los colores nuevos (las referencias de color de la paleta en Dark.xaml son DynamicResource,
/// así que los controles con estilo se actualizan; recrear la ventana refresca además las vistas).
/// </summary>
public static class ThemeManager
{
    private static string FilePath => Path.Combine(AppPaths.Root, "theme.txt");

    /// <summary>Tema aplicado actualmente.</summary>
    public static AppTheme Current { get; private set; } = AppTheme.Terminal;

    /// <summary>Lista para la interfaz: tema, etiqueta y descripción.</summary>
    public static (AppTheme Theme, string Label, string Desc)[] All { get; } =
    {
        (AppTheme.Terminal,  "Terminal (oscuro)", "El estilo actual: fondo oscuro y acento lima, aire de terminal."),
        (AppTheme.Windows11, "Windows 11",        "Claro, acento azul y grises suaves, al estilo de Windows 11."),
        (AppTheme.Windows10, "Windows 10",        "Claro y blanco, acento azul clásico de Windows 10."),
    };

    /// <summary>Lee de disco el tema guardado (o Terminal si no hay).</summary>
    public static AppTheme LoadSaved()
    {
        try
        {
            if (File.Exists(FilePath) && Enum.TryParse(File.ReadAllText(FilePath).Trim(), out AppTheme t))
                return t;
        }
        catch { /* si no se puede leer, se usa el predeterminado */ }
        return AppTheme.Terminal;
    }

    private static void Save(AppTheme t)
    {
        try { Directory.CreateDirectory(AppPaths.Root); File.WriteAllText(FilePath, t.ToString()); }
        catch { /* persistir el tema es best-effort */ }
    }

    private static string Source(AppTheme t) => t switch
    {
        AppTheme.Windows11 => "Themes/Windows11.xaml",
        AppTheme.Windows10 => "Themes/Windows10.xaml",
        _ => "Themes/Dark.xaml",
    };

    /// <summary>Carga el diccionario del tema en los recursos de la aplicación (posición 0). No recrea ventanas.</summary>
    public static void ApplyResources(AppTheme t)
    {
        Current = t;
        var dict = new ResourceDictionary { Source = new Uri(Source(t), UriKind.Relative) };
        var md = Application.Current.Resources.MergedDictionaries;
        if (md.Count == 0) md.Add(dict); else md[0] = dict;
    }

    /// <summary>Cambia el tema: aplica recursos, lo guarda y recrea la ventana principal conservando la pestaña.</summary>
    public static void Switch(AppTheme t)
    {
        if (t == Current) return;
        ApplyResources(t);
        Save(t);

        var old = MainWindow.Instance;
        int tab = old?.CurrentTab ?? 0;
        App.SetStartTab(tab);
        var w = new MainWindow();
        Application.Current.MainWindow = w;
        w.Show();
        old?.Close();
    }
}
