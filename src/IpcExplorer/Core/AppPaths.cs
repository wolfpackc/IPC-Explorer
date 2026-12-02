namespace IpcExplorer.Core;

/// <summary>
/// Carpetas de trabajo de la aplicación, todas bajo %LOCALAPPDATA%\IpcExplorerV2.
/// Aquí se guardan logs, copias de seguridad de la configuración y exportaciones.
/// </summary>
public static class AppPaths
{
    public static string Root { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpcExplorerV2");

    public static string Logs => Ensure(Path.Combine(Root, "logs"));
    public static string Backups => Ensure(Path.Combine(Root, "backups"));
    public static string Exports => Ensure(Path.Combine(Root, "exports"));

    /// <summary>Carpeta del recurso compartido de laboratorio (en %ProgramData% para que el servicio Servidor la vea).</summary>
    public static string LabShareFolder { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IpcExplorerV2", "LabShare");

    private static string Ensure(string path)
    {
        try { Directory.CreateDirectory(path); } catch { /* si falla, la escritura posterior informará */ }
        return path;
    }
}
