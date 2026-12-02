using System.Text;

namespace IpcExplorer.Core;

public enum LogLevel { Debug, Info, Success, Warning, Error }

public sealed record LogEntry(DateTime Time, LogLevel Level, string Source, string Message, string? Detail)
{
    public string TimeText => Time.ToString("HH:mm:ss.fff");
    public string LevelText => Level switch
    {
        LogLevel.Debug => "DEBUG",
        LogLevel.Info => "INFO",
        LogLevel.Success => "OK",
        LogLevel.Warning => "AVISO",
        _ => "ERROR",
    };
}

/// <summary>
/// Registro central de todo lo que hace la aplicación: comandos ejecutados, cambios de
/// configuración (con valor anterior y nuevo), scripts de PowerShell lanzados y errores.
/// Se muestra en la pestaña "Logs" y se guarda en %LOCALAPPDATA%\IpcExplorerV2\logs\AAAAMMDD.log.
/// Es seguro llamarlo desde cualquier hilo.
/// </summary>
public static class ActionLog
{
    private const int MaxInMemory = 5000;
    private static readonly object Lock = new();
    private static readonly List<LogEntry> Entries = new();

    /// <summary>Se dispara en el hilo que escribe; la UI debe pasar al dispatcher.</summary>
    public static event Action<LogEntry>? Added;

    public static IReadOnlyList<LogEntry> Snapshot()
    {
        lock (Lock) return Entries.ToList();
    }

    public static string CurrentFile => Path.Combine(AppPaths.Logs, DateTime.Now.ToString("yyyyMMdd") + ".log");

    public static void Write(LogLevel level, string source, string message, string? detail = null)
    {
        var entry = new LogEntry(DateTime.Now, level, source, message, detail);
        lock (Lock)
        {
            Entries.Add(entry);
            if (Entries.Count > MaxInMemory) Entries.RemoveRange(0, Entries.Count - MaxInMemory);
            try
            {
                var sb = new StringBuilder();
                sb.Append(entry.Time.ToString("yyyy-MM-dd HH:mm:ss.fff")).Append(" [").Append(entry.LevelText).Append("] ")
                  .Append(source).Append(": ").Append(message).AppendLine();
                if (!string.IsNullOrWhiteSpace(detail))
                    foreach (var line in detail.Split('\n')) sb.Append("        ").AppendLine(line.TrimEnd('\r'));
                File.AppendAllText(CurrentFile, sb.ToString(), Encoding.UTF8);
            }
            catch { /* el log a disco es de conveniencia; el de memoria sigue funcionando */ }
        }
        try { Added?.Invoke(entry); } catch { }
    }

    public static void Debug(string source, string message, string? detail = null) => Write(LogLevel.Debug, source, message, detail);
    public static void Info(string source, string message, string? detail = null) => Write(LogLevel.Info, source, message, detail);
    public static void Success(string source, string message, string? detail = null) => Write(LogLevel.Success, source, message, detail);
    public static void Warn(string source, string message, string? detail = null) => Write(LogLevel.Warning, source, message, detail);
    public static void Error(string source, string message, string? detail = null) => Write(LogLevel.Error, source, message, detail);
}
