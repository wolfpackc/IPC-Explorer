using System.Text.Json;
using IpcExplorer.Core;

namespace IpcExplorer.Config;

/// <summary>
/// Exporta el estado de todos los ajustes a JSON (informe o plantilla) y permite importar
/// un JSON exportado para aplicar esos valores en este u otro equipo.
/// </summary>
public static class ConfigExport
{
    public sealed class ExportedSetting
    {
        public string Id { get; set; } = "";
        public string Category { get; set; } = "";
        public string Name { get; set; } = "";
        public string? Value { get; set; }
        public string Label { get; set; } = "";
        public bool Available { get; set; }
        public string? Note { get; set; }
        public string Backend { get; set; } = "";
    }

    public sealed class ExportFile
    {
        public string Machine { get; set; } = Environment.MachineName;
        public string OsVersion { get; set; } = Environment.OSVersion.VersionString;
        public DateTime Time { get; set; } = DateTime.Now;
        public bool ReadAsAdministrator { get; set; } = SystemContext.IsAdmin;
        public List<ExportedSetting> Settings { get; set; } = new();
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static string Export(SystemSnapshot snapshot)
    {
        var file = new ExportFile();
        foreach (var s in SettingsCatalog.All)
        {
            var st = s.Read(snapshot);
            file.Settings.Add(new ExportedSetting
            {
                Id = s.Id, Category = s.Category, Name = s.Name, Value = st.Value, Label = s.Label(st.Value),
                Available = st.Available, Note = st.Note, Backend = s.Backend,
            });
        }
        string path = Path.Combine(AppPaths.Exports, $"config-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmmss}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(file, Json));
        ActionLog.Success("Exportación", $"Configuración exportada ({file.Settings.Count} ajustes)", path);
        return path;
    }

    /// <summary>Lee un fichero exportado y planifica los cambios necesarios para igualarlo.</summary>
    public static (List<ChangeRequest> Changes, List<string> Skipped) PlanImport(string path, SystemSnapshot snapshot)
    {
        var file = JsonSerializer.Deserialize<ExportFile>(File.ReadAllText(path))
                   ?? throw new InvalidDataException("El fichero no es una exportación de IPC Explorer");
        var targets = file.Settings
            .Where(x => x.Available && x.Value is not null)
            .Select(x => (x.Id, x.Value!))
            .ToList();
        return SettingsEngine.Plan(targets, snapshot);
    }
}
