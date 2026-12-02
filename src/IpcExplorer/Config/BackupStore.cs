using System.Text.Json;
using IpcExplorer.Core;

namespace IpcExplorer.Config;

public sealed class BackupEntry
{
    public string SettingId { get; set; } = "";
    public string Name { get; set; } = "";
    public string? OldValue { get; set; }
    public string NewValue { get; set; } = "";
}

public sealed class BackupRecord
{
    public string Id { get; set; } = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
    public DateTime Time { get; set; } = DateTime.Now;
    public string Machine { get; set; } = Environment.MachineName;
    public string Reason { get; set; } = "";
    public List<BackupEntry> Entries { get; set; } = new();

    [System.Text.Json.Serialization.JsonIgnore]
    public string File { get; set; } = "";

    public string Summary => $"{Time:dd/MM/yyyy HH:mm:ss} · {Reason} · {Entries.Count} cambio(s)";
}

/// <summary>
/// Copias de seguridad automáticas. Cada lote aplicado deja un JSON en
/// %LOCALAPPDATA%\IpcExplorerV2\backups con el valor anterior de cada ajuste tocado,
/// y desde la pestaña Logs se puede revertir cualquiera de ellos.
/// </summary>
public static class BackupStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static string Save(BackupRecord record)
    {
        string file = Path.Combine(AppPaths.Backups, $"backup-{record.Id}.json");
        System.IO.File.WriteAllText(file, JsonSerializer.Serialize(record, Json));
        record.File = file;
        return file;
    }

    public static List<BackupRecord> List()
    {
        var list = new List<BackupRecord>();
        foreach (var file in Directory.EnumerateFiles(AppPaths.Backups, "backup-*.json"))
        {
            try
            {
                var record = JsonSerializer.Deserialize<BackupRecord>(System.IO.File.ReadAllText(file));
                if (record is null) continue;
                record.File = file;
                list.Add(record);
            }
            catch (Exception ex) { ActionLog.Warn("Copias", $"Copia ilegible: {Path.GetFileName(file)}", ex.Message); }
        }
        return list.OrderByDescending(r => r.Time).ToList();
    }

    /// <summary>Peticiones que devuelven cada ajuste de la copia a su valor anterior (en orden inverso).</summary>
    public static (List<ChangeRequest> Changes, List<string> Skipped) PlanRevert(BackupRecord record, SystemSnapshot snapshot)
    {
        var targets = new List<(string, string)>();
        var skipped = new List<string>();
        foreach (var entry in Enumerable.Reverse(record.Entries))
        {
            if (entry.OldValue is null) { skipped.Add($"{entry.Name}: el valor anterior era desconocido"); continue; }
            targets.Add((entry.SettingId, entry.OldValue));
        }
        var (changes, more) = SettingsEngine.Plan(targets, snapshot);
        skipped.AddRange(more);
        return (changes, skipped);
    }
}
