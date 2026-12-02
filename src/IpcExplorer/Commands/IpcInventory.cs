using IpcExplorer.Core;
using IpcExplorer.Providers;
using NtApiDotNet;

namespace IpcExplorer.Commands;

/// <summary>Listas rápidas para rellenar los parámetros de los comandos.</summary>
public static class IpcInventory
{
    public sealed record PipeEntry(string Name, long Instances, long MaxInstances);

    /// <summary>NtOpenFile(\Device\NamedPipe\) + NtQueryDirectoryFile (igual que "dir \\.\pipe\").</summary>
    public static List<PipeEntry> Pipes()
    {
        using var dir = NtFile.Open(@"\Device\NamedPipe\", null,
            FileAccessRights.ReadData | FileAccessRights.Synchronize,
            FileShareMode.Read | FileShareMode.Write,
            FileOpenOptions.DirectoryFile | FileOpenOptions.SynchronousIoNonAlert);
        return dir.QueryDirectoryInfo()
            .Select(e => new PipeEntry(e.FileName, e.EndOfFile, e.AllocationSize))
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>NtOpenDirectoryObject + NtQueryDirectoryObject sobre un directorio del Object Manager.</summary>
    public static List<(string Name, string Type)> ObjectDirectory(string path)
    {
        using var result = NtDirectory.Open(path, null, DirectoryAccessRights.Query, false);
        if (!result.IsSuccess) throw new UnauthorizedAccessException($"{path}: {result.Status}");
        return result.Result.Query()
            .Select(e => (e.Name, e.NtTypeName))
            .OrderBy(e => e.Item2).ThenBy(e => e.Item1, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<ChoiceItem> PipeChoices()
    {
        try { return Pipes().Select(p => new ChoiceItem(p.Name, p.Name)).ToList(); }
        catch { return Array.Empty<ChoiceItem>(); }
    }

    public static IReadOnlyList<ChoiceItem> ObjectDirectories() => new[]
    {
        @"\", @"\RPC Control", @"\BaseNamedObjects", @"\Sessions", @"\KnownDlls", @"\Device",
        @"\Windows", @"\GLOBAL??", @"\Driver", @"\ObjectTypes", @"\Callback", @"\Security",
    }.Select(p => new ChoiceItem(p, p)).ToList();

    public static IReadOnlyList<ChoiceItem> SocketProcesses() =>
        SocketProvider.ReadAll()
            .GroupBy(s => s.Pid)
            .OrderBy(g => SystemContext.ProcessName(g.Key), StringComparer.OrdinalIgnoreCase)
            .Select(g => new ChoiceItem(g.Key.ToString(), $"{SystemContext.ProcessName(g.Key)} (PID {g.Key}, {g.Count()} sockets)"))
            .ToList();

    public static IReadOnlyList<ChoiceItem> LocalTargets() => new[]
    {
        new ChoiceItem("127.0.0.1", "127.0.0.1 (IPv4 loopback)"),
        new ChoiceItem("::1", "::1 (IPv6 loopback)"),
    };

    public static IReadOnlyList<ChoiceItem> SmbHosts() => new[]
    {
        new ChoiceItem("localhost", "localhost"),
        new ChoiceItem("127.0.0.1", "127.0.0.1"),
        new ChoiceItem(Environment.MachineName, Environment.MachineName + " (nombre del equipo)"),
    };
}
