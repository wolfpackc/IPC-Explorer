using System.Text.Json;
using IpcExplorer.Core;

namespace IpcExplorer.Config;

/// <summary>
/// Lectura en bloque de lo que es lento de consultar (una sola ejecución de PowerShell):
///   · Get-SmbServerConfiguration / Get-SmbClientConfiguration  (clases CIM MSFT_SmbServerConfiguration y MSFT_SmbClientConfiguration)
///   · Get-WindowsOptionalFeature para SMB1 y SMB Direct (DISM; requiere administrador)
///   · Get-NetFirewallRule de los grupos "Compartir archivos e impresoras" y "Detección de redes"
/// El registro y los servicios se consultan directamente desde C# en cada ajuste (es instantáneo).
/// </summary>
public sealed class SystemSnapshot
{
    public sealed record FirewallCount(int Total, int Enabled);

    /// <summary>Grupos de reglas de firewall por su recurso indirecto (independiente del idioma de Windows).</summary>
    public const string FileAndPrinterSharingGroup = "@FirewallAPI.dll,-28502";
    public const string NetworkDiscoveryGroup = "@FirewallAPI.dll,-32752";

    public Dictionary<string, JsonElement>? Server { get; private set; }
    public string? ServerError { get; private set; }
    public Dictionary<string, JsonElement>? Client { get; private set; }
    public string? ClientError { get; private set; }
    public Dictionary<string, string>? Features { get; private set; }
    public string? FeaturesError { get; private set; }
    public Dictionary<string, FirewallCount>? Firewall { get; private set; }
    public string? FirewallError { get; private set; }
    public DateTime Time { get; private set; } = DateTime.Now;

    /// <summary>Instantánea vacía (antes de la primera lectura).</summary>
    public static SystemSnapshot Empty { get; } = new()
    {
        ServerError = "aún no leído", ClientError = "aún no leído",
        FeaturesError = "aún no leído", FirewallError = "aún no leído",
    };

    public static SystemSnapshot Read()
    {
        bool admin = SystemContext.IsAdmin;
        string script = $$"""
            $admin = {{PowerShellRunner.Bool(admin)}}
            $r = [ordered]@{}
            try { $r.server = Get-SmbServerConfiguration | Select-Object -Property * -ExcludeProperty Cim*,PSComputerName }
            catch { $r.serverError = $_.Exception.Message }
            try { $r.client = Get-SmbClientConfiguration | Select-Object -Property * -ExcludeProperty Cim*,PSComputerName }
            catch { $r.clientError = $_.Exception.Message }
            $f = [ordered]@{}
            if ($admin) {
              foreach ($n in @('SMB1Protocol','SMB1Protocol-Client','SMB1Protocol-Server','SMB1Protocol-Deprecation','SmbDirect')) {
                try { $x = Get-WindowsOptionalFeature -Online -FeatureName $n; if ($x) { $f[$n] = [string]$x.State } }
                catch { if ($_.Exception.Message -match 'elevat|elevaci') { $r.featuresError = $_.Exception.Message; break } }
              }
            } else { $r.featuresError = 'Consultar características opcionales (DISM) requiere administrador' }
            $r.features = $f
            $fw = @()
            try {
              foreach ($g in @(@{k='fps'; g='{{FileAndPrinterSharingGroup}}'}, @{k='nd'; g='{{NetworkDiscoveryGroup}}'})) {
                $rules = @(Get-NetFirewallRule -Group $g.g -ErrorAction SilentlyContinue)
                foreach ($p in @('Domain','Private','Public')) {
                  $m = @($rules | Where-Object { $_.Profile.ToString() -eq 'Any' -or $_.Profile.ToString() -match $p })
                  $on = @($m | Where-Object { $_.Enabled.ToString() -eq 'True' }).Count
                  $fw += [pscustomobject]@{ group = $g.k; profile = $p; total = $m.Count; enabled = $on }
                }
              }
            } catch { $r.firewallError = $_.Exception.Message }
            $r.firewall = $fw
            $r | ConvertTo-Json -Depth 4 -Compress
            """;

        var snap = new SystemSnapshot { Time = DateTime.Now };
        var result = PowerShellRunner.Run(script, timeoutMs: 180_000, log: false);
        if (!result.Ok)
        {
            string why = "PowerShell: " + result.ErrorText;
            snap.ServerError = snap.ClientError = snap.FeaturesError = snap.FirewallError = why;
            ActionLog.Warn("Configuración", "No se pudo leer el estado del sistema", why);
            return snap;
        }

        try
        {
            int start = result.StdOut.IndexOf('{');
            using var doc = JsonDocument.Parse(start >= 0 ? result.StdOut[start..] : result.StdOut);
            var root = doc.RootElement;

            snap.Server = ToDict(root, "server");
            snap.ServerError = Str(root, "serverError") ?? (snap.Server is null ? "sin datos" : null);
            snap.Client = ToDict(root, "client");
            snap.ClientError = Str(root, "clientError") ?? (snap.Client is null ? "sin datos" : null);

            snap.FeaturesError = Str(root, "featuresError");
            if (snap.FeaturesError is null && root.TryGetProperty("features", out var feats) && feats.ValueKind == JsonValueKind.Object)
            {
                snap.Features = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var p in feats.EnumerateObject()) snap.Features[p.Name] = p.Value.ToString();
            }

            snap.FirewallError = Str(root, "firewallError");
            if (snap.FirewallError is null && root.TryGetProperty("firewall", out var fw))
            {
                snap.Firewall = new Dictionary<string, FirewallCount>(StringComparer.OrdinalIgnoreCase);
                // ConvertTo-Json convierte un array de un solo elemento en objeto: se aceptan ambos.
                var items = fw.ValueKind == JsonValueKind.Array ? fw.EnumerateArray().ToList()
                          : fw.ValueKind == JsonValueKind.Object ? new List<JsonElement> { fw } : new List<JsonElement>();
                foreach (var item in items)
                {
                    string key = $"{Str(item, "group")}|{Str(item, "profile")}";
                    snap.Firewall[key] = new FirewallCount(Int(item, "total"), Int(item, "enabled"));
                }
            }
        }
        catch (Exception ex)
        {
            string why = "Respuesta de PowerShell no interpretable: " + ex.Message;
            snap.ServerError ??= why;
            snap.ClientError ??= why;
            ActionLog.Warn("Configuración", why, result.StdOut.Length > 2000 ? result.StdOut[..2000] : result.StdOut);
        }
        return snap;
    }

    private static Dictionary<string, JsonElement>? ToDict(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var obj) || obj.ValueKind != JsonValueKind.Object) return null;
        var dict = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        // Clone(): los elementos sobreviven al JsonDocument, que se libera al salir.
        foreach (var p in obj.EnumerateObject()) dict[p.Name] = p.Value.Clone();
        return dict;
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind != JsonValueKind.Null ? v.ToString() : null;

    private static int Int(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;
}
