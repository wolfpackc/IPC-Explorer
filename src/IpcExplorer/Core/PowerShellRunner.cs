using System.Diagnostics;
using System.Text;

namespace IpcExplorer.Core;

public sealed record PsResult(int ExitCode, string StdOut, string StdErr, bool TimedOut)
{
    public bool Ok => ExitCode == 0 && !TimedOut;
    public string ErrorText => TimedOut ? "tiempo de espera agotado" :
        string.IsNullOrWhiteSpace(StdErr) ? $"código de salida {ExitCode}" : StdErr.Trim();
}

/// <summary>
/// Ejecuta cmdlets de Windows PowerShell 5.1 (powershell.exe), que es donde viven los
/// módulos SmbShare (Get/Set-SmbServerConfiguration), NetSecurity (firewall), Dism
/// (características opcionales) y CimCmdlets (WMI).
///
/// El script se pasa con -EncodedCommand (UTF-16LE en Base64): así no hay problemas de
/// comillas ni de inyección por argumentos. Todos los valores que vienen de la UI salen de
/// listas cerradas y se escapan con <see cref="Quote"/>.
/// </summary>
public static class PowerShellRunner
{
    private static string Exe => Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");

    public static PsResult Run(string script, int timeoutMs = 60_000, bool log = true, string source = "PowerShell")
    {
        // ErrorActionPreference=Stop convierte cualquier error de cmdlet en excepción;
        // el catch la escribe en stderr y sale con 1, para que el llamador sepa que falló.
        string wrapped =
            "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " +
            "try { " + script + " } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";

        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped));
        var psi = new ProcessStartInfo(Exe,
            "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        if (log) ActionLog.Debug(source, "Ejecutando PowerShell", script);

        try
        {
            using var process = Process.Start(psi);
            if (process is null) return new PsResult(-1, "", "no se pudo iniciar powershell.exe", false);
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit(timeoutMs))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return new PsResult(-1, "", "", true);
            }
            process.WaitForExit();
            var result = new PsResult(process.ExitCode, stdout.Result.Trim(), stderr.Result.Trim(), false);
            if (log && !result.Ok) ActionLog.Debug(source, "PowerShell devolvió error", result.ErrorText);
            return result;
        }
        catch (Exception ex)
        {
            return new PsResult(-1, "", ex.Message, false);
        }
    }

    /// <summary>Literal de cadena PowerShell entre comillas simples (la única secuencia especial es '').</summary>
    public static string Quote(string value) => "'" + value.Replace("'", "''") + "'";

    public static string Bool(bool value) => value ? "$true" : "$false";

    /// <summary>Array de cadenas PowerShell: @('a','b').</summary>
    public static string Array(IEnumerable<string> values) => "@(" + string.Join(",", values.Select(Quote)) + ")";
}
