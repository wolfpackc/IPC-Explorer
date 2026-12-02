using IpcExplorer.Config;
using IpcExplorer.Core;
using IpcExplorer.Visualization;

namespace IpcExplorer.Commands;

public enum ParamKind { Choice, Number }

public sealed record ChoiceItem(string Value, string Label)
{
    public override string ToString() => Label;
}

/// <summary>
/// Parámetro de un comando. Nunca es texto libre: o se elige de una lista generada en vivo
/// (pipes, recursos, sesiones...) o es un número acotado.
/// </summary>
public sealed class CommandParameter
{
    public required string Name { get; init; }
    public required string Label { get; init; }
    public ParamKind Kind { get; init; } = ParamKind.Choice;
    /// <summary>Lista de valores permitidos; se vuelve a pedir cada vez que se selecciona el comando.</summary>
    public Func<IReadOnlyList<ChoiceItem>>? Choices { get; init; }
    public int Min { get; init; }
    public int Max { get; init; } = 100;
    public string? Default { get; init; }
    public string? Help { get; init; }
}

public sealed class CommandResult
{
    public bool Success { get; set; } = true;
    /// <summary>True si falló por permisos (se pinta en rojo "denegado" en vez de "error").</summary>
    public bool Denied { get; set; }
    public string Summary { get; set; } = "";
    public string Text { get; set; } = "";
    public string[]? Headers { get; set; }
    public List<string[]> Rows { get; } = new();
    public TimeSpan Elapsed { get; set; }

    public static CommandResult Ok(string summary, string text = "") => new() { Summary = summary, Text = text };
    public static CommandResult Fail(string summary, string text = "", bool denied = false) =>
        new() { Success = false, Summary = summary, Text = text, Denied = denied };

    public CommandResult Table(params string[] headers)
    {
        Headers = headers;
        return this;
    }

    public void Add(params string?[] cells) => Rows.Add(cells.Select(c => c ?? "").ToArray());
}

public sealed class CommandContext
{
    public required IReadOnlyDictionary<string, string> Args { get; init; }
    public required FlowOperation Flow { get; init; }
    public CancellationToken Token { get; init; }

    public string Arg(string name) =>
        Args.TryGetValue(name, out var v) ? v : throw new ArgumentException($"Falta el parámetro {name}");

    public int IntArg(string name) => int.Parse(Arg(name), System.Globalization.CultureInfo.InvariantCulture);
}

public sealed class CommandDefinition
{
    public required string Id { get; init; }
    public required string Category { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    /// <summary>APIs / estructuras / paquetes que usa (se muestran para aprender).</summary>
    public string Apis { get; init; } = "";
    public bool RequiresAdmin { get; init; }
    /// <summary>True si cambia algo en el sistema (pide confirmación).</summary>
    public bool Modifies { get; init; }
    public Risk Risk { get; init; }
    public string? Warning { get; init; }
    public IReadOnlyList<CommandParameter> Parameters { get; init; } = Array.Empty<CommandParameter>();
    public required Func<CommandContext, CommandResult> Execute { get; init; }
}

/// <summary>Ejecuta un comando: crea la operación de flujo, mide el tiempo, registra y captura errores.</summary>
public static class CommandRunner
{
    public static CommandResult Run(CommandDefinition command, IReadOnlyDictionary<string, string> args, CancellationToken ct)
    {
        var flow = FlowBus.Begin(command.Title);
        var started = DateTime.Now;
        string argText = string.Join(", ", args.Select(a => $"{a.Key}={a.Value}"));
        ActionLog.Info("Comandos", $"▶ {command.Title}" + (argText.Length > 0 ? $" ({argText})" : ""));

        CommandResult result;
        if (command.RequiresAdmin && !SystemContext.IsAdmin)
        {
            flow.Note(Nodes.App, Nodes.Srm, "Requiere administrador", FlowStatus.Denied);
            result = CommandResult.Fail("Este comando requiere ejecutar IPC Explorer como administrador.", denied: true);
        }
        else
        {
            try
            {
                result = command.Execute(new CommandContext { Args = args, Flow = flow, Token = ct });
            }
            catch (OperationCanceledException)
            {
                result = CommandResult.Fail("Cancelado.");
            }
            catch (UnauthorizedAccessException ex)
            {
                result = CommandResult.Fail("Acceso denegado: " + ex.Message, denied: true);
            }
            catch (Exception ex)
            {
                result = CommandResult.Fail(ex.Message, ex.ToString());
            }
        }

        result.Elapsed = DateTime.Now - started;
        var level = result.Success ? LogLevel.Success : result.Denied ? LogLevel.Warning : LogLevel.Error;
        ActionLog.Write(level, "Comandos", $"{(result.Success ? "✔" : "✖")} {command.Title}: {result.Summary}",
            result.Text.Length > 4000 ? result.Text[..4000] + "…" : result.Text);
        return result;
    }
}
