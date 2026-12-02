namespace IpcExplorer.Visualization;

/// <summary>Color semántico de un paso del flujo: azul = en curso/info, verde = éxito, rojo = denegado o error.</summary>
public enum FlowStatus { Info, Running, Success, Denied, Error }

/// <summary>
/// Un salto entre dos componentes del sistema (nodos del mapa) durante una operación real.
/// Se publica en el momento en que el código hace la llamada correspondiente, no después,
/// así que la animación refleja el orden y el resultado verdaderos.
/// </summary>
public sealed record FlowEvent(Guid Operation, string OperationName, DateTime Time, string From, string To,
    FlowStatus Status, string Label, string? Detail = null);

/// <summary>Información puntual de un nodo (contador, estado) para mostrarla en el mapa.</summary>
public sealed record NodeInfoEvent(string Node, string Badge, FlowStatus Status);

/// <summary>Identificadores de los nodos del mapa. Deben coincidir con los de la vista.</summary>
public static class Nodes
{
    public const string App = "app";             // este proceso
    public const string Rpc = "rpc";             // runtime RPC / endpoint mapper
    public const string Scm = "scm";             // Service Control Manager
    public const string Registry = "registry";   // configuration manager (registro)
    public const string Wmi = "wmi";             // PowerShell / CIM / DISM
    public const string Lsass = "lsass";         // LSA: autenticación y política
    public const string Srm = "srm";             // Security Reference Monitor (kernel)
    public const string Pipes = "pipes";         // NPFS (\Device\NamedPipe)
    public const string Alpc = "alpc";           // ALPC (\RPC Control)
    public const string Fs = "fs";               // sistema de ficheros
    public const string SmbServer = "smbsrv";    // LanmanServer + srv2.sys
    public const string SmbClient = "smbcli";    // LanmanWorkstation + mrxsmb.sys
    public const string Tcpip = "tcpip";         // pila TCP/IP, puertos 445/139
    public const string Firewall = "firewall";   // Firewall de Windows
    public const string Shares = "shares";       // recursos compartidos
    public const string Ipc = "ipc";             // IPC$
    public const string Sessions = "sessions";   // sesiones SMB
}

/// <summary>
/// Bus de eventos entre la lógica (comandos, motor de configuración, explorador de shares)
/// y la visualización. La lógica no conoce WPF: solo publica eventos.
/// </summary>
public static class FlowBus
{
    public static event Action<FlowEvent>? Published;
    public static event Action<NodeInfoEvent>? NodeInfo;

    public static FlowOperation Begin(string name) => new(name);

    internal static void Raise(FlowEvent e)
    {
        try { Published?.Invoke(e); } catch { }
    }

    public static void SetNodeInfo(string node, string badge, FlowStatus status = FlowStatus.Info)
    {
        try { NodeInfo?.Invoke(new NodeInfoEvent(node, badge, status)); } catch { }
    }
}

/// <summary>Agrupa los pasos de una misma operación (p. ej. "Listar recursos compartidos").</summary>
public sealed class FlowOperation
{
    public FlowOperation(string name)
    {
        Name = name;
        Id = Guid.NewGuid();
    }

    public Guid Id { get; }
    public string Name { get; }

    /// <summary>Publica el salto como "en curso" (azul) y devuelve el paso para cerrarlo con el resultado.</summary>
    public FlowStep Step(string from, string to, string label)
    {
        var step = new FlowStep(this, from, to, label);
        FlowBus.Raise(new FlowEvent(Id, Name, DateTime.Now, from, to, FlowStatus.Running, label));
        return step;
    }

    /// <summary>Salto informativo ya resuelto (sin fase "en curso").</summary>
    public void Note(string from, string to, string label, FlowStatus status = FlowStatus.Info, string? detail = null) =>
        FlowBus.Raise(new FlowEvent(Id, Name, DateTime.Now, from, to, status, label, detail));
}

public sealed class FlowStep
{
    private readonly FlowOperation _op;
    private bool _closed;

    internal FlowStep(FlowOperation op, string from, string to, string label)
    {
        _op = op;
        From = from;
        To = to;
        Label = label;
    }

    public string From { get; }
    public string To { get; }
    public string Label { get; }

    public void Ok(string? detail = null) => Close(FlowStatus.Success, detail);
    public void Denied(string? detail = null) => Close(FlowStatus.Denied, detail);
    public void Fail(string? detail = null) => Close(FlowStatus.Error, detail);

    /// <summary>Cierra según un código Win32 (0 = éxito, 5 = acceso denegado, otro = error).</summary>
    public void Win32(int code, string? detail = null)
    {
        if (code == 0) Ok(detail);
        else if (code == 5) Denied(detail ?? "ERROR_ACCESS_DENIED");
        else Fail(detail ?? $"error {code}");
    }

    private void Close(FlowStatus status, string? detail)
    {
        if (_closed) return;
        _closed = true;
        // El resultado vuelve en sentido contrario, como la respuesta real.
        FlowBus.Raise(new FlowEvent(_op.Id, _op.Name, DateTime.Now, To, From, status, Label, detail));
    }
}
